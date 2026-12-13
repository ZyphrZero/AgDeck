use crate::common::{
    INLINE_ACCOUNT_LIMIT, INLINE_BARS_ACCOUNT_LIMIT, MAX_MENU_ITEMS, REFRESH_INTERVAL_MS,
    TrayAction, TrayHealth, TrayOutcome, TrayRecordCleanup, TraySnapshot, ask_yes_no,
    build_quota_rows, build_status_header, build_tooltip_text, execute_background_action,
    format_account_header_label_raw, format_account_menu_label_raw, format_quota_status_line,
    format_quota_text_bar_row, load_i18n_for, open_console_tui, present_outcome,
    render_status_icon_rgba, run_background_update_check_once, sample_tray_snapshot,
    should_run_auto_quota_refresh, should_run_auto_update_check, show_error, show_info,
    truncate_chars, unix_signals,
};
use app_core::{AccountQuotaSnapshot, AppConfig, AppPaths, ProxyMode, SecretStore};
use runtime_core::{
    CURRENT_VERSION, acquire_tray_single_instance, open_release_page, refresh_all_accounts_quota,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug)]
enum MacUserEvent {
    Menu(MenuEvent),
    RefreshUi,
    Shutdown,
}

#[derive(Default)]
enum RefreshState {
    #[default]
    Idle,
    Sampling,
    Resample,
}

impl RefreshState {
    fn request(&mut self, after_change: bool) -> bool {
        if matches!(self, Self::Idle) {
            *self = Self::Sampling;
            return true;
        }
        if after_change {
            *self = Self::Resample;
        }
        false
    }

    fn finish_sample(&mut self) -> bool {
        if matches!(self, Self::Resample) {
            *self = Self::Sampling;
            return false;
        }
        *self = Self::Idle;
        true
    }
}

struct MacTrayRuntime {
    paths: AppPaths,
    custom_data_dir: Option<PathBuf>,
    snapshot: Mutex<TraySnapshot>,
    refresh: Mutex<RefreshState>,
    quota_refresh_in_flight: AtomicBool,
    update_check_in_flight: AtomicBool,
    action_busy: AtomicBool,
    active_workers: AtomicUsize,
    shutting_down: AtomicBool,
    proxy: EventLoopProxy<MacUserEvent>,
}

struct WorkerGuard {
    rt: Arc<MacTrayRuntime>,
    clear_action_busy: bool,
    clear_quota_refresh: bool,
    clear_update_check: bool,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if self.clear_action_busy {
            self.rt.action_busy.store(false, Ordering::Release);
        }
        if self.clear_quota_refresh {
            self.rt
                .quota_refresh_in_flight
                .store(false, Ordering::Release);
        }
        if self.clear_update_check {
            self.rt
                .update_check_in_flight
                .store(false, Ordering::Release);
        }
        self.rt.active_workers.fetch_sub(1, Ordering::AcqRel);
    }
}

fn make_icon(health: TrayHealth) -> Icon {
    let (rgba, w, h) = render_status_icon_rgba(health);
    Icon::from_rgba(rgba, w, h).expect("AgDeck status badge must be valid RGBA")
}

fn append_quota_lines_to_menu(menu: &Menu, snap: &AccountQuotaSnapshot, is_zh: bool, now_ts: i64) {
    if let Some(line) = format_quota_status_line(snap, is_zh) {
        let _ = menu.append(&MenuItem::new(line, false, None));
        if snap.is_abnormal() {
            return;
        }
    }
    let rows = build_quota_rows(snap, is_zh, now_ts);
    if rows.is_empty() {
        let empty_msg = if is_zh {
            "    暂无双窗额度缓存"
        } else {
            "    No dual-window quota cached"
        };
        let _ = menu.append(&MenuItem::new(empty_msg, false, None));
        return;
    }
    for row in rows {
        let _ = menu.append(&MenuItem::new(format_quota_text_bar_row(&row), false, None));
    }
}

fn build_macos_menu(snap: &TraySnapshot, status_hdr: &str) -> Menu {
    let i18n = load_i18n_for(Some(&snap.cfg));
    let is_zh = i18n.locale().starts_with("zh");
    let empty_label = format!("({})", i18n.text("common.empty"));
    let menu = Menu::new();

    let is_direct = snap.cfg.proxy.mode == ProxyMode::DirectLocal;
    let _ = menu.append(&MenuItem::with_id(
        TrayAction::OpenTui.to_menu_id(),
        i18n.text("tray.open_tui"),
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::new(status_hdr, false, None));
    if snap.patch_alerts > 0 {
        let alert_line = i18n.format(
            "status.patch_alert",
            &[("count", &snap.patch_alerts.to_string())],
        );
        let _ = menu.append(&MenuItem::new(format!("! {alert_line}"), false, None));
    }
    let _ = menu.append(&PredefinedMenuItem::separator());

    if is_direct {
        let _ = menu.append(&MenuItem::with_id(
            TrayAction::ToggleProxyMode.to_menu_id(),
            i18n.text("tray.switch_to_fail_closed"),
            true,
            None,
        ));
    } else {
        if snap.proxy.is_external_ssh_only_occupier() {
            let _ = menu.append(&MenuItem::with_id(
                TrayAction::ExitTakeover.to_menu_id(),
                i18n.text("action.exit.takeover"),
                true,
                None,
            ));
        } else {
            let _ = menu.append(&MenuItem::with_id(
                TrayAction::ExitEnable.to_menu_id(),
                i18n.text("tray.exit_enable"),
                true,
                None,
            ));
        }
        let _ = menu.append(&MenuItem::with_id(
            TrayAction::ExitDisable.to_menu_id(),
            i18n.text("tray.exit_disable"),
            true,
            None,
        ));

        let exit_sub = Submenu::new(i18n.text("tray.switch_exit"), true);
        if snap.cfg.exits.is_empty() {
            let _ = exit_sub.append(&MenuItem::new(&empty_label, false, None));
        } else {
            for (i, e) in snap.cfg.exits.iter().take(MAX_MENU_ITEMS).enumerate() {
                let active = snap.cfg.proxy.active_exit_id.as_deref() == Some(e.id.as_str());
                let label = format!(
                    "{}{} ({})",
                    if active { "● " } else { "   " },
                    e.name,
                    e.mode.as_str()
                );
                let _ = exit_sub.append(&MenuItem::with_id(
                    TrayAction::SelectExit(i).to_menu_id(),
                    label,
                    true,
                    None,
                ));
            }
            if snap.cfg.exits.len() > MAX_MENU_ITEMS {
                let extra = snap.cfg.exits.len() - MAX_MENU_ITEMS;
                let more = if is_zh {
                    format!("（还有 {extra} 个出口 — 请打开控制台管理）")
                } else {
                    format!("(+{extra} more — open Console)")
                };
                let _ = exit_sub.append(&MenuItem::new(more, false, None));
            }
        }
        let _ = menu.append(&exit_sub);
        let _ = menu.append(&MenuItem::with_id(
            TrayAction::ToggleProxyMode.to_menu_id(),
            i18n.text("tray.switch_to_direct"),
            true,
            None,
        ));
    }

    let _ = menu.append(&PredefinedMenuItem::separator());
    let ag_hdr = if is_zh {
        "── Antigravity 专属 ──"
    } else {
        "── Antigravity Zone ──"
    };
    let _ = menu.append(&MenuItem::new(ag_hdr, false, None));

    let now_ts = chrono::Utc::now().timestamp();
    let acc_count = snap.accounts.accounts.len();
    let active_in_vault = snap
        .accounts
        .accounts
        .iter()
        .any(|a| snap.active_email.eq_ignore_ascii_case(&a.email));

    if (!active_in_vault || acc_count > INLINE_ACCOUNT_LIMIT)
        && snap.active_email != "-"
        && !snap.active_email.trim().is_empty()
    {
        let tier_str = snap
            .quotas
            .get(&snap.active_email)
            .and_then(|q| q.tier_badge())
            .map(|t| format!("  [{t}]"))
            .unwrap_or_default();
        let hdr = format!("★ {}{}", truncate_chars(&snap.active_email, 28), tier_str);
        let _ = menu.append(&MenuItem::new(hdr, false, None));
        if let Some(active_q) = snap.quotas.get(&snap.active_email) {
            append_quota_lines_to_menu(&menu, active_q, is_zh, now_ts);
        } else {
            let no_q = if is_zh {
                "    暂无额度缓存（点击下方刷新全部账号额度）"
            } else {
                "    No cached quota (click Refresh All below)"
            };
            let _ = menu.append(&MenuItem::new(no_q, false, None));
        }
    }

    if acc_count > 0 && acc_count <= INLINE_ACCOUNT_LIMIT {
        for (i, a) in snap.accounts.accounts.iter().enumerate() {
            let is_cur = snap.active_email.eq_ignore_ascii_case(&a.email);
            let show_bars = acc_count <= INLINE_BARS_ACCOUNT_LIMIT || is_cur;
            if show_bars {
                let label = format_account_header_label_raw(a, is_cur, &snap.quotas);
                let _ = menu.append(&MenuItem::with_id(
                    TrayAction::SelectAccount(i).to_menu_id(),
                    label,
                    true,
                    None,
                ));
                if let Some(q) = snap.quotas.get(&a.email) {
                    append_quota_lines_to_menu(&menu, q, is_zh, now_ts);
                } else {
                    let no_q = if is_zh {
                        "    暂无额度缓存（点击下方刷新全部账号额度）"
                    } else {
                        "    No cached quota (click Refresh All below)"
                    };
                    let _ = menu.append(&MenuItem::new(no_q, false, None));
                }
            } else {
                let label = format_account_menu_label_raw(a, is_cur, &snap.quotas, is_zh, now_ts);
                let _ = menu.append(&MenuItem::with_id(
                    TrayAction::SelectAccount(i).to_menu_id(),
                    label,
                    true,
                    None,
                ));
            }
        }
    } else {
        let acc_sub = Submenu::new(i18n.text("tray.switch_account"), true);
        if snap.accounts.accounts.is_empty() {
            let _ = acc_sub.append(&MenuItem::new(&empty_label, false, None));
        } else {
            for (i, a) in snap
                .accounts
                .accounts
                .iter()
                .take(MAX_MENU_ITEMS)
                .enumerate()
            {
                let is_cur = snap.active_email.eq_ignore_ascii_case(&a.email);
                let label = format_account_menu_label_raw(a, is_cur, &snap.quotas, is_zh, now_ts);
                let _ = acc_sub.append(&MenuItem::with_id(
                    TrayAction::SelectAccount(i).to_menu_id(),
                    label,
                    true,
                    None,
                ));
            }
            if snap.accounts.accounts.len() > MAX_MENU_ITEMS {
                let extra = snap.accounts.accounts.len() - MAX_MENU_ITEMS;
                let more = if is_zh {
                    format!("（还有 {extra} 个账号 — 请打开控制台管理）")
                } else {
                    format!("(+{extra} more — open Console)")
                };
                let _ = acc_sub.append(&MenuItem::new(more, false, None));
            }
        }
        let _ = menu.append(&acc_sub);
    }

    let _ = menu.append(&MenuItem::with_id(
        TrayAction::RefreshQuotas.to_menu_id(),
        i18n.text("tray.refresh_quotas"),
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(
        TrayAction::LaunchApp.to_menu_id(),
        i18n.text("tray.launch_app"),
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(
        TrayAction::LaunchIde.to_menu_id(),
        i18n.text("tray.launch_ide"),
        true,
        None,
    ));
    let _ = menu.append(&PredefinedMenuItem::separator());

    if let Some(tag) = snap
        .update_info
        .as_ref()
        .filter(|u| u.has_available_update())
        .and_then(|u| u.display_latest_label())
    {
        let upd_lbl = if is_zh {
            format!("★ 发现新版本 {tag}（打开下载页）")
        } else {
            format!("★ New Release {tag} (Open Download Page)")
        };
        let _ = menu.append(&MenuItem::with_id(
            TrayAction::UpdateOpen.to_menu_id(),
            upd_lbl,
            true,
            None,
        ));
    }
    let check_upd_lbl = format!("{} (v{CURRENT_VERSION})", i18n.text("tray.check_updates"));
    let _ = menu.append(&MenuItem::with_id(
        TrayAction::UpdateCheck.to_menu_id(),
        check_upd_lbl,
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(
        TrayAction::Quit.to_menu_id(),
        i18n.text("tray.quit"),
        true,
        None,
    ));

    menu
}

fn trigger_background_refresh(rt: &Arc<MacTrayRuntime>, after_change: bool) {
    if rt.shutting_down.load(Ordering::Acquire) {
        return;
    }
    if !rt
        .refresh
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .request(after_change)
    {
        return;
    }
    let rt = Arc::clone(rt);
    rt.active_workers.fetch_add(1, Ordering::AcqRel);
    std::thread::spawn(move || {
        let _guard = WorkerGuard {
            rt: Arc::clone(&rt),
            clear_action_busy: false,
            clear_quota_refresh: false,
            clear_update_check: false,
        };
        while !rt.shutting_down.load(Ordering::Acquire) {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sample_tray_snapshot(&rt.paths, true)
            }));
            let mut refresh = rt.refresh.lock().unwrap_or_else(|err| err.into_inner());
            if !refresh.finish_sample() {
                continue;
            }
            let Ok(fresh) = result else {
                app_core::append_runtime_log(&rt.paths, "ERROR macOS tray refresh panicked");
                return;
            };
            *rt.snapshot.lock().unwrap_or_else(|err| err.into_inner()) = fresh;
            drop(refresh);
            let _ = rt.proxy.send_event(MacUserEvent::RefreshUi);
            break;
        }
    });
}

fn maybe_trigger_background_quota_refresh(rt: &Arc<MacTrayRuntime>) {
    if rt.shutting_down.load(Ordering::Acquire) || rt.action_busy.load(Ordering::Acquire) {
        return;
    }
    let snap = rt
        .snapshot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if !should_run_auto_quota_refresh(&snap) {
        return;
    }
    if rt
        .quota_refresh_in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let rt = Arc::clone(rt);
    rt.active_workers.fetch_add(1, Ordering::AcqRel);
    std::thread::spawn(move || {
        let _guard = WorkerGuard {
            rt: Arc::clone(&rt),
            clear_action_busy: false,
            clear_quota_refresh: true,
            clear_update_check: false,
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let cfg = AppConfig::load_or_default(&rt.paths).unwrap_or_default();
            let sec = SecretStore::load_or_default(&rt.paths).unwrap_or_default();
            if let Ok(rep) = refresh_all_accounts_quota(&rt.paths, &cfg, &sec, false)
                && !rep.skipped_by_dedup
            {
                app_core::append_runtime_log(
                    &rt.paths,
                    &format!(
                        "INFO tray auto quota refresh: refreshed={} skipped={} failed={}",
                        rep.refreshed, rep.skipped_inactive_exit, rep.failed
                    ),
                );
            }
        }));
        if !rt.shutting_down.load(Ordering::Acquire) {
            trigger_background_refresh(&rt, true);
        }
    });
}

fn maybe_trigger_background_update_check(rt: &Arc<MacTrayRuntime>) {
    if rt.shutting_down.load(Ordering::Acquire) || rt.action_busy.load(Ordering::Acquire) {
        return;
    }
    let snap = rt
        .snapshot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if !should_run_auto_update_check(&snap) {
        return;
    }
    if rt
        .update_check_in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let rt = Arc::clone(rt);
    rt.active_workers.fetch_add(1, Ordering::AcqRel);
    std::thread::spawn(move || {
        let _guard = WorkerGuard {
            rt: Arc::clone(&rt),
            clear_action_busy: false,
            clear_quota_refresh: false,
            clear_update_check: true,
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(info) = run_background_update_check_once(&rt.paths) {
                let mut guard = rt.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                guard.update_info = Some(info);
            }
        }));
        if !rt.shutting_down.load(Ordering::Acquire) {
            let _ = rt.proxy.send_event(MacUserEvent::RefreshUi);
        }
    });
}

fn spawn_guarded_action(
    rt: Arc<MacTrayRuntime>,
    action: TrayAction,
    snap: TraySnapshot,
    is_zh: bool,
) {
    if rt
        .action_busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        let i18n = load_i18n_for(Some(&snap.cfg));
        let msg = i18n.text("tray.busy").to_string();
        std::thread::spawn(move || show_info("AgDeck", &msg));
        return;
    }
    let _ = rt.proxy.send_event(MacUserEvent::RefreshUi);
    rt.active_workers.fetch_add(1, Ordering::AcqRel);
    std::thread::spawn(move || {
        let outcome = {
            let _guard = WorkerGuard {
                rt: Arc::clone(&rt),
                clear_action_busy: true,
                clear_quota_refresh: false,
                clear_update_check: false,
            };
            let paths = rt.paths.clone();
            let data_dir = rt.custom_data_dir.clone();
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                execute_background_action(action, paths, data_dir, snap, is_zh)
            })) {
                Ok(out) => out,
                Err(_) => {
                    app_core::append_runtime_log(&rt.paths, "ERROR macOS tray worker panicked");
                    TrayOutcome::Error(
                        "AgDeck".into(),
                        "Background tray action panicked unexpectedly.".into(),
                    )
                }
            }
        };
        if !rt.shutting_down.load(Ordering::Acquire) {
            trigger_background_refresh(&rt, true);
        }
        present_outcome(outcome);
    });
}

struct MenuBar {
    icon: TrayIcon,
    health: TrayHealth,
    tooltip: String,
    header: String,
    displayed: TraySnapshot,
    last_menu_update: Instant,
}

impl MenuBar {
    fn new(displayed: TraySnapshot) -> tray_icon::Result<Self> {
        let header = build_status_header(&displayed, &load_i18n_for(Some(&displayed.cfg)), false);
        let tooltip = build_tooltip_text(&displayed);
        let health = displayed.health;
        let icon = TrayIconBuilder::new()
            .with_icon(make_icon(health))
            .with_tooltip(&tooltip)
            .with_menu(Box::new(build_macos_menu(&displayed, &header)))
            .build()?;
        Ok(Self {
            icon,
            health,
            tooltip,
            header,
            displayed,
            last_menu_update: Instant::now(),
        })
    }

    fn sync(&mut self, rt: &MacTrayRuntime) -> tray_icon::Result<()> {
        let snap = rt
            .snapshot
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        if self.health != snap.health {
            self.icon.set_icon(Some(make_icon(snap.health)))?;
            self.health = snap.health;
        }
        let tooltip = build_tooltip_text(&snap);
        if self.tooltip != tooltip {
            self.icon.set_tooltip(Some(&tooltip))?;
            self.tooltip = tooltip;
        }
        let busy = rt.action_busy.load(Ordering::Acquire);
        let header = build_status_header(&snap, &load_i18n_for(Some(&snap.cfg)), busy);
        let prev = &self.displayed;
        let countdown_due = !snap.quotas.entries.is_empty()
            && self.last_menu_update.elapsed() >= Duration::from_secs(60);
        if countdown_due
            || self.header != header
            || prev.cfg != snap.cfg
            || prev.proxy.is_external_ssh_only_occupier()
                != snap.proxy.is_external_ssh_only_occupier()
            || prev.patch_alerts != snap.patch_alerts
            || prev.accounts != snap.accounts
            || prev.quotas != snap.quotas
            || prev.update_info != snap.update_info
        {
            self.icon
                .set_menu(Some(Box::new(build_macos_menu(&snap, &header))));
            self.header = header;
            self.last_menu_update = Instant::now();
        }
        self.displayed = snap;
        Ok(())
    }
}

pub fn run_tray_loop(paths: AppPaths, custom_data_dir: Option<PathBuf>, quiet_if_running: bool) {
    let single_guard = match acquire_tray_single_instance(&paths) {
        Ok(Some(g)) => g,
        Ok(None) => {
            if !quiet_if_running {
                let cfg = AppConfig::load_or_default(&paths).ok();
                let i18n = load_i18n_for(cfg.as_ref());
                show_info("AgDeck", i18n.text("tray.already_running"));
            }
            return;
        }
        Err(e) => {
            show_error(
                "AgDeck",
                &format!("Failed to initialize single-instance tray lock: {e}"),
            );
            return;
        }
    };
    let custom_data_dir =
        match runtime_core::tray::macos_data_dir_override(custom_data_dir.as_deref()) {
            Ok(dir) => dir,
            Err(err) => {
                show_error("AgDeck", &err.to_string());
                return;
            }
        };
    let record_cleanup = TrayRecordCleanup(paths.clone());
    unix_signals::install_shutdown_handlers();

    let mut event_loop = EventLoopBuilder::<MacUserEvent>::with_user_event().build();
    event_loop.set_activation_policy(ActivationPolicy::Accessory);
    event_loop.set_dock_visibility(false);
    event_loop.set_activate_ignoring_other_apps(false);
    TrayIconEvent::set_event_handler(Some(drop));

    let proxy = event_loop.create_proxy();
    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |ev| {
        let _ = menu_proxy.send_event(MacUserEvent::Menu(ev));
    })));

    let initial_snap = sample_tray_snapshot(&paths, false);
    let rt = Arc::new(MacTrayRuntime {
        paths,
        custom_data_dir,
        snapshot: Mutex::new(initial_snap),
        refresh: Mutex::new(RefreshState::default()),
        quota_refresh_in_flight: AtomicBool::new(false),
        update_check_in_flight: AtomicBool::new(false),
        action_busy: AtomicBool::new(false),
        active_workers: AtomicUsize::new(0),
        shutting_down: AtomicBool::new(false),
        proxy: proxy.clone(),
    });

    // Background ticker handles periodic refresh, auto quota/update checks, and SIGTERM shutdown.
    let ticker_rt = Arc::clone(&rt);
    std::thread::spawn(move || {
        let interval = Duration::from_millis(u64::from(REFRESH_INTERVAL_MS));
        let mut last_tick = Instant::now();
        trigger_background_refresh(&ticker_rt, false);
        maybe_trigger_background_update_check(&ticker_rt);
        loop {
            std::thread::sleep(Duration::from_millis(200));
            if unix_signals::is_shutdown_requested()
                || ticker_rt.shutting_down.load(Ordering::Acquire)
            {
                ticker_rt.shutting_down.store(true, Ordering::Release);
                let _ = ticker_rt.proxy.send_event(MacUserEvent::Shutdown);
                break;
            }
            if last_tick.elapsed() >= interval {
                last_tick = Instant::now();
                trigger_background_refresh(&ticker_rt, false);
                maybe_trigger_background_quota_refresh(&ticker_rt);
                maybe_trigger_background_update_check(&ticker_rt);
            }
        }
    });

    let mut tray_icon: Option<MenuBar> = None;
    let mut single_guard = Some(single_guard);
    let mut record_cleanup = Some(record_cleanup);

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::NewEvents(StartCause::Init) => {
                let snap = rt
                    .snapshot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                match MenuBar::new(snap) {
                    Ok(icon) => {
                        tray_icon = Some(icon);
                        runtime_core::write_current_tray_instance_record(&rt.paths);
                    }
                    Err(e) => {
                        app_core::append_runtime_log(
                            &rt.paths,
                            &format!("ERROR macOS tray init failed: {e}"),
                        );
                        *control_flow = ControlFlow::ExitWithCode(1);
                    }
                }
            }
            Event::UserEvent(MacUserEvent::RefreshUi) => {
                if let Some(ref mut tray) = tray_icon
                    && !rt.shutting_down.load(Ordering::Acquire)
                    && let Err(err) = tray.sync(&rt)
                {
                    app_core::append_runtime_log(&rt.paths, &format!("ERROR macOS tray refresh failed: {err}"));
                }
            }
            Event::UserEvent(MacUserEvent::Menu(ev)) => {
                let Some(action) = TrayAction::from_menu_id(ev.id.as_ref()) else {
                    return;
                };
                let Some(tray) = tray_icon.as_ref() else { return; };
                let snap = tray.displayed.clone();
                let i18n = load_i18n_for(Some(&snap.cfg));
                let is_zh = i18n.locale().starts_with("zh");

                match action {
                    TrayAction::OpenTui => {
                        let data_dir = rt.custom_data_dir.clone();
                        std::thread::spawn(move || open_console_tui(data_dir.as_deref()));
                    }
                    TrayAction::UpdateOpen => {
                        let url = snap.update_info.as_ref().map(|u| u.release_url.clone());
                        std::thread::spawn(move || {
                            if let Err(e) = open_release_page(url.as_deref()) {
                                show_error("AgDeck", &e.to_string());
                            }
                        });
                    }
                    TrayAction::Quit => {
                        rt.shutting_down.store(true, Ordering::Release);
                        let _ = rt.proxy.send_event(MacUserEvent::Shutdown);
                    }
                    TrayAction::ExitTakeover => {
                        let rt_clone = Arc::clone(&rt);
                        std::thread::spawn(move || {
                            let prompt = if is_zh {
                                "确认终止占用当前本地端口的外部 ssh 并由 AgDeck 接管重建专属出口隧道？"
                            } else {
                                "Terminate the external ssh occupying this port and rebuild the tunnel under AgDeck?"
                            };
                            if ask_yes_no("AgDeck", prompt) {
                                spawn_guarded_action(rt_clone, action, snap, is_zh);
                            }
                        });
                    }
                    other => spawn_guarded_action(Arc::clone(&rt), other, snap, is_zh),
                }
            }
            Event::UserEvent(MacUserEvent::Shutdown) => {
                rt.shutting_down.store(true, Ordering::Release);
                tray_icon = None;
                for _ in 0..50 {
                    if rt.active_workers.load(Ordering::Acquire) == 0 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                let _ = record_cleanup.take();
                let _ = single_guard.take();
                *control_flow = ControlFlow::Exit;
            }
            Event::LoopDestroyed => {
                tray_icon = None;
                let _ = record_cleanup.take();
                let _ = single_guard.take();
            }
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::RefreshState;

    #[test]
    fn switch_during_tray_refresh_discards_old_snapshot_and_requests_one_resample() {
        let mut refresh = RefreshState::default();
        assert!(refresh.request(false));
        assert!(!refresh.request(true));
        assert!(!refresh.request(true));
        assert!(!refresh.finish_sample());
        assert!(!refresh.request(false));
        assert!(refresh.finish_sample());
        assert!(refresh.request(true));
    }
}
