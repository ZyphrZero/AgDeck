use crate::common::{
    PostOutcomeAction, REFRESH_INTERVAL_MS, TrayAction, TrayHealth, TrayOutcome, TrayRecordCleanup,
    TraySnapshot, ask_yes_no, build_tooltip_text, execute_background_action, format_quota_text,
    format_tray_update_confirm_prompt, load_i18n_for, open_console_tui, present_outcome,
    render_status_icon_rgba, run_background_update_check_once, sample_tray_snapshot,
    should_run_auto_exit_reconnect, should_run_auto_quota_refresh, should_run_auto_update_check,
    show_error, show_info, unix_signals,
};
use crate::menu::{MenuRow, Selector, build_menu};
use app_core::{AppConfig, AppPaths, SecretStore};
use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::{StandardItem, SubMenu};
use ksni::{Icon, MenuItem, ToolTip, Tray};
use runtime_core::{
    acquire_tray_single_instance_with_retry, open_release_page, refresh_all_accounts_quota,
    spawn_tray_restart_process, tray_instance_hash,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct LinuxTrayRuntime {
    paths: AppPaths,
    custom_data_dir: Option<PathBuf>,
    snapshot: Mutex<TraySnapshot>,
    handle: Mutex<Option<Handle<AgDeckLinuxTray>>>,
    refresh_in_flight: AtomicBool,
    reconnect_in_flight: AtomicBool,
    quota_refresh_in_flight: AtomicBool,
    update_check_in_flight: AtomicBool,
    action_busy: AtomicBool,
    active_workers: AtomicUsize,
    shutting_down: AtomicBool,
}

struct WorkerGuard {
    rt: Arc<LinuxTrayRuntime>,
    clear_action_busy: bool,
    clear_refresh: bool,
    clear_reconnect: bool,
    clear_quota_refresh: bool,
    clear_update_check: bool,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if self.clear_action_busy {
            self.rt.action_busy.store(false, Ordering::Release);
        }
        if self.clear_refresh {
            self.rt.refresh_in_flight.store(false, Ordering::Release);
        }
        if self.clear_reconnect {
            self.rt.reconnect_in_flight.store(false, Ordering::Release);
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

fn make_ksni_icon(health: TrayHealth) -> Icon {
    let (mut data, w, h) = render_status_icon_rgba(health);
    // ksni::Icon expects network-byte-order ARGB32 (rotate [R, G, B, A] -> [A, R, G, B]).
    for px in data.as_chunks_mut::<4>().0 {
        px.rotate_right(1);
    }
    Icon {
        width: w as i32,
        height: h as i32,
        data,
    }
}

struct AgDeckLinuxTray {
    id: String,
    rt: Arc<LinuxTrayRuntime>,
    snap: TraySnapshot,
    busy: bool,
    icons: [Icon; 3],
}

fn linux_menu_item(row: MenuRow) -> MenuItem<AgDeckLinuxTray> {
    let escape = |label: &str| label.replace('_', "__");
    let (label, action, icon) = match row {
        MenuRow::Separator => return MenuItem::Separator,
        MenuRow::Header(label) => (label, None, ""),
        MenuRow::Note(label) => (label, None, "dialog-information"),
        MenuRow::Quota(quota) => {
            let pct = quota.percentage.clamp(0, 100);
            let filled = ((pct * 6 + 50) / 100) as usize;
            let bar = format!("{}{}", "●".repeat(filled), "○".repeat(6 - filled));
            (format!("{bar}   {}", format_quota_text(&quota)), None, "")
        }
        MenuRow::Submenu(selector, label, choices) => {
            return SubMenu {
                label: escape(&label),
                icon_name: match selector {
                    Selector::Account => "system-users",
                    Selector::Exit => "network-wired",
                }
                .into(),
                enabled: !choices.is_empty(),
                submenu: choices.into_iter().map(linux_menu_item).collect(),
                ..Default::default()
            }
            .into();
        }
        MenuRow::Choice(action, label, selected) => {
            let label = if selected {
                format!("✓  {label}")
            } else {
                label
            };
            (label, Some(action), "")
        }
        MenuRow::Action(action, label) => {
            let icon = match action {
                TrayAction::OpenTui => "utilities-terminal",
                TrayAction::LaunchApp => "applications-other",
                TrayAction::LaunchIde => "applications-development",
                TrayAction::RefreshQuotas => "view-refresh",
                TrayAction::ExitEnable | TrayAction::ExitTakeover => "network-connect",
                TrayAction::ExitDisable => "network-disconnect",
                TrayAction::ToggleAutoReconnect => "view-refresh",
                TrayAction::ToggleProxyMode => "network-transmit-receive",
                TrayAction::UpdateApply => "software-update-available",
                TrayAction::UpdateOpen => "document-open",
                TrayAction::UpdateCheck => "system-software-update",
                TrayAction::Quit => "application-exit",
                TrayAction::SelectAccount(_) | TrayAction::SelectExit(_) => "",
            };
            (label, Some(action), icon)
        }
    };
    StandardItem {
        label: escape(&label),
        enabled: action.is_some(),
        icon_name: icon.into(),
        activate: Box::new(move |tray: &mut AgDeckLinuxTray| {
            if let Some(action) = action {
                dispatch_action(Arc::clone(&tray.rt), action);
            }
        }),
        ..Default::default()
    }
    .into()
}

fn dispatch_action(rt: Arc<LinuxTrayRuntime>, action: TrayAction) {
    let snap = rt
        .snapshot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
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
        TrayAction::UpdateApply => {
            std::thread::spawn(move || {
                let prompt = format_tray_update_confirm_prompt(&snap, is_zh);
                if ask_yes_no("AgDeck", &prompt) {
                    spawn_guarded_action(rt, action, snap, is_zh);
                }
            });
        }
        TrayAction::Quit => {
            rt.shutting_down.store(true, Ordering::Release);
        }
        TrayAction::ExitTakeover => {
            std::thread::spawn(move || {
                let prompt = if is_zh {
                    "确认终止占用当前本地端口的外部 ssh 并由 AgDeck 接管重建专属出口隧道？"
                } else {
                    "Terminate the external ssh occupying this port and rebuild the tunnel under AgDeck?"
                };
                if ask_yes_no("AgDeck", prompt) {
                    spawn_guarded_action(rt, action, snap, is_zh);
                }
            });
        }
        other => spawn_guarded_action(rt, other, snap, is_zh),
    }
}

fn push_snapshot_to_tray(rt: &LinuxTrayRuntime) {
    let snap = rt
        .snapshot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let busy = rt.action_busy.load(Ordering::Acquire);
    let handle = rt.handle.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(h) = handle {
        h.update(move |tray| {
            tray.snap = snap;
            tray.busy = busy;
        });
    }
}

fn trigger_background_refresh(rt: &Arc<LinuxTrayRuntime>) {
    if rt.shutting_down.load(Ordering::Acquire) {
        return;
    }
    if rt
        .refresh_in_flight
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
            clear_refresh: true,
            clear_reconnect: false,
            clear_quota_refresh: false,
            clear_update_check: false,
        };
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let fresh = sample_tray_snapshot(&rt.paths);
            let mut guard = rt.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            *guard = fresh;
        }));
        if res.is_err() {
            app_core::append_runtime_log(&rt.paths, "ERROR Linux tray refresh panicked");
            return;
        }
        if !rt.shutting_down.load(Ordering::Acquire) {
            push_snapshot_to_tray(&rt);
            maybe_trigger_background_exit_reconnect(&rt);
        }
    });
}

fn maybe_trigger_background_exit_reconnect(rt: &Arc<LinuxTrayRuntime>) {
    if rt.shutting_down.load(Ordering::Acquire) || rt.action_busy.load(Ordering::Acquire) {
        return;
    }
    let snap = rt
        .snapshot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if !should_run_auto_exit_reconnect(&rt.paths, &snap) {
        return;
    }
    if rt
        .reconnect_in_flight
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
            clear_refresh: false,
            clear_reconnect: true,
            clear_quota_refresh: false,
            clear_update_check: false,
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = proxy_core::try_auto_reconnect_exit(&rt.paths, false);
        }));
        if !rt.shutting_down.load(Ordering::Acquire) {
            trigger_background_refresh(&rt);
        }
    });
}

fn maybe_trigger_background_quota_refresh(rt: &Arc<LinuxTrayRuntime>) {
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
            clear_refresh: false,
            clear_reconnect: false,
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
            trigger_background_refresh(&rt);
        }
    });
}

fn maybe_trigger_background_update_check(rt: &Arc<LinuxTrayRuntime>) {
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
            clear_refresh: false,
            clear_reconnect: false,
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
            push_snapshot_to_tray(&rt);
        }
    });
}

fn spawn_guarded_action(
    rt: Arc<LinuxTrayRuntime>,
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
    push_snapshot_to_tray(&rt);
    rt.active_workers.fetch_add(1, Ordering::AcqRel);
    std::thread::spawn(move || {
        let outcome = {
            let _guard = WorkerGuard {
                rt: Arc::clone(&rt),
                clear_action_busy: true,
                clear_refresh: false,
                clear_reconnect: false,
                clear_quota_refresh: false,
                clear_update_check: false,
            };
            let paths = rt.paths.clone();
            let data_dir = rt.custom_data_dir.clone();
            let snap_for_exec = snap.clone();
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                execute_background_action(action, paths, data_dir, snap_for_exec, is_zh)
            })) {
                Ok(out) => out,
                Err(_) => {
                    app_core::append_runtime_log(&rt.paths, "ERROR Linux tray worker panicked");
                    TrayOutcome::Error(
                        "AgDeck".into(),
                        "Background tray action panicked unexpectedly.".into(),
                    )
                }
            }
        };
        if !rt.shutting_down.load(Ordering::Acquire) {
            trigger_background_refresh(&rt);
        }
        match present_outcome(outcome) {
            PostOutcomeAction::None => {}
            PostOutcomeAction::TriggerUpdateApply => {
                if !rt.shutting_down.load(Ordering::Acquire) {
                    spawn_guarded_action(rt, TrayAction::UpdateApply, snap, is_zh);
                }
            }
            PostOutcomeAction::RestartAndQuit {
                tray_exe,
                custom_data_dir,
            } => {
                if let Err(e) = spawn_tray_restart_process(&tray_exe, custom_data_dir.as_deref()) {
                    show_error("AgDeck", &e.to_string());
                    return;
                }
                rt.shutting_down.store(true, Ordering::Release);
            }
        }
    });
}

impl Tray for AgDeckLinuxTray {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn title(&self) -> String {
        "AgDeck".into()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        vec![self.icons[self.snap.health.index()].clone()]
    }

    fn tool_tip(&self) -> ToolTip {
        let text = build_tooltip_text(&self.snap);
        let mut lines = text.lines();
        let title = lines.next().unwrap_or("AgDeck").to_string();
        let description = lines.collect::<Vec<_>>().join("\n");
        ToolTip {
            title,
            description,
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let data_dir = self.rt.custom_data_dir.clone();
        std::thread::spawn(move || open_console_tui(data_dir.as_deref()));
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        build_menu(&self.snap, self.busy, chrono::Utc::now().timestamp())
            .into_iter()
            .map(linux_menu_item)
            .collect()
    }
}

pub fn run_tray_loop(
    paths: AppPaths,
    custom_data_dir: Option<PathBuf>,
    quiet_if_running: bool,
    wait_for_restart: bool,
) {
    let wait_dur = if wait_for_restart {
        Duration::from_secs(6)
    } else {
        Duration::ZERO
    };
    let _single_guard = match acquire_tray_single_instance_with_retry(&paths, wait_dur) {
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
    runtime_core::write_current_tray_instance_record(&paths);
    let _record_cleanup = TrayRecordCleanup(paths.clone());
    if wait_for_restart {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(450));
            let _ = runtime_core::cleanup_stale_old_binaries(None);
        });
    }
    unix_signals::install_shutdown_handlers();

    let initial_snap = sample_tray_snapshot(&paths);
    let id = format!("agdeck-tray-{:016x}", tray_instance_hash(&paths));
    let rt = Arc::new(LinuxTrayRuntime {
        paths,
        custom_data_dir,
        snapshot: Mutex::new(initial_snap.clone()),
        handle: Mutex::new(None),
        refresh_in_flight: AtomicBool::new(false),
        reconnect_in_flight: AtomicBool::new(false),
        quota_refresh_in_flight: AtomicBool::new(false),
        update_check_in_flight: AtomicBool::new(false),
        action_busy: AtomicBool::new(false),
        active_workers: AtomicUsize::new(0),
        shutting_down: AtomicBool::new(false),
    });

    let tray = AgDeckLinuxTray {
        id,
        rt: Arc::clone(&rt),
        snap: initial_snap,
        busy: false,
        icons: [
            make_ksni_icon(TrayHealth::Green),
            make_ksni_icon(TrayHealth::Yellow),
            make_ksni_icon(TrayHealth::Gray),
        ],
    };

    let handle = match tray.assume_sni_available(true).spawn() {
        Ok(h) => h,
        Err(e) => {
            app_core::append_runtime_log(
                &rt.paths,
                &format!("ERROR Linux SNI tray failed to connect to D-Bus session: {e}"),
            );
            show_error(
                "AgDeck",
                &format!("Failed to start Linux system tray (StatusNotifierItem over D-Bus): {e}"),
            );
            return;
        }
    };
    *rt.handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle.clone());

    trigger_background_refresh(&rt);
    maybe_trigger_background_update_check(&rt);

    let interval = Duration::from_millis(u64::from(REFRESH_INTERVAL_MS));
    let mut last_tick = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(200));
        if unix_signals::is_shutdown_requested()
            || rt.shutting_down.load(Ordering::Acquire)
            || handle.is_closed()
        {
            rt.shutting_down.store(true, Ordering::Release);
            break;
        }
        if last_tick.elapsed() >= interval {
            last_tick = Instant::now();
            trigger_background_refresh(&rt);
            maybe_trigger_background_exit_reconnect(&rt);
            maybe_trigger_background_quota_refresh(&rt);
            maybe_trigger_background_update_check(&rt);
        }
    }

    handle.shutdown().wait();
    *rt.handle.lock().unwrap_or_else(|e| e.into_inner()) = None;
    for _ in 0..50 {
        if rt.active_workers.load(Ordering::Acquire) == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
