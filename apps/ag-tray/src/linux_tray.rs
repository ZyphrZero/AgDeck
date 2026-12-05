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
use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::{StandardItem, SubMenu};
use ksni::{Icon, MenuItem, ToolTip, Tray};
use runtime_core::{
    CURRENT_VERSION, acquire_tray_single_instance, open_release_page, refresh_all_accounts_quota,
    tray_instance_hash,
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

fn push_quota_items(
    items: &mut Vec<MenuItem<AgDeckLinuxTray>>,
    snap: &AccountQuotaSnapshot,
    is_zh: bool,
    now_ts: i64,
) {
    if let Some(line) = format_quota_status_line(snap, is_zh) {
        items.push(
            StandardItem {
                label: line,
                enabled: false,
                ..Default::default()
            }
            .into(),
        );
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
        items.push(
            StandardItem {
                label: empty_msg.into(),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );
        return;
    }
    for row in rows {
        items.push(
            StandardItem {
                label: format_quota_text_bar_row(&row),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );
    }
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
            clear_quota_refresh: false,
            clear_update_check: false,
        };
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let fresh = sample_tray_snapshot(&rt.paths, true);
            let mut guard = rt.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            *guard = fresh;
        }));
        if res.is_err() {
            app_core::append_runtime_log(&rt.paths, "ERROR Linux tray refresh panicked");
            return;
        }
        if !rt.shutting_down.load(Ordering::Acquire) {
            push_snapshot_to_tray(&rt);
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
        present_outcome(outcome);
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
        let snap = &self.snap;
        let i18n = load_i18n_for(Some(&snap.cfg));
        let is_zh = i18n.locale().starts_with("zh");
        let empty_label = format!("({})", i18n.text("common.empty"));
        let mut items: Vec<MenuItem<Self>> = Vec::new();

        let is_direct = snap.cfg.proxy.mode == ProxyMode::DirectLocal;
        items.push(
            StandardItem {
                label: build_status_header(snap, &i18n, self.busy),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );
        if snap.patch_alerts > 0 {
            let alert_line = i18n.format(
                "status.patch_alert",
                &[("count", &snap.patch_alerts.to_string())],
            );
            items.push(
                StandardItem {
                    label: format!("! {alert_line}"),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }
        items.push(MenuItem::Separator);

        if is_direct {
            items.push(
                StandardItem {
                    label: i18n.text("tray.switch_to_fail_closed").into(),
                    activate: Box::new(|this: &mut Self| {
                        dispatch_action(Arc::clone(&this.rt), TrayAction::ToggleProxyMode);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        } else {
            if snap.proxy.is_external_ssh_only_occupier() {
                items.push(
                    StandardItem {
                        label: i18n.text("action.exit.takeover").into(),
                        activate: Box::new(|this: &mut Self| {
                            dispatch_action(Arc::clone(&this.rt), TrayAction::ExitTakeover);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            } else {
                items.push(
                    StandardItem {
                        label: i18n.text("tray.exit_enable").into(),
                        activate: Box::new(|this: &mut Self| {
                            dispatch_action(Arc::clone(&this.rt), TrayAction::ExitEnable);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(
                StandardItem {
                    label: i18n.text("tray.exit_disable").into(),
                    activate: Box::new(|this: &mut Self| {
                        dispatch_action(Arc::clone(&this.rt), TrayAction::ExitDisable);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            let mut exit_sub = Vec::new();
            if snap.cfg.exits.is_empty() {
                exit_sub.push(
                    StandardItem {
                        label: empty_label.clone(),
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            } else {
                for (i, e) in snap.cfg.exits.iter().take(MAX_MENU_ITEMS).enumerate() {
                    let active = snap.cfg.proxy.active_exit_id.as_deref() == Some(e.id.as_str());
                    let label = format!(
                        "{}{} ({})",
                        if active { "● " } else { "   " },
                        e.name,
                        e.mode.as_str()
                    );
                    exit_sub.push(
                        StandardItem {
                            label,
                            activate: Box::new(move |this: &mut Self| {
                                dispatch_action(Arc::clone(&this.rt), TrayAction::SelectExit(i));
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                }
                if snap.cfg.exits.len() > MAX_MENU_ITEMS {
                    let extra = snap.cfg.exits.len() - MAX_MENU_ITEMS;
                    let more = if is_zh {
                        format!("（还有 {extra} 个出口 — 请打开控制台管理）")
                    } else {
                        format!("(+{extra} more — open Console)")
                    };
                    exit_sub.push(
                        StandardItem {
                            label: more,
                            enabled: false,
                            ..Default::default()
                        }
                        .into(),
                    );
                }
            }
            items.push(
                SubMenu {
                    label: i18n.text("tray.switch_exit").into(),
                    submenu: exit_sub,
                    ..Default::default()
                }
                .into(),
            );
            items.push(
                StandardItem {
                    label: i18n.text("tray.switch_to_direct").into(),
                    activate: Box::new(|this: &mut Self| {
                        dispatch_action(Arc::clone(&this.rt), TrayAction::ToggleProxyMode);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: if is_zh {
                    "── Antigravity 专属 ──".into()
                } else {
                    "── Antigravity Zone ──".into()
                },
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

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
            items.push(
                StandardItem {
                    label: format!("★ {}{}", truncate_chars(&snap.active_email, 28), tier_str),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            if let Some(active_q) = snap.quotas.get(&snap.active_email) {
                push_quota_items(&mut items, active_q, is_zh, now_ts);
            } else {
                items.push(
                    StandardItem {
                        label: if is_zh {
                            "    暂无额度缓存（点击下方刷新全部账号额度）".into()
                        } else {
                            "    No cached quota (click Refresh All below)".into()
                        },
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        if acc_count > 0 && acc_count <= INLINE_ACCOUNT_LIMIT {
            for (i, a) in snap.accounts.accounts.iter().enumerate() {
                let is_cur = snap.active_email.eq_ignore_ascii_case(&a.email);
                let show_bars = acc_count <= INLINE_BARS_ACCOUNT_LIMIT || is_cur;
                if show_bars {
                    let label = format_account_header_label_raw(a, is_cur, &snap.quotas);
                    items.push(
                        StandardItem {
                            label,
                            activate: Box::new(move |this: &mut Self| {
                                dispatch_action(Arc::clone(&this.rt), TrayAction::SelectAccount(i));
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                    if let Some(q) = snap.quotas.get(&a.email) {
                        push_quota_items(&mut items, q, is_zh, now_ts);
                    } else {
                        items.push(
                            StandardItem {
                                label: if is_zh {
                                    "    暂无额度缓存（点击下方刷新全部账号额度）".into()
                                } else {
                                    "    No cached quota (click Refresh All below)".into()
                                },
                                enabled: false,
                                ..Default::default()
                            }
                            .into(),
                        );
                    }
                } else {
                    let label =
                        format_account_menu_label_raw(a, is_cur, &snap.quotas, is_zh, now_ts);
                    items.push(
                        StandardItem {
                            label,
                            activate: Box::new(move |this: &mut Self| {
                                dispatch_action(Arc::clone(&this.rt), TrayAction::SelectAccount(i));
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                }
            }
        } else {
            let mut acc_sub = Vec::new();
            if snap.accounts.accounts.is_empty() {
                acc_sub.push(
                    StandardItem {
                        label: empty_label,
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            } else {
                for (i, a) in snap
                    .accounts
                    .accounts
                    .iter()
                    .take(MAX_MENU_ITEMS)
                    .enumerate()
                {
                    let is_cur = snap.active_email.eq_ignore_ascii_case(&a.email);
                    let label =
                        format_account_menu_label_raw(a, is_cur, &snap.quotas, is_zh, now_ts);
                    acc_sub.push(
                        StandardItem {
                            label,
                            activate: Box::new(move |this: &mut Self| {
                                dispatch_action(Arc::clone(&this.rt), TrayAction::SelectAccount(i));
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                }
                if snap.accounts.accounts.len() > MAX_MENU_ITEMS {
                    let extra = snap.accounts.accounts.len() - MAX_MENU_ITEMS;
                    let more = if is_zh {
                        format!("（还有 {extra} 个账号 — 请打开控制台管理）")
                    } else {
                        format!("(+{extra} more — open Console)")
                    };
                    acc_sub.push(
                        StandardItem {
                            label: more,
                            enabled: false,
                            ..Default::default()
                        }
                        .into(),
                    );
                }
            }
            items.push(
                SubMenu {
                    label: i18n.text("tray.switch_account").into(),
                    submenu: acc_sub,
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(
            StandardItem {
                label: i18n.text("tray.refresh_quotas").into(),
                activate: Box::new(|this: &mut Self| {
                    dispatch_action(Arc::clone(&this.rt), TrayAction::RefreshQuotas);
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: i18n.text("tray.launch_app").into(),
                activate: Box::new(|this: &mut Self| {
                    dispatch_action(Arc::clone(&this.rt), TrayAction::LaunchApp);
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: i18n.text("tray.launch_ide").into(),
                activate: Box::new(|this: &mut Self| {
                    dispatch_action(Arc::clone(&this.rt), TrayAction::LaunchIde);
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(MenuItem::Separator);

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
            items.push(
                StandardItem {
                    label: upd_lbl,
                    activate: Box::new(|this: &mut Self| {
                        dispatch_action(Arc::clone(&this.rt), TrayAction::UpdateOpen);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        items.push(
            StandardItem {
                label: format!("{} (v{CURRENT_VERSION})", i18n.text("tray.check_updates")),
                activate: Box::new(|this: &mut Self| {
                    dispatch_action(Arc::clone(&this.rt), TrayAction::UpdateCheck);
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: i18n.text("tray.open_tui").into(),
                activate: Box::new(|this: &mut Self| {
                    dispatch_action(Arc::clone(&this.rt), TrayAction::OpenTui);
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: i18n.text("tray.quit").into(),
                activate: Box::new(|this: &mut Self| {
                    dispatch_action(Arc::clone(&this.rt), TrayAction::Quit);
                }),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

pub fn run_tray_loop(paths: AppPaths, custom_data_dir: Option<PathBuf>, quiet_if_running: bool) {
    let _single_guard = match acquire_tray_single_instance(&paths) {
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
    unix_signals::install_shutdown_handlers();

    let initial_snap = sample_tray_snapshot(&paths, false);
    let id = format!("agdeck-tray-{:016x}", tray_instance_hash(&paths));
    let rt = Arc::new(LinuxTrayRuntime {
        paths,
        custom_data_dir,
        snapshot: Mutex::new(initial_snap.clone()),
        handle: Mutex::new(None),
        refresh_in_flight: AtomicBool::new(false),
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
