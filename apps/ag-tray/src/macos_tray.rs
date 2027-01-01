use crate::common::{
    PostOutcomeAction, QuotaRowSummary, REFRESH_INTERVAL_MS, TrayAction, TrayHealth, TrayOutcome,
    TrayRecordCleanup, TraySnapshot, ask_yes_no, build_tooltip_text, execute_background_action,
    format_quota_text, format_tray_update_confirm_prompt, load_i18n_for, open_console_tui,
    present_outcome, render_status_icon_rgba, run_background_update_check_once,
    sample_tray_snapshot, should_run_auto_exit_reconnect, should_run_auto_quota_refresh,
    should_run_auto_update_check, show_error, show_info, unix_signals,
};
use crate::menu::{MenuRow, Selector, build_menu};
use app_core::{AppConfig, AppPaths, SecretStore};
use objc2_app_kit::{NSImage, NSMenu};
use objc2_foundation::NSString;
use runtime_core::{
    acquire_tray_single_instance_with_retry, open_release_page, refresh_all_accounts_quota,
    spawn_tray_restart_process,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
use tray_icon::menu::{
    ContextMenu, IconMenuItem, Menu, MenuEvent, MenuItem, NativeIcon, PredefinedMenuItem, Submenu,
};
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
    reconnect_in_flight: AtomicBool,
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
    clear_reconnect: bool,
    clear_quota_refresh: bool,
    clear_update_check: bool,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if self.clear_action_busy {
            self.rt.action_busy.store(false, Ordering::Release);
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

fn make_icon(health: TrayHealth) -> Icon {
    let (rgba, w, h) = render_status_icon_rgba(health);
    Icon::from_rgba(rgba, w, h).expect("AgDeck status badge must be valid RGBA")
}

fn action_symbol(action: TrayAction) -> &'static str {
    match action {
        TrayAction::OpenTui => "terminal",
        TrayAction::LaunchApp => "app",
        TrayAction::LaunchIde => "chevron.left.slash.chevron.right",
        TrayAction::RefreshQuotas => "arrow.clockwise",
        TrayAction::ExitEnable => "link",
        TrayAction::ExitTakeover => "arrow.triangle.swap",
        TrayAction::ExitDisable => "minus.circle",
        TrayAction::ToggleAutoReconnect => "arrow.triangle.2.circlepath",
        TrayAction::ToggleProxyMode => "arrow.left.arrow.right",
        TrayAction::UpdateApply => "arrow.down.circle.fill",
        TrayAction::UpdateOpen => "arrow.up.right.square",
        TrayAction::UpdateCheck => "arrow.down.circle",
        TrayAction::Quit => "power",
        TrayAction::SelectAccount(_) => "person.crop.circle",
        TrayAction::SelectExit(_) => "network",
    }
}

fn quota_icon(row: &QuotaRowSummary) -> tray_icon::menu::Icon {
    let pct = row.percentage.clamp(0, 100);
    let color = if row.tripped || pct < 15 {
        [240, 78, 78]
    } else if pct < 50 {
        [237, 153, 20]
    } else {
        [15, 180, 129]
    };
    let mut rgba = Vec::with_capacity(32 * 32 * 4);
    for py in 0..32 {
        for px in 0..32 {
            let dx = px as f32 - 15.5;
            let dy = py as f32 - 15.5;
            let radius = dx.hypot(dy);
            let coverage = (2.5 - (radius - 11.0).abs()).clamp(0.0, 1.0);
            let angle = dx.atan2(-dy).rem_euclid(std::f32::consts::TAU);
            let filled = angle < std::f32::consts::TAU * pct as f32 / 100.0;
            let alpha = if filled { 255.0 } else { 70.0 };
            rgba.extend(color);
            rgba.push((coverage * alpha) as u8);
        }
    }
    tray_icon::menu::Icon::from_rgba(rgba, 32, 32).expect("32×32 quota ring")
}

fn build_macos_menu(rows: &[MenuRow]) -> Result<Menu, Box<dyn std::error::Error>> {
    let menu = Menu::new();
    // SAFETY: muda owns the NSMenu until `menu` is dropped, on this same main thread.
    let native = unsafe { menu.ns_menu().cast::<NSMenu>().as_ref() }.ok_or("missing NSMenu")?;
    let escape = |label: &str| label.replace('&', "&&");
    for (index, row) in rows.iter().enumerate() {
        let symbol = match row {
            MenuRow::Separator => {
                menu.append(&PredefinedMenuItem::separator())?;
                continue;
            }
            MenuRow::Header(label) => {
                menu.append(&PredefinedMenuItem::section_header(&escape(label)))?;
                continue;
            }
            MenuRow::Note(label) => {
                menu.append(&MenuItem::new(escape(label), false, None))?;
                "exclamationmark.triangle"
            }
            MenuRow::Quota(quota) => {
                menu.append(&IconMenuItem::new(
                    escape(&format_quota_text(quota)),
                    false,
                    Some(quota_icon(quota)),
                    None,
                ))?;
                continue;
            }
            MenuRow::Action(action, label) => {
                menu.append(&MenuItem::with_id(
                    action.to_menu_id(),
                    escape(label),
                    true,
                    None,
                ))?;
                action_symbol(*action)
            }
            MenuRow::Submenu(selector, label, choices) => {
                let submenu = Submenu::new(escape(label), !choices.is_empty());
                for choice in choices {
                    match choice {
                        MenuRow::Choice(action, text, selected) => {
                            submenu.append(&IconMenuItem::with_id_and_native_icon(
                                action.to_menu_id(),
                                escape(text),
                                true,
                                selected.then_some(NativeIcon::MenuOnState),
                                None,
                            ))?;
                        }
                        MenuRow::Note(note) => {
                            submenu.append(&MenuItem::new(escape(note), false, None))?
                        }
                        _ => unreachable!("only choices and overflow notes belong in a selector"),
                    }
                }
                menu.append(&submenu)?;
                match selector {
                    Selector::Account => "person.2",
                    Selector::Exit => "network",
                }
            }
            MenuRow::Choice(action, text, selected) => {
                menu.append(&IconMenuItem::with_id_and_native_icon(
                    action.to_menu_id(),
                    escape(text),
                    true,
                    selected.then_some(NativeIcon::MenuOnState),
                    None,
                ))?;
                continue;
            }
        };
        if objc2::available!(macos = 11.0) {
            let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
                &NSString::from_str(symbol),
                None,
            );
            let item = native
                .itemAtIndex(index as isize)
                .ok_or("missing native menu row")?;
            item.setImage(image.as_deref());
        }
    }
    Ok(menu)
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
            clear_reconnect: false,
            clear_quota_refresh: false,
            clear_update_check: false,
        };
        while !rt.shutting_down.load(Ordering::Acquire) {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sample_tray_snapshot(&rt.paths)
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
            maybe_trigger_background_exit_reconnect(&rt);
            break;
        }
    });
}

fn maybe_trigger_background_exit_reconnect(rt: &Arc<MacTrayRuntime>) {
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
            clear_reconnect: true,
            clear_quota_refresh: false,
            clear_update_check: false,
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = proxy_core::try_auto_reconnect_exit(&rt.paths, false);
        }));
        if !rt.shutting_down.load(Ordering::Acquire) {
            trigger_background_refresh(&rt, true);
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
                let _ = rt.proxy.send_event(MacUserEvent::Shutdown);
            }
        }
    });
}

struct MenuBar {
    icon: TrayIcon,
    health: TrayHealth,
    tooltip: String,
    rows: Vec<MenuRow>,
    displayed: TraySnapshot,
}

impl MenuBar {
    fn new(displayed: TraySnapshot) -> Result<Self, Box<dyn std::error::Error>> {
        let rows = build_menu(&displayed, false, chrono::Utc::now().timestamp());
        let tooltip = build_tooltip_text(&displayed);
        let health = displayed.health;
        let icon = TrayIconBuilder::new()
            .with_icon(make_icon(health))
            .with_tooltip(&tooltip)
            .with_menu(Box::new(build_macos_menu(&rows)?))
            .build()?;
        Ok(Self {
            icon,
            health,
            tooltip,
            rows,
            displayed,
        })
    }

    fn sync(&mut self, rt: &MacTrayRuntime) -> Result<(), Box<dyn std::error::Error>> {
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
        let rows = build_menu(&snap, busy, chrono::Utc::now().timestamp());
        if self.rows != rows {
            self.icon.set_menu(Some(Box::new(build_macos_menu(&rows)?)));
            self.rows = rows;
        }
        self.displayed = snap;
        Ok(())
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
    let single_guard = match acquire_tray_single_instance_with_retry(&paths, wait_dur) {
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
    if wait_for_restart {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(450));
            let _ = runtime_core::cleanup_stale_old_binaries(None);
        });
    }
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

    let initial_snap = sample_tray_snapshot(&paths);
    let rt = Arc::new(MacTrayRuntime {
        paths,
        custom_data_dir,
        snapshot: Mutex::new(initial_snap),
        refresh: Mutex::new(RefreshState::default()),
        reconnect_in_flight: AtomicBool::new(false),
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
                maybe_trigger_background_exit_reconnect(&ticker_rt);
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
                    TrayAction::UpdateApply => {
                        let rt_clone = Arc::clone(&rt);
                        std::thread::spawn(move || {
                            let prompt = format_tray_update_confirm_prompt(&snap, is_zh);
                            if ask_yes_no("AgDeck", &prompt) {
                                spawn_guarded_action(rt_clone, action, snap, is_zh);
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
