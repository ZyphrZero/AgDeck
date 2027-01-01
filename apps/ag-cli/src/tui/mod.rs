pub mod render;
pub mod state;

use crate::theme::{THEME_IDS, UiStyle};
pub use crate::tui::state::TuiRelaunchRequest;
use crate::tui::state::{
    AccountsItem, ExitFormState, ExitsItem, HitAction, InputKind, LaunchItem, OAuthFormState,
    OAuthLoginWaitState, Overlay, PaneFocus, Section, SettingsItem, TuiState,
};
use crate::{target_override_for, target_patch_overrides};
use anyhow::{Result, bail};
use app_core::crypto::{exit_socks_pass_key, exit_ssh_pass_key};
use app_core::{
    AppConfig, AppPaths, ClientType, ExitMode, ExitProfile, I18n, OAuthClientKind, ProxyMode,
    QuotaCacheFile, SecretStore,
};
use base64::Engine;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use patcher_core::{PatchCache, TargetInspection, TargetKind};
use proxy_core::{ExitLinkState, ProxyLiveSnapshot, RouteState, sample_live_status};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use runtime_core::{
    LaunchOptions, LaunchTarget, PatchOp, PowertoolsStatus, SwitchOptions, TrayStartOutcome,
    TrayStatus, create_desktop_shortcut_at, ensure_tray_started, find_antigravity_app_exe,
    find_antigravity_ide_exe, inspect_tray_status, launch_gui_target, probe_single_account_ban,
    refresh_all_accounts_quota, refresh_single_account_quota, remove_desktop_shortcut,
    restore_keyring_backup_safe, run_patch_with_ondemand_uac, set_tray_autostart, stop_tray_helper,
    switch_account_fail_closed, sync_powertools_proxy, verify_fail_closed_gate,
};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

enum BgMessage {
    StatusRefresh {
        poll_gen: u64,
        probe_remote: bool,
        snap: Box<ProxyLiveSnapshot>,
        email: Option<String>,
        accounts: Box<account_core::Result<app_core::AccountStore>>,
        powertools: PowertoolsStatus,
        tray_status: TrayStatus,
        quotas: QuotaCacheFile,
        update_info: Option<Box<runtime_core::UpdateCheckCache>>,
    },
    QuotaUpdated {
        cache: QuotaCacheFile,
        log_line: Option<String>,
    },
    ExitAutoReconnected {
        exit_name: String,
        direct_ip: String,
    },
    UpdateChecked {
        result: std::result::Result<Box<runtime_core::UpdateCheckCache>, String>,
        manual: bool,
    },
    UpdateApplied {
        result: std::result::Result<Box<runtime_core::UpdateApplyReport>, String>,
    },
    PatchRefresh {
        targets: Vec<TargetInspection>,
        banner: Option<String>,
    },
    LogLine(String),
    TaskDone {
        banner: String,
        logs: Vec<String>,
        reload_config_and_vault: bool,
        patch_targets: Option<Vec<TargetInspection>>,
        clear_probe_failed: bool,
        report: Option<(String, Vec<String>)>,
    },
}

struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let mut out = io::stdout();
        // DisableMouseCapture MUST run before disable_raw_mode on Windows so crossterm restores
        // the original shell console mode instead of overwriting it back to raw mode.
        let _ = execute!(
            out,
            DisableMouseCapture,
            LeaveAlternateScreen,
            crossterm::cursor::Show
        );
        let _ = disable_raw_mode();
    }
}

/// RAII guard guaranteeing `poll_inflight` is ALWAYS reset even if a worker panics.
struct InflightResetGuard(Arc<AtomicBool>);
impl Drop for InflightResetGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub fn run_tui(
    paths: AppPaths,
    custom_data_dir: Option<PathBuf>,
    config: AppConfig,
    secrets: SecretStore,
    i18n: I18n,
    theme_override: Option<&str>,
    style_override: Option<&str>,
) -> Result<Option<TuiRelaunchRequest>> {
    // Consume one-shot post-update banner env var while still single-threaded at process startup.
    let post_update_banner = std::env::var("AGDECK_POST_UPDATE_BANNER")
        .ok()
        .filter(|s| !s.trim().is_empty());
    if post_update_banner.is_some() {
        unsafe {
            std::env::remove_var("AGDECK_POST_UPDATE_BANNER");
        }
    }

    // Enforce single TUI console per data directory BEFORE rebinding stdio or entering raw mode:
    // if another console is already open, focus its terminal window and exit cleanly.
    let Some(_tui_singleton) = runtime_core::acquire_tui_single_instance(&paths)? else {
        let focused = runtime_core::focus_existing_tui_window(&paths);
        if i18n.locale().starts_with("zh") {
            if focused {
                eprintln!("[AgDeck] 控制台已在运行中，已切换到现有窗口。");
            } else {
                eprintln!("[AgDeck] 控制台已在运行中（同一数据目录仅允许打开一个控制台）。");
            }
        } else if focused {
            eprintln!("[AgDeck] AgDeck console is already running; focused the existing window.");
        } else {
            eprintln!("[AgDeck] AgDeck console is already running for this data directory.");
        }
        return Ok(None);
    };

    // Rebind CONIN$/CONOUT$ if a parent launcher accidentally passed NUL/invalid stdio handles
    // alongside CREATE_NEW_CONSOLE (prevents blank terminal windows).
    runtime_core::ensure_console_stdio_attached();

    // Prime OSC 11 terminal light/dark detection BEFORE entering raw mode so terminal query
    // responses never race with crossterm's raw-mode input parser.
    crate::theme::prime_terminal_theme_detection();

    let mut state = TuiState::load(
        paths,
        custom_data_dir,
        config,
        secrets,
        i18n,
        theme_override,
        style_override,
    );
    if let Some(banner) = post_update_banner {
        state.push_log(banner.clone());
        state.status_banner = banner;
    }

    if state.config.ui.auto_start_tray {
        match ensure_tray_started(&state.paths, state.custom_data_dir.as_deref(), true) {
            Ok(TrayStartOutcome::Started) => {
                state.tray_status.running = true;
                state.tray_status.running_outdated = false;
                state.push_log("[OK] Auto-started system tray icon");
            }
            Ok(TrayStartOutcome::ReplacedOutdated) => {
                state.tray_status.running = true;
                state.tray_status.running_outdated = false;
                state.push_log("[OK] Auto-replaced outdated system tray icon with current build");
            }
            Ok(TrayStartOutcome::AlreadyUpToDate) => {
                state.tray_status = inspect_tray_status(&state.paths);
            }
            Err(e) => {
                state.push_log(format!("[WARN] System tray icon not auto-started: {e}"));
            }
        }
    }

    let mut stdout = io::stdout();
    // EnableMouseCapture BEFORE enable_raw_mode so Windows snapshots the untouched shell console mode.
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    enable_raw_mode()?;
    let _guard = TerminalGuard;
    runtime_core::refresh_tui_instance_hwnd(&state.paths);

    // Gate terminal teardown strictly to main-thread panics so a background worker panic
    // (caught by catch_unwind) never corrupts the live TUI session.
    let main_thread_id = std::thread::current().id();
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().id() == main_thread_id {
            let mut out = io::stdout();
            let _ = execute!(
                out,
                DisableMouseCapture,
                LeaveAlternateScreen,
                crossterm::cursor::Show
            );
            let _ = disable_raw_mode();
        }
        prev_hook(info);
    }));

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;

    let (tx, rx): (Sender<BgMessage>, Receiver<BgMessage>) = mpsc::channel();
    let res = event_loop(&mut terminal, &mut state, &tx, &rx);
    let _ = terminal.show_cursor();
    res?;
    Ok(state.relaunch_request.take())
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    st: &mut TuiState,
    tx: &Sender<BgMessage>,
    rx: &Receiver<BgMessage>,
) -> Result<()> {
    let mut last_local_poll = Instant::now();
    let mut last_remote_poll = Instant::now() - Duration::from_secs(12);
    let mut last_reconnect_check = Instant::now();
    let mut last_quota_check = Instant::now() - Duration::from_secs(10);
    let mut last_update_check = Instant::now() - Duration::from_secs(600);
    let mut last_spinner_tick = Instant::now();
    let mut needs_redraw = true;
    let poll_inflight = Arc::new(AtomicBool::new(false));
    let reconnect_poll_inflight = Arc::new(AtomicBool::new(false));
    let quota_poll_inflight = Arc::new(AtomicBool::new(false));
    let update_poll_inflight = Arc::new(AtomicBool::new(false));

    while !st.should_quit {
        while let Ok(msg) = rx.try_recv() {
            needs_redraw = true;
            match msg {
                BgMessage::StatusRefresh {
                    poll_gen,
                    probe_remote,
                    snap,
                    email,
                    accounts,
                    powertools,
                    tray_status,
                    quotas,
                    update_info,
                } => {
                    if poll_gen >= st.poll_gen {
                        let mut next_snap = *snap;
                        // Preserve 15s remote probe IP & Connected/ProbeFailed across 2s local polls when exit hasn't changed.
                        if !probe_remote {
                            let same_exit =
                                st.live_proxy.active_exit.as_ref().map(|e| e.id.as_str())
                                    == next_snap.active_exit.as_ref().map(|e| e.id.as_str());
                            if same_exit && next_snap.exit_state == ExitLinkState::Listening {
                                if st.live_proxy.exit_state == ExitLinkState::Connected
                                    && st.live_proxy.direct_ip.is_some()
                                {
                                    next_snap.exit_state = ExitLinkState::Connected;
                                    next_snap.direct_ip = st.live_proxy.direct_ip.clone();
                                } else if st.live_proxy.exit_state == ExitLinkState::ProbeFailed {
                                    next_snap.exit_state = ExitLinkState::ProbeFailed;
                                }
                            }
                        }
                        st.live_proxy = next_snap;
                        match *accounts {
                            Ok(store) => st.update_account_status(Some(store), email, quotas),
                            Err(error) => st.status_banner = format!("[ERR] {error}"),
                        }
                        st.powertools = Some(powertools);
                        st.tray_status = tray_status;
                        if let Some(info) = update_info {
                            st.update_info = Some(*info);
                        }
                        if st.status_banner == "Refreshing status..."
                            || st.status_banner == "正在刷新状态..."
                        {
                            st.status_banner.clear();
                        }
                    }
                    if !st.busy
                        && let Some(req_remote) = st.pending_refresh.take()
                    {
                        request_status_refresh(st, tx, req_remote, &poll_inflight);
                    }
                }
                BgMessage::QuotaUpdated { cache, log_line } => {
                    st.update_account_status(None, st.active_keyring_email.clone(), cache);
                    if let Some(line) = log_line {
                        st.push_log(line);
                    }
                }
                BgMessage::ExitAutoReconnected {
                    exit_name,
                    direct_ip,
                } => {
                    let msg = if st.is_zh() {
                        format!("[OK] 检测到出口「{exit_name}」断开，已自动重连 -> {direct_ip}")
                    } else {
                        format!("[OK] Auto-reconnected dropped exit '{exit_name}' -> {direct_ip}")
                    };
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                    if st.live_proxy.exit_state == ExitLinkState::ProbeFailed {
                        st.live_proxy.exit_state = ExitLinkState::Listening;
                    }
                    st.poll_gen = st.poll_gen.wrapping_add(1);
                    request_status_refresh(st, tx, false, &poll_inflight);
                }
                BgMessage::UpdateChecked { result, manual } => {
                    if manual {
                        st.busy = false;
                        st.busy_label.clear();
                    }
                    let is_zh = st.is_zh();
                    match result {
                        Ok(info) => {
                            let info = *info;
                            let has_update = info.has_available_update();
                            let latest_lbl = info.display_latest_label();
                            st.update_info = Some(info.clone());
                            if manual {
                                let (title, banner) = if has_update {
                                    let ver = latest_lbl.as_deref().unwrap_or("-");
                                    if is_zh {
                                        (
                                            format!("发现 GitHub 新版本：{ver}"),
                                            format!(
                                                "[OK] 发现新版本 {ver}（当前 v{}），按 I 一键拉取更新或按 O 打开 Release 页",
                                                runtime_core::CURRENT_VERSION
                                            ),
                                        )
                                    } else {
                                        (
                                            format!("New GitHub Release: {ver}"),
                                            format!(
                                                "[OK] New release {ver} available (current v{}); press I to auto-update or O to open",
                                                runtime_core::CURRENT_VERSION
                                            ),
                                        )
                                    }
                                } else if info.no_release_yet {
                                    if is_zh {
                                        (
                                            "GitHub Release 版本检测".into(),
                                            format!(
                                                "[OK] 仓库 {} 尚未发布正式 Release（当前 v{}）",
                                                runtime_core::GITHUB_REPO,
                                                runtime_core::CURRENT_VERSION
                                            ),
                                        )
                                    } else {
                                        (
                                            "GitHub Release Check".into(),
                                            format!(
                                                "[OK] {} has no published stable Release yet (current v{})",
                                                runtime_core::GITHUB_REPO,
                                                runtime_core::CURRENT_VERSION
                                            ),
                                        )
                                    }
                                } else {
                                    let ver = latest_lbl
                                        .as_deref()
                                        .unwrap_or(runtime_core::CURRENT_VERSION);
                                    if is_zh {
                                        (
                                            "GitHub Release 版本检测".into(),
                                            format!(
                                                "[OK] 当前已是最新版本 v{}（远端最新 {ver}）",
                                                runtime_core::CURRENT_VERSION
                                            ),
                                        )
                                    } else {
                                        (
                                            "GitHub Release Check".into(),
                                            format!(
                                                "[OK] Up to date: v{} (latest {ver})",
                                                runtime_core::CURRENT_VERSION
                                            ),
                                        )
                                    }
                                };
                                st.status_banner = banner.clone();
                                st.push_log(banner);
                                st.overlay = Overlay::ReportView {
                                    title,
                                    lines: build_update_report_lines(&info, is_zh),
                                    scroll: 0,
                                };
                            } else if has_update {
                                let ver = latest_lbl.as_deref().unwrap_or("-");
                                let msg = if is_zh {
                                    format!(
                                        "[INFO] 检测到 GitHub 新版本 {ver}（当前 v{}），前往 [5] 托盘与设置 按 O 打开下载页",
                                        runtime_core::CURRENT_VERSION
                                    )
                                } else {
                                    format!(
                                        "[INFO] New GitHub Release {ver} detected (current v{}); open [5] Settings -> O",
                                        runtime_core::CURRENT_VERSION
                                    )
                                };
                                st.push_log(msg);
                            }
                        }
                        Err(e) => {
                            if let Some(c) = runtime_core::UpdateCheckCache::load_cached(&st.paths)
                            {
                                st.update_info = Some(c);
                            }
                            if manual {
                                let msg = if is_zh {
                                    format!("[ERR] 检测 GitHub 更新失败：{e}")
                                } else {
                                    format!("[ERR] GitHub update check failed: {e}")
                                };
                                st.push_log(msg.clone());
                                st.status_banner = msg;
                                st.logs_expanded = true;
                            }
                        }
                    }
                }
                BgMessage::UpdateApplied { result } => {
                    st.busy = false;
                    st.busy_label.clear();
                    let is_zh = st.is_zh();
                    match result {
                        Ok(rep) => {
                            let rep = *rep;
                            if rep.updated {
                                let verify_note = if rep.sha256_verified {
                                    if is_zh {
                                        "，SHA-256 校验通过"
                                    } else {
                                        ", SHA-256 verified"
                                    }
                                } else {
                                    ""
                                };
                                let banner = if is_zh {
                                    format!(
                                        "[OK] 已自动拉取并更新 AgDeck v{} -> {}{verify_note}",
                                        rep.previous_version, rep.target_tag
                                    )
                                } else {
                                    format!(
                                        "[OK] Auto-updated AgDeck v{} -> {}{verify_note}",
                                        rep.previous_version, rep.target_tag
                                    )
                                };
                                for w in &rep.warnings {
                                    st.push_log(format!("[WARN] {w}"));
                                }
                                st.push_log(banner.clone());
                                st.status_banner = banner.clone();
                                st.relaunch_request = Some(TuiRelaunchRequest {
                                    cli_exe: rep.cli_exe,
                                    banner,
                                });
                                st.should_quit = true;
                            } else {
                                st.update_info =
                                    runtime_core::UpdateCheckCache::load_cached(&st.paths);
                                let msg = if is_zh {
                                    format!(
                                        "[OK] 当前已是最新版本 v{}（远端最新 {}），无需替换",
                                        rep.previous_version, rep.target_tag
                                    )
                                } else {
                                    format!(
                                        "[OK] Already on the latest version v{} (GitHub latest: {})",
                                        rep.previous_version, rep.target_tag
                                    )
                                };
                                st.push_log(msg.clone());
                                st.status_banner = msg;
                            }
                        }
                        Err(err) => {
                            let msg = if is_zh {
                                format!(
                                    "[ERR] 自动拉取更新失败: {err}（可按 O 打开浏览器手动下载）"
                                )
                            } else {
                                format!(
                                    "[ERR] Auto-update failed: {err} (press O to download manually)"
                                )
                            };
                            st.push_log(msg.clone());
                            st.status_banner = msg;
                            st.logs_expanded = true;
                        }
                    }
                }
                BgMessage::PatchRefresh { targets, banner } => {
                    if !targets.is_empty() {
                        st.patch_targets = targets;
                    }
                    if let Some(b) = banner {
                        st.status_banner = b;
                    }
                    st.busy = false;
                    st.busy_label.clear();
                    st.clamp_selections();
                }
                BgMessage::LogLine(line) => {
                    st.push_log(line);
                }
                BgMessage::TaskDone {
                    banner,
                    logs,
                    reload_config_and_vault,
                    patch_targets,
                    clear_probe_failed,
                    report,
                } => {
                    for l in logs {
                        st.push_log(l);
                    }
                    if let Some(list) = patch_targets {
                        st.patch_targets = list;
                    }
                    if clear_probe_failed && st.live_proxy.exit_state == ExitLinkState::ProbeFailed
                    {
                        st.live_proxy.exit_state = ExitLinkState::Listening;
                    }
                    if matches!(st.overlay, Overlay::OAuthLoginWait(_)) {
                        st.overlay = Overlay::None;
                        st.oauth_manual_tx = None;
                        st.oauth_cancel = None;
                    }
                    let is_err = banner.starts_with("[ERR]");
                    st.status_banner = banner;
                    st.busy = false;
                    st.busy_label.clear();
                    if let Some((title, lines)) = report {
                        st.overlay = Overlay::ReportView {
                            title,
                            lines,
                            scroll: 0,
                        };
                    } else if is_err {
                        // Auto-expand log drawer on failure so the user immediately sees error context.
                        st.logs_expanded = true;
                    }
                    if reload_config_and_vault {
                        if let Ok(c) = AppConfig::load_or_default(&st.paths) {
                            st.config = c;
                        }
                        if let Ok(s) = SecretStore::load_or_default(&st.paths) {
                            st.secrets = s;
                        }
                        match account_core::load_vault(&st.paths) {
                            Ok(store) => st.update_account_status(
                                Some(store),
                                account_core::read_active_email(),
                                QuotaCacheFile::load_or_default(&st.paths),
                            ),
                            Err(error) => st.status_banner = format!("[ERR] {error}"),
                        }
                        st.device_baseline_exists =
                            account_core::load_device_baseline(&st.paths).is_some();
                        st.app_shortcut = runtime_core::inspect_shortcut(LaunchTarget::App).ok();
                        st.ide_shortcut = runtime_core::inspect_shortcut(LaunchTarget::Ide).ok();
                        st.clamp_selections();
                        st.poll_gen = st.poll_gen.wrapping_add(1);
                        request_status_refresh(st, tx, false, &poll_inflight);
                    }
                }
            }
        }

        if st.busy
            && !st.config.ui.reduced_motion
            && last_spinner_tick.elapsed() >= Duration::from_millis(120)
        {
            st.spinner_tick = st.spinner_tick.wrapping_add(1);
            last_spinner_tick = Instant::now();
            needs_redraw = true;
        }

        // Background non-blocking polling: drain queued refresh first, then 15s remote / 2s local.
        if !st.busy && !poll_inflight.load(Ordering::Acquire) {
            if let Some(req_remote) = st.pending_refresh.take() {
                last_local_poll = Instant::now();
                if req_remote {
                    last_remote_poll = Instant::now();
                }
                request_status_refresh(st, tx, req_remote, &poll_inflight);
            } else if last_remote_poll.elapsed() >= Duration::from_secs(15) {
                last_remote_poll = Instant::now();
                last_local_poll = Instant::now();
                request_status_refresh(st, tx, true, &poll_inflight);
            } else if last_local_poll.elapsed() >= Duration::from_secs(2) {
                last_local_poll = Instant::now();
                request_status_refresh(st, tx, false, &poll_inflight);
            }
        }

        // Background exit auto-reconnect fallback when tray is stopped or remote probe detects a
        // zombie tunnel (`ProbeFailed`); strictly lock-deduplicated with `agdeck-tray`.
        if !st.busy
            && !reconnect_poll_inflight.load(Ordering::Acquire)
            && last_reconnect_check.elapsed() >= Duration::from_secs(5)
        {
            last_reconnect_check = Instant::now();
            let probe_failed = st.live_proxy.exit_state == ExitLinkState::ProbeFailed;
            let now_ms = chrono::Utc::now().timestamp_millis();
            if (!st.tray_status.running || probe_failed)
                && proxy_core::should_attempt_auto_reconnect(
                    &st.paths,
                    &st.config,
                    &st.live_proxy,
                    now_ms,
                )
                && reconnect_poll_inflight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                let paths = st.paths.clone();
                let tx_r = tx.clone();
                let flag = Arc::clone(&reconnect_poll_inflight);
                std::thread::spawn(move || {
                    let _reset = InflightResetGuard(flag);
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        proxy_core::try_auto_reconnect_exit(&paths, probe_failed)
                    }));
                    drop(_reset);
                    if let Ok(Ok(Some(rep))) = res {
                        let _ = tx_r.send(BgMessage::ExitAutoReconnected {
                            exit_name: rep.exit_name,
                            direct_ip: rep.direct_ip,
                        });
                    }
                });
            }
        }

        // Periodic background multi-account quota refresh (strictly deduped across TUI & Tray via quota-cache.json,
        // and only triggered when Fail-Closed gate is healthy).
        if !st.busy
            && !quota_poll_inflight.load(Ordering::Acquire)
            && last_quota_check.elapsed() >= Duration::from_secs(15)
        {
            last_quota_check = Instant::now();
            let interval = st.config.quota.auto_refresh_interval_mins;
            let gate_healthy = if st.config.proxy.mode == ProxyMode::DirectLocal {
                st.live_proxy.mixed_port_open
            } else {
                st.live_proxy.client.route_state == RouteState::On
                    && st.live_proxy.mixed_port_open
                    && matches!(
                        st.live_proxy.exit_state,
                        ExitLinkState::Listening | ExitLinkState::Connected
                    )
            };
            let now_ms = chrono::Utc::now().timestamp_millis();
            if interval > 0
                && gate_healthy
                && !st.accounts.accounts.is_empty()
                && !st.quotas.is_batch_fresh(interval, now_ms)
                && quota_poll_inflight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                let paths = st.paths.clone();
                let cfg = st.config.clone();
                let sec = st.secrets.clone();
                let tx_q = tx.clone();
                let flag = Arc::clone(&quota_poll_inflight);
                std::thread::spawn(move || {
                    let _reset = InflightResetGuard(flag);
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        refresh_all_accounts_quota(&paths, &cfg, &sec, false)
                    }));
                    drop(_reset);
                    if let Ok(Ok(rep)) = res
                        && !rep.skipped_by_dedup
                    {
                        let summary = format!(
                            "[OK] Auto-refreshed quotas (ok={}, skipped={}, failed={})",
                            rep.refreshed, rep.skipped_inactive_exit, rep.failed
                        );
                        let _ = tx_q.send(BgMessage::QuotaUpdated {
                            cache: rep.cache,
                            log_line: Some(summary),
                        });
                    }
                });
            }
        }

        // Non-blocking GitHub Release auto-check on startup and periodically (deduped via update-cache.json:
        // 6h normal TTL, 30m error backoff).
        if st.config.ui.auto_check_updates
            && !update_poll_inflight.load(Ordering::Acquire)
            && last_update_check.elapsed() >= Duration::from_secs(600)
        {
            last_update_check = Instant::now();
            let now_ts = chrono::Utc::now().timestamp();
            let cache_fresh = st.update_info.as_ref().is_some_and(|u| u.is_fresh(now_ts));
            if !cache_fresh
                && update_poll_inflight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                let paths = st.paths.clone();
                let cfg = st.config.clone();
                let tx_u = tx.clone();
                let flag = Arc::clone(&update_poll_inflight);
                std::thread::spawn(move || {
                    let _reset = InflightResetGuard(flag);
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        runtime_core::check_github_release_update(&paths, &cfg, false)
                            .map(Box::new)
                            .map_err(|e| e.to_string())
                    }));
                    drop(_reset);
                    let result = match res {
                        Ok(r) => r,
                        Err(_) => Err("Background GitHub update check panicked".into()),
                    };
                    let _ = tx_u.send(BgMessage::UpdateChecked {
                        result,
                        manual: false,
                    });
                });
            }
        }

        if needs_redraw {
            terminal.draw(|f| render::draw(f, st))?;
            needs_redraw = false;
        }

        if event::poll(Duration::from_millis(120))? {
            // Drain queued no-op events (especially Windows MouseEventKind::Moved bursts and
            // KeyEventKind::Release) in one batch without redrawing, stopping immediately once
            // a real stateful event arrives so hitboxes refresh before any subsequent click.
            let mut drained = 0usize;
            loop {
                let handled = match event::read()? {
                    Event::Key(key) => {
                        if key.kind == KeyEventKind::Press {
                            handle_key(st, key, tx, &poll_inflight);
                            true
                        } else {
                            false
                        }
                    }
                    Event::Mouse(mouse) => {
                        if matches!(
                            mouse.kind,
                            MouseEventKind::Down(MouseButton::Left)
                                | MouseEventKind::ScrollUp
                                | MouseEventKind::ScrollDown
                        ) {
                            handle_mouse(st, mouse, tx, &poll_inflight);
                            true
                        } else {
                            false
                        }
                    }
                    Event::Resize(_, _) | Event::FocusGained => true,
                    _ => false,
                };
                if handled {
                    needs_redraw = true;
                    break;
                }
                drained += 1;
                if drained >= 256 || !event::poll(Duration::ZERO)? {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Queue or immediately launch a background status refresh so user `R` presses and post-action
/// refreshes are never silently dropped while another poll is in-flight.
fn request_status_refresh(
    st: &mut TuiState,
    tx: &Sender<BgMessage>,
    probe_remote: bool,
    inflight: &Arc<AtomicBool>,
) {
    if inflight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        st.pending_refresh = Some(st.pending_refresh.unwrap_or(false) || probe_remote);
        return;
    }
    let poll_gen = st.poll_gen;
    let paths = st.paths.clone();
    let cfg = st.config.clone();
    let sec = st.secrets.clone();
    let tx = tx.clone();
    let flag = Arc::clone(inflight);
    std::thread::spawn(move || {
        let _reset = InflightResetGuard(flag);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let snap = sample_live_status(&paths, &cfg, &sec, probe_remote);
            let email = account_core::read_active_email();
            let accounts = account_core::load_vault(&paths);
            let proxy_url = format!("http://127.0.0.1:{}", snap.client.mixed_port);
            let powertools = runtime_core::inspect_powertools_proxy(
                &proxy_url,
                runtime_core::effective_bypass_csv(cfg.proxy.bypass_telemetry),
                cfg.targets.force_http1,
            );
            let tray_status = inspect_tray_status(&paths);
            let quotas = QuotaCacheFile::load_or_default(&paths);
            let update_info = runtime_core::UpdateCheckCache::load_cached(&paths).map(Box::new);
            (
                snap,
                email,
                accounts,
                powertools,
                tray_status,
                quotas,
                update_info,
            )
        }));
        drop(_reset);
        if let Ok((snap, email, accounts, powertools, tray_status, quotas, update_info)) = res {
            let _ = tx.send(BgMessage::StatusRefresh {
                poll_gen,
                probe_remote,
                snap: Box::new(snap),
                email,
                accounts: Box::new(accounts),
                powertools,
                tray_status,
                quotas,
                update_info,
            });
        } else {
            let _ = tx.send(BgMessage::LogLine(
                "[ERR] Background status refresh panicked unexpectedly".into(),
            ));
        }
    });
}

fn format_asset_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn build_update_report_lines(info: &runtime_core::UpdateCheckCache, is_zh: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let route = match info.via_proxy.as_deref() {
        None | Some("direct") => {
            if is_zh {
                "直连 GitHub".into()
            } else {
                "direct HTTPS".into()
            }
        }
        Some(p) => {
            if is_zh {
                format!("经本地代理 {p}")
            } else {
                format!("via local proxy {p}")
            }
        }
    };

    if is_zh {
        lines.push(format!("GitHub 仓库:   {}", runtime_core::GITHUB_REPO));
        lines.push(format!("当前本地版本:  v{}", info.current_version));
        if info.no_release_yet {
            lines.push("远端最新版本:  尚无已发布的正式 Release".into());
            lines.push(
                "检测结论:      仓库目前没有公开的稳定版 Release（忽略 draft / prerelease）。"
                    .into(),
            );
        } else if let Some(lbl) = info.display_latest_label() {
            lines.push(format!("远端最新版本:  {lbl}"));
            if info.has_available_update() {
                lines.push(
                    "检测结论:      发现新版本！关闭弹窗后按 I 即可自动拉取 Release 校验并替换，或按 O 打开下载页。"
                        .into(),
                );
            } else {
                lines.push("检测结论:      当前已是最新版本，无需升级。".into());
            }
        }
        if let Some(name) = info.release_name.as_deref() {
            lines.push(format!("发布标题:      {name}"));
        }
        if let Some(pub_at) = info.published_at.as_deref() {
            lines.push(format!("发布时间:      {pub_at}"));
        }
        lines.push(format!("请求路径:      {route}"));
        lines.push(format!("Release 地址:  {}", info.release_url));
    } else {
        lines.push(format!("Repository:    {}", runtime_core::GITHUB_REPO));
        lines.push(format!("Current:       v{}", info.current_version));
        if info.no_release_yet {
            lines.push("Latest:        No published stable Release yet".into());
            lines.push("Status:        Repository has no public stable Release yet (drafts/prereleases ignored).".into());
        } else if let Some(lbl) = info.display_latest_label() {
            lines.push(format!("Latest:        {lbl}"));
            if info.has_available_update() {
                lines.push("Status:        New version available! Close this modal and press I to auto-update (or O to open Releases).".into());
            } else {
                lines.push("Status:        You are already on the latest version.".into());
            }
        }
        if let Some(name) = info.release_name.as_deref() {
            lines.push(format!("Release Name:  {name}"));
        }
        if let Some(pub_at) = info.published_at.as_deref() {
            lines.push(format!("Published At:  {pub_at}"));
        }
        lines.push(format!("Network Path:  {route}"));
        lines.push(format!("Release URL:   {}", info.release_url));
    }

    if !info.assets.is_empty() {
        lines.push(String::new());
        lines.push(if is_zh {
            format!("附件资产 ({} 个):", info.assets.len())
        } else {
            format!("Release Assets ({}):", info.assets.len())
        });
        for a in info.assets.iter().take(8) {
            lines.push(format!("  - {} ({})", a.name, format_asset_size(a.size)));
        }
    }

    if let Some(body) = info.body_excerpt.as_deref() {
        lines.push(String::new());
        lines.push(if is_zh {
            "更新说明摘要:".into()
        } else {
            "Release Notes Excerpt:".into()
        });
        for l in body.lines() {
            lines.push(format!("  {l}"));
        }
    }

    lines.push(String::new());
    lines.push(if is_zh {
        "提示：按 C 可复制报告全文，按 Esc 关闭弹窗；也可在命令行运行 `agdeck update apply` 自动下载替换。".into()
    } else {
        "Tip: Press C to copy report, Esc to close; or run `agdeck update apply` to auto-download & install.".into()
    });
    lines
}

fn copy_clipboard_best_effort(text: &str) -> bool {
    #[cfg(windows)]
    let native_ok = {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::GlobalFree;
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
        };
        use windows_sys::Win32::System::Memory::{
            GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
        };
        const CF_UNICODETEXT: u32 = 13;

        let mut ok = false;
        let wide: Vec<u16> = OsStr::new(text)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) != 0 {
                if EmptyClipboard() != 0 {
                    let bytes = wide.len() * std::mem::size_of::<u16>();
                    let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes);
                    if !hmem.is_null() {
                        let dst = GlobalLock(hmem) as *mut u16;
                        if dst.is_null() {
                            GlobalFree(hmem);
                        } else {
                            std::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
                            GlobalUnlock(hmem);
                            if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
                                GlobalFree(hmem);
                            } else {
                                ok = true;
                            }
                        }
                    }
                }
                CloseClipboard();
            }
        }
        ok
    };
    #[cfg(target_os = "macos")]
    let native_ok = {
        use std::process::{Command, Stdio};
        Command::new("pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()
            .is_some_and(|mut child| {
                let wrote = child
                    .stdin
                    .take()
                    .is_some_and(|mut s| s.write_all(text.as_bytes()).is_ok());
                wrote && child.wait().is_ok_and(|st| st.success())
            })
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let native_ok = {
        use std::process::{Command, Stdio};
        let try_pipe = |bin: &str, args: &[&str]| -> bool {
            Command::new(bin)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .ok()
                .is_some_and(|mut child| {
                    let wrote = child
                        .stdin
                        .take()
                        .is_some_and(|mut s| s.write_all(text.as_bytes()).is_ok());
                    wrote && child.wait().is_ok_and(|st| st.success())
                })
        };
        let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        (wayland && try_pipe("wl-copy", &[]))
            || try_pipe("xclip", &["-selection", "clipboard"])
            || try_pipe("xsel", &["--clipboard", "--input"])
            || (!wayland && try_pipe("wl-copy", &[]))
    };
    #[cfg(not(any(windows, unix)))]
    let native_ok = true;

    let encoded = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
    let _ = write!(io::stdout(), "\x1b]52;c;{encoded}\x07");
    let _ = io::stdout().flush();
    native_ok
}

fn is_ctrl_shortcut_without_alt(mods: KeyModifiers) -> bool {
    mods.contains(KeyModifiers::CONTROL) && !mods.contains(KeyModifiers::ALT)
}

fn toggle_logs_drawer(st: &mut TuiState) {
    if matches!(st.overlay, Overlay::PlainCopyView) {
        st.overlay = Overlay::None;
        st.logs_expanded = false;
    } else if !st.logs_expanded {
        st.logs_expanded = true;
        st.log_scroll = 0;
    } else {
        st.overlay = Overlay::PlainCopyView;
        st.log_scroll = 0;
    }
}

fn open_full_logs(st: &mut TuiState) {
    st.overlay = Overlay::PlainCopyView;
    st.log_scroll = 0;
}

fn load_runtime_log_history(st: &mut TuiState) {
    use std::io::{Read, Seek, SeekFrom};
    let path = st.paths.runtime_log_file();
    let res: Result<Vec<String>> = (|| {
        let mut f = std::fs::File::open(&path)?;
        let len = f.metadata()?.len();
        const MAX_TAIL_BYTES: u64 = 512 * 1024;
        if len > MAX_TAIL_BYTES {
            f.seek(SeekFrom::End(-(MAX_TAIL_BYTES as i64)))?;
        }
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        let text = String::from_utf8_lossy(&buf);
        let mut lines: Vec<String> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToString::to_string)
            .collect();
        if len > MAX_TAIL_BYTES && !lines.is_empty() {
            // Drop first potentially partial UTF-8/line slice after seeking into the middle of the file.
            lines.remove(0);
        }
        if lines.len() > 800 {
            let drop_n = lines.len() - 800;
            lines.drain(0..drop_n);
        }
        Ok(lines)
    })();
    match res {
        Ok(lines) => {
            let count = lines.len();
            if count > 0 {
                st.logs = lines;
                st.log_scroll = 0;
            }
            st.status_banner = if st.is_zh() {
                format!("[OK] 已从 runtime.log 加载最近 {count} 条历史日志")
            } else {
                format!("[OK] Loaded latest {count} history lines from runtime.log")
            };
        }
        Err(e) => {
            st.status_banner = if st.is_zh() {
                format!("[WARN] 尚未找到磁盘日志文件或读取失败: {e}")
            } else {
                format!("[WARN] Could not read runtime.log: {e}")
            };
        }
    }
}

fn rect_contains(r: Rect, col: u16, row: u16) -> bool {
    col >= r.x
        && col < r.x.saturating_add(r.width)
        && row >= r.y
        && row < r.y.saturating_add(r.height)
}

fn update_config_locked<F>(st: &mut TuiState, mutate: F) -> Result<()>
where
    F: FnOnce(&mut AppConfig) -> Result<()>,
{
    let _lock = app_core::acquire_process_lock(&st.paths)?;
    let mut fresh = AppConfig::load_or_default(&st.paths)?;
    mutate(&mut fresh)?;
    fresh.save(&st.paths)?;
    st.config = fresh;
    Ok(())
}

fn update_vault_locked<F>(st: &mut TuiState, mutate: F) -> Result<()>
where
    F: FnOnce(&mut app_core::AccountStore) -> Result<()>,
{
    let _lock = app_core::acquire_process_lock(&st.paths)?;
    let mut fresh = account_core::load_vault(&st.paths)?;
    mutate(&mut fresh)?;
    account_core::save_vault(&st.paths, &fresh)?;
    st.accounts = fresh;
    Ok(())
}

fn open_theme_drawer(st: &mut TuiState) {
    st.theme_idx = THEME_IDS
        .iter()
        .position(|&t| t == st.theme.theme_id)
        .unwrap_or(1);
    st.style_idx = UiStyle::ALL
        .iter()
        .position(|&s| s == st.theme.style)
        .unwrap_or(0);
    st.overlay = Overlay::ThemeDrawer {
        prev_theme: st.theme.theme_id.clone(),
        prev_style: st.theme.style.id().to_string(),
        prev_transparent: st.config.ui.transparent_bg,
    };
}

fn toggle_language(st: &mut TuiState) {
    st.i18n.toggle();
    let loc = st.i18n.locale().to_string();
    if let Err(e) = update_config_locked(st, |cfg| {
        cfg.ui.language = Some(loc);
        Ok(())
    }) {
        st.status_banner = format!("[ERR] Failed to save language: {e}");
    } else {
        st.status_banner = format!("Language -> {}", st.i18n.language_name());
    }
}

fn handle_mouse(
    st: &mut TuiState,
    mouse: MouseEvent,
    tx: &Sender<BgMessage>,
    poll_inflight: &Arc<AtomicBool>,
) {
    let col = mouse.column;
    let row = mouse.row;

    match mouse.kind {
        MouseEventKind::ScrollUp => {
            if let Overlay::ReportView { scroll, .. } = &mut st.overlay {
                *scroll = scroll.saturating_sub(3);
                return;
            }
            if matches!(st.overlay, Overlay::PlainCopyView)
                || st.log_area.is_some_and(|r| rect_contains(r, col, row))
            {
                st.log_scroll = (st.log_scroll + 3).min(st.logs.len().saturating_sub(1));
                return;
            }
            if matches!(st.overlay, Overlay::None)
                && st.list_area.is_some_and(|r| rect_contains(r, col, row))
            {
                st.move_selection(-1);
            }
            return;
        }
        MouseEventKind::ScrollDown => {
            if let Overlay::ReportView { lines, scroll, .. } = &mut st.overlay {
                let max_s = lines.len().saturating_sub(1);
                *scroll = (*scroll + 3).min(max_s);
                return;
            }
            if matches!(st.overlay, Overlay::PlainCopyView)
                || st.log_area.is_some_and(|r| rect_contains(r, col, row))
            {
                st.log_scroll = st.log_scroll.saturating_sub(3);
                return;
            }
            if matches!(st.overlay, Overlay::None)
                && st.list_area.is_some_and(|r| rect_contains(r, col, row))
            {
                st.move_selection(1);
            }
            return;
        }
        MouseEventKind::Down(MouseButton::Left) => {}
        _ => return,
    }

    // Search registered hitboxes in reverse so overlays/modals take priority over underlying widgets.
    let hit = st
        .click_regions
        .iter()
        .rev()
        .find(|cr| rect_contains(cr.rect, col, row))
        .map(|cr| cr.action.clone());

    let Some(action) = hit else {
        return;
    };

    // If an overlay is active, only process overlay-scoped actions so clicks never leak behind modals.
    if !matches!(st.overlay, Overlay::None) {
        match action {
            HitAction::CloseOverlay => {
                if matches!(st.overlay, Overlay::OAuthLoginWait(_)) {
                    cancel_oauth_login_wait(st);
                    return;
                }
                if let Overlay::ThemeDrawer {
                    prev_theme,
                    prev_style,
                    prev_transparent,
                } = st.overlay.clone()
                {
                    st.revert_theme(&prev_theme, &prev_style, prev_transparent);
                }
                if matches!(st.overlay, Overlay::PlainCopyView) {
                    st.logs_expanded = false;
                }
                st.overlay = Overlay::None;
            }
            HitAction::LogBackToDrawer => {
                st.overlay = Overlay::None;
                st.logs_expanded = true;
            }
            HitAction::LogScrollTop => {
                st.log_scroll = st.logs.len().saturating_sub(1);
            }
            HitAction::LogScrollBottom => {
                st.log_scroll = 0;
            }
            HitAction::LogCopyAll => {
                let joined = st.logs.join("\n");
                st.status_banner = if copy_clipboard_best_effort(&joined) {
                    if st.is_zh() {
                        format!("[OK] 已复制 {} 条日志到剪贴板", st.logs.len())
                    } else {
                        format!("[OK] Copied {} log lines to clipboard", st.logs.len())
                    }
                } else {
                    "[WARN] Clipboard busy (OSC 52 emitted)".into()
                };
            }
            HitAction::LogLoadHistory => {
                load_runtime_log_history(st);
            }
            HitAction::LogClear => {
                st.logs.clear();
                st.log_scroll = 0;
                st.status_banner = if st.is_zh() {
                    "[OK] 已清空当前屏幕日志（磁盘 runtime.log 保持完整）".into()
                } else {
                    "[OK] Cleared screen logs (disk runtime.log preserved)".into()
                };
            }
            HitAction::ConfirmYes => {
                if let Overlay::Confirm { cmd_id, .. } = st.overlay.clone() {
                    st.overlay = Overlay::None;
                    execute_confirmed_command(st, &cmd_id, tx, poll_inflight);
                }
            }
            HitAction::ConfirmNo => {
                st.overlay = Overlay::None;
                st.status_banner = if st.is_zh() {
                    "已取消操作".into()
                } else {
                    "Cancelled".into()
                };
            }
            HitAction::FormFocusField(idx) => match &mut st.overlay {
                Overlay::ExitForm(f) => f.focus = idx.min(f.field_count().saturating_sub(1)),
                Overlay::OAuthForm(f) => f.focus = idx.min(1),
                _ => {}
            },
            HitAction::FormToggleClearPass => {
                if let Overlay::ExitForm(f) = &mut st.overlay {
                    f.clear_existing_secret = !f.clear_existing_secret;
                    if f.clear_existing_secret {
                        let pw_idx = f.password_field_index();
                        f.fields[pw_idx].clear();
                    }
                }
            }
            HitAction::FormToggleOAuthKind => {
                if let Overlay::OAuthForm(f) = &mut st.overlay {
                    f.kind = match f.kind {
                        OAuthClientKind::Personal => OAuthClientKind::Gcp,
                        OAuthClientKind::Gcp => OAuthClientKind::Personal,
                    };
                    let (k_id, _) = account_core::oauth::oauth_id_secret_keys(f.kind);
                    f.fields[0] = st.secrets.get(k_id).unwrap_or("").to_string();
                    f.fields[1].clear();
                    f.error = None;
                }
            }
            HitAction::FormSubmit => match st.overlay.clone() {
                Overlay::ExitForm(form) => submit_exit_form(st, form, tx, poll_inflight),
                Overlay::OAuthForm(form) => submit_oauth_form(st, form),
                Overlay::OAuthLoginWait(_) => submit_oauth_wait_manual(st),
                Overlay::Input { kind, value, .. } => {
                    st.overlay = Overlay::None;
                    submit_input_modal(st, kind, value, tx, poll_inflight);
                }
                _ => {}
            },
            HitAction::OAuthCopyUrl => {
                if let Overlay::OAuthLoginWait(w) = &st.overlay {
                    let url = w.auth_url.clone();
                    st.status_banner = if copy_clipboard_best_effort(&url) {
                        if st.is_zh() {
                            "[OK] 已复制 OAuth 授权链接到剪贴板".into()
                        } else {
                            "[OK] Copied OAuth authorization URL to clipboard".into()
                        }
                    } else {
                        "[WARN] Clipboard busy (OSC 52 emitted)".into()
                    };
                }
            }
            HitAction::OAuthOpenBrowser => {
                if let Overlay::OAuthLoginWait(w) = &st.overlay {
                    let ok = account_core::open_browser_safe(&w.auth_url);
                    st.status_banner = if ok {
                        if st.is_zh() {
                            "[OK] 已重新拉起默认浏览器打开授权页".into()
                        } else {
                            "[OK] Re-opened authorization URL in browser".into()
                        }
                    } else if st.is_zh() {
                        "[WARN] 无法拉起浏览器，请复制上方链接手动打开".into()
                    } else {
                        "[WARN] Failed to launch browser; copy the URL above manually".into()
                    };
                }
            }
            HitAction::ReportCopy => {
                if let Overlay::ReportView { lines, .. } = &st.overlay {
                    let joined = lines.join("\n");
                    st.status_banner = if copy_clipboard_best_effort(&joined) {
                        if st.is_zh() {
                            "[OK] 已复制完整报告到剪贴板".into()
                        } else {
                            "[OK] Copied full report to clipboard".into()
                        }
                    } else {
                        "[WARN] Clipboard busy (OSC 52 emitted)".into()
                    };
                }
            }
            HitAction::PaletteSelect(idx) => {
                let cmds = st.filtered_palette_commands();
                if let Some(cmd) = cmds.get(idx) {
                    let id = cmd.id;
                    st.overlay = Overlay::None;
                    if st.busy && !id.starts_with("ui.") && !id.starts_with("nav.") {
                        st.status_banner = format!("Busy: {}...", st.busy_label);
                    } else {
                        dispatch_command(st, id, tx, poll_inflight);
                    }
                }
            }
            HitAction::ThemeSelectPalette(idx) => {
                st.theme_idx = idx % THEME_IDS.len();
                st.theme_tab_style = false;
                st.preview_selected_theme();
            }
            HitAction::ThemeSelectStyle(idx) => {
                st.style_idx = idx % UiStyle::ALL.len();
                st.theme_tab_style = true;
                st.preview_selected_theme();
            }
            HitAction::ThemeToggleTransparent => {
                st.config.ui.transparent_bg = !st.config.ui.transparent_bg;
                st.preview_selected_theme();
            }
            HitAction::ThemeSave => {
                if let Err(e) = st.commit_selected_theme() {
                    st.push_log(format!("[ERR] Failed to save theme: {e}"));
                    st.status_banner = format!("[ERR] Failed to save theme: {e}");
                } else {
                    st.status_banner = format!(
                        "[OK] Theme={} Style={}",
                        st.theme.theme_id,
                        st.theme.style.id()
                    );
                }
                st.overlay = Overlay::None;
            }
            _ => {}
        }
        return;
    }

    match action {
        HitAction::Nav(sec) => {
            st.set_section(sec);
        }
        HitAction::ToggleLogs => {
            toggle_logs_drawer(st);
        }
        HitAction::OpenFullLogs => {
            open_full_logs(st);
        }
        HitAction::CollapseLogs => {
            st.logs_expanded = false;
        }
        HitAction::OpenPalette => {
            st.overlay = Overlay::CommandPalette;
            st.palette_query.clear();
            st.palette_idx = 0;
        }
        HitAction::OpenTheme => open_theme_drawer(st),
        HitAction::ToggleLang => toggle_language(st),
        HitAction::RefreshNow => {
            st.status_banner = if st.is_zh() {
                "正在刷新状态...".into()
            } else {
                "Refreshing status...".into()
            };
            request_status_refresh(st, tx, true, poll_inflight);
        }
        HitAction::OpenHelp => {
            st.overlay = Overlay::Help;
        }
        HitAction::Quit => {
            st.should_quit = true;
        }
        HitAction::SelectItem(idx) => {
            st.pane_focus = PaneFocus::List;
            let prev = match st.section {
                Section::Overview => st.sel_overview,
                Section::Exits => st.sel_exit,
                Section::Accounts => st.sel_account,
                Section::Patcher => st.sel_patch,
                Section::Launch => st.sel_launch,
                Section::Settings => st.sel_settings,
            };
            st.set_current_selection(idx);
            // Clicking an Overview quick action or a toggle item activates immediately;
            // clicking an already-selected item in other lists also triggers Enter cleanly!
            let auto_trigger = match st.section {
                Section::Overview => true,
                Section::Exits => {
                    !matches!(st.exits_items().get(idx), Some(ExitsItem::ExitProfile(_)))
                        || prev == idx
                }
                Section::Accounts => {
                    matches!(
                        st.accounts_items().get(idx),
                        Some(
                            AccountsItem::HotSwitchToggle
                                | AccountsItem::AutoRefreshCycle
                                | AccountsItem::SortModeCycle
                                | AccountsItem::DeviceRestoreBaseline
                        )
                    ) || prev == idx
                }
                Section::Patcher => prev == idx,
                Section::Launch => prev == idx,
                Section::Settings => prev == idx,
            };
            if auto_trigger {
                activate_current_list_item(st, tx, poll_inflight);
            }
        }
        HitAction::RunCommand(cmd_id) => {
            if let Some(idx) = st
                .current_action_buttons()
                .iter()
                .position(|b| b.cmd_id == cmd_id)
            {
                st.sel_action_btn = idx;
            }
            if st.busy && !cmd_id.starts_with("ui.") && !cmd_id.starts_with("nav.") {
                st.status_banner = format!("Busy: {}...", st.busy_label);
            } else {
                dispatch_command(st, &cmd_id, tx, poll_inflight);
            }
        }
        _ => {}
    }
}

fn activate_current_list_item(
    st: &mut TuiState,
    tx: &Sender<BgMessage>,
    poll_inflight: &Arc<AtomicBool>,
) {
    if st.busy {
        st.status_banner = format!("Busy: {}...", st.busy_label);
        return;
    }
    match st.section {
        Section::Overview => {
            let actions = st.overview_quick_actions();
            if let Some((cmd_id, _)) = actions.get(st.sel_overview) {
                dispatch_command(st, cmd_id, tx, poll_inflight);
            }
        }
        Section::Exits => match st.exits_items().get(st.sel_exit).cloned() {
            Some(ExitsItem::ModeDirectLocal) => {
                dispatch_command(st, "exit.mode.direct", tx, poll_inflight)
            }
            Some(ExitsItem::ModeFailClosed) => {
                dispatch_command(st, "exit.mode.fail_closed", tx, poll_inflight)
            }
            Some(ExitsItem::ExitProfile(i)) => {
                if let Some(e) = st.config.exits.get(i).cloned() {
                    let exit_id = e.id.clone();
                    match update_config_locked(st, |cfg| {
                        cfg.set_active_exit(&exit_id)?;
                        Ok(())
                    }) {
                        Ok(()) => {
                            st.push_log(format!("[OK] Selected active exit '{}'", e.name));
                            st.status_banner = if st.is_zh() {
                                format!(
                                    "[OK] 已选中活跃出口「{}」（点击「开启出口」立即连接）",
                                    e.name
                                )
                            } else {
                                format!("[OK] Active exit -> {} (click Enable to connect)", e.name)
                            };
                            st.poll_gen = st.poll_gen.wrapping_add(1);
                            request_status_refresh(st, tx, false, poll_inflight);
                        }
                        Err(err) => {
                            st.push_log(format!("[ERR] Failed to select exit: {err}"));
                            st.status_banner = format!("[ERR] {err}");
                        }
                    }
                }
            }
            Some(ExitsItem::AutoReconnectToggle) => {
                dispatch_command(st, "exit.auto_reconnect", tx, poll_inflight)
            }
            Some(ExitsItem::PinGoogle) => {
                dispatch_command(st, "exit.pin.google", tx, poll_inflight)
            }
            Some(ExitsItem::PinClaude) => {
                dispatch_command(st, "exit.pin.claude", tx, poll_inflight)
            }
            Some(ExitsItem::PinChatGpt) => {
                dispatch_command(st, "exit.pin.chatgpt", tx, poll_inflight)
            }
            Some(ExitsItem::PinSaas) => dispatch_command(st, "exit.pin.saas", tx, poll_inflight),
            Some(ExitsItem::ClientTypeCycle) => {
                dispatch_command(st, "exit.client_type", tx, poll_inflight)
            }
            Some(ExitsItem::MixedPortConfig) => {
                dispatch_command(st, "exit.mixed_port", tx, poll_inflight)
            }
            None => {}
        },
        Section::Accounts => match st.accounts_items().get(st.sel_account).cloned() {
            Some(AccountsItem::Account(_)) => {
                dispatch_command(st, "account.switch", tx, poll_inflight)
            }
            Some(AccountsItem::HotSwitchToggle) => {
                dispatch_command(st, "launch.hot_switch", tx, poll_inflight)
            }
            Some(AccountsItem::AutoRefreshCycle) => {
                dispatch_command(st, "account.cycle_refresh_interval", tx, poll_inflight)
            }
            Some(AccountsItem::SortModeCycle) => {
                dispatch_command(st, "account.cycle_sort", tx, poll_inflight)
            }
            Some(AccountsItem::DeviceRestoreBaseline) => {
                dispatch_command(st, "account.device.restore", tx, poll_inflight)
            }
            None => {}
        },
        Section::Patcher => dispatch_command(st, "patch.apply", tx, poll_inflight),
        Section::Launch => {
            if let Some(item) = LaunchItem::ALL.get(st.sel_launch) {
                dispatch_command(st, item.cmd_id(), tx, poll_inflight);
            }
        }
        Section::Settings => {
            if let Some(item) = SettingsItem::ALL.get(st.sel_settings) {
                dispatch_command(st, item.cmd_id(), tx, poll_inflight);
            }
        }
    }
}

fn handle_key(
    st: &mut TuiState,
    key: KeyEvent,
    tx: &Sender<BgMessage>,
    poll_inflight: &Arc<AtomicBool>,
) {
    if key.kind != KeyEventKind::Press {
        return;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        st.should_quit = true;
        return;
    }

    match st.overlay.clone() {
        Overlay::CommandPalette => {
            handle_palette_key(st, key, tx, poll_inflight);
            return;
        }
        Overlay::ThemeDrawer {
            prev_theme,
            prev_style,
            prev_transparent,
        } => {
            handle_theme_drawer_key(st, key, &prev_theme, &prev_style, prev_transparent);
            return;
        }
        Overlay::ExitForm(form) => {
            handle_exit_form_key(st, key, form, tx, poll_inflight);
            return;
        }
        Overlay::OAuthForm(form) => {
            handle_oauth_form_key(st, key, form);
            return;
        }
        Overlay::OAuthLoginWait(wait) => {
            handle_oauth_wait_key(st, key, wait);
            return;
        }
        Overlay::ReportView {
            title,
            lines,
            mut scroll,
        } => {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Enter => {
                    st.overlay = Overlay::None;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    scroll = scroll.saturating_sub(1);
                    st.overlay = Overlay::ReportView {
                        title,
                        lines,
                        scroll,
                    };
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    scroll = (scroll + 1).min(lines.len().saturating_sub(1));
                    st.overlay = Overlay::ReportView {
                        title,
                        lines,
                        scroll,
                    };
                }
                KeyCode::PageUp => {
                    scroll = scroll.saturating_sub(10);
                    st.overlay = Overlay::ReportView {
                        title,
                        lines,
                        scroll,
                    };
                }
                KeyCode::PageDown => {
                    scroll = (scroll + 10).min(lines.len().saturating_sub(1));
                    st.overlay = Overlay::ReportView {
                        title,
                        lines,
                        scroll,
                    };
                }
                KeyCode::Char('c')
                | KeyCode::Char('C')
                | KeyCode::Char('y')
                | KeyCode::Char('Y') => {
                    let joined = lines.join("\n");
                    st.status_banner = if copy_clipboard_best_effort(&joined) {
                        if st.is_zh() {
                            "[OK] 已复制完整报告到剪贴板".into()
                        } else {
                            "[OK] Copied full report to clipboard".into()
                        }
                    } else {
                        "[WARN] Clipboard busy (OSC 52 emitted)".into()
                    };
                }
                _ => {}
            }
            return;
        }
        Overlay::SecretCard => {
            match key.code {
                KeyCode::Esc | KeyCode::Char('S') | KeyCode::Char('q') | KeyCode::Char('Q') => {
                    st.overlay = Overlay::None;
                }
                KeyCode::Char('c') | KeyCode::Char('C') => {
                    let proxy = format!("http://127.0.0.1:{}", st.live_proxy.client.mixed_port);
                    if copy_clipboard_best_effort(&proxy) {
                        st.status_banner = format!("[OK] Copied {proxy}");
                    } else {
                        st.status_banner =
                            format!("[WARN] Clipboard busy (OSC 52 emitted for {proxy})");
                    }
                }
                _ => {}
            }
            return;
        }
        Overlay::PlainCopyView => {
            match key.code {
                KeyCode::Esc
                | KeyCode::F(2)
                | KeyCode::Char('v')
                | KeyCode::Char('V')
                | KeyCode::Char('g')
                | KeyCode::Char('G')
                | KeyCode::Char('q')
                | KeyCode::Char('Q') => {
                    st.overlay = Overlay::None;
                    st.logs_expanded = false;
                }
                KeyCode::Char('b') | KeyCode::Char('B') => {
                    st.overlay = Overlay::None;
                    st.logs_expanded = true;
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    st.log_scroll = (st.log_scroll + 1).min(st.logs.len().saturating_sub(1));
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    st.log_scroll = st.log_scroll.saturating_sub(1);
                }
                KeyCode::PageUp => {
                    st.log_scroll = (st.log_scroll + 15).min(st.logs.len().saturating_sub(1));
                }
                KeyCode::PageDown => {
                    st.log_scroll = st.log_scroll.saturating_sub(15);
                }
                KeyCode::Home => {
                    st.log_scroll = st.logs.len().saturating_sub(1);
                }
                KeyCode::End => {
                    st.log_scroll = 0;
                }
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    let joined = st.logs.join("\n");
                    if copy_clipboard_best_effort(&joined) {
                        st.status_banner = if st.is_zh() {
                            format!("[OK] 已复制 {} 条日志到剪贴板", st.logs.len())
                        } else {
                            format!("[OK] Copied {} log lines to clipboard", st.logs.len())
                        };
                    } else {
                        st.status_banner = "[WARN] Clipboard busy (OSC 52 emitted)".into();
                    }
                }
                KeyCode::Char('l') | KeyCode::Char('L') => {
                    load_runtime_log_history(st);
                }
                KeyCode::Char('c') | KeyCode::Char('C') => {
                    st.logs.clear();
                    st.log_scroll = 0;
                    st.status_banner = if st.is_zh() {
                        "[OK] 已清空当前屏幕日志（磁盘 runtime.log 保持完整）".into()
                    } else {
                        "[OK] Cleared screen logs (disk runtime.log preserved)".into()
                    };
                }
                _ => {}
            }
            return;
        }
        Overlay::Help => {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::F(1) | KeyCode::Char('q')
            ) {
                st.overlay = Overlay::None;
            }
            return;
        }
        Overlay::Confirm { cmd_id, .. } => {
            match key.code {
                KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => {
                    st.overlay = Overlay::None;
                    execute_confirmed_command(st, &cmd_id, tx, poll_inflight);
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    st.overlay = Overlay::None;
                    st.status_banner = if st.is_zh() {
                        "已取消操作".into()
                    } else {
                        "Cancelled".into()
                    };
                }
                _ => {}
            }
            return;
        }
        Overlay::Input {
            kind,
            prompt,
            hint,
            mut value,
        } => {
            match key.code {
                KeyCode::Esc => {
                    st.overlay = Overlay::None;
                }
                KeyCode::Backspace => {
                    value.pop();
                    st.overlay = Overlay::Input {
                        kind,
                        prompt,
                        hint,
                        value,
                    };
                }
                KeyCode::Enter => {
                    st.overlay = Overlay::None;
                    submit_input_modal(st, kind, value, tx, poll_inflight);
                }
                KeyCode::Char(c) if !is_ctrl_shortcut_without_alt(key.modifiers) => {
                    value.push(c);
                    st.overlay = Overlay::Input {
                        kind,
                        prompt,
                        hint,
                        value,
                    };
                }
                _ => {}
            }
            return;
        }
        Overlay::None => {}
    }

    // Global shortcuts
    match (key.modifiers, key.code) {
        (KeyModifiers::CONTROL, KeyCode::Char('k')) | (_, KeyCode::Char('/')) => {
            st.overlay = Overlay::CommandPalette;
            st.palette_query.clear();
            st.palette_idx = 0;
            return;
        }
        (_, KeyCode::Char('?')) | (_, KeyCode::F(1)) => {
            st.overlay = Overlay::Help;
            return;
        }
        (_, KeyCode::F(2)) | (_, KeyCode::Char('g')) | (_, KeyCode::Char('G')) => {
            toggle_logs_drawer(st);
            return;
        }
        (_, KeyCode::PageUp) => {
            st.log_scroll = (st.log_scroll + 4).min(st.logs.len().saturating_sub(1));
            return;
        }
        (_, KeyCode::PageDown) => {
            st.log_scroll = st.log_scroll.saturating_sub(4);
            return;
        }
        (_, KeyCode::Char('q')) | (_, KeyCode::Char('Q')) => {
            st.should_quit = true;
            return;
        }
        (_, KeyCode::Char('h')) | (_, KeyCode::Char('H')) => {
            st.set_section(Section::Overview);
            return;
        }
        (_, KeyCode::Char('1')) => {
            st.set_section(Section::Exits);
            return;
        }
        (_, KeyCode::Char('2')) => {
            st.set_section(Section::Accounts);
            return;
        }
        (_, KeyCode::Char('3')) => {
            st.set_section(Section::Patcher);
            return;
        }
        (_, KeyCode::Char('4')) => {
            st.set_section(Section::Launch);
            return;
        }
        (_, KeyCode::Char('5')) => {
            st.set_section(Section::Settings);
            return;
        }
        (_, KeyCode::Tab) => {
            let idx = Section::ALL
                .iter()
                .position(|&s| s == st.section)
                .unwrap_or(0);
            st.set_section(Section::ALL[(idx + 1) % Section::ALL.len()]);
            return;
        }
        (_, KeyCode::BackTab) => {
            let idx = Section::ALL
                .iter()
                .position(|&s| s == st.section)
                .unwrap_or(0);
            let prev = (idx + Section::ALL.len() - 1) % Section::ALL.len();
            st.set_section(Section::ALL[prev]);
            return;
        }
        (_, KeyCode::Esc) if st.pane_focus == PaneFocus::Actions => {
            st.pane_focus = PaneFocus::List;
            return;
        }
        (_, KeyCode::Right) => {
            if st.pane_focus == PaneFocus::List {
                if !st.current_action_buttons().is_empty() {
                    st.pane_focus = PaneFocus::Actions;
                    st.clamp_selections();
                }
            } else {
                st.move_action_horizontal(1);
            }
            return;
        }
        (_, KeyCode::Left) => {
            if st.pane_focus == PaneFocus::Actions {
                st.move_action_horizontal(-1);
            }
            return;
        }
        (_, KeyCode::Char('[')) => {
            let next_collapsed = !st.sidebar_collapsed;
            st.sidebar_collapsed = next_collapsed;
            if let Err(e) = update_config_locked(st, |cfg| {
                cfg.ui.sidebar_collapsed = next_collapsed;
                Ok(())
            }) {
                st.status_banner = format!("[ERR] Failed to save layout: {e}");
            }
            return;
        }
        (_, KeyCode::Char('t')) | (_, KeyCode::Char('T')) => {
            open_theme_drawer(st);
            return;
        }
        (_, KeyCode::Char('S')) => {
            st.overlay = Overlay::SecretCard;
            return;
        }
        (_, KeyCode::Char('v')) | (_, KeyCode::Char('V')) => {
            open_full_logs(st);
            return;
        }
        (_, KeyCode::Char('y')) | (_, KeyCode::Char('Y'))
            if st.logs_expanded || st.section != Section::Accounts =>
        {
            let joined = st.logs.join("\n");
            if copy_clipboard_best_effort(&joined) {
                st.status_banner = "[OK] Copied logs to clipboard".into();
            } else {
                st.status_banner = "[WARN] Clipboard busy (OSC 52 emitted)".into();
            }
            return;
        }
        (_, KeyCode::Char('l')) | (_, KeyCode::Char('L')) => {
            toggle_language(st);
            return;
        }
        (_, KeyCode::Char('r')) | (_, KeyCode::Char('R')) => {
            st.status_banner = if st.is_zh() {
                "正在刷新状态...".into()
            } else {
                "Refreshing status...".into()
            };
            request_status_refresh(st, tx, true, poll_inflight);
            return;
        }
        (_, KeyCode::Up) | (_, KeyCode::Char('k')) => {
            if st.pane_focus == PaneFocus::Actions {
                st.move_action_vertical(-1);
            } else {
                st.move_selection(-1);
            }
            return;
        }
        (_, KeyCode::Down) | (_, KeyCode::Char('j')) => {
            if st.pane_focus == PaneFocus::Actions {
                st.move_action_vertical(1);
            } else {
                st.move_selection(1);
            }
            return;
        }
        _ => {}
    }

    // When focus is inside the right-pane action buttons (or Overview top banner button),
    // Enter or Space executes the highlighted button directly.
    if st.pane_focus == PaneFocus::Actions
        && matches!(key.code, KeyCode::Enter | KeyCode::Char(' '))
    {
        if let Some(btn) = st.current_action_buttons().get(st.sel_action_btn).cloned() {
            if st.busy && !btn.cmd_id.starts_with("ui.") && !btn.cmd_id.starts_with("nav.") {
                st.status_banner = format!("Busy: {}...", st.busy_label);
            } else {
                dispatch_command(st, &btn.cmd_id, tx, poll_inflight);
            }
        }
        return;
    }

    if st.busy {
        st.status_banner = format!("Busy: {}...", st.busy_label);
        return;
    }

    // Section-specific actions (all preserved + new ones)
    match st.section {
        Section::Overview => {
            if key.code == KeyCode::Enter {
                activate_current_list_item(st, tx, poll_inflight);
            }
        }
        Section::Exits => match key.code {
            KeyCode::Enter => activate_current_list_item(st, tx, poll_inflight),
            KeyCode::Char('o') | KeyCode::Char('O') => {
                dispatch_command(st, "exit.mixed_port", tx, poll_inflight)
            }
            KeyCode::Char('e') | KeyCode::Char('E') => {
                if st.config.proxy.mode == ProxyMode::DirectLocal {
                    dispatch_command(st, "exit.proxy_mode", tx, poll_inflight);
                } else if st.live_proxy.is_external_ssh_only_occupier() {
                    dispatch_command(st, "exit.takeover", tx, poll_inflight);
                } else {
                    dispatch_command(st, "exit.enable", tx, poll_inflight);
                }
            }
            KeyCode::Char('d') | KeyCode::Char('D') => {
                dispatch_command(st, "exit.disable", tx, poll_inflight)
            }
            KeyCode::Char('p') | KeyCode::Char('P') => {
                dispatch_command(st, "exit.probe", tx, poll_inflight)
            }
            KeyCode::Char('i') | KeyCode::Char('I') => {
                dispatch_command(st, "exit.aicheck", tx, poll_inflight)
            }
            KeyCode::Char('x') | KeyCode::Char('X') => {
                dispatch_command(st, "exit.restore", tx, poll_inflight)
            }
            KeyCode::Char('n') | KeyCode::Char('N') => {
                dispatch_command(st, "exit.add_ssh", tx, poll_inflight)
            }
            KeyCode::Char('m') | KeyCode::Char('M') => {
                dispatch_command(st, "exit.add_socks5", tx, poll_inflight)
            }
            KeyCode::Char('w') | KeyCode::Char('W') => {
                dispatch_command(st, "exit.edit", tx, poll_inflight)
            }
            KeyCode::Char('K') => dispatch_command(st, "exit.init_ssh_key", tx, poll_inflight),
            KeyCode::Char('f') | KeyCode::Char('F') => {
                dispatch_command(st, "exit.rules", tx, poll_inflight)
            }
            KeyCode::Delete => dispatch_command(st, "exit.delete", tx, poll_inflight),
            _ => {}
        },
        Section::Accounts => match key.code {
            KeyCode::Enter => activate_current_list_item(st, tx, poll_inflight),
            KeyCode::Char('f') => dispatch_command(st, "account.refresh_quota", tx, poll_inflight),
            KeyCode::Char('F') => {
                dispatch_command(st, "account.refresh_all_quota", tx, poll_inflight)
            }
            KeyCode::Char('p') | KeyCode::Char('P') => {
                dispatch_command(st, "account.probe_ban", tx, poll_inflight)
            }
            KeyCode::Char('a') => dispatch_command(st, "account.login.personal", tx, poll_inflight),
            KeyCode::Char('A') => dispatch_command(st, "account.login.gcp", tx, poll_inflight),
            KeyCode::Char('i') | KeyCode::Char('I') => {
                dispatch_command(st, "account.import_token", tx, poll_inflight)
            }
            KeyCode::Char('d') => dispatch_command(st, "account.device.regen", tx, poll_inflight),
            KeyCode::Char('D') => dispatch_command(st, "account.device.capture", tx, poll_inflight),
            KeyCode::Char('w') | KeyCode::Char('W') => {
                dispatch_command(st, "account.copy_action_url", tx, poll_inflight)
            }
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                dispatch_command(st, "account.switch_cli", tx, poll_inflight)
            }
            KeyCode::Char('x') | KeyCode::Char('X') => {
                dispatch_command(st, "account.switch_offline", tx, poll_inflight)
            }
            KeyCode::Char('s') => dispatch_command(st, "account.cycle_sort", tx, poll_inflight),
            KeyCode::Char('c') | KeyCode::Char('C') => {
                dispatch_command(st, "account.capture", tx, poll_inflight)
            }
            KeyCode::Char('n') | KeyCode::Char('N') => {
                dispatch_command(st, "account.rename", tx, poll_inflight)
            }
            KeyCode::Char('b') | KeyCode::Char('B') => {
                dispatch_command(st, "account.bind_exit", tx, poll_inflight)
            }
            KeyCode::Char('o') | KeyCode::Char('O') => {
                dispatch_command(st, "account.oauth_set", tx, poll_inflight)
            }
            KeyCode::Char('u') | KeyCode::Char('U') => {
                dispatch_command(st, "account.restore", tx, poll_inflight)
            }
            KeyCode::Delete => dispatch_command(st, "account.delete", tx, poll_inflight),
            _ => {}
        },
        Section::Patcher => match key.code {
            KeyCode::Enter => dispatch_command(st, "patch.apply", tx, poll_inflight),
            KeyCode::Char('o') | KeyCode::Char('O') => {
                dispatch_command(st, "patch.orch", tx, poll_inflight)
            }
            KeyCode::Char('u') | KeyCode::Char('U') => {
                dispatch_command(st, "patch.restore", tx, poll_inflight)
            }
            KeyCode::Char('p') | KeyCode::Char('P') => {
                dispatch_command(st, "patch.apply_all", tx, poll_inflight)
            }
            KeyCode::Char('f') | KeyCode::Char('F') => {
                dispatch_command(st, "patch.refresh", tx, poll_inflight)
            }
            _ => {}
        },
        Section::Launch => {
            if key.code == KeyCode::Enter {
                activate_current_list_item(st, tx, poll_inflight);
            }
        }
        Section::Settings => match key.code {
            KeyCode::Enter => activate_current_list_item(st, tx, poll_inflight),
            KeyCode::Char('e') | KeyCode::Char('E') => {
                dispatch_command(st, "tray.toggle_running", tx, poll_inflight)
            }
            KeyCode::Char('a') | KeyCode::Char('A') => {
                dispatch_command(st, "tray.toggle_auto", tx, poll_inflight)
            }
            KeyCode::Char('b') | KeyCode::Char('B') => {
                dispatch_command(st, "tray.toggle_autostart", tx, poll_inflight)
            }
            KeyCode::Char('u') | KeyCode::Char('U') => {
                dispatch_command(st, "update.check", tx, poll_inflight)
            }
            KeyCode::Char('i') | KeyCode::Char('I') => {
                dispatch_command(st, "update.apply", tx, poll_inflight)
            }
            KeyCode::Char('o') | KeyCode::Char('O') => {
                dispatch_command(st, "update.open", tx, poll_inflight)
            }
            _ => {}
        },
    }
}

fn handle_exit_form_key(
    st: &mut TuiState,
    key: KeyEvent,
    mut form: ExitFormState,
    tx: &Sender<BgMessage>,
    poll_inflight: &Arc<AtomicBool>,
) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('s') {
        submit_exit_form(st, form, tx, poll_inflight);
        return;
    }
    let n = form.field_count();
    let pw_idx = form.password_field_index();
    match key.code {
        KeyCode::Esc => {
            st.overlay = Overlay::None;
        }
        KeyCode::Tab | KeyCode::Down => {
            form.focus = (form.focus + 1) % n;
            st.overlay = Overlay::ExitForm(form);
        }
        KeyCode::BackTab | KeyCode::Up => {
            form.focus = (form.focus + n - 1) % n;
            st.overlay = Overlay::ExitForm(form);
        }
        KeyCode::Enter => {
            if form.focus + 1 < n {
                form.focus += 1;
                st.overlay = Overlay::ExitForm(form);
            } else {
                submit_exit_form(st, form, tx, poll_inflight);
            }
        }
        KeyCode::Backspace => {
            form.fields[form.focus].pop();
            form.error = None;
            st.overlay = Overlay::ExitForm(form);
        }
        KeyCode::Char(c) if !is_ctrl_shortcut_without_alt(key.modifiers) => {
            if form.focus == pw_idx {
                form.clear_existing_secret = false;
            }
            form.fields[form.focus].push(c);
            form.error = None;
            st.overlay = Overlay::ExitForm(form);
        }
        _ => {
            st.overlay = Overlay::ExitForm(form);
        }
    }
}

fn submit_exit_form(
    st: &mut TuiState,
    mut form: ExitFormState,
    tx: &Sender<BgMessage>,
    poll_inflight: &Arc<AtomicBool>,
) {
    let is_zh = st.is_zh();
    let name = form.fields[0].trim().to_string();
    let host = form.fields[1].trim().to_string();
    let port_raw = form.fields[2].trim();

    if name.is_empty() {
        form.error = Some(if is_zh {
            "请填写出口名称".into()
        } else {
            "Profile name cannot be empty".into()
        });
        form.focus = 0;
        st.overlay = Overlay::ExitForm(form);
        return;
    }
    if host.is_empty() {
        form.error = Some(if is_zh {
            "请填写服务器地址或 IP".into()
        } else {
            "Host / IP cannot be empty".into()
        });
        form.focus = 1;
        st.overlay = Overlay::ExitForm(form);
        return;
    }
    if let Err(e) = proxy_core::tunnel::validate_ssh_host(&host) {
        form.error = Some(e.to_string());
        form.focus = 1;
        st.overlay = Overlay::ExitForm(form);
        return;
    }
    let port = match port_raw.parse::<u16>() {
        Ok(p) if p > 0 => p,
        _ => {
            form.error = Some(if is_zh {
                format!("端口 '{port_raw}' 无效（需为 1..=65535）")
            } else {
                format!("Invalid port '{port_raw}' (expected 1..=65535)")
            });
            form.focus = 2;
            st.overlay = Overlay::ExitForm(form);
            return;
        }
    };

    match form.mode {
        ExitMode::Ssh => {
            let user = if form.fields[3].trim().is_empty() {
                "root".to_string()
            } else {
                form.fields[3].trim().to_string()
            };
            if let Err(e) = proxy_core::tunnel::validate_ssh_user(&user) {
                form.error = Some(e.to_string());
                form.focus = 3;
                st.overlay = Overlay::ExitForm(form);
                return;
            }
            let local_port = match form.fields[4].trim().parse::<u16>() {
                Ok(p) if p > 0 => p,
                _ => {
                    form.error = Some(if is_zh {
                        "本地转发端口无效（需为 1..=65535，例如 17891）".into()
                    } else {
                        "Invalid local port (expected 1..=65535, e.g. 17891)".into()
                    });
                    form.focus = 4;
                    st.overlay = Overlay::ExitForm(form);
                    return;
                }
            };
            let pass = form.fields.get(5).cloned().unwrap_or_default();
            let editing_id = form.editing_id.clone();
            let clear_secret = form.clear_existing_secret;
            let res: Result<ExitProfile> = (|| {
                let _lock = app_core::acquire_process_lock(&st.paths)?;
                let mut cfg = AppConfig::load_or_default(&st.paths)?;
                let mut sec = SecretStore::load_or_default(&st.paths)?;
                let id = editing_id
                    .clone()
                    .unwrap_or_else(|| unique_slugify_id(&name, &cfg.exits));
                let secret_key = exit_ssh_pass_key(&id);
                let mut p = ExitProfile::default_ssh(&id, &name);
                p.host = host.clone();
                p.port = port;
                p.user = user.clone();
                p.local_port = local_port;
                if clear_secret {
                    sec.remove(&secret_key);
                    p.has_secret = false;
                } else if !pass.is_empty() {
                    sec.set(&secret_key, pass);
                    p.has_secret = true;
                } else if editing_id.is_some() {
                    // Leave blank during Edit -> preserve existing DPAPI SSH password!
                    p.has_secret = sec.get(&secret_key).is_some();
                } else {
                    sec.remove(&secret_key);
                    p.has_secret = false;
                }
                sec.save(&st.paths)?;
                cfg.upsert_exit(p.clone());
                cfg.save(&st.paths)?;
                st.secrets = sec;
                st.config = cfg;
                Ok(p)
            })();
            match res {
                Ok(p) => {
                    st.overlay = Overlay::None;
                    st.push_log(format!(
                        "[OK] Saved SSH exit '{}' ({}, password_saved={})",
                        p.name,
                        p.display_endpoint(),
                        p.has_secret
                    ));
                    st.status_banner = if is_zh {
                        if p.has_secret {
                            format!(
                                "[OK] 已保存 SSH 出口「{}」（密码已加密，按 E 开启时自动配置免密/建连）",
                                p.name
                            )
                        } else {
                            format!("[OK] 已保存 SSH 出口「{}」", p.name)
                        }
                    } else if p.has_secret {
                        format!(
                            "[OK] Saved SSH exit '{}' (password encrypted; press E for automated setup)",
                            p.name
                        )
                    } else {
                        format!("[OK] Saved SSH exit '{}'", p.name)
                    };
                    st.clamp_selections();
                    request_status_refresh(st, tx, false, poll_inflight);
                }
                Err(e) => {
                    form.error = Some(e.to_string());
                    st.overlay = Overlay::ExitForm(form);
                }
            }
        }
        ExitMode::Socks5 => {
            let user = form.fields[3].trim().to_string();
            let pass = form.fields[4].clone();
            let editing_id = form.editing_id.clone();
            let clear_secret = form.clear_existing_secret;
            let res: Result<ExitProfile> = (|| {
                let _lock = app_core::acquire_process_lock(&st.paths)?;
                let mut cfg = AppConfig::load_or_default(&st.paths)?;
                let mut sec = SecretStore::load_or_default(&st.paths)?;
                let id = editing_id
                    .clone()
                    .unwrap_or_else(|| unique_slugify_id(&name, &cfg.exits));
                let secret_key = exit_socks_pass_key(&id);
                let mut p = ExitProfile::default_socks5(&id, &name);
                p.host = host.clone();
                p.port = port;
                p.user = user.clone();
                if clear_secret {
                    sec.remove(&secret_key);
                    p.has_secret = false;
                } else if !pass.is_empty() {
                    sec.set(&secret_key, pass);
                    p.has_secret = true;
                } else if editing_id.is_some() {
                    // Leave blank during Edit -> preserve existing DPAPI secret!
                    p.has_secret = sec.get(&secret_key).is_some();
                } else {
                    sec.remove(&secret_key);
                    p.has_secret = false;
                }
                sec.save(&st.paths)?;
                cfg.upsert_exit(p.clone());
                cfg.save(&st.paths)?;
                st.secrets = sec;
                st.config = cfg;
                Ok(p)
            })();
            match res {
                Ok(p) => {
                    st.overlay = Overlay::None;
                    st.push_log(format!(
                        "[OK] Saved SOCKS5 exit '{}' ({})",
                        p.name,
                        p.display_endpoint()
                    ));
                    st.status_banner = if is_zh {
                        format!("[OK] 已保存 SOCKS5 出口「{}」", p.name)
                    } else {
                        format!("[OK] Saved SOCKS5 exit '{}'", p.name)
                    };
                    st.clamp_selections();
                    request_status_refresh(st, tx, false, poll_inflight);
                }
                Err(e) => {
                    form.error = Some(e.to_string());
                    st.overlay = Overlay::ExitForm(form);
                }
            }
        }
    }
}

fn handle_oauth_form_key(st: &mut TuiState, key: KeyEvent, mut form: OAuthFormState) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('s') {
        submit_oauth_form(st, form);
        return;
    }
    match key.code {
        KeyCode::Esc => {
            st.overlay = Overlay::None;
        }
        KeyCode::Tab | KeyCode::Down | KeyCode::Up => {
            form.focus = (form.focus + 1) % 2;
            st.overlay = Overlay::OAuthForm(form);
        }
        KeyCode::Left | KeyCode::Right => {
            form.kind = match form.kind {
                OAuthClientKind::Personal => OAuthClientKind::Gcp,
                OAuthClientKind::Gcp => OAuthClientKind::Personal,
            };
            let (k_id, _) = account_core::oauth::oauth_id_secret_keys(form.kind);
            form.fields[0] = st.secrets.get(k_id).unwrap_or("").to_string();
            form.fields[1].clear();
            form.error = None;
            st.overlay = Overlay::OAuthForm(form);
        }
        KeyCode::Enter => {
            if form.focus == 0 {
                form.focus = 1;
                st.overlay = Overlay::OAuthForm(form);
            } else {
                submit_oauth_form(st, form);
            }
        }
        KeyCode::Backspace => {
            form.fields[form.focus].pop();
            form.error = None;
            st.overlay = Overlay::OAuthForm(form);
        }
        KeyCode::Char(c) if !is_ctrl_shortcut_without_alt(key.modifiers) => {
            form.fields[form.focus].push(c);
            form.error = None;
            st.overlay = Overlay::OAuthForm(form);
        }
        _ => {
            st.overlay = Overlay::OAuthForm(form);
        }
    }
}

fn submit_oauth_form(st: &mut TuiState, mut form: OAuthFormState) {
    let cid = form.fields[0].trim().to_string();
    let csec = form.fields[1].trim().to_string();
    if cid.is_empty() || csec.is_empty() {
        form.error = Some(if st.is_zh() {
            "Client ID 与 Client Secret 均不能为空".into()
        } else {
            "Both Client ID and Client Secret are required".into()
        });
        st.overlay = Overlay::OAuthForm(form);
        return;
    }
    let res: Result<()> = (|| {
        let _lock = app_core::acquire_process_lock(&st.paths)?;
        let mut sec = SecretStore::load_or_default(&st.paths)?;
        let (k_id, k_sec) = account_core::oauth::oauth_id_secret_keys(form.kind);
        sec.set(k_id, cid);
        sec.set(k_sec, csec);
        sec.save(&st.paths)?;
        st.secrets = sec;
        Ok(())
    })();
    match res {
        Ok(()) => {
            st.overlay = Overlay::None;
            st.push_log(format!(
                "[OK] Saved {} OAuth client credentials into DPAPI vault",
                form.kind.as_str()
            ));
            st.status_banner = if st.is_zh() {
                format!("[OK] 已加密保存 {} OAuth 客户端凭据", form.kind.as_str())
            } else {
                format!("[OK] Saved {} OAuth credentials", form.kind.as_str())
            };
        }
        Err(e) => {
            form.error = Some(e.to_string());
            st.overlay = Overlay::OAuthForm(form);
        }
    }
}

fn cancel_oauth_login_wait(st: &mut TuiState) {
    if let Some(cancel) = st.oauth_cancel.take() {
        cancel.store(true, Ordering::Release);
    }
    st.oauth_manual_tx = None;
    st.overlay = Overlay::None;
    st.status_banner = if st.is_zh() {
        "已取消 OAuth 登录".into()
    } else {
        "Cancelled OAuth login".into()
    };
}

fn submit_oauth_wait_manual(st: &mut TuiState) {
    let Overlay::OAuthLoginWait(mut wait) = st.overlay.clone() else {
        return;
    };
    if wait.submitting {
        return;
    }
    let raw = wait.manual_input.trim().to_string();
    if raw.is_empty() {
        wait.error = Some(if st.is_zh() {
            "请先粘贴浏览器回调完整链接（http://127.0.0.1:...）或授权 code".into()
        } else {
            "Paste the redirected callback URL (http://127.0.0.1:...) or bare code first".into()
        });
        st.overlay = Overlay::OAuthLoginWait(wait);
        return;
    }
    if let Err(e) = account_core::extract_code_from_manual_input(&raw, &wait.expected_state) {
        wait.error = Some(e.to_string());
        st.overlay = Overlay::OAuthLoginWait(wait);
        return;
    }
    if let Some(tx_m) = st.oauth_manual_tx.take() {
        let sent = tx_m.send(raw).is_ok();
        wait.submitting = true;
        wait.error = None;
        st.overlay = Overlay::OAuthLoginWait(wait);
        st.status_banner = if sent {
            if st.is_zh() {
                "已提交回调授权码，正在经本地代理换取令牌...".into()
            } else {
                "Submitted authorization code; exchanging token via proxy...".into()
            }
        } else if st.is_zh() {
            "浏览器回调已自动捕获，正在经本地代理完成登录...".into()
        } else {
            "Browser callback already captured; completing token exchange...".into()
        };
    } else if st.busy {
        wait.submitting = true;
        wait.error = None;
        st.overlay = Overlay::OAuthLoginWait(wait);
    }
}

fn handle_oauth_wait_key(st: &mut TuiState, key: KeyEvent, mut wait: OAuthLoginWaitState) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('u') {
        st.status_banner = if copy_clipboard_best_effort(&wait.auth_url) {
            if st.is_zh() {
                "[OK] 已复制 OAuth 授权链接到剪贴板".into()
            } else {
                "[OK] Copied OAuth authorization URL to clipboard".into()
            }
        } else {
            "[WARN] Clipboard busy (OSC 52 emitted)".into()
        };
        st.overlay = Overlay::OAuthLoginWait(wait);
        return;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('o') {
        let _ = account_core::open_browser_safe(&wait.auth_url);
        st.status_banner = if st.is_zh() {
            "[OK] 已重新拉起默认浏览器打开授权页".into()
        } else {
            "[OK] Re-opened authorization URL in browser".into()
        };
        st.overlay = Overlay::OAuthLoginWait(wait);
        return;
    }
    match key.code {
        KeyCode::Esc => {
            cancel_oauth_login_wait(st);
        }
        KeyCode::Enter => {
            st.overlay = Overlay::OAuthLoginWait(wait);
            submit_oauth_wait_manual(st);
        }
        KeyCode::Backspace => {
            if !wait.submitting {
                wait.manual_input.pop();
                wait.error = None;
            }
            st.overlay = Overlay::OAuthLoginWait(wait);
        }
        KeyCode::Char(c) if !is_ctrl_shortcut_without_alt(key.modifiers) => {
            if !wait.submitting {
                wait.manual_input.push(c);
                wait.error = None;
            }
            st.overlay = Overlay::OAuthLoginWait(wait);
        }
        _ => {
            st.overlay = Overlay::OAuthLoginWait(wait);
        }
    }
}

fn initial_quota_note(
    result: runtime_core::Result<app_core::AccountQuotaSnapshot>,
    logs: &mut Vec<String>,
    is_zh: bool,
) -> String {
    match result {
        Ok(snapshot) => {
            let summary = snapshot.dual_window_summary(is_zh, chrono::Utc::now().timestamp());
            let level = if matches!(snapshot.status, app_core::QuotaAccountStatus::Healthy) {
                "OK"
            } else {
                "WARN"
            };
            logs.push(format!(
                "[{level}] Initial quota for {}: {summary}",
                snapshot.email
            ));
            format!(" ({summary})")
        }
        Err(error) => {
            logs.push(format!("[WARN] Initial quota failed: {error}"));
            if is_zh {
                "（额度查询失败）"
            } else {
                " (quota unavailable)"
            }
            .into()
        }
    }
}

fn start_interactive_oauth_login(st: &mut TuiState, kind: OAuthClientKind, tx: &Sender<BgMessage>) {
    let is_zh = st.is_zh();
    let verified_port = match verify_fail_closed_gate(&st.paths, &st.config) {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("[ERR] 防漏门控已拦截登录: {e}");
            st.push_log(msg.clone());
            st.status_banner = msg;
            st.logs_expanded = true;
            return;
        }
    };
    let auto_discovered = runtime_core::ensure_oauth_clients_available(
        &st.paths,
        &st.config,
        &mut st.secrets,
        Some(kind),
    );
    if !auto_discovered.is_empty() {
        let names = auto_discovered
            .iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        st.push_log(if is_zh {
            format!("[OK] 已从本机 Antigravity 客户端自动发现 OAuth 配置 ({names}) 并加密保存")
        } else {
            format!(
                "[OK] Auto-discovered local Antigravity OAuth client(s) ({names}) and saved to encrypted vault"
            )
        });
    }
    let creds = match account_core::resolve_oauth_client(kind, &st.secrets) {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("[ERR] {e}");
            st.push_log(msg.clone());
            st.status_banner = if is_zh {
                format!(
                    "[WARN] 未找到 {} OAuth 客户端凭据（本机未检测到 Antigravity 客户端），已打开配置表单",
                    kind.as_str()
                )
            } else {
                format!(
                    "[WARN] OAuth client credentials for '{}' not found locally; opened configuration form",
                    kind.as_str()
                )
            };
            let (k_id, _) = account_core::oauth::oauth_id_secret_keys(kind);
            let existing = st.secrets.get(k_id).unwrap_or("").to_string();
            let mut form = OAuthFormState::new(kind, existing);
            form.error = Some(if is_zh {
                "本机未自动发现 Antigravity OAuth 配置；请手动填入 Client ID 与 Client Secret，或先安装 Antigravity APP 后重试。".into()
            } else {
                "Could not auto-discover OAuth credentials from a local Antigravity install; enter Client ID & Secret below or install Antigravity APP.".into()
            });
            st.overlay = Overlay::OAuthForm(form);
            return;
        }
    };
    let session = match account_core::PreparedOAuthSession::start(kind, creds) {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("[ERR] {e}");
            st.push_log(msg.clone());
            st.status_banner = msg;
            return;
        }
    };

    let browser_opened = session.open_browser();
    let auth_url = session.auth_url.clone();
    let redirect_uri = session.redirect_uri.clone();
    let expected_state = session.state.clone();
    st.push_log(format!(
        "OAuth login ({}) started (callback {redirect_uri}, browser_opened={browser_opened})",
        kind.as_str()
    ));

    let (manual_tx, manual_rx) = mpsc::channel::<String>();
    let cancel = Arc::new(AtomicBool::new(false));
    st.oauth_manual_tx = Some(manual_tx);
    st.oauth_cancel = Some(Arc::clone(&cancel));
    st.overlay = Overlay::OAuthLoginWait(OAuthLoginWaitState {
        kind,
        auth_url,
        redirect_uri,
        expected_state,
        manual_input: String::new(),
        submitting: false,
        error: None,
    });
    st.busy = true;
    st.busy_label = format!("account.login.{}", kind.as_str());
    st.status_banner = if is_zh {
        "正在等待浏览器授权回调（也可直接粘贴回调链接 / code）...".into()
    } else {
        "Waiting for browser OAuth callback (or paste callback URL / code)...".into()
    };

    let paths = st.paths.clone();
    let cfg_snapshot = st.config.clone();
    let sec_snapshot = st.secrets.clone();
    let tx_bg = tx.clone();
    std::thread::spawn(move || {
        let tx_panic = tx_bg.clone();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let mut logs = Vec::new();
            let proxy_url = format!("http://127.0.0.1:{verified_port}");
            let banner = match session
                .wait_for_code(300, Some(&manual_rx), Some(&cancel))
                .and_then(|code| session.exchange_code(&code, &proxy_url))
            {
                Ok(rec) => (|| -> Result<String> {
                    let saved = {
                        let _lock = app_core::acquire_process_lock(&paths)?;
                        let mut store = account_core::load_vault(&paths)?;
                        let saved = store.upsert_and_get(rec).clone();
                        account_core::save_vault(&paths, &store)?;
                        saved
                    };
                    logs.push(format!(
                        "[OK] Saved account #{} ({}) into DPAPI vault",
                        saved.index, saved.email
                    ));
                    let q_note = initial_quota_note(
                        refresh_single_account_quota(
                            &paths,
                            &cfg_snapshot,
                            &sec_snapshot,
                            &saved.email,
                        ),
                        &mut logs,
                        is_zh,
                    );
                    Ok(if is_zh {
                        format!("[OK] 已登录并保存 {}{q_note}", saved.email)
                    } else {
                        format!("[OK] Logged in & saved {}{q_note}", saved.email)
                    })
                })()
                .unwrap_or_else(|e| {
                    logs.push(format!("[ERR] Vault save failed: {e}"));
                    format!("[ERR] {e}")
                }),
                Err(e) => {
                    if cancel.load(Ordering::Acquire) {
                        if is_zh {
                            "已取消 OAuth 登录".into()
                        } else {
                            "Cancelled OAuth login".into()
                        }
                    } else {
                        logs.push(format!("[ERR] {e}"));
                        format!("[ERR] {e}")
                    }
                }
            };
            BgMessage::TaskDone {
                banner,
                logs,
                reload_config_and_vault: true,
                patch_targets: None,
                clear_probe_failed: false,
                report: None,
            }
        }));
        let msg = match outcome {
            Ok(done) => done,
            Err(_) => BgMessage::TaskDone {
                banner: "[ERR] OAuth background task panicked unexpectedly".into(),
                logs: vec!["[ERR] OAuth background task panicked unexpectedly".into()],
                reload_config_and_vault: true,
                patch_targets: None,
                clear_probe_failed: false,
                report: None,
            },
        };
        let _ = tx_panic.send(msg);
    });
}

fn handle_palette_key(
    st: &mut TuiState,
    key: KeyEvent,
    tx: &Sender<BgMessage>,
    poll_inflight: &Arc<AtomicBool>,
) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('k') {
        st.overlay = Overlay::None;
        return;
    }
    match key.code {
        KeyCode::Esc => st.overlay = Overlay::None,
        KeyCode::Up => {
            let n = st.filtered_palette_commands().len();
            if n > 0 {
                st.palette_idx = (st.palette_idx + n - 1) % n;
            }
        }
        KeyCode::Down => {
            let n = st.filtered_palette_commands().len();
            if n > 0 {
                st.palette_idx = (st.palette_idx + 1) % n;
            }
        }
        KeyCode::Backspace => {
            st.palette_query.pop();
            st.palette_idx = 0;
        }
        KeyCode::Char(c) if !is_ctrl_shortcut_without_alt(key.modifiers) => {
            st.palette_query.push(c);
            st.palette_idx = 0;
        }
        KeyCode::Enter => {
            let cmds = st.filtered_palette_commands();
            if let Some(cmd) = cmds.get(st.palette_idx) {
                let id = cmd.id;
                st.overlay = Overlay::None;
                if st.busy && !id.starts_with("ui.") && !id.starts_with("nav.") {
                    st.status_banner = format!("Busy: {}...", st.busy_label);
                    return;
                }
                dispatch_command(st, id, tx, poll_inflight);
            }
        }
        _ => {}
    }
}

fn handle_theme_drawer_key(
    st: &mut TuiState,
    key: KeyEvent,
    prev_theme: &str,
    prev_style: &str,
    prev_transparent: bool,
) {
    match key.code {
        KeyCode::Esc | KeyCode::Char('t') | KeyCode::Char('T') => {
            st.revert_theme(prev_theme, prev_style, prev_transparent);
            st.overlay = Overlay::None;
        }
        KeyCode::Enter => {
            if let Err(e) = st.commit_selected_theme() {
                st.push_log(format!("[ERR] Failed to save theme: {e}"));
                st.status_banner = format!("[ERR] Failed to save theme: {e}");
            } else {
                st.status_banner = format!(
                    "[OK] Theme={} Style={}",
                    st.theme.theme_id,
                    st.theme.style.id()
                );
            }
            st.overlay = Overlay::None;
        }
        KeyCode::Tab | KeyCode::Left | KeyCode::Right => {
            st.theme_tab_style = !st.theme_tab_style;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if st.theme_tab_style {
                st.style_idx = (st.style_idx + UiStyle::ALL.len() - 1) % UiStyle::ALL.len();
            } else {
                st.theme_idx = (st.theme_idx + THEME_IDS.len() - 1) % THEME_IDS.len();
            }
            st.preview_selected_theme();
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if st.theme_tab_style {
                st.style_idx = (st.style_idx + 1) % UiStyle::ALL.len();
            } else {
                st.theme_idx = (st.theme_idx + 1) % THEME_IDS.len();
            }
            st.preview_selected_theme();
        }
        KeyCode::Char('b') | KeyCode::Char('B') => {
            st.config.ui.transparent_bg = !st.config.ui.transparent_bg;
            st.preview_selected_theme();
        }
        _ => {}
    }
}

fn submit_input_modal(
    st: &mut TuiState,
    kind: InputKind,
    value: String,
    tx: &Sender<BgMessage>,
    poll_inflight: &Arc<AtomicBool>,
) {
    let val = value.trim();
    match kind {
        InputKind::RenameAccount { email } => {
            let new_alias = (!val.is_empty()).then(|| val.to_string());
            match update_vault_locked(st, |store| {
                if let Some(rec) = store
                    .accounts
                    .iter_mut()
                    .find(|a| a.email.eq_ignore_ascii_case(&email))
                {
                    rec.alias = new_alias.clone();
                } else {
                    bail!("Account '{email}' not found");
                }
                Ok(())
            }) {
                Ok(()) => {
                    st.push_log(format!("[OK] Alias for {email} -> {new_alias:?}"));
                    st.status_banner = format!("[OK] Updated alias for {email}");
                }
                Err(e) => {
                    st.push_log(format!("[ERR] Failed to save vault: {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
        }
        InputKind::BindAccountExit { email } => {
            let bound = if val.is_empty() || val.eq_ignore_ascii_case("clear") || val == "-" {
                None
            } else {
                match st.config.find_exit(val) {
                    Some(hit) => Some(hit.id.clone()),
                    None => {
                        st.status_banner = format!("[ERR] Exit '{val}' not found");
                        st.push_log(format!("[ERR] Exit '{val}' not found"));
                        return;
                    }
                }
            };
            match update_vault_locked(st, |store| {
                if let Some(rec) = store
                    .accounts
                    .iter_mut()
                    .find(|a| a.email.eq_ignore_ascii_case(&email))
                {
                    rec.bound_exit_id = bound.clone();
                } else {
                    bail!("Account '{email}' not found");
                }
                Ok(())
            }) {
                Ok(()) => {
                    st.push_log(format!("[OK] Bound exit for {email} -> {bound:?}"));
                    st.status_banner = format!("[OK] Bound exit updated for {email}");
                }
                Err(e) => {
                    st.push_log(format!("[ERR] Failed to save vault: {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
        }
        InputKind::ImportRefreshToken => {
            if val.is_empty() {
                st.status_banner = if st.is_zh() {
                    "[ERR] Refresh Token 不能为空".into()
                } else {
                    "[ERR] Refresh Token cannot be empty".into()
                };
                return;
            }
            let verified_port = match verify_fail_closed_gate(&st.paths, &st.config) {
                Ok(p) => p,
                Err(e) => {
                    let msg = format!("[ERR] 防漏门控已拦截导入: {e}");
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                    st.logs_expanded = true;
                    return;
                }
            };
            let rt = val.to_string();
            let paths = st.paths.clone();
            let cfg_snapshot = st.config.clone();
            let mut sec_snapshot = st.secrets.clone();
            let is_zh = st.is_zh();
            let tx_bg = tx.clone();
            st.busy = true;
            st.busy_label = "account.import_token".into();
            st.push_log("Importing account from refresh_token strictly via local proxy...");
            std::thread::spawn(move || {
                let tx_panic = tx_bg.clone();
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let mut logs = Vec::new();
                    let auto_oauth = runtime_core::ensure_oauth_clients_available(
                        &paths,
                        &cfg_snapshot,
                        &mut sec_snapshot,
                        None,
                    );
                    if !auto_oauth.is_empty() {
                        logs.push(
                            "[OK] Auto-discovered local Antigravity OAuth client credentials"
                                .into(),
                        );
                    }
                    let proxy_url = format!("http://127.0.0.1:{verified_port}");
                    let tokens = account_core::extract_refresh_tokens_from_input(&rt);
                    let banner = if tokens.is_empty() {
                        let msg = if is_zh {
                            "[ERR] 未识别到有效的 Refresh Token".to_string()
                        } else {
                            "[ERR] No valid refresh_token found in input".to_string()
                        };
                        logs.push(msg.clone());
                        msg
                    } else {
                        let mut imported = Vec::new();
                        let mut errs = Vec::new();
                        for tok in &tokens {
                            match account_core::import_account_from_refresh_token(
                                tok,
                                OAuthClientKind::Personal,
                                &sec_snapshot,
                                &proxy_url,
                            ) {
                                Ok(rec) => match (|| -> Result<app_core::AccountRecord> {
                                    let _lock = app_core::acquire_process_lock(&paths)?;
                                    let mut store = account_core::load_vault(&paths)?;
                                    let saved = store.upsert_and_get(rec).clone();
                                    account_core::save_vault(&paths, &store)?;
                                    Ok(saved)
                                })() {
                                    Ok(saved) => {
                                        logs.push(format!(
                                            "[OK] Imported #{} ({}, {}) into encrypted vault",
                                            saved.index,
                                            saved.email,
                                            saved.client_kind.as_str()
                                        ));
                                        imported.push(saved);
                                    }
                                    Err(e) => errs.push(format!("Vault save failed: {e}")),
                                },
                                Err(e) => errs.push(e.to_string()),
                            }
                        }
                        for e in &errs {
                            logs.push(format!("[WARN] {e}"));
                        }
                        if imported.is_empty() {
                            format!("[ERR] {}", errs.join("; "))
                        } else if imported.len() == 1 {
                            let saved = &imported[0];
                            let q_note = initial_quota_note(
                                refresh_single_account_quota(
                                    &paths,
                                    &cfg_snapshot,
                                    &sec_snapshot,
                                    &saved.email,
                                ),
                                &mut logs,
                                is_zh,
                            );
                            if is_zh {
                                format!("[OK] 已导入账号 {}{q_note}", saved.email)
                            } else {
                                format!("[OK] Imported account {}{q_note}", saved.email)
                            }
                        } else {
                            let _ = refresh_all_accounts_quota(
                                &paths,
                                &cfg_snapshot,
                                &sec_snapshot,
                                true,
                            );
                            if is_zh {
                                format!(
                                    "[OK] 已批量导入 {}/{} 个账号并刷新额度",
                                    imported.len(),
                                    tokens.len()
                                )
                            } else {
                                format!(
                                    "[OK] Batch imported {}/{} accounts",
                                    imported.len(),
                                    tokens.len()
                                )
                            }
                        }
                    };
                    BgMessage::TaskDone {
                        banner,
                        logs,
                        reload_config_and_vault: true,
                        patch_targets: None,
                        clear_probe_failed: false,
                        report: None,
                    }
                }));
                let msg = match outcome {
                    Ok(done) => done,
                    Err(_) => BgMessage::TaskDone {
                        banner: "[ERR] Import token task panicked unexpectedly".into(),
                        logs: vec!["[ERR] Import token task panicked unexpectedly".into()],
                        reload_config_and_vault: true,
                        patch_targets: None,
                        clear_probe_failed: false,
                        report: None,
                    },
                };
                let _ = tx_panic.send(msg);
            });
        }
        InputKind::SetMixedPort => {
            let parsed = if val.is_empty() || val == "0" {
                None
            } else {
                match val.parse::<u16>() {
                    Ok(p) if p > 0 => Some(p),
                    _ => {
                        st.status_banner = if st.is_zh() {
                            format!("[ERR] 端口 '{val}' 无效（输入 0 或留空表示自动检测）")
                        } else {
                            format!("[ERR] Invalid port '{val}' (0 or empty for auto)")
                        };
                        return;
                    }
                }
            };
            match update_config_locked(st, |cfg| {
                cfg.proxy.mixed_port = parsed;
                Ok(())
            }) {
                Ok(()) => {
                    st.status_banner = match parsed {
                        Some(p) => format!("[OK] 本地代理混合端口已设为 {p}"),
                        None => "[OK] 已恢复自动检测本地代理端口".into(),
                    };
                    st.poll_gen = st.poll_gen.wrapping_add(1);
                    request_status_refresh(st, tx, false, poll_inflight);
                }
                Err(e) => {
                    st.status_banner = format!("[ERR] {e}");
                }
            }
        }
    }
}

pub(crate) fn unique_slugify_id(name: &str, existing: &[ExitProfile]) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = s.trim_matches('-');
    let base = if trimmed.is_empty() {
        format!("exit-{}", chrono::Utc::now().timestamp() % 100_000)
    } else {
        trimmed.to_string()
    };
    if !existing.iter().any(|e| e.id.eq_ignore_ascii_case(&base)) {
        return base;
    }
    for n in 2..=9999 {
        let cand = format!("{base}-{n}");
        if !existing.iter().any(|e| e.id.eq_ignore_ascii_case(&cand)) {
            return cand;
        }
    }
    format!("{base}-{}", chrono::Utc::now().timestamp_millis() % 100_000)
}

fn dispatch_command(
    st: &mut TuiState,
    cmd_id: &str,
    tx: &Sender<BgMessage>,
    poll_inflight: &Arc<AtomicBool>,
) {
    let is_zh = st.is_zh();
    match cmd_id {
        "ui.toggle_logs" => {
            toggle_logs_drawer(st);
            return;
        }
        "ui.full_logs" => {
            open_full_logs(st);
            return;
        }
        "tray.start" | "tray.stop" | "tray.toggle_running" => {
            let want_start = match cmd_id {
                "tray.start" => true,
                "tray.stop" => false,
                _ => !st.tray_status.running || st.tray_status.running_outdated,
            };
            if want_start {
                match ensure_tray_started(&st.paths, st.custom_data_dir.as_deref(), true) {
                    Ok(TrayStartOutcome::Started) => {
                        st.tray_status.running = true;
                        st.tray_status.running_outdated = false;
                        let msg = if is_zh {
                            "[OK] 已启动系统托盘图标"
                        } else {
                            "[OK] Started system tray icon"
                        };
                        st.push_log(msg);
                        st.status_banner = msg.into();
                    }
                    Ok(TrayStartOutcome::ReplacedOutdated) => {
                        st.tray_status.running = true;
                        st.tray_status.running_outdated = false;
                        let msg = if is_zh {
                            "[OK] 已自动重启并更新系统托盘图标为当前版本"
                        } else {
                            "[OK] Replaced outdated system tray icon with current build"
                        };
                        st.push_log(msg);
                        st.status_banner = msg.into();
                    }
                    Ok(TrayStartOutcome::AlreadyUpToDate) => {
                        st.tray_status = inspect_tray_status(&st.paths);
                        st.status_banner = if is_zh {
                            "[OK] 系统托盘已在运行中（已是最新版本）".into()
                        } else {
                            "[OK] System tray icon is already running (up to date)".into()
                        };
                    }
                    Err(e) => {
                        st.push_log(format!("[ERR] {e}"));
                        st.status_banner = format!("[ERR] {e}");
                    }
                }
            } else {
                match stop_tray_helper(&st.paths) {
                    Ok(true) => {
                        st.tray_status = inspect_tray_status(&st.paths);
                        let msg = if is_zh {
                            "[OK] 已退出系统托盘图标（防漏规则与出口隧道不受影响）"
                        } else {
                            "[OK] Stopped system tray icon (Fail-Closed state preserved)"
                        };
                        st.push_log(msg);
                        st.status_banner = msg.into();
                    }
                    Ok(false) => {
                        st.tray_status = inspect_tray_status(&st.paths);
                        st.status_banner = if is_zh {
                            "系统托盘当前未运行".into()
                        } else {
                            "System tray is not running".into()
                        };
                    }
                    Err(e) => {
                        st.push_log(format!("[ERR] {e}"));
                        st.status_banner = format!("[ERR] {e}");
                    }
                }
            }
            request_status_refresh(st, tx, false, poll_inflight);
            return;
        }
        "tray.toggle_auto" => {
            match update_config_locked(st, |cfg| {
                cfg.ui.auto_start_tray = !cfg.ui.auto_start_tray;
                Ok(())
            }) {
                Ok(()) => {
                    let s = if st.config.ui.auto_start_tray {
                        st.i18n.text("common.enabled")
                    } else {
                        st.i18n.text("common.disabled")
                    };
                    let msg = format!("[OK] {} -> {s}", st.i18n.text("action.tray.toggle_auto"));
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                }
                Err(e) => {
                    st.push_log(format!("[ERR] {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
            return;
        }
        "tray.toggle_autostart" => {
            let next = !st.tray_status.autostart_enabled;
            match set_tray_autostart(st.custom_data_dir.as_deref(), next) {
                Ok(()) => {
                    st.tray_status = inspect_tray_status(&st.paths);
                    let s = if st.tray_status.autostart_enabled {
                        st.i18n.text("common.enabled")
                    } else {
                        st.i18n.text("common.disabled")
                    };
                    let msg = format!(
                        "[OK] {} -> {s}",
                        st.i18n.text("action.tray.toggle_autostart")
                    );
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                }
                Err(e) => {
                    st.push_log(format!("[ERR] {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
            return;
        }
        "update.toggle_auto" => {
            match update_config_locked(st, |cfg| {
                cfg.ui.auto_check_updates = !cfg.ui.auto_check_updates;
                Ok(())
            }) {
                Ok(()) => {
                    let s = if st.config.ui.auto_check_updates {
                        st.i18n.text("common.enabled")
                    } else {
                        st.i18n.text("common.disabled")
                    };
                    let msg = format!("[OK] {} -> {s}", st.i18n.text("action.update.toggle_auto"));
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                }
                Err(e) => {
                    st.push_log(format!("[ERR] {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
            return;
        }
        "update.open" => {
            let url = st.update_info.as_ref().map(|u| u.release_url.as_str());
            match runtime_core::open_release_page(url) {
                Ok(opened) => {
                    let msg = if is_zh {
                        format!("[OK] 已在浏览器打开 GitHub Release 页：{opened}")
                    } else {
                        format!("[OK] Opened GitHub Releases page: {opened}")
                    };
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                }
                Err(e) => {
                    let msg = format!("[ERR] {e}");
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                }
            }
            return;
        }
        "update.check" => {
            st.busy = true;
            st.busy_label = if is_zh {
                "正在检测 GitHub 最新 Release...".into()
            } else {
                "Checking latest GitHub Release...".into()
            };
            st.status_banner = st.busy_label.clone();
            let paths = st.paths.clone();
            let cfg = st.config.clone();
            let tx_u = tx.clone();
            std::thread::spawn(move || {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    runtime_core::check_github_release_update(&paths, &cfg, true)
                        .map(Box::new)
                        .map_err(|e| e.to_string())
                }));
                let result = match res {
                    Ok(r) => r,
                    Err(_) => Err("GitHub update check task panicked unexpectedly".into()),
                };
                let _ = tx_u.send(BgMessage::UpdateChecked {
                    result,
                    manual: true,
                });
            });
            return;
        }
        "ui.theme" => {
            open_theme_drawer(st);
            return;
        }
        "ui.lang" => {
            toggle_language(st);
            return;
        }
        "ui.secret_card" => {
            st.overlay = Overlay::SecretCard;
            return;
        }
        "ui.refresh" => {
            st.status_banner = if is_zh {
                "正在刷新状态...".into()
            } else {
                "Refreshing status...".into()
            };
            request_status_refresh(st, tx, true, poll_inflight);
            return;
        }
        "nav.exits" => {
            st.set_section(Section::Exits);
            return;
        }
        "exit.auto_reconnect" => {
            match update_config_locked(st, |cfg| {
                cfg.proxy.auto_reconnect_exit = !cfg.proxy.auto_reconnect_exit;
                Ok(())
            }) {
                Ok(()) => {
                    if st.config.proxy.auto_reconnect_exit {
                        proxy_core::reset_auto_reconnect_backoff(&st.paths);
                    }
                    let s = if st.config.proxy.auto_reconnect_exit {
                        st.i18n.text("common.enabled")
                    } else {
                        st.i18n.text("common.disabled")
                    };
                    let msg = format!("[OK] {} -> {s}", st.i18n.text("action.exit.auto_reconnect"));
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                }
                Err(e) => {
                    st.push_log(format!("[ERR] {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
            return;
        }
        "exit.add_ssh" => {
            st.overlay = Overlay::ExitForm(ExitFormState::new_ssh());
            return;
        }
        "exit.add_socks5" => {
            st.overlay = Overlay::ExitForm(ExitFormState::new_socks5());
            return;
        }
        "exit.edit" => {
            if let Some(exit) = st.selected_exit_profile().cloned() {
                st.overlay = Overlay::ExitForm(ExitFormState::from_existing(&exit));
            } else {
                st.status_banner = if is_zh {
                    "[ERR] 当前没有可编辑的出口，请先新增 SSH 或 SOCKS5 出口".into()
                } else {
                    "[ERR] No exit profile to edit; add one first".into()
                };
            }
            return;
        }
        "exit.mixed_port" => {
            let cur = st
                .config
                .proxy
                .mixed_port
                .map(|p| p.to_string())
                .unwrap_or_default();
            st.overlay = Overlay::Input {
                kind: InputKind::SetMixedPort,
                prompt: st.i18n.text("action.exit.mixed_port").to_string(),
                hint: if is_zh {
                    "输入 FlClash / Clash Verge 混合端口（如 7890 / 7897），留空或填 0 恢复自动检测"
                } else {
                    "Enter mixed port (e.g. 7890 / 7897), or 0 / empty for auto-detection"
                }
                .into(),
                value: cur,
            };
            return;
        }
        "account.copy_action_url" => {
            if let Some(url) = st
                .selected_account_quota()
                .and_then(|q| q.action_url())
                .map(str::to_string)
            {
                st.status_banner = if copy_clipboard_best_effort(&url) {
                    if is_zh {
                        format!("[OK] 已复制验证/申诉链接: {url}")
                    } else {
                        format!("[OK] Copied action URL: {url}")
                    }
                } else {
                    format!("[WARN] Clipboard busy (OSC 52 emitted for {url})")
                };
            } else {
                st.status_banner = if is_zh {
                    "当前选中账号没有需要处理的验证或申诉链接".into()
                } else {
                    "Selected account has no verification or appeal URL".into()
                };
            }
            return;
        }
        "account.cycle_sort" => {
            let next = st.config.quota.account_sort.next();
            match update_config_locked(st, |cfg| {
                cfg.quota.account_sort = next;
                Ok(())
            }) {
                Ok(()) => {
                    st.clamp_selections();
                    let label = match (next, is_zh) {
                        (app_core::AccountSortMode::Index, true) => "按序号",
                        (app_core::AccountSortMode::Quota, true) => "按剩余额度优先",
                        (app_core::AccountSortMode::Tier, true) => "按订阅等级优先",
                        (app_core::AccountSortMode::Index, false) => "Index",
                        (app_core::AccountSortMode::Quota, false) => "Quota Desc",
                        (app_core::AccountSortMode::Tier, false) => "Tier Priority",
                    };
                    st.status_banner = if is_zh {
                        format!("[OK] 账号列表排序 -> {label}")
                    } else {
                        format!("[OK] Account sort -> {label}")
                    };
                }
                Err(e) => st.status_banner = format!("[ERR] {e}"),
            }
            return;
        }
        "account.cycle_refresh_interval" => {
            let next = match st.config.quota.auto_refresh_interval_mins {
                0 => 5,
                1..=5 => 10,
                6..=10 => 15,
                11..=15 => 30,
                _ => 0,
            };
            match update_config_locked(st, |cfg| {
                cfg.quota.auto_refresh_interval_mins = next;
                Ok(())
            }) {
                Ok(()) => {
                    let msg = if next == 0 {
                        if is_zh {
                            "[OK] 后台定时额度刷新 -> 已关闭（仅手动刷新）".into()
                        } else {
                            "[OK] Auto quota refresh -> OFF (manual only)".into()
                        }
                    } else if is_zh {
                        format!("[OK] 后台定时额度刷新 -> 每 {next} 分钟")
                    } else {
                        format!("[OK] Auto quota refresh -> every {next}m")
                    };
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                }
                Err(e) => st.status_banner = format!("[ERR] {e}"),
            }
            return;
        }
        "account.import_token" => {
            st.overlay = Overlay::Input {
                kind: InputKind::ImportRefreshToken,
                prompt: st.i18n.text("action.account.import_token").to_string(),
                hint: if is_zh {
                    "粘贴 Google OAuth refresh_token（如 1//04...，输入内容自动遮罩，将严格走本地代理验证并自动识别个人/GCP客户端）"
                } else {
                    "Paste Google OAuth refresh_token (1//..., masked on screen; verified strictly via local proxy)"
                }
                .into(),
                value: String::new(),
            };
            return;
        }
        "account.login.personal" => {
            start_interactive_oauth_login(st, OAuthClientKind::Personal, tx);
            return;
        }
        "account.login.gcp" => {
            start_interactive_oauth_login(st, OAuthClientKind::Gcp, tx);
            return;
        }
        "account.oauth_set" => {
            let (k_id, _) = account_core::oauth::oauth_id_secret_keys(OAuthClientKind::Personal);
            let existing = st.secrets.get(k_id).unwrap_or("").to_string();
            st.overlay =
                Overlay::OAuthForm(OAuthFormState::new(OAuthClientKind::Personal, existing));
            return;
        }
        "account.rename" => {
            if let Some(acc) = st.selected_account_record().cloned() {
                st.overlay = Overlay::Input {
                    kind: InputKind::RenameAccount {
                        email: acc.email.clone(),
                    },
                    prompt: format!("{} ({})", st.i18n.text("action.account.rename"), acc.email),
                    hint: if is_zh {
                        "输入新的中文/英文别名（留空则清除别名）"
                    } else {
                        "Enter new alias (leave empty to clear)"
                    }
                    .into(),
                    value: acc.alias.unwrap_or_default(),
                };
            } else {
                st.status_banner = if is_zh {
                    "[ERR] 请先选中一个已保存的账号".into()
                } else {
                    "[ERR] No account selected".into()
                };
            }
            return;
        }
        "account.bind_exit" => {
            if let Some(acc) = st.selected_account_record().cloned() {
                let ids = st
                    .config
                    .exits
                    .iter()
                    .map(|e| format!("{}({})", e.name, e.id))
                    .collect::<Vec<_>>()
                    .join(", ");
                st.overlay = Overlay::Input {
                    kind: InputKind::BindAccountExit {
                        email: acc.email.clone(),
                    },
                    prompt: format!(
                        "{} ({})",
                        st.i18n.text("action.account.bind_exit"),
                        acc.email
                    ),
                    hint: if is_zh {
                        format!("输入出口名称或 ID（留空恢复跟随全局）。可用：{ids}")
                    } else {
                        format!("Exit ID/name (empty for global). Available: {ids}")
                    },
                    value: acc.bound_exit_id.unwrap_or_default(),
                };
            } else {
                st.status_banner = if is_zh {
                    "[ERR] 请先选中一个已保存的账号".into()
                } else {
                    "[ERR] No account selected".into()
                };
            }
            return;
        }
        // Destructive / process-terminating / binary-mutating commands require explicit confirmation!
        "exit.takeover" => {
            let who = st.format_port_occupiers();
            let port = st
                .live_proxy
                .active_exit
                .as_ref()
                .map(|e| e.local_port)
                .unwrap_or(17891);
            let detail = if is_zh {
                format!(
                    "确认安全关闭当前占用了端口 {port} 的外部 {who}，并由 AgDeck 重新建立受管 SSH 隧道？\n（仅限验证为 ssh.exe 的进程，绝不触碰其他非 SSH 程序）"
                )
            } else {
                format!(
                    "Terminate external {who} on port {port} and rebuild a managed SSH tunnel under AgDeck?\n(Strictly verified as ssh.exe only; non-SSH processes are never killed.)"
                )
            };
            st.overlay = Overlay::Confirm {
                detail,
                cmd_id: cmd_id.to_string(),
            };
            return;
        }
        "exit.restore" => {
            st.overlay = Overlay::Confirm {
                detail: if is_zh {
                    "确认断开专属 SSH 隧道并卸载代理客户端里的防漏脚本？\n卸载后 AI 流量将恢复走默认机场节点。"
                } else {
                    "Disconnect SSH tunnel AND uninstall Fail-Closed rules from proxy client? AI traffic will return to default nodes."
                }
                .into(),
                cmd_id: cmd_id.to_string(),
            };
            return;
        }
        "exit.delete" => {
            if let Some(e) = st.selected_exit_profile() {
                st.overlay = Overlay::Confirm {
                    detail: if is_zh {
                        format!(
                            "确认删除出口配置「{}」（{}）及其加密保存的密码？",
                            e.name, e.id
                        )
                    } else {
                        format!(
                            "Delete exit profile '{}' ({}) and its saved secret?",
                            e.name, e.id
                        )
                    },
                    cmd_id: cmd_id.to_string(),
                };
            } else {
                st.status_banner = if is_zh {
                    "[ERR] 未选中出口配置".into()
                } else {
                    "[ERR] No exit selected".into()
                };
            }
            return;
        }
        "account.delete" => {
            if let Some(a) = st.selected_account_record() {
                st.overlay = Overlay::Confirm {
                    detail: if is_zh {
                        format!(
                            "确认从本地加密账号库移除 #{} {}？（不会退出当前已登录的客户端）",
                            a.index, a.email
                        )
                    } else {
                        format!("Remove #{} {} from local DPAPI vault?", a.index, a.email)
                    },
                    cmd_id: cmd_id.to_string(),
                };
            } else {
                st.status_banner = if is_zh {
                    "[ERR] 未选中账号".into()
                } else {
                    "[ERR] No account selected".into()
                };
            }
            return;
        }
        "account.switch" | "account.switch_cli" | "account.switch_offline" => {
            if let Some(a) = st.selected_account_record() {
                let alias_note = a
                    .alias
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        if is_zh {
                            format!("（{s}）")
                        } else {
                            format!(" ({s})")
                        }
                    })
                    .unwrap_or_default();
                let exit_note = a
                    .bound_exit_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|eid| {
                        let disp = st
                            .config
                            .find_exit(eid)
                            .map(|e| format!("{} ({})", e.name, e.id))
                            .unwrap_or_else(|| eid.to_string());
                        if is_zh {
                            format!("\n绑定专属出口：{disp}")
                        } else {
                            format!("\nBound exit: {disp}")
                        }
                    })
                    .unwrap_or_default();
                let detail = match cmd_id {
                    "account.switch_cli" => {
                        if is_zh {
                            format!(
                                "确认将 agy CLI 切换到账号 #{}{} {}{}？\n将更新系统凭据库与 ~/.gemini/antigravity-cli 令牌（不重启桌面 APP / IDE）。",
                                a.index, alias_note, a.email, exit_note
                            )
                        } else {
                            format!(
                                "Switch agy CLI account to #{}{} {}{}?\nUpdates OS keyring and ~/.gemini/antigravity-cli token without restarting desktop APP / IDE.",
                                a.index, alias_note, a.email, exit_note
                            )
                        }
                    }
                    "account.switch_offline" => {
                        if is_zh {
                            format!(
                                "确认跳过联网 Token 刷新，直接使用本地缓存令牌离线切换到 #{}{} {}{}？\n（仅建议在临时网络波动无法连接 Google OAuth 时使用）",
                                a.index, alias_note, a.email, exit_note
                            )
                        } else {
                            format!(
                                "Skip online token refresh and switch offline using cached tokens to #{}{} {}{}?",
                                a.index, alias_note, a.email, exit_note
                            )
                        }
                    }
                    _ => {
                        let mode_hint = if st.config.targets.hot_switch_kill_ls_only {
                            if is_zh {
                                "期间将同步全端凭据并热重启语言服务（必要时重启客户端）。"
                            } else {
                                "Syncs credentials and hot-restarts language_server (or relaunches client if needed)."
                            }
                        } else if is_zh {
                            "期间将关闭并重新启动客户端以应用新账号凭据与设备指纹。"
                        } else {
                            "Closes and relaunches the client to apply credentials and device fingerprint."
                        };
                        if is_zh {
                            format!(
                                "确认切换到账号 #{}{} {}{}？\n{mode_hint}",
                                a.index, alias_note, a.email, exit_note
                            )
                        } else {
                            format!(
                                "Switch active account to #{}{} {}{}?\n{mode_hint}",
                                a.index, alias_note, a.email, exit_note
                            )
                        }
                    }
                };
                st.overlay = Overlay::Confirm {
                    detail,
                    cmd_id: cmd_id.to_string(),
                };
            } else {
                st.status_banner = if is_zh {
                    "[ERR] 未选中账号".into()
                } else {
                    "[ERR] No account selected".into()
                };
            }
            return;
        }
        "account.device.restore" => {
            if st.device_baseline_exists {
                st.overlay = Overlay::Confirm {
                    detail: if is_zh {
                        "确认将本机所有 Antigravity APP / IDE 的 storage.json 恢复为首次备份的原始设备指纹（device_original.json）？"
                    } else {
                        "Restore original machine device fingerprint (device_original.json) to all local Antigravity storage.json files?"
                    }
                    .into(),
                    cmd_id: cmd_id.to_string(),
                };
            } else {
                st.status_banner = if is_zh {
                    "[WARN] 尚未采集到原始设备基线（首次切号或捕获指纹时会自动保存）".into()
                } else {
                    "[WARN] No device_original.json baseline captured yet".into()
                };
            }
            return;
        }
        "account.restore" => {
            st.overlay = Overlay::Confirm {
                detail: if is_zh {
                    "确认关闭正在运行的 Antigravity，恢复最近一次本地凭据备份并重新启动？"
                } else {
                    "Stop Antigravity, restore latest DPAPI Keyring backup, sync ~/.gemini/*, and relaunch?"
                }
                .into(),
                cmd_id: cmd_id.to_string(),
            };
            return;
        }
        "patch.apply" | "patch.orch" | "patch.restore" => {
            let kind = st
                .selected_patch_inspection()
                .map(|t| t.kind)
                .unwrap_or(TargetKind::App);
            let op_zh = match cmd_id {
                "patch.orch" => "Orchestrator 模式隐藏模型解限（可选）",
                "patch.restore" => "从原始备份还原",
                _ => "解锁登录资格",
            };
            st.overlay = Overlay::Confirm {
                detail: if is_zh {
                    format!(
                        "确认对「{}」执行「{op_zh}」？\n（若安装在 Program Files 下，会按需弹出一次 Windows UAC 提权确认）",
                        kind.display_name()
                    )
                } else {
                    format!(
                        "Run {cmd_id} on {} (may trigger on-demand Windows UAC if in Program Files)?",
                        kind.display_name()
                    )
                },
                cmd_id: cmd_id.to_string(),
            };
            return;
        }
        "patch.apply_all" => {
            st.overlay = Overlay::Confirm {
                detail: if is_zh {
                    "确认为本机所有已安装的 Antigravity 客户端一键解锁登录资格？"
                } else {
                    "Apply eligibility patches to ALL installed Antigravity targets?"
                }
                .into(),
                cmd_id: cmd_id.to_string(),
            };
            return;
        }
        "update.apply" => {
            let detail = match st.update_info.as_ref().filter(|u| u.has_available_update()) {
                Some(u) => {
                    let tag = u.display_latest_label().unwrap_or_else(|| "latest".into());
                    let asset_note = runtime_core::select_platform_release_asset(u)
                        .ok()
                        .map(|a| format!(" ({})", a.name))
                        .unwrap_or_default();
                    if is_zh {
                        format!(
                            "确认从 GitHub Release 自动拉取 {tag}{asset_note}，校验 SHA-256 并替换当前 AgDeck 程序（当前 v{}）？\n更新完成后将自动重启系统托盘，并将当前控制台无缝切换至新版本。",
                            runtime_core::CURRENT_VERSION
                        )
                    } else {
                        format!(
                            "Download {tag}{asset_note} from GitHub Releases, verify SHA-256, and replace local AgDeck binaries (current v{})?\nThe system tray and this console will automatically restart into the new build.",
                            runtime_core::CURRENT_VERSION
                        )
                    }
                }
                None => {
                    if is_zh {
                        format!(
                            "确认立即检查 GitHub 最新 Release（当前 v{}），并在发现新版本时自动下载、校验 SHA-256 与替换本地程序？",
                            runtime_core::CURRENT_VERSION
                        )
                    } else {
                        format!(
                            "Check GitHub Releases now (current v{}) and automatically download, verify SHA-256, and replace local binaries if an update is available?",
                            runtime_core::CURRENT_VERSION
                        )
                    }
                }
            };
            st.overlay = Overlay::Confirm {
                detail,
                cmd_id: cmd_id.to_string(),
            };
            return;
        }
        _ => {}
    }

    execute_confirmed_command(st, cmd_id, tx, poll_inflight);
}

fn execute_confirmed_command(
    st: &mut TuiState,
    cmd_id: &str,
    tx: &Sender<BgMessage>,
    poll_inflight: &Arc<AtomicBool>,
) {
    let is_zh = st.is_zh();
    match cmd_id {
        "update.apply" => {
            st.busy = true;
            st.busy_label = if is_zh {
                "正在拉取 GitHub Release 并校验替换本地程序...".into()
            } else {
                "Downloading, verifying & installing GitHub Release update...".into()
            };
            st.status_banner = st.busy_label.clone();
            let paths = st.paths.clone();
            let cfg = st.config.clone();
            let custom_data_dir = st.custom_data_dir.clone();
            let tx_u = tx.clone();
            std::thread::spawn(move || {
                let opts = runtime_core::UpdateApplyOptions {
                    force_reinstall: false,
                    allow_cargo_dir: false,
                    restart_tray: true,
                    custom_data_dir,
                    override_current_exe: None,
                };
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    runtime_core::apply_github_release_update(&paths, &cfg, &opts)
                        .map(Box::new)
                        .map_err(|e| e.to_string())
                }));
                let result = match res {
                    Ok(r) => r,
                    Err(_) => Err("GitHub Release auto-update worker panicked unexpectedly".into()),
                };
                let _ = tx_u.send(BgMessage::UpdateApplied { result });
            });
            return;
        }
        "exit.proxy_mode" | "exit.mode.direct" | "exit.mode.fail_closed" => {
            let next = match cmd_id {
                "exit.mode.direct" => ProxyMode::DirectLocal,
                "exit.mode.fail_closed" => ProxyMode::FailClosed,
                _ => st.config.proxy.mode.toggle(),
            };
            if next == st.config.proxy.mode {
                st.status_banner = match next {
                    ProxyMode::DirectLocal => {
                        if is_zh {
                            "[OK] 当前已处于「模式 A：免 TUN 本地代理直连」".into()
                        } else {
                            "[OK] Already using Mode A: Direct Local Proxy".into()
                        }
                    }
                    ProxyMode::FailClosed => {
                        if is_zh {
                            "[OK] 当前已处于「模式 B：专属出口防漏隔离」".into()
                        } else {
                            "[OK] Already using Mode B: Fail-Closed Exclusive Exit".into()
                        }
                    }
                };
                return;
            }
            match update_config_locked(st, |cfg| {
                cfg.proxy.mode = next;
                Ok(())
            }) {
                Ok(()) => {
                    st.live_proxy.proxy_mode = next;
                    let mp = st.live_proxy.client.mixed_port;
                    let msg = match next {
                        ProxyMode::DirectLocal => {
                            if st.live_proxy.client.route_state == RouteState::On {
                                if is_zh {
                                    format!(
                                        "[OK] 已切到模式 A：免 TUN 本地代理直连 (127.0.0.1:{mp})；提示：代理软件内仍有旧防漏脚本，如需还原请点「卸载旧防漏脚本」"
                                    )
                                } else {
                                    format!(
                                        "[OK] Switched to Mode A: Direct Local Proxy (127.0.0.1:{mp}); note: previous Fail-Closed script is still mounted in your proxy app"
                                    )
                                }
                            } else if is_zh {
                                format!(
                                    "[OK] 已切到模式 A：免 TUN 本地代理直连（直走 127.0.0.1:{mp}，无需 SSH / TUN）"
                                )
                            } else {
                                format!(
                                    "[OK] Switched to Mode A: Direct Local Proxy (127.0.0.1:{mp}, no SSH/TUN required)"
                                )
                            }
                        }
                        ProxyMode::FailClosed => {
                            if is_zh {
                                "[OK] 已切到模式 B：专属出口防漏隔离（SSH / SOCKS5）".into()
                            } else {
                                "[OK] Switched to Mode B: Fail-Closed Exclusive Exit (SSH / SOCKS5)"
                                    .into()
                            }
                        }
                    };
                    st.clamp_selections();
                    st.status_banner = msg.clone();
                    st.push_log(msg);
                    st.poll_gen = st.poll_gen.wrapping_add(1);
                    request_status_refresh(st, tx, false, poll_inflight);
                }
                Err(e) => {
                    st.push_log(format!("[ERR] {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
            return;
        }
        "exit.client_type" => {
            let next = match st.config.proxy.client_type {
                ClientType::Auto => ClientType::Flclash,
                ClientType::Flclash => ClientType::ClashVerge,
                ClientType::ClashVerge => ClientType::Auto,
            };
            match update_config_locked(st, |cfg| {
                cfg.proxy.client_type = next;
                Ok(())
            }) {
                Ok(()) => {
                    let label = match next {
                        ClientType::Auto => {
                            if is_zh {
                                "自动检测"
                            } else {
                                "Auto"
                            }
                        }
                        ClientType::Flclash => "FlClash",
                        ClientType::ClashVerge => "Clash Verge Rev",
                    };
                    st.status_banner = format!("[OK] 代理软件 -> {label}");
                    st.push_log(format!("[OK] Proxy client_type -> {next:?}"));
                    st.poll_gen = st.poll_gen.wrapping_add(1);
                    request_status_refresh(st, tx, false, poll_inflight);
                }
                Err(e) => st.status_banner = format!("[ERR] {e}"),
            }
            return;
        }
        "launch.http1" => {
            match update_config_locked(st, |cfg| {
                cfg.targets.force_http1 = !cfg.targets.force_http1;
                Ok(())
            }) {
                Ok(()) => {
                    let state_str = if st.config.targets.force_http1 {
                        st.i18n.text("common.enabled")
                    } else {
                        st.i18n.text("common.disabled")
                    };
                    let msg = format!(
                        "[OK] {} -> {state_str}",
                        st.i18n.text("action.launch.toggle_http1")
                    );
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                }
                Err(e) => {
                    st.push_log(format!("[ERR] {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
            return;
        }
        "launch.telemetry" => {
            let route_on = st.live_proxy.client.route_state == proxy_core::RouteState::On;
            match update_config_locked(st, |cfg| {
                let next = !(cfg.targets.disable_telemetry && cfg.proxy.bypass_telemetry);
                cfg.targets.disable_telemetry = next;
                cfg.proxy.bypass_telemetry = next;
                Ok(())
            }) {
                Ok(()) => {
                    let enabled =
                        st.config.targets.disable_telemetry && st.config.proxy.bypass_telemetry;
                    if enabled {
                        let app_p =
                            find_antigravity_app_exe(&st.config.targets.antigravity_app_exe);
                        let ide_p =
                            find_antigravity_ide_exe(&st.config.targets.antigravity_ide_exe);
                        let _ = account_core::sync_client_telemetry_opt_out(
                            account_core::CredentialTargetScope::All,
                            app_p.as_deref(),
                            ide_p.as_deref(),
                            None,
                        );
                    }
                    let proxy_url = format!("http://127.0.0.1:{}", st.live_proxy.client.mixed_port);
                    st.powertools = Some(runtime_core::inspect_powertools_proxy(
                        &proxy_url,
                        runtime_core::effective_bypass_csv(st.config.proxy.bypass_telemetry),
                        st.config.targets.force_http1,
                    ));
                    let state_str = if enabled {
                        st.i18n.text("common.enabled")
                    } else {
                        st.i18n.text("common.disabled")
                    };
                    let msg = format!(
                        "[OK] {} -> {state_str}",
                        st.i18n.text("action.launch.toggle_telemetry")
                    );
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                    if route_on && st.config.active_exit().is_some_and(|e| e.is_configured()) {
                        execute_confirmed_command(st, "exit.rules", tx, poll_inflight);
                    }
                }
                Err(e) => {
                    st.push_log(format!("[ERR] {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
            return;
        }
        "launch.turbo" => {
            match update_config_locked(st, |cfg| {
                cfg.targets.turbo_auto_confirm = !cfg.targets.turbo_auto_confirm;
                Ok(())
            }) {
                Ok(()) => {
                    let enabled = st.config.targets.turbo_auto_confirm;
                    let rep = account_core::sync_client_turbo_mode(
                        account_core::CredentialTargetScope::All,
                        enabled,
                        None,
                    );
                    for w in rep.warnings {
                        st.push_log(format!("[WARN] {w}"));
                    }
                    let state_str = if enabled {
                        st.i18n.text("common.enabled")
                    } else {
                        st.i18n.text("common.disabled")
                    };
                    let msg = format!(
                        "[OK] {} -> {state_str}",
                        st.i18n.text("action.launch.toggle_turbo")
                    );
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                }
                Err(e) => {
                    st.push_log(format!("[ERR] {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
            return;
        }
        "launch.hot_switch" => {
            match update_config_locked(st, |cfg| {
                cfg.targets.hot_switch_kill_ls_only = !cfg.targets.hot_switch_kill_ls_only;
                Ok(())
            }) {
                Ok(()) => {
                    let state_str = if st.config.targets.hot_switch_kill_ls_only {
                        st.i18n.text("common.enabled")
                    } else {
                        st.i18n.text("common.disabled")
                    };
                    let msg = format!(
                        "[OK] {} -> {state_str}",
                        st.i18n.text("action.launch.toggle_hot_switch")
                    );
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                }
                Err(e) => {
                    st.push_log(format!("[ERR] {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
            return;
        }
        "exit.delete" => {
            if let Some(e) = st.selected_exit_profile().cloned() {
                let res: Result<()> = (|| {
                    let _lock = app_core::acquire_process_lock(&st.paths)?;
                    let mut cfg = AppConfig::load_or_default(&st.paths)?;
                    let mut sec = SecretStore::load_or_default(&st.paths)?;
                    cfg.remove_exit(&e.id);
                    proxy_core::disarm_exit_if_matching(&st.paths, &e.id);
                    sec.remove(&exit_socks_pass_key(&e.id));
                    sec.remove(&exit_ssh_pass_key(&e.id));
                    sec.save(&st.paths)?;
                    cfg.save(&st.paths)?;
                    st.config = cfg;
                    st.secrets = sec;
                    Ok(())
                })();
                match res {
                    Ok(()) => {
                        st.clamp_selections();
                        st.push_log(format!("[OK] Deleted exit '{}'", e.name));
                        st.status_banner = format!("[OK] 已删除出口「{}」", e.name);
                        request_status_refresh(st, tx, false, poll_inflight);
                    }
                    Err(err) => {
                        st.push_log(format!("[ERR] {err}"));
                        st.status_banner = format!("[ERR] {err}");
                    }
                }
            }
            return;
        }
        "account.delete" => {
            if let Some(a) = st.selected_account_record().cloned() {
                match update_vault_locked(st, |store| {
                    store.remove_account(a.index);
                    Ok(())
                }) {
                    Ok(()) => {
                        if st.quotas.remove(&a.email) {
                            let _ = st.quotas.save(&st.paths);
                        }
                        st.clamp_selections();
                        st.push_log(format!("[OK] Removed #{} {} from vault", a.index, a.email));
                        st.status_banner = format!("[OK] Removed {}", a.email);
                    }
                    Err(e) => {
                        st.push_log(format!("[ERR] {e}"));
                        st.status_banner = format!("[ERR] {e}");
                    }
                }
            }
            return;
        }
        "exit.pin.google" | "exit.pin.claude" | "exit.pin.chatgpt" | "exit.pin.saas" => {
            let route_on = st.live_proxy.client.route_state == proxy_core::RouteState::On;
            match update_config_locked(st, |cfg| {
                match cmd_id {
                    "exit.pin.google" => cfg.proxy.pin_google = !cfg.proxy.pin_google,
                    "exit.pin.claude" => cfg.proxy.pin_claude = !cfg.proxy.pin_claude,
                    "exit.pin.chatgpt" => cfg.proxy.pin_chatgpt = !cfg.proxy.pin_chatgpt,
                    _ => cfg.proxy.pin_shared_saas = !cfg.proxy.pin_shared_saas,
                }
                if route_on
                    && !cfg.proxy.pin_google
                    && !cfg.proxy.pin_claude
                    && !cfg.proxy.pin_chatgpt
                {
                    bail!("防漏已开启时至少需保留一项 AI 服务锁定（Google / Claude / ChatGPT）");
                }
                Ok(())
            }) {
                Ok(()) => {
                    let msg = format!(
                        "[OK] 防漏锁定 -> [{}]（遥测={}）",
                        st.guard_pins_human(),
                        if st.config.proxy.pin_shared_saas {
                            "开"
                        } else {
                            "关"
                        }
                    );
                    st.push_log(msg.clone());
                    st.status_banner = msg;
                    if route_on && st.config.active_exit().is_some_and(|e| e.is_configured()) {
                        execute_confirmed_command(st, "exit.rules", tx, poll_inflight);
                    }
                }
                Err(e) => {
                    st.push_log(format!("[ERR] {e}"));
                    st.status_banner = format!("[ERR] {e}");
                }
            }
            return;
        }
        "patch.refresh" => {
            let paths = st.paths.clone();
            let cfg = st.config.clone();
            let tx = tx.clone();
            st.busy = true;
            st.busy_label = "patch.refresh".into();
            st.push_log("Rescanning all 4 Antigravity targets (bypassing cache)...");
            std::thread::spawn(move || {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut cache = PatchCache::load_or_default(&paths.patch_cache_file());
                    let overrides = target_patch_overrides(&cfg);
                    let list = cache.inspect_all(&overrides, true);
                    cache.save(&paths.patch_cache_file());
                    list
                }));
                match res {
                    Ok(list) => {
                        let _ = tx.send(BgMessage::PatchRefresh {
                            targets: list,
                            banner: Some("[OK] 已重新扫描全部客户端状态".into()),
                        });
                    }
                    Err(_) => {
                        let _ = tx.send(BgMessage::PatchRefresh {
                            targets: Vec::new(),
                            banner: Some("[ERR] Patch rescan panicked unexpectedly".into()),
                        });
                    }
                }
            });
            return;
        }
        _ => {}
    }

    let paths = st.paths.clone();
    let custom_data_dir = st.custom_data_dir.clone();
    let cfg_snapshot = st.config.clone();
    let sec_snapshot = st.secrets.clone();
    let tx = tx.clone();
    let selected_account_query = st.selected_account_record().map(|a| a.email.clone());
    let selected_patch_kind = st
        .selected_patch_inspection()
        .map(|t| t.kind)
        .unwrap_or(TargetKind::App);
    let mixed_port = st.live_proxy.client.mixed_port;

    st.poll_gen = st.poll_gen.wrapping_add(1);
    st.busy = true;
    st.busy_label = cmd_id.to_string();
    st.push_log(format!("Running {cmd_id}..."));
    let cmd_owned = cmd_id.to_string();

    std::thread::spawn(move || {
        let tx_panic = tx.clone();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let mut logs = Vec::new();
            let mut reload = true;
            let mut patch_targets: Option<Vec<TargetInspection>> = None;
            let mut clear_probe_failed = false;
            let mut report: Option<(String, Vec<String>)> = None;

            let banner = match cmd_owned.as_str() {
                "exit.enable" => (|| -> Result<String> {
                    let _lock = app_core::acquire_process_lock(&paths)?;
                    let cfg = AppConfig::load_or_default(&paths)?;
                    let sec = SecretStore::load_or_default(&paths)?;
                    let r = proxy_core::enable_exit_flow(&paths, &cfg, &sec, None)?;
                    logs.extend(r.logs);
                    clear_probe_failed = true;
                    Ok(format!(
                        "[OK] 专属出口已开启 -> {}",
                        r.direct_ip.unwrap_or_default()
                    ))
                })()
                .unwrap_or_else(|e| {
                    logs.push(format!("[ERR] {e}"));
                    format!("[ERR] {e}")
                }),
                "exit.takeover" => (|| -> Result<String> {
                    let _lock = app_core::acquire_process_lock(&paths)?;
                    let cfg = AppConfig::load_or_default(&paths)?;
                    let sec = SecretStore::load_or_default(&paths)?;
                    let r = proxy_core::takeover_external_ssh_and_enable_exit_flow(
                        &paths, &cfg, &sec, None,
                    )?;
                    logs.extend(r.logs);
                    clear_probe_failed = true;
                    Ok(format!(
                        "[OK] 已接管外部 SSH 并开启出口 -> {}",
                        r.direct_ip.unwrap_or_default()
                    ))
                })()
                .unwrap_or_else(|e| {
                    logs.push(format!("[ERR] {e}"));
                    format!("[ERR] {e}")
                }),
                "exit.disable" => (|| -> Result<String> {
                    let _lock = app_core::acquire_process_lock(&paths)?;
                    let cfg = AppConfig::load_or_default(&paths)?;
                    let r = proxy_core::disable_exit_flow(&paths, &cfg)?;
                    logs.extend(r.logs);
                    Ok("[OK] 已断开专属出口（防漏规则继续保持锁死）".into())
                })()
                .unwrap_or_else(|e| {
                    logs.push(format!("[ERR] {e}"));
                    format!("[ERR] {e}")
                }),
                "exit.rules" => (|| -> Result<String> {
                    let _lock = app_core::acquire_process_lock(&paths)?;
                    let cfg = AppConfig::load_or_default(&paths)?;
                    let sec = SecretStore::load_or_default(&paths)?;
                    let r = proxy_core::install_rules_only(&cfg, &sec)?;
                    if !cfg.active_exit().is_some_and(|e| {
                        matches!(
                            proxy_core::quick_exit_state(&paths, e),
                            ExitLinkState::Listening | ExitLinkState::Connected
                        )
                    }) {
                        let _ = proxy_core::set_armed_exit(&paths, None);
                    }
                    logs.extend(r.logs);
                    Ok("[OK] 防漏规则已挂载并锁死".into())
                })()
                .unwrap_or_else(|e| {
                    logs.push(format!("[ERR] {e}"));
                    format!("[ERR] {e}")
                }),
                "exit.restore" => (|| -> Result<String> {
                    let _lock = app_core::acquire_process_lock(&paths)?;
                    let cfg = AppConfig::load_or_default(&paths)?;
                    let r = proxy_core::restore_all_flow(&paths, &cfg)?;
                    logs.extend(r.logs);
                    Ok("[OK] 已断开通道并还原全部代理规则".into())
                })()
                .unwrap_or_else(|e| {
                    logs.push(format!("[ERR] {e}"));
                    format!("[ERR] {e}")
                }),
                "exit.init_ssh_key" => {
                    reload = false;
                    match proxy_core::ensure_ssh_keypair() {
                        Ok(kp) => {
                            let pub_path = PathBuf::from(format!("{}.pub", kp.display()));
                            let pub_key = std::fs::read_to_string(&pub_path)
                                .unwrap_or_else(|_| "(unable to read .pub file)".into());
                            let mut rlines = vec![
                                format!("私钥路径: {}", kp.display()),
                                format!("公钥路径: {}", pub_path.display()),
                            ];
                            let mut banner_msg = "[OK] SSH 密钥已就绪".to_string();
                            if let Some(exit) = cfg_snapshot
                                .active_exit()
                                .filter(|e| e.mode == ExitMode::Ssh && e.is_configured())
                            {
                                let saved_pw = sec_snapshot
                                    .get(&exit_ssh_pass_key(&exit.id))
                                    .filter(|s| !s.is_empty());
                                if proxy_core::test_ssh_key_login(exit).unwrap_or(false) {
                                    rlines.push(format!(
                                        "自动检测: 活跃出口「{}」已支持免密密钥登录",
                                        exit.name
                                    ));
                                    banner_msg =
                                        format!("[OK] SSH 出口「{}」免密登录已就绪", exit.name);
                                } else if let Some(pw) = saved_pw {
                                    match proxy_core::push_ssh_pubkey_with_password(exit, pw) {
                                        Ok(()) => {
                                            let ok = proxy_core::test_ssh_key_login(exit)
                                                .unwrap_or(false);
                                            rlines.push(format!(
                                                "自动推送: 已使用保存的密码将公钥推送到「{}」（免密验证={}）",
                                                exit.name,
                                                if ok { "通过" } else { "远端可能禁用了公钥，开启出口时将自动回退密码直连" }
                                            ));
                                            logs.push(format!(
                                                "[OK] Auto-pushed SSH pubkey to '{}' (key_login_ok={ok})",
                                                exit.name
                                            ));
                                            banner_msg = format!(
                                                "[OK] 已自动推送 SSH 公钥到「{}」",
                                                exit.name
                                            );
                                        }
                                        Err(e) => {
                                            rlines.push(format!(
                                                "自动推送失败（{}）：{e}",
                                                exit.name
                                            ));
                                            logs.push(format!(
                                                "[ERR] Auto pubkey push failed: {e}"
                                            ));
                                            banner_msg = format!("[ERR] 自动推送公钥失败：{e}");
                                        }
                                    }
                                } else {
                                    rlines.push(format!(
                                        "提示: 活跃出口「{}」未保存 SSH 密码——按 W 编辑填写密码后开启出口即可全自动配置免密",
                                        exit.name
                                    ));
                                }
                            }
                            rlines.extend([
                                String::new(),
                                "下方为你的 SSH 公钥（按 C/Y 或点按钮复制，也可手动追加到 VPS 的 ~/.ssh/authorized_keys）：".into(),
                                String::new(),
                                pub_key.trim().to_string(),
                                String::new(),
                                "命令行一键自动推送：agdeck exit init-ssh-key --push".into(),
                            ]);
                            logs.push(format!("[OK] SSH key ready at {}", kp.display()));
                            report = Some((
                                if is_zh {
                                    "SSH 免密登录公钥 (id_ed25519_la.pub)".into()
                                } else {
                                    "SSH Public Key (id_ed25519_la.pub)".into()
                                },
                                rlines,
                            ));
                            banner_msg
                        }
                        Err(e) => {
                            logs.push(format!("[ERR] {e}"));
                            format!("[ERR] {e}")
                        }
                    }
                }
                "exit.probe" => {
                    reload = false;
                    if cfg_snapshot.proxy.mode == ProxyMode::DirectLocal {
                        let sum = proxy_core::run_local_proxy_probes(mixed_port);
                        let mut rlines = vec![
                            if is_zh {
                                "检测模式: 免 TUN 本地代理直连（无需 SSH）".into()
                            } else {
                                "Mode: Direct Local Proxy (TUN-Free, No SSH)".into()
                            },
                            format!("本地代理: http://127.0.0.1:{mixed_port}"),
                            String::new(),
                            format!(
                                "经本地代理出口 IP : {}",
                                sum.routed_exit_ip.as_deref().unwrap_or("(未获取到)")
                            ),
                            String::new(),
                            "── 各 AI 服务连通性明细 ──".into(),
                        ];
                        for s in &sum.services {
                            let line = format!(
                                "  {:<12} -> HTTP {} ({})",
                                s.service, s.status_code, s.detail
                            );
                            logs.push(line.clone());
                            rlines.push(line);
                        }
                        if !sum.warnings.is_empty() {
                            rlines.push(String::new());
                            rlines.push("── 警告提示 ──".into());
                            for w in &sum.warnings {
                                logs.push(format!("[WARN] {w}"));
                                rlines.push(format!("  [!] {w}"));
                            }
                        }
                        report = Some((
                            if is_zh {
                                "本地代理与 AI 服务连通探测报告".into()
                            } else {
                                "Local Proxy & AI Service Probe Report".into()
                            },
                            rlines,
                        ));
                        if sum.consistent {
                            format!("[OK] 本地代理 127.0.0.1:{mixed_port} 连通正常")
                        } else {
                            "[WARN] 本地代理探测完成，存在不可达项".into()
                        }
                    } else if let Some(exit) = cfg_snapshot.active_exit() {
                        let pass = sec_snapshot.get(&exit_socks_pass_key(&exit.id));
                        let sum = proxy_core::run_concurrent_probes(
                            exit,
                            pass,
                            &cfg_snapshot.proxy,
                            mixed_port,
                        );
                        let mut rlines = vec![
                            format!("检测出口: {} ({})", exit.name, exit.display_endpoint()),
                            format!("本地代理: 127.0.0.1:{mixed_port}"),
                            String::new(),
                            format!(
                                "直连出口公网 IP : {}",
                                sum.direct_exit_ip.as_deref().unwrap_or("(未获取到)")
                            ),
                            format!(
                                "经代理路由后 IP : {}",
                                sum.routed_exit_ip.as_deref().unwrap_or("(未获取到)")
                            ),
                            format!(
                                "双端一致性结论  : {}",
                                if sum.confirmed_leak {
                                    "危险！检测到流量泄漏（两端 IP 不一致）"
                                } else if sum.consistent {
                                    "通过（两端 IP 完全一致，无泄漏）"
                                } else {
                                    "部分探测超时或未完全确认，请看下方明细"
                                }
                            ),
                            String::new(),
                            "── 各 AI 服务连通性明细 ──".into(),
                        ];
                        for s in &sum.services {
                            let line = format!(
                                "  {:<12} -> HTTP {} ({})",
                                s.service, s.status_code, s.detail
                            );
                            logs.push(line.clone());
                            rlines.push(line);
                        }
                        if !sum.warnings.is_empty() {
                            rlines.push(String::new());
                            rlines.push("── 警告提示 ──".into());
                            for w in &sum.warnings {
                                logs.push(format!("[WARN] {w}"));
                                rlines.push(format!("  [!] {w}"));
                            }
                        }
                        report = Some((
                            if is_zh {
                                "双端 IP 一致性与服务探测报告".into()
                            } else {
                                "Dual-End IP & Service Probe Report".into()
                            },
                            rlines,
                        ));
                        if sum.confirmed_leak {
                            "[ERR] 检测到泄漏：代理路由 IP 与专属出口不一致！".into()
                        } else if sum.consistent {
                            "[OK] 双端 IP 一致性检测通过".into()
                        } else {
                            "[WARN] 探测完成，存在告警项".into()
                        }
                    } else {
                        "[ERR] 尚未配置活跃出口".into()
                    }
                }
                "exit.aicheck" => {
                    reload = false;
                    match proxy_core::run_ipforai_check(mixed_port, &["--no-share"]) {
                        Ok(out) => {
                            let mut rlines = Vec::new();
                            for line in proxy_core::strip_ansi_escapes(&out).lines() {
                                if !line.trim().is_empty() {
                                    rlines.push(line.to_string());
                                    if logs.len() < 80 {
                                        logs.push(line.to_string());
                                    }
                                }
                            }
                            if rlines.is_empty() {
                                rlines.push("(ipforai.cc returned empty output)".into());
                            }
                            report = Some((
                                if is_zh {
                                    "AI 出口纯净度体检报告 (ipforai.cc)".into()
                                } else {
                                    "AI Exit Purity Audit (ipforai.cc)".into()
                                },
                                rlines,
                            ));
                            "[OK] AI 出口纯净度体检完成".into()
                        }
                        Err(e) => {
                            logs.push(format!("[WARN] {e}"));
                            format!("[WARN] {e}")
                        }
                    }
                }
                "account.capture" => (|| -> Result<String> {
                    let rep = runtime_core::capture_or_import_local_accounts(
                        &paths,
                        &cfg_snapshot,
                        &sec_snapshot,
                        None,
                        None,
                        false,
                    )?;
                    logs.extend(rep.logs);
                    let primary = &rep.imported[0];
                    if primary.refresh_token.is_none() {
                        logs.push(
                            "[WARN] 捕获的账号缺少 refresh_token，切号前请先重新 OAuth 登录".into(),
                        );
                    }
                    if rep.imported.len() > 1 {
                        let _ = refresh_all_accounts_quota(
                            &paths,
                            &cfg_snapshot,
                            &sec_snapshot,
                            true,
                        );
                        Ok(if is_zh {
                            format!(
                                "[OK] 已从本机 Keyring / ~/.gemini / state.vscdb 批量捕获 {} 个账号入库",
                                rep.imported.len()
                            )
                        } else {
                            format!(
                                "[OK] Captured {} local accounts into vault",
                                rep.imported.len()
                            )
                        })
                    } else {
                        let q_note = initial_quota_note(
                            refresh_single_account_quota(
                                &paths,
                                &cfg_snapshot,
                                &sec_snapshot,
                                &primary.email,
                            ),
                            &mut logs,
                            is_zh,
                        );
                        Ok(if is_zh {
                            format!("[OK] 已捕获账号 {} 入库{q_note}", primary.email)
                        } else {
                            format!("[OK] Captured {} into vault{q_note}", primary.email)
                        })
                    }
                })()
                .unwrap_or_else(|e| {
                    logs.push(format!("[ERR] {e}"));
                    format!("[ERR] {e}")
                }),
                "account.switch" | "account.switch_offline" | "account.switch_cli" => {
                    let offline = cmd_owned == "account.switch_offline";
                    let cli_only = cmd_owned == "account.switch_cli";
                    if let Some(q) = selected_account_query {
                        (|| -> Result<String> {
                            let _lock = app_core::acquire_process_lock(&paths)?;
                            let mut cfg = AppConfig::load_or_default(&paths)?;
                            let sec = SecretStore::load_or_default(&paths)?;
                            let target = if cli_only {
                                LaunchTarget::Cli
                            } else {
                                runtime_core::resolve_smart_switch_target(None, &cfg)
                            };
                            let opts = SwitchOptions {
                                offline,
                                hot_kill_ls_only: cfg.targets.hot_switch_kill_ls_only,
                                target,
                                ..Default::default()
                            };
                            let r = switch_account_fail_closed(&paths, &mut cfg, &sec, &q, &opts)?;
                            logs.extend(r.logs);
                            let q_note = r
                                .quota_summary
                                .as_deref()
                                .map(|s| format!(" ({s})"))
                                .unwrap_or_default();
                            let mode_note = if cli_only {
                                if is_zh {
                                    "（仅 agy CLI）"
                                } else {
                                    " (agy CLI only)"
                                }
                            } else if r.hot_switched {
                                if is_zh {
                                    "（无感热切）"
                                } else {
                                    " (hot-switch)"
                                }
                            } else {
                                ""
                            };
                            Ok(if offline {
                                if is_zh {
                                    format!("[OK] 已离线切换到账号 {}{mode_note}{q_note}", r.email)
                                } else {
                                    format!("[OK] Switched offline to {}{mode_note}{q_note}", r.email)
                                }
                            } else if is_zh {
                                format!("[OK] 已切换到账号 {}{mode_note}{q_note}", r.email)
                            } else {
                                format!("[OK] Switched to {}{mode_note}{q_note}", r.email)
                            })
                        })()
                        .unwrap_or_else(|e| {
                            logs.push(format!("[ERR] {e}"));
                            format!("[ERR] {e}")
                        })
                    } else if is_zh {
                        "[ERR] 请先选中一个已保存账号".into()
                    } else {
                        "[ERR] Select a saved account first".into()
                    }
                }
                "account.refresh_quota" => {
                    if let Some(q) = selected_account_query {
                        match refresh_single_account_quota(&paths, &cfg_snapshot, &sec_snapshot, &q)
                        {
                            Ok(snap) => {
                                let sum =
                                    snap.dual_window_summary(is_zh, chrono::Utc::now().timestamp());
                                let result = match (&snap.status, is_zh) {
                                    (app_core::QuotaAccountStatus::Healthy, true) => {
                                        "[OK] 额度已更新"
                                    }
                                    (app_core::QuotaAccountStatus::Healthy, false) => {
                                        "[OK] Quota updated"
                                    }
                                    (_, true) => "[WARN] 额度未更新",
                                    (_, false) => "[WARN] Quota not updated",
                                };
                                let message = format!("{result}: {} ({sum})", snap.email);
                                logs.push(message.clone());
                                message
                            }
                            Err(e) => {
                                logs.push(format!("[ERR] {e}"));
                                format!("[ERR] {e}")
                            }
                        }
                    } else {
                        "[ERR] 请先选中一个已保存账号".into()
                    }
                }
                "account.refresh_all_quota" => {
                    match refresh_all_accounts_quota(&paths, &cfg_snapshot, &sec_snapshot, true) {
                        Ok(rep) => {
                            logs.extend(rep.logs);
                            if is_zh {
                                format!(
                                    "[OK] 全部额度刷新完成：成功 {} / 跳过未连出口 {} / 失败 {}",
                                    rep.refreshed, rep.skipped_inactive_exit, rep.failed
                                )
                            } else {
                                format!(
                                    "[OK] All quotas refreshed: ok={} skipped={} failed={}",
                                    rep.refreshed, rep.skipped_inactive_exit, rep.failed
                                )
                            }
                        }
                        Err(e) => {
                            logs.push(format!("[ERR] {e}"));
                            format!("[ERR] {e}")
                        }
                    }
                }
                "account.probe_ban" => {
                    if let Some(q) = selected_account_query {
                        match probe_single_account_ban(&paths, &cfg_snapshot, &sec_snapshot, &q) {
                            Ok(rep) => {
                                logs.push(format!(
                                    "[{}] {} -> {}",
                                    rep.outcome.to_ascii_uppercase(),
                                    rep.email,
                                    rep.detail
                                ));
                                if let Some(url) = &rep.appeal_url {
                                    logs.push(format!("  Action URL: {url}"));
                                }
                                match rep.outcome.as_str() {
                                    "banned" => {
                                        if is_zh {
                                            format!(
                                                "[ERR] {} 检测到 TOS 封禁（按 W 可复制申诉链接）",
                                                rep.email
                                            )
                                        } else {
                                            format!(
                                                "[ERR] {} is TOS banned (press W to copy appeal URL)",
                                                rep.email
                                            )
                                        }
                                    }
                                    "validation_required" => {
                                        if is_zh {
                                            format!(
                                                "[WARN] {} 需要账号验证（按 W 可复制验证链接）",
                                                rep.email
                                            )
                                        } else {
                                            format!(
                                                "[WARN] {} requires validation (press W to copy URL)",
                                                rep.email
                                            )
                                        }
                                    }
                                    "ok" => {
                                        if is_zh {
                                            format!(
                                                "[OK] {} 数据面探测正常，未检测到 TOS 封禁",
                                                rep.email
                                            )
                                        } else {
                                            format!(
                                                "[OK] {} passed data-plane ban probe",
                                                rep.email
                                            )
                                        }
                                    }
                                    _ => format!("[WARN] {} -> {}", rep.email, rep.detail),
                                }
                            }
                            Err(e) => {
                                logs.push(format!("[ERR] {e}"));
                                format!("[ERR] {e}")
                            }
                        }
                    } else {
                        "[ERR] 请先选中一个已保存账号".into()
                    }
                }
                "account.device.regen" => {
                    if let Some(q) = selected_account_query {
                        (|| -> Result<String> {
                            let app_exe =
                                find_antigravity_app_exe(&cfg_snapshot.targets.antigravity_app_exe);
                            let ide_exe =
                                find_antigravity_ide_exe(&cfg_snapshot.targets.antigravity_ide_exe);
                            let _lock = app_core::acquire_process_lock(&paths)?;
                            let _ = account_core::ensure_machine_baseline_captured(
                                &paths,
                                app_exe.as_deref(),
                                ide_exe.as_deref(),
                            );
                            let mut store = account_core::load_vault(&paths)?;
                            let profile = account_core::generate_device_profile();
                            let email = if let Some(rec) = store
                                .accounts
                                .iter_mut()
                                .find(|a| a.email.eq_ignore_ascii_case(&q))
                            {
                                account_core::bind_profile_to_account(
                                    rec,
                                    profile.clone(),
                                    "manual_generate",
                                );
                                rec.email.clone()
                            } else {
                                bail!("Account '{q}' not found");
                            };
                            account_core::save_vault(&paths, &store)?;
                            logs.push(format!(
                                "[OK] Generated new device profile for {email}: dev={}",
                                profile.dev_device_id
                            ));
                            Ok(if is_zh {
                                format!("[OK] 已为 {email} 生成新专属指纹（下次切号生效）")
                            } else {
                                format!("[OK] Generated isolated device profile for {email}")
                            })
                        })()
                        .unwrap_or_else(|e| {
                            logs.push(format!("[ERR] {e}"));
                            format!("[ERR] {e}")
                        })
                    } else {
                        "[ERR] 请先选中一个已保存账号".into()
                    }
                }
                "account.device.capture" => {
                    if let Some(q) = selected_account_query {
                        (|| -> Result<String> {
                            let app_exe =
                                find_antigravity_app_exe(&cfg_snapshot.targets.antigravity_app_exe);
                            let ide_exe =
                                find_antigravity_ide_exe(&cfg_snapshot.targets.antigravity_ide_exe);
                            let _lock = app_core::acquire_process_lock(&paths)?;
                            let profile = account_core::capture_current_machine_profile(
                                app_exe.as_deref(),
                                ide_exe.as_deref(),
                            )?;
                            let _ = account_core::save_device_baseline_once(&paths, &profile);
                            let mut store = account_core::load_vault(&paths)?;
                            let email = if let Some(rec) = store
                                .accounts
                                .iter_mut()
                                .find(|a| a.email.eq_ignore_ascii_case(&q))
                            {
                                account_core::bind_profile_to_account(
                                    rec,
                                    profile.clone(),
                                    "captured_current",
                                );
                                rec.email.clone()
                            } else {
                                bail!("Account '{q}' not found");
                            };
                            account_core::save_vault(&paths, &store)?;
                            logs.push(format!(
                                "[OK] Captured current storage.json profile into {email}: dev={}",
                                profile.dev_device_id
                            ));
                            Ok(if is_zh {
                                format!("[OK] 已捕获本机当前指纹并绑定到 {email}")
                            } else {
                                format!("[OK] Captured current machine device profile into {email}")
                            })
                        })()
                        .unwrap_or_else(|e| {
                            logs.push(format!("[ERR] {e}"));
                            format!("[ERR] {e}")
                        })
                    } else {
                        "[ERR] 请先选中一个已保存账号".into()
                    }
                }
                "account.device.restore" => (|| -> Result<String> {
                    let app_exe =
                        find_antigravity_app_exe(&cfg_snapshot.targets.antigravity_app_exe);
                    let ide_exe =
                        find_antigravity_ide_exe(&cfg_snapshot.targets.antigravity_ide_exe);
                    let _lock = app_core::acquire_process_lock(&paths)?;
                    let (baseline, restored) = account_core::restore_machine_baseline_to_disk(
                        &paths,
                        app_exe.as_deref(),
                        ide_exe.as_deref(),
                    )?;
                    for p in &restored {
                        logs.push(format!("[OK] Restored baseline -> {}", p.display()));
                    }
                    Ok(if is_zh {
                        format!(
                            "[OK] 已恢复本机原始设备指纹（dev={}，共 {} 处）",
                            baseline.dev_device_id.chars().take(8).collect::<String>(),
                            restored.len()
                        )
                    } else {
                        format!(
                            "[OK] Restored original device baseline to {} file(s)",
                            restored.len()
                        )
                    })
                })()
                .unwrap_or_else(|e| {
                    logs.push(format!("[ERR] {e}"));
                    format!("[ERR] {e}")
                }),
                "account.restore" => (|| -> Result<String> {
                    let _lock = app_core::acquire_process_lock(&paths)?;
                    let cfg = AppConfig::load_or_default(&paths)?;
                    let rep =
                        restore_keyring_backup_safe(&paths, &cfg, 0, false, LaunchTarget::App)?;
                    logs.extend(rep.logs);
                    Ok(format!("[OK] 已恢复凭据备份 ({})", rep.backup_filename))
                })()
                .unwrap_or_else(|e| {
                    logs.push(format!("[ERR] {e}"));
                    format!("[ERR] {e}")
                }),
                "launch.app" | "launch.app.monitor" | "launch.ide" | "launch.ide.monitor" => {
                    let target = if cmd_owned.starts_with("launch.ide") {
                        LaunchTarget::Ide
                    } else {
                        LaunchTarget::App
                    };
                    let opts = LaunchOptions {
                        monitor_window: cmd_owned.ends_with(".monitor"),
                        restart_if_running: false,
                        skip_probe: false,
                    };
                    match launch_gui_target(&paths, &cfg_snapshot, target, &opts) {
                        Ok(r) => {
                            logs.push(format!(
                                "[OK] Launched {} via {}",
                                r.exe.display(),
                                r.proxy_url
                            ));
                            if let Some(w) = r.patch_warning {
                                logs.push(format!("[WARN] {w}"));
                            }
                            if let Some(w) = r.probe_warning {
                                logs.push(format!("[WARN] {w}"));
                            }
                            format!("[OK] 已免 TUN 启动 {}", r.target.as_str())
                        }
                        Err(e) => {
                            logs.push(format!("[ERR] {e}"));
                            format!("[ERR] {e}")
                        }
                    }
                }
                "launch.shortcut.app" | "launch.shortcut.ide" => {
                    let target = if cmd_owned.ends_with("ide") {
                        LaunchTarget::Ide
                    } else {
                        LaunchTarget::App
                    };
                    match create_desktop_shortcut_at(
                        target,
                        &cfg_snapshot,
                        custom_data_dir.as_deref(),
                    ) {
                        Ok(p) => {
                            logs.push(format!("[OK] Created desktop shortcut: {}", p.display()));
                            "[OK] 桌面快捷方式已创建/更新".into()
                        }
                        Err(e) => {
                            logs.push(format!("[ERR] {e}"));
                            format!("[ERR] {e}")
                        }
                    }
                }
                "launch.shortcut.app_rm" | "launch.shortcut.ide_rm" => {
                    let target = if cmd_owned.contains("ide") {
                        LaunchTarget::Ide
                    } else {
                        LaunchTarget::App
                    };
                    match remove_desktop_shortcut(target) {
                        Ok(removed) => {
                            logs.push(format!(
                                "[OK] Removed {} shortcut={removed}",
                                target.as_str()
                            ));
                            "[OK] 桌面快捷方式已删除".into()
                        }
                        Err(e) => {
                            logs.push(format!("[ERR] {e}"));
                            format!("[ERR] {e}")
                        }
                    }
                }
                "launch.powertools" => {
                    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
                    match sync_powertools_proxy(
                        &proxy_url,
                        runtime_core::effective_bypass_csv(cfg_snapshot.proxy.bypass_telemetry),
                        cfg_snapshot.targets.force_http1,
                    ) {
                        Ok(p) => {
                            logs.push(format!("[OK] Synced agy-powertools -> {}", p.display()));
                            "[OK] 已同步代理配置到 agy-powertools".into()
                        }
                        Err(e) => {
                            logs.push(format!("[ERR] {e}"));
                            format!("[ERR] {e}")
                        }
                    }
                }
                "patch.apply" | "patch.orch" | "patch.restore" => {
                    let op = match cmd_owned.as_str() {
                        "patch.orch" => PatchOp::Orchestrator,
                        "patch.restore" => PatchOp::Restore,
                        _ => PatchOp::Patch,
                    };
                    let ov = target_override_for(&cfg_snapshot, selected_patch_kind);
                    match run_patch_with_ondemand_uac(op, selected_patch_kind, ov, false) {
                        Ok(rep) => {
                            logs.push(format!(
                                "[OK] {} {} -> changed={} {:?}",
                                rep.operation,
                                rep.kind.display_name(),
                                rep.changed,
                                rep.applied_items
                            ));
                            for w in rep.warnings {
                                logs.push(format!("[WARN] {w}"));
                            }
                            let mut cache = PatchCache::load_or_default(&paths.patch_cache_file());
                            let overrides = target_patch_overrides(&cfg_snapshot);
                            patch_targets = Some(cache.inspect_all(&overrides, true));
                            cache.save(&paths.patch_cache_file());
                            format!("[OK] {} {}", rep.operation, rep.kind.display_name())
                        }
                        Err(e) => {
                            logs.push(format!("[ERR] {e}"));
                            format!("[ERR] {e}")
                        }
                    }
                }
                "patch.apply_all" => {
                    let mut ok_count = 0usize;
                    let mut err_count = 0usize;
                    for kind in TargetKind::ALL {
                        let ov = target_override_for(&cfg_snapshot, kind);
                        if patcher_core::discover_target(kind, ov).is_none() {
                            continue;
                        }
                        match run_patch_with_ondemand_uac(PatchOp::Patch, kind, ov, false) {
                            Ok(rep) => {
                                ok_count += 1;
                                logs.push(format!(
                                    "[OK] {} -> changed={} {:?}",
                                    rep.kind.display_name(),
                                    rep.changed,
                                    rep.applied_items
                                ));
                                for w in rep.warnings {
                                    logs.push(format!("[WARN] {w}"));
                                }
                            }
                            Err(e) => {
                                err_count += 1;
                                logs.push(format!("[ERR] {}: {e}", kind.display_name()));
                            }
                        }
                    }
                    let mut cache = PatchCache::load_or_default(&paths.patch_cache_file());
                    let overrides = target_patch_overrides(&cfg_snapshot);
                    patch_targets = Some(cache.inspect_all(&overrides, true));
                    cache.save(&paths.patch_cache_file());
                    format!("[OK] 批量解锁完成（成功 {ok_count}，失败 {err_count}）")
                }
                _ => "[WARN] Unknown command".into(),
            };

            BgMessage::TaskDone {
                banner,
                logs,
                reload_config_and_vault: reload,
                patch_targets,
                clear_probe_failed,
                report,
            }
        }));

        let msg = match outcome {
            Ok(done) => done,
            Err(_) => BgMessage::TaskDone {
                banner: "[ERR] Background task panicked unexpectedly".into(),
                logs: vec!["[ERR] Background task panicked unexpectedly".into()],
                reload_config_and_vault: true,
                patch_targets: None,
                clear_probe_failed: false,
                report: None,
            },
        };
        let _ = tx_panic.send(msg);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use tempfile::TempDir;

    #[test]
    fn tui_renders_all_views_modals_and_mouse_navigation_cleanly() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        let mut cfg = AppConfig::default();
        let mut ssh = ExitProfile::default_ssh("us-vps", "美国 VPS");
        ssh.host = "198.51.100.10".into();
        ssh.port = 22;
        ssh.user = "root".into();
        ssh.local_port = 17891;
        cfg.upsert_exit(ssh);
        cfg.save(&paths).unwrap();
        let sec = SecretStore::default();
        let i18n = I18n::load(Some("zh-CN")).unwrap();
        let mut st = TuiState::load(
            paths,
            None,
            cfg,
            sec,
            i18n,
            Some("high-contrast"),
            Some("bento"),
        );

        // Logs drawer defaults to collapsed for a clean dashboard.
        assert!(!st.logs_expanded);
        assert_ne!(st.theme.palette.selection, st.theme.palette.selection_fg);

        let (tx, _rx) = mpsc::channel();
        let inflight = Arc::new(AtomicBool::new(false));

        // Verify Windows Release event ignored + 't' toggles ThemeDrawer cleanly without saving.
        let press_t = KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE);
        let mut release_t = KeyEvent::new(KeyCode::Char('t'), KeyModifiers::NONE);
        release_t.kind = KeyEventKind::Release;
        handle_key(&mut st, press_t, &tx, &inflight);
        assert!(matches!(st.overlay, Overlay::ThemeDrawer { .. }));
        handle_key(&mut st, release_t, &tx, &inflight);
        assert!(matches!(st.overlay, Overlay::ThemeDrawer { .. }));
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Down, KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        handle_key(&mut st, press_t, &tx, &inflight);
        assert!(matches!(st.overlay, Overlay::None));
        assert_eq!(st.theme.theme_id, "high-contrast");

        // Verify multi-field ExitForm validates and persists a new SOCKS5 exit under ProcessLock!
        let mut form = ExitFormState::new_socks5();
        form.fields[0] = "Home S5".into();
        form.fields[1] = "198.51.100.20".into();
        form.fields[2] = "1080".into();
        form.fields[3] = "alice".into();
        form.fields[4] = "s3cr3t|pass".into();
        submit_exit_form(&mut st, form, &tx, &inflight);
        assert!(matches!(st.overlay, Overlay::None));
        assert_eq!(st.config.exits.len(), 2);
        assert!(st.config.exits[1].has_secret);

        // Verify editing SOCKS5 leaving password empty preserves existing secret!
        let edit_form = ExitFormState::from_existing(&st.config.exits[1]);
        submit_exit_form(&mut st, edit_form, &tx, &inflight);
        assert!(st.config.exits[1].has_secret);

        // Verify 6-field SSH ExitForm persists encrypted SSH password, preserves on blank edit,
        // masks raw password on screen, and clears when requested!
        let mut ssh_form = ExitFormState::new_ssh();
        assert_eq!(ssh_form.field_count(), 6);
        assert_eq!(ssh_form.password_field_index(), 5);
        ssh_form.fields[0] = "Auto VPS".into();
        ssh_form.fields[1] = "203.0.113.55".into();
        ssh_form.fields[2] = "22".into();
        ssh_form.fields[3] = "root".into();
        ssh_form.fields[4] = "17892".into();
        ssh_form.fields[5] = "SshTopSecret!99".into();
        st.overlay = Overlay::ExitForm(ssh_form.clone());
        {
            let mut term = Terminal::new(TestBackend::new(120, 34)).unwrap();
            term.draw(|f| render::draw(f, &mut st)).unwrap();
            let buf = term.backend().buffer();
            let raw_text: String = (0..34)
                .map(|y| (0..120).map(|x| buf[(x, y)].symbol()).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                !raw_text.contains("SshTopSecret!99"),
                "SSH password must be masked in ExitForm modal!"
            );
            assert!(raw_text.contains("••••"));
        }
        submit_exit_form(&mut st, ssh_form, &tx, &inflight);
        assert!(matches!(st.overlay, Overlay::None));
        let ssh_saved = st
            .config
            .exits
            .iter()
            .find(|e| e.name == "Auto VPS")
            .unwrap()
            .clone();
        assert!(ssh_saved.has_secret);
        assert_eq!(
            st.secrets.get(&exit_ssh_pass_key(&ssh_saved.id)),
            Some("SshTopSecret!99")
        );
        // Blank edit preserves existing DPAPI SSH password.
        let ssh_edit = ExitFormState::from_existing(&ssh_saved);
        submit_exit_form(&mut st, ssh_edit, &tx, &inflight);
        assert_eq!(
            st.secrets.get(&exit_ssh_pass_key(&ssh_saved.id)),
            Some("SshTopSecret!99")
        );
        // Clear toggle deletes the DPAPI SSH password.
        let mut ssh_clear = ExitFormState::from_existing(&ssh_saved);
        ssh_clear.clear_existing_secret = true;
        submit_exit_form(&mut st, ssh_clear, &tx, &inflight);
        assert!(st.secrets.get(&exit_ssh_pass_key(&ssh_saved.id)).is_none());

        // Verify Ctrl+a does NOT inject into Palette or Input overlays.
        st.overlay = Overlay::CommandPalette;
        st.palette_query.clear();
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL),
            &tx,
            &inflight,
        );
        assert!(st.palette_query.is_empty());
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL),
            &tx,
            &inflight,
        );
        assert!(matches!(st.overlay, Overlay::None));

        // Render all 5 sections + all overlays across 120x34, 80x24, and narrow 60x18 viewports,
        // and verify mouse click hit-testing switches nav section!
        for (w, h) in [(120, 34), (80, 24), (60, 18)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            st.overlay = Overlay::None;
            for section in Section::ALL {
                st.section = section;
                terminal.draw(|f| render::draw(f, &mut st)).unwrap();
                assert!(!st.click_regions.is_empty());
            }
            for ov in [
                Overlay::CommandPalette,
                Overlay::ThemeDrawer {
                    prev_theme: "high-contrast".into(),
                    prev_style: "bento".into(),
                    prev_transparent: false,
                },
                Overlay::SecretCard,
                Overlay::PlainCopyView,
                Overlay::Help,
                Overlay::Confirm {
                    detail: "Confirm test".into(),
                    cmd_id: "exit.takeover".into(),
                },
                Overlay::Input {
                    kind: InputKind::SetMixedPort,
                    prompt: "Set Mixed Port".into(),
                    hint: "0 for auto".into(),
                    value: "7890".into(),
                },
                Overlay::ExitForm(ExitFormState::new_ssh()),
                Overlay::ExitForm(ExitFormState::new_socks5()),
                Overlay::OAuthForm(OAuthFormState::new(OAuthClientKind::Personal, "cid".into())),
                Overlay::OAuthLoginWait(OAuthLoginWaitState {
                    kind: OAuthClientKind::Personal,
                    auth_url: "https://accounts.google.com/o/oauth2/v2/auth?client_id=test".into(),
                    redirect_uri: "http://127.0.0.1:51121/oauth-callback".into(),
                    expected_state: "state-123".into(),
                    manual_input: String::new(),
                    submitting: false,
                    error: None,
                }),
                Overlay::ReportView {
                    title: "AI Report".into(),
                    lines: vec!["Line 1".into(), "Line 2".into()],
                    scroll: 0,
                },
            ] {
                st.overlay = ov;
                terminal.draw(|f| render::draw(f, &mut st)).unwrap();
            }
        }

        // Verify clicking the Exits nav region actually switches st.section!
        st.overlay = Overlay::None;
        st.section = Section::Overview;
        let backend = TestBackend::new(120, 34);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| render::draw(f, &mut st)).unwrap();
        let exits_rect = st
            .click_regions
            .iter()
            .find(|r| r.action == HitAction::Nav(Section::Exits))
            .expect("Nav(Exits) hitbox registered")
            .rect;
        handle_mouse(
            &mut st,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: exits_rect.x + 1,
                row: exits_rect.y,
                modifiers: KeyModifiers::NONE,
            },
            &tx,
            &inflight,
        );
        assert_eq!(st.section, Section::Exits);
    }

    #[test]
    fn logs_drawer_toggles_via_footer_click_header_click_keys_and_palette() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        let cfg = AppConfig::default();
        let sec = SecretStore::default();
        let i18n = I18n::load(Some("zh-CN")).unwrap();
        let mut st = TuiState::load(paths, None, cfg, sec, i18n, Some("obsidian"), Some("bento"));
        let (tx, _rx) = mpsc::channel();
        let inflight = Arc::new(AtomicBool::new(false));

        assert!(!st.logs_expanded);

        // 1. Footer ToggleLogs pill must stay pinned at x = 1 even with a long status_banner!
        let backend = TestBackend::new(100, 28);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| render::draw(f, &mut st)).unwrap();
        let pill_empty = st
            .click_regions
            .iter()
            .find(|r| r.action == HitAction::ToggleLogs)
            .expect("ToggleLogs footer pill registered")
            .rect;
        assert_eq!(pill_empty.x, 1);

        st.status_banner =
            "[OK] 这是一条很长的状态提示栏消息，用来验证底栏日志按钮不会被挤走或水平漂移 1234567890"
                .into();
        terminal.draw(|f| render::draw(f, &mut st)).unwrap();
        let pill_with_banner = st
            .click_regions
            .iter()
            .find(|r| r.action == HitAction::ToggleLogs)
            .expect("ToggleLogs footer pill registered with banner")
            .rect;
        assert_eq!(pill_with_banner, pill_empty);

        // 2. Clicking the footer pill expands the log drawer and visibly renders log content across sizes.
        handle_mouse(
            &mut st,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: pill_with_banner.x + 2,
                row: pill_with_banner.y,
                modifiers: KeyModifiers::NONE,
            },
            &tx,
            &inflight,
        );
        assert!(st.logs_expanded);

        for (w, h) in [(120, 34), (80, 24), (60, 18)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| render::draw(f, &mut st)).unwrap();
            let log_inner = st.log_area.expect("expanded log drawer must set log_area");
            assert!(
                log_inner.height >= 2,
                "expected >=2 visible log lines on {w}x{h}, got {}",
                log_inner.height
            );
            let buf = term.backend().buffer();
            let rendered: String = (0..h)
                .map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                rendered.contains("AgDeck initialized"),
                "expected visible log content on {w}x{h}"
            );
        }

        // 3. Clicking [ V 全屏 ] on the expanded log panel's header opens Full-Screen Log Viewer;
        //    clicking [ B 底部抽屉 ] returns to bottom drawer; clicking header/fold collapses it.
        terminal.draw(|f| render::draw(f, &mut st)).unwrap();
        let full_btn = st
            .click_regions
            .iter()
            .find(|r| r.action == HitAction::OpenFullLogs && r.rect.y < 27)
            .expect("log header [ V 全屏 ] button registered")
            .rect;
        handle_mouse(
            &mut st,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: full_btn.x + 1,
                row: full_btn.y,
                modifiers: KeyModifiers::NONE,
            },
            &tx,
            &inflight,
        );
        assert!(matches!(st.overlay, Overlay::PlainCopyView));

        // Render full-screen log viewer and verify full height + interactive buttons + Home/End scrolling.
        st.push_log("[OK] full-screen smoke line");
        terminal.draw(|f| render::draw(f, &mut st)).unwrap();
        let full_area = st
            .log_area
            .expect("full-screen log viewer must set log_area");
        assert_eq!(full_area.height, 26); // 28 total - 1 header - 1 bottom toolbar!

        let back_btn = st
            .click_regions
            .iter()
            .find(|r| r.action == HitAction::LogBackToDrawer)
            .expect("full-screen [ B 底部抽屉 ] button registered")
            .rect;
        handle_mouse(
            &mut st,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: back_btn.x + 1,
                row: back_btn.y,
                modifiers: KeyModifiers::NONE,
            },
            &tx,
            &inflight,
        );
        assert!(matches!(st.overlay, Overlay::None));
        assert!(st.logs_expanded);

        terminal.draw(|f| render::draw(f, &mut st)).unwrap();
        let fold_header = st
            .click_regions
            .iter()
            .find(|r| r.action == HitAction::CollapseLogs && r.rect.y < 27)
            .expect("log header collapse region registered")
            .rect;
        handle_mouse(
            &mut st,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: fold_header.x + 2,
                row: fold_header.y,
                modifiers: KeyModifiers::NONE,
            },
            &tx,
            &inflight,
        );
        assert!(!st.logs_expanded);

        // 4. 3-stage cycle on G/F2 (Collapsed -> Drawer -> Full-Screen -> Collapsed) + direct V / ui.full_logs while busy!
        st.busy = true;
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(st.logs_expanded && matches!(st.overlay, Overlay::None));
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('G'), KeyModifiers::SHIFT),
            &tx,
            &inflight,
        );
        assert!(matches!(st.overlay, Overlay::PlainCopyView));
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::F(2), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(!st.logs_expanded && matches!(st.overlay, Overlay::None));

        // Direct 'v' opens full-screen logs immediately, 'L' loads runtime.log from disk, 'Esc' closes!
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('v'), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(matches!(st.overlay, Overlay::PlainCopyView));
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(!st.logs.is_empty());
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(matches!(st.overlay, Overlay::None));
        assert!(!st.logs_expanded);

        dispatch_command(&mut st, "ui.full_logs", &tx, &inflight);
        assert!(matches!(st.overlay, Overlay::PlainCopyView));
        dispatch_command(&mut st, "ui.toggle_logs", &tx, &inflight);
        assert!(matches!(st.overlay, Overlay::None));
        assert!(!st.logs_expanded);
    }

    #[test]
    fn keyboard_dual_pane_action_navigation_and_orchestrator_wording() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        let cfg = AppConfig::default();
        let sec = SecretStore::default();
        let i18n = I18n::load(Some("zh-CN")).unwrap();
        let mut st = TuiState::load(paths, None, cfg, sec, i18n, Some("obsidian"), Some("bento"));
        let (tx, _rx) = mpsc::channel();
        let inflight = Arc::new(AtomicBool::new(false));

        // Switch to Exits with pure keyboard '1', then enter right-pane action buttons with '→'.
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert_eq!(st.section, Section::Exits);
        assert_eq!(st.pane_focus, PaneFocus::List);

        let mut term = Terminal::new(TestBackend::new(120, 34)).unwrap();
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        assert_eq!(st.action_btn_positions.len(), 12);

        // Press Right -> enters right-pane actions at button 0 ([E] 开启/接管).
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Right, KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert_eq!(st.pane_focus, PaneFocus::Actions);
        assert_eq!(st.sel_action_btn, 0);

        // Press Right three times -> button 3 ([N] 新增 SSH 出口), then Enter opens SSH ExitForm!
        for _ in 0..3 {
            handle_key(
                &mut st,
                KeyEvent::new(KeyCode::Right, KeyModifiers::NONE),
                &tx,
                &inflight,
            );
        }
        assert_eq!(st.sel_action_btn, 3);
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let buf = term.backend().buffer();
        let decode_buf = |buf: &ratatui::buffer::Buffer, w: u16, h: u16| -> String {
            use unicode_width::UnicodeWidthStr;
            (0..h)
                .map(|y| {
                    let mut line = String::new();
                    let mut x = 0u16;
                    while x < w {
                        let sym = buf[(x, y)].symbol();
                        line.push_str(sym);
                        x += (UnicodeWidthStr::width(sym) as u16).max(1);
                    }
                    line
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let exits_rendered = decode_buf(buf, 120, 34);
        assert!(
            exits_rendered.contains("▸[N] 新增 SSH 出口◂"),
            "focused button must show keyboard focus marker and shortcut; got:\n{exits_rendered}"
        );

        // Also verify Direct Local Proxy mode renders cleanly on Exits and Overview.
        st.config.proxy.mode = ProxyMode::DirectLocal;
        st.live_proxy.proxy_mode = ProxyMode::DirectLocal;
        st.live_proxy.mixed_port_open = true;
        st.clamp_selections();
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let direct_exits = decode_buf(term.backend().buffer(), 120, 34);
        assert!(
            direct_exits.contains("免TUN本地直连"),
            "DirectLocal topbar must show 免TUN本地直连; got:\n{direct_exits}"
        );
        // Restore FailClosed before testing ExitForm Enter on button 3.
        st.config.proxy.mode = ProxyMode::FailClosed;
        st.live_proxy.proxy_mode = ProxyMode::FailClosed;
        st.pane_focus = PaneFocus::Actions;
        st.sel_action_btn = 3;
        term.draw(|f| render::draw(f, &mut st)).unwrap();

        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(matches!(
            st.overlay,
            Overlay::ExitForm(ref f) if f.mode == ExitMode::Ssh
        ));
        // Close form with Esc, stay cleanly in Exits Actions pane, test Down jumps to next row & Esc returns to List.
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(matches!(st.overlay, Overlay::None));
        let prev_row = st.action_btn_positions[st.sel_action_btn].0;
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Down, KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(
            st.action_btn_positions[st.sel_action_btn].0 > prev_row,
            "Down arrow in Actions grid must jump down to the next button row"
        );
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert_eq!(st.pane_focus, PaneFocus::List);

        // Direct page hotkeys ('m' -> SOCKS5 form, 'x' -> restore confirm) work from List or Actions.
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(matches!(
            st.overlay,
            Overlay::ExitForm(ref f) if f.mode == ExitMode::Socks5
        ));
        st.overlay = Overlay::None;
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(matches!(
            st.overlay,
            Overlay::Confirm { ref cmd_id, .. } if cmd_id == "exit.restore"
        ));
        st.overlay = Overlay::None;

        // Verify Patcher page uses accurate "Orchestrator 模式隐藏模型解限" wording (never "模型列表").
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert_eq!(st.section, Section::Patcher);
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let patcher_rendered = decode_buf(term.backend().buffer(), 120, 34);
        assert!(
            patcher_rendered.contains("Orchestrator隐藏模型解限"),
            "Patcher page must display Orchestrator隐藏模型解限; got:\n{patcher_rendered}"
        );
        assert!(!patcher_rendered.contains("模型列表"));

        // Verify sidebar explicitly groups the Antigravity exclusive zone and AgDeck System tray page ('5').
        assert!(patcher_rendered.contains("通用底座"));
        assert!(patcher_rendered.contains("Antigravity 专属"));
        assert!(patcher_rendered.contains("AgDeck 系统"));

        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('5'), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert_eq!(st.section, Section::Settings);
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let settings_rendered = decode_buf(term.backend().buffer(), 120, 34);
        assert!(settings_rendered.contains("系统托盘图标"));
        assert!(settings_rendered.contains("打开控制台时自动拉起托盘"));
        assert!(settings_rendered.contains("开机自动启动系统托盘"));
        assert!(!settings_rendered.contains('·'));

        // Toggle auto_start_tray via keyboard 'a' and verify persistence.
        assert!(st.config.ui.auto_start_tray);
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(!st.config.ui.auto_start_tray);
    }

    #[test]
    fn pad_width_and_slugify_and_human_pins_behave_strictly() {
        assert_eq!(render::pad_width("Active Exit", 11), "Active Exit");
        assert_eq!(render::pad_width("Active Exit", 12), "Active Exit ");
        assert_eq!(render::pad_width("Active Exit!", 11), "Active Exi…");
        assert_eq!(render::pad_width("abc", 0), "");

        let existing = vec![ExitProfile::default_ssh("us-vps", "US VPS")];
        assert_eq!(unique_slugify_id("US VPS", &existing), "us-vps-2");
    }

    #[test]
    fn initial_quota_warning_is_separate_from_the_saved_account() {
        let mut logs = Vec::new();
        let snapshot = serde_json::from_value(serde_json::json!({
            "email": "personal@example.com", "last_attempt_ms": 0,
            "key_models": {"gemini_flash": 61}
        }))
        .unwrap();
        let note = initial_quota_note(Ok(snapshot), &mut logs, true);
        assert!(note.contains("Gemini 61%"));
        assert!(logs[0].starts_with("[OK]"));
        let failed = initial_quota_note(
            Err(runtime_core::RuntimeError::FailClosedBlocked("test".into())),
            &mut logs,
            true,
        );
        assert!(failed.contains("额度查询失败"));
        assert!(logs[1].starts_with("[WARN]"));
    }

    #[test]
    fn account_details_follow_switch_and_keep_selection_during_quota_reorder() {
        let tmp = TempDir::new().unwrap();
        let mut state = TuiState::load(
            AppPaths::from_root(tmp.path()),
            None,
            AppConfig::default(),
            SecretStore::default(),
            I18n::load(Some("zh-CN")).unwrap(),
            None,
            None,
        );
        state.config.quota.account_sort = app_core::AccountSortMode::Tier;
        for (index, email) in [(1, "first@example.com"), (2, "second@example.com")] {
            state.accounts.accounts.push(
                serde_json::from_value(serde_json::json!({
                    "index": index, "email": email, "expires_at_ms": 0
                }))
                .unwrap(),
            );
        }
        state.set_section(Section::Accounts);
        let mut switched = state.accounts.clone();
        switched.set_current_account_id(2).unwrap();
        let keyring = Some("first@example.com".to_string());
        state.update_account_status(Some(switched), keyring.clone(), QuotaCacheFile::default());
        assert_eq!(state.selected_account_record().unwrap().index, 2);
        assert_eq!(state.active_keyring_email, keyring);
        let mut quotas = QuotaCacheFile::default();
        quotas.upsert(
            serde_json::from_value(serde_json::json!({
                "email": "second@example.com", "subscription_tier": "ULTRA", "last_attempt_ms": 1
            }))
            .unwrap(),
        );
        state.update_account_status(None, keyring.clone(), quotas.clone());
        assert_eq!(state.sel_account, 0);
        assert_eq!(state.selected_account_record().unwrap().index, 2);
        assert_eq!(
            state.active_account_quota().unwrap().tier_badge(),
            Some("ULTRA")
        );
        state.set_current_selection(1);
        state.update_account_status(None, keyring, quotas);
        assert_eq!(state.selected_account_record().unwrap().index, 1);
    }

    #[test]
    fn accounts_quota_rendering_sorting_and_masked_token_input() {
        use app_core::{
            AccountQuotaSnapshot, AccountRecord, AccountSortMode, KeyModelQuotas,
            QuotaAccountStatus, QuotaBucket, QuotaGroup,
        };
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        let cfg = AppConfig::default();
        cfg.save(&paths).unwrap();
        let sec = SecretStore::default();
        let i18n = I18n::load(Some("zh-CN")).unwrap();
        let mut st = TuiState::load(paths, None, cfg, sec, i18n, Some("obsidian"), Some("bento"));

        let mk_acc = |idx: u32, email: &str| AccountRecord {
            index: idx,
            email: email.into(),
            alias: None,
            bound_exit_id: None,
            refresh_token: Some("1//dummy".into()),
            access_token: "ya29.dummy".into(),
            expires_at_ms: chrono::Utc::now().timestamp_millis() + 3_600_000,
            id_token: None,
            client_kind: OAuthClientKind::Personal,
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: Some("proj-1".into()),
            device_profile: Some(account_core::generate_device_profile()),
            device_history: Vec::new(),
            created_at: chrono::Utc::now().to_rfc3339(),
            last_used_at: None,
        };
        st.accounts.accounts.push(mk_acc(1, "free@gmail.com"));
        st.accounts.accounts.push(mk_acc(2, "pro@gmail.com"));
        st.accounts.accounts.push(mk_acc(3, "banned@gmail.com"));
        st.active_keyring_email = Some("pro@gmail.com".into());

        let now_ms = chrono::Utc::now().timestamp_millis();
        let future_rst = (chrono::Utc::now() + chrono::Duration::hours(3)).to_rfc3339();
        st.quotas.upsert(AccountQuotaSnapshot {
            email: "free@gmail.com".into(),
            subscription_tier: Some("FREE".into()),
            raw_tier: Some("free-tier".into()),
            project_id: Some("p-free".into()),
            groups: vec![QuotaGroup {
                display_name: "Gemini".into(),
                description: None,
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "gemini-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 0.12,
                        reset_time: future_rst.clone(),
                        observed_at_ms: Some(now_ms),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "gemini-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.50,
                        reset_time: future_rst.clone(),
                        observed_at_ms: Some(now_ms),
                        display_name: None,
                        description: None,
                    },
                ],
            }],
            key_models: KeyModelQuotas {
                gemini_pro: Some(12),
                gemini_flash: Some(40),
                gemini_image: None,
                claude: None,
            },
            models: Vec::new(),
            status: QuotaAccountStatus::Healthy,
            last_success_ms: Some(now_ms),
            last_attempt_ms: now_ms,
        });
        st.quotas.upsert(AccountQuotaSnapshot {
            email: "pro@gmail.com".into(),
            subscription_tier: Some("PRO".into()),
            raw_tier: Some("g1-pro-tier".into()),
            project_id: Some("p-pro".into()),
            groups: vec![QuotaGroup {
                display_name: "Gemini".into(),
                description: None,
                buckets: vec![
                    QuotaBucket {
                        bucket_id: "gemini-5h".into(),
                        window: "5h".into(),
                        remaining_fraction: 0.85,
                        reset_time: future_rst.clone(),
                        observed_at_ms: Some(now_ms),
                        display_name: None,
                        description: None,
                    },
                    QuotaBucket {
                        bucket_id: "gemini-weekly".into(),
                        window: "weekly".into(),
                        remaining_fraction: 0.90,
                        reset_time: future_rst,
                        observed_at_ms: Some(now_ms),
                        display_name: None,
                        description: None,
                    },
                ],
            }],
            key_models: KeyModelQuotas {
                gemini_pro: Some(85),
                gemini_flash: Some(100),
                gemini_image: Some(80),
                claude: Some(70),
            },
            models: Vec::new(),
            status: QuotaAccountStatus::Healthy,
            last_success_ms: Some(now_ms),
            last_attempt_ms: now_ms,
        });
        st.quotas.upsert(AccountQuotaSnapshot {
            email: "banned@gmail.com".into(),
            subscription_tier: Some("ULTRA".into()),
            raw_tier: None,
            project_id: None,
            groups: Vec::new(),
            key_models: KeyModelQuotas::default(),
            models: Vec::new(),
            status: QuotaAccountStatus::Banned {
                code: "TOS_VIOLATION".into(),
                message: "Account suspended".into(),
                appeal_url: Some("https://support.google.com/appeal".into()),
            },
            last_success_ms: Some(now_ms),
            last_attempt_ms: now_ms,
        });

        // Health counts: pro=ok (85%), free=low (12%), banned=abnormal
        assert_eq!(st.account_pool_health_counts(), (1, 1, 1));

        // Sort by Quota: pro (85%) -> free (12%) -> banned (abnormal)
        st.config.quota.account_sort = AccountSortMode::Quota;
        let by_quota = st.sorted_account_indices();
        assert_eq!(by_quota, vec![1, 0, 2]);

        // Sort by Tier: ULTRA (banned, rank 0) -> PRO (rank 1) -> FREE (rank 3)
        st.config.quota.account_sort = AccountSortMode::Tier;
        let by_tier = st.sorted_account_indices();
        assert_eq!(by_tier, vec![2, 1, 0]);

        // Render Accounts page with PRO selected and verify 5h/7d progress bars appear!
        st.config.quota.account_sort = AccountSortMode::Quota;
        st.section = Section::Accounts;
        st.sel_account = 0; // pro@gmail.com
        let mut term = Terminal::new(TestBackend::new(120, 34)).unwrap();
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let decode_cjk_buf = |buf: &ratatui::buffer::Buffer, w: u16, h: u16| -> String {
            use unicode_width::UnicodeWidthStr;
            (0..h)
                .map(|y| {
                    let mut line = String::new();
                    let mut x = 0u16;
                    while x < w {
                        let sym = buf[(x, y)].symbol();
                        line.push_str(sym);
                        x += (UnicodeWidthStr::width(sym) as u16).max(1);
                    }
                    line
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let rendered = decode_cjk_buf(term.backend().buffer(), 120, 34);
        assert!(rendered.contains("pro@gmail.com"));
        assert!(rendered.contains("[PRO]"));
        assert!(rendered.contains("Gemini"));
        assert!(rendered.contains("5小时剩余额度"));
        assert!(rendered.contains("周剩余额度"));
        assert!(rendered.contains("85%"));
        assert!(rendered.contains("90%"));
        assert!(!rendered.contains("G:85%"));

        // Verify ImportRefreshToken input modal masks the raw secret!
        st.overlay = Overlay::Input {
            kind: InputKind::ImportRefreshToken,
            prompt: "Import Refresh Token".into(),
            hint: "masked".into(),
            value: "1//04SUPER_SECRET_REFRESH_TOKEN".into(),
        };
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let masked_screen = decode_cjk_buf(term.backend().buffer(), 120, 34);
        assert!(
            !masked_screen.contains("SUPER_SECRET_REFRESH_TOKEN"),
            "refresh_token must be masked in ImportRefreshToken modal!"
        );
        assert!(masked_screen.contains("••••"));
    }

    #[test]
    fn github_update_badge_settings_and_toggle_render_cleanly() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        let cfg = AppConfig::default();
        let sec = SecretStore::default();
        let i18n = I18n::load(Some("zh-CN")).unwrap();
        let mut st = TuiState::load(paths, None, cfg, sec, i18n, Some("obsidian"), Some("bento"));
        let (tx, _rx) = mpsc::channel();
        let inflight = Arc::new(AtomicBool::new(false));

        st.update_info = Some(runtime_core::UpdateCheckCache {
            current_version: runtime_core::CURRENT_VERSION.into(),
            latest_version: Some("9.9.9".into()),
            latest_tag: Some("v9.9.9".into()),
            release_name: Some("AgDeck v9.9.9".into()),
            release_url: "https://github.com/ZyphrZero/AgDeck/releases/tag/v9.9.9".into(),
            published_at: Some("2026-12-05T10:00:00Z".into()),
            body_excerpt: Some("- Auto update checker".into()),
            assets: vec![runtime_core::ReleaseAssetInfo {
                name: "AgDeck-win64.zip".into(),
                download_url:
                    "https://github.com/ZyphrZero/AgDeck/releases/download/v9.9.9/AgDeck-win64.zip"
                        .into(),
                size: 5 * 1024 * 1024,
                sha256: None,
            }],
            has_update: true,
            no_release_yet: false,
            checked_at_ts: chrono::Utc::now().timestamp(),
            last_error: None,
            via_proxy: Some("http://127.0.0.1:7890".into()),
        });
        st.set_section(Section::Settings);
        st.sel_settings = 3; // SettingsItem::CheckUpdates

        let mut term = Terminal::new(TestBackend::new(140, 34)).unwrap();
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let decode = |buf: &ratatui::buffer::Buffer, w: u16, h: u16| -> String {
            use unicode_width::UnicodeWidthStr;
            (0..h)
                .map(|y| {
                    let mut line = String::new();
                    let mut x = 0u16;
                    while x < w {
                        let sym = buf[(x, y)].symbol();
                        line.push_str(sym);
                        x += (UnicodeWidthStr::width(sym) as u16).max(1);
                    }
                    line
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let rendered = decode(term.backend().buffer(), 140, 34);
        assert!(
            rendered.contains("[新版本 v9.9.9]"),
            "Top bar should show update badge; got:\n{rendered}"
        );
        assert!(
            rendered.contains("版本更新 (GitHub Releases)"),
            "Settings should render GitHub Releases update section; got:\n{rendered}"
        );
        assert!(
            rendered.contains("检查 GitHub 更新"),
            "Settings action bar should render update check button; got:\n{rendered}"
        );
        assert!(
            rendered.contains("一键自动更新"),
            "Settings action bar should render auto-update button; got:\n{rendered}"
        );
        assert!(
            rendered.contains("自动拉取 Release 并替换更新"),
            "Settings list should render auto-update item; got:\n{rendered}"
        );

        // Triggering `update.apply` (e.g. pressing 'I') opens a confirmation modal first.
        dispatch_command(&mut st, "update.apply", &tx, &inflight);
        match &st.overlay {
            Overlay::Confirm { detail, cmd_id } => {
                assert_eq!(cmd_id, "update.apply");
                assert!(detail.contains("v9.9.9"));
            }
            other => panic!("Expected Overlay::Confirm for update.apply, got {other:?}"),
        }
        st.overlay = Overlay::None;

        assert!(st.config.ui.auto_check_updates);
        dispatch_command(&mut st, "update.toggle_auto", &tx, &inflight);
        assert!(!st.config.ui.auto_check_updates);
        let reloaded = AppConfig::load_or_default(&st.paths).unwrap();
        assert!(!reloaded.ui.auto_check_updates);

        let report = build_update_report_lines(st.update_info.as_ref().unwrap(), true);
        assert!(report.iter().any(|l| l.contains("v9.9.9")));
        assert!(report.iter().any(|l| l.contains("AgDeck-win64.zip")));
    }

    #[test]
    fn proxy_mode_radio_items_and_structured_comparison_render_cleanly() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        let cfg = AppConfig::default();
        let sec = SecretStore::default();
        let i18n = I18n::load(Some("zh-CN")).unwrap();
        let mut st = TuiState::load(paths, None, cfg, sec, i18n, Some("obsidian"), Some("bento"));
        let (tx, _rx) = mpsc::channel();
        let inflight = Arc::new(AtomicBool::new(false));

        st.set_section(Section::Exits);
        st.sel_exit = 0; // ExitsItem::ModeDirectLocal
        let mut term = Terminal::new(TestBackend::new(120, 34)).unwrap();
        let decode = |buf: &ratatui::buffer::Buffer, w: u16, h: u16| -> String {
            use unicode_width::UnicodeWidthStr;
            (0..h)
                .map(|y| {
                    let mut line = String::new();
                    let mut x = 0u16;
                    while x < w {
                        let sym = buf[(x, y)].symbol();
                        line.push_str(sym);
                        x += (UnicodeWidthStr::width(sym) as u16).max(1);
                    }
                    line
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        // FailClosed active initially -> both Mode A and Mode B must be visible without truncation.
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let screen_fc = decode(term.backend().buffer(), 120, 34);
        assert!(screen_fc.contains("模式 A · 免TUN本地直连"));
        assert!(screen_fc.contains("模式 B · 专属出口防漏"));
        assert!(screen_fc.contains("[当前生效]"));
        assert!(screen_fc.contains("适用场景"));
        assert!(screen_fc.contains("主要优点"));

        // Selecting Mode A explicitly switches to DirectLocal and updates radio & badge.
        dispatch_command(&mut st, "exit.mode.direct", &tx, &inflight);
        assert_eq!(st.config.proxy.mode, ProxyMode::DirectLocal);
        assert_eq!(st.live_proxy.proxy_mode, ProxyMode::DirectLocal);
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let screen_dl = decode(term.backend().buffer(), 120, 34);
        assert!(screen_dl.contains("模式 A · 免TUN本地直连"));
        assert!(screen_dl.contains("模式 B · 专属出口防漏"));
        assert!(screen_dl.contains("[当前生效 :"));

        // Selecting Mode A again is idempotent (does not toggle back accidentally).
        dispatch_command(&mut st, "exit.mode.direct", &tx, &inflight);
        assert_eq!(st.config.proxy.mode, ProxyMode::DirectLocal);

        // Selecting Mode B switches cleanly back to FailClosed.
        dispatch_command(&mut st, "exit.mode.fail_closed", &tx, &inflight);
        assert_eq!(st.config.proxy.mode, ProxyMode::FailClosed);
    }

    #[test]
    fn account_switch_commands_require_confirmation_before_executing() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        let mut cfg = AppConfig::default();
        cfg.upsert_exit(ExitProfile::default_socks5("us-home", "US Home"));
        let sec = SecretStore::default();
        let i18n = I18n::load(Some("zh-CN")).unwrap();
        let mut st = TuiState::load(paths, None, cfg, sec, i18n, Some("obsidian"), Some("bento"));
        st.accounts.accounts.push(app_core::AccountRecord {
            index: 1,
            email: "switch-guard@gmail.com".into(),
            alias: Some("主力号".into()),
            bound_exit_id: Some("us-home".into()),
            refresh_token: Some("1//rt".into()),
            access_token: "ya29.at".into(),
            expires_at_ms: 1_900_000_000_000,
            id_token: None,
            client_kind: app_core::OAuthClientKind::Personal,
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
            created_at: "2026-12-15T00:00:00Z".into(),
            last_used_at: None,
        });
        st.set_section(Section::Accounts);
        st.sel_account = 0;

        let (tx, _rx) = mpsc::channel();
        let inflight = Arc::new(AtomicBool::new(false));

        // 1. Pressing Enter on a selected account row must open Overlay::Confirm instead of switching immediately.
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(!st.busy, "switch must not execute before confirmation");
        match &st.overlay {
            Overlay::Confirm { detail, cmd_id } => {
                assert_eq!(cmd_id, "account.switch");
                assert!(detail.contains("#1"));
                assert!(detail.contains("主力号"));
                assert!(detail.contains("switch-guard@gmail.com"));
                assert!(detail.contains("US Home"));
            }
            other => panic!("expected Overlay::Confirm, got {other:?}"),
        }

        // Render confirm modal and verify prompt & [Y / Enter] / [N / Esc] controls are visible.
        let mut term = Terminal::new(TestBackend::new(120, 34)).unwrap();
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let rendered = {
            use unicode_width::UnicodeWidthStr;
            let buf = term.backend().buffer();
            (0..34u16)
                .map(|y| {
                    let mut line = String::new();
                    let mut x = 0u16;
                    while x < 120 {
                        let sym = buf[(x, y)].symbol();
                        line.push_str(sym);
                        x += (UnicodeWidthStr::width(sym) as u16).max(1);
                    }
                    line
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert!(rendered.contains("switch-guard@gmail.com"));
        assert!(rendered.contains("[Y / Enter]"));
        assert!(rendered.contains("[N / Esc]"));

        // Pressing 'n' cancels cleanly without launching background switch.
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
            &tx,
            &inflight,
        );
        assert!(matches!(st.overlay, Overlay::None));
        assert!(!st.busy);
        assert_eq!(st.status_banner, "已取消操作");

        // 2. Clicking an already-selected account row in the list also opens Overlay::Confirm rather than switching directly.
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let row_rect = st
            .click_regions
            .iter()
            .find(|cr| matches!(cr.action, HitAction::SelectItem(0)))
            .expect("account row hitbox")
            .rect;
        handle_mouse(
            &mut st,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: row_rect.x + 1,
                row: row_rect.y,
                modifiers: KeyModifiers::NONE,
            },
            &tx,
            &inflight,
        );
        assert!(!st.busy);
        assert!(matches!(
            st.overlay,
            Overlay::Confirm { ref cmd_id, .. } if cmd_id == "account.switch"
        ));
        term.draw(|f| render::draw(f, &mut st)).unwrap();
        let cancel_rect = st
            .click_regions
            .iter()
            .find(|cr| matches!(cr.action, HitAction::ConfirmNo))
            .expect("confirm cancel button hitbox")
            .rect;
        handle_mouse(
            &mut st,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: cancel_rect.x + 1,
                row: cancel_rect.y,
                modifiers: KeyModifiers::NONE,
            },
            &tx,
            &inflight,
        );
        assert!(matches!(st.overlay, Overlay::None));
        assert!(!st.busy);

        // 3. Hotkey 'Y' (switch agy CLI) and 'X' (offline switch) also open Overlay::Confirm.
        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('Y'), KeyModifiers::SHIFT),
            &tx,
            &inflight,
        );
        assert!(!st.busy);
        assert!(matches!(
            st.overlay,
            Overlay::Confirm { ref cmd_id, .. } if cmd_id == "account.switch_cli"
        ));
        st.overlay = Overlay::None;

        handle_key(
            &mut st,
            KeyEvent::new(KeyCode::Char('X'), KeyModifiers::SHIFT),
            &tx,
            &inflight,
        );
        assert!(!st.busy);
        assert!(matches!(
            st.overlay,
            Overlay::Confirm { ref cmd_id, .. } if cmd_id == "account.switch_offline"
        ));
    }

    #[test]
    fn exit_auto_reconnect_toggle_persists_and_renders_in_exits_section() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        let cfg = AppConfig::default();
        assert!(cfg.proxy.auto_reconnect_exit);
        let sec = SecretStore::default();
        let i18n = I18n::load(Some("zh-CN")).unwrap();
        let mut st = TuiState::load(
            paths.clone(),
            None,
            cfg,
            sec,
            i18n,
            Some("obsidian"),
            Some("bento"),
        );
        let (tx, _rx) = mpsc::channel();
        let inflight = Arc::new(AtomicBool::new(false));

        st.set_section(Section::Exits);
        let toggle_idx = st
            .exits_items()
            .iter()
            .position(|item| *item == ExitsItem::AutoReconnectToggle)
            .expect("AutoReconnectToggle must appear in Fail-Closed exits_items");
        st.sel_exit = toggle_idx;

        let mut term = Terminal::new(TestBackend::new(120, 34)).unwrap();
        term.draw(|f| render::draw(f, &mut st)).unwrap();

        activate_current_list_item(&mut st, &tx, &inflight);
        assert!(!st.config.proxy.auto_reconnect_exit);
        let reloaded = AppConfig::load_or_default(&paths).unwrap();
        assert!(!reloaded.proxy.auto_reconnect_exit);

        dispatch_command(&mut st, "exit.auto_reconnect", &tx, &inflight);
        assert!(st.config.proxy.auto_reconnect_exit);
        let reloaded2 = AppConfig::load_or_default(&paths).unwrap();
        assert!(reloaded2.proxy.auto_reconnect_exit);
    }
}
