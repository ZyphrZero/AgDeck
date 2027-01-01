mod cli;
mod theme;
mod tui;

use anyhow::{Context, Result, bail};
use app_core::crypto::{exit_socks_pass_key, exit_ssh_pass_key};
use app_core::{
    AccountPublicView, AccountQuotaSnapshot, AccountSortMode, AppConfig, AppPaths, ClientType,
    ExitMode, ExitProfile, I18n, OAuthClientKind, ProxyMode, QuotaAccountStatus, QuotaCacheFile,
    SecretStore, append_runtime_log, bundle, format_relative_age,
};
use clap::Parser;
use cli::{
    AccountCmd, Cli, Commands, ConfigCmd, DeviceCmd, ExitCmd, PatchCmd, ShortcutCmd, TrayCmd,
    UpdateCmd, VaultCmd,
};
use patcher_core::{PatchCache, TargetKind};
use runtime_core::{
    LaunchOptions, LaunchTarget, PatchOp, SwitchOptions, UacWorkerEnvelope,
    create_desktop_shortcut_at, effective_bypass_csv, execute_patch_op_direct,
    find_antigravity_app_exe, find_antigravity_ide_exe, format_shell_proxy_env_with_options,
    inspect_shortcut, launch_gui_target, probe_single_account_ban, refresh_all_accounts_quota,
    refresh_single_account_quota, remove_desktop_shortcut, restore_keyring_backup_safe,
    run_agy_with_proxy, run_patch_with_ondemand_uac, switch_account_fail_closed,
    sync_powertools_proxy, verify_fail_closed_gate,
};
use serde::Serialize;
use std::io::{IsTerminal, Write};

#[derive(Serialize)]
struct UnifiedStatus {
    proxy: proxy_core::ProxyLiveSnapshot,
    active_keyring_email: Option<String>,
    current_account_id: Option<u32>,
    accounts_count: usize,
    patch_targets: Vec<patcher_core::TargetInspection>,
    update: Option<runtime_core::UpdateCheckCache>,
}

pub(crate) fn target_patch_overrides(config: &AppConfig) -> Vec<(TargetKind, Option<&str>)> {
    vec![
        (
            TargetKind::App,
            (!config.targets.antigravity_app_exe.trim().is_empty())
                .then_some(config.targets.antigravity_app_exe.as_str()),
        ),
        (
            TargetKind::Ide,
            (!config.targets.antigravity_ide_exe.trim().is_empty())
                .then_some(config.targets.antigravity_ide_exe.as_str()),
        ),
        (
            TargetKind::Cli,
            (!config.targets.agy_exe.trim().is_empty()).then_some(config.targets.agy_exe.as_str()),
        ),
        (
            TargetKind::VsCode,
            (!config.targets.vscode_extension_js.trim().is_empty())
                .then_some(config.targets.vscode_extension_js.as_str()),
        ),
    ]
}

pub(crate) fn target_override_for(config: &AppConfig, kind: TargetKind) -> Option<&str> {
    let raw = match kind {
        TargetKind::App => config.targets.antigravity_app_exe.as_str(),
        TargetKind::Ide => config.targets.antigravity_ide_exe.as_str(),
        TargetKind::Cli => config.targets.agy_exe.as_str(),
        TargetKind::VsCode => config.targets.vscode_extension_js.as_str(),
    };
    (!raw.trim().is_empty()).then_some(raw)
}

fn parse_gui_target(raw: &str) -> Result<LaunchTarget> {
    let lt = LaunchTarget::parse(raw).context("Expected --target app|ide")?;
    if lt == LaunchTarget::Cli {
        bail!("Target 'cli' is not a GUI target; use `agdeck run agy ...` instead");
    }
    Ok(lt)
}

/// Read a secret from explicit CLI flag, environment variable, or masked interactive console prompt.
fn resolve_secret_input(
    flag: Option<String>,
    env_name: &str,
    prompt_label: &str,
    allow_empty: bool,
) -> Result<String> {
    if let Some(v) = flag {
        if v.is_empty() && !allow_empty {
            bail!("{prompt_label} cannot be empty");
        }
        return Ok(v);
    }
    if let Ok(env_val) = std::env::var(env_name)
        && (!env_val.is_empty() || allow_empty)
    {
        return Ok(env_val);
    }
    if !std::io::stdin().is_terminal() {
        if allow_empty {
            return Ok(String::new());
        }
        bail!("Missing secret: pass CLI flag or set {env_name} in non-interactive mode");
    }
    eprint!("{prompt_label}: ");
    let _ = std::io::stderr().flush();
    let val = read_masked_line()?;
    eprintln!();
    if val.is_empty() && !allow_empty {
        bail!("{prompt_label} cannot be empty");
    }
    Ok(val)
}

#[cfg(windows)]
fn read_masked_line() -> Result<String> {
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleCtrlHandler,
        SetConsoleMode,
    };

    static SAVED_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static SAVED_MODE: AtomicU32 = AtomicU32::new(0);
    static RESTORE_ARMED: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn ctrl_restore_handler(_ctrl_type: u32) -> i32 {
        if RESTORE_ARMED.swap(false, Ordering::AcqRel) {
            let h = SAVED_HANDLE.load(Ordering::Acquire) as *mut core::ffi::c_void;
            let mode = SAVED_MODE.load(Ordering::Acquire);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                unsafe {
                    SetConsoleMode(h, mode);
                }
            }
        }
        0 // Let default handler proceed after echo has been restored.
    }

    struct EchoRestoreGuard {
        handle: *mut core::ffi::c_void,
        orig_mode: u32,
    }
    impl Drop for EchoRestoreGuard {
        fn drop(&mut self) {
            if RESTORE_ARMED.swap(false, Ordering::AcqRel) {
                unsafe {
                    SetConsoleMode(self.handle, self.orig_mode);
                }
            }
            unsafe {
                SetConsoleCtrlHandler(Some(ctrl_restore_handler), 0);
            }
        }
    }

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        bail!("Cannot disable console echo for masked secret prompt (invalid stdin handle)");
    }
    let mut orig_mode: u32 = 0;
    if unsafe { GetConsoleMode(handle, &mut orig_mode) } == 0 {
        bail!("Cannot query console mode to hide secret input; use environment variable instead");
    }
    SAVED_HANDLE.store(handle as isize, Ordering::Release);
    SAVED_MODE.store(orig_mode, Ordering::Release);
    unsafe {
        SetConsoleCtrlHandler(Some(ctrl_restore_handler), 1);
    }
    if unsafe { SetConsoleMode(handle, orig_mode & !ENABLE_ECHO_INPUT) } == 0 {
        unsafe {
            SetConsoleCtrlHandler(Some(ctrl_restore_handler), 0);
        }
        bail!("Cannot disable console echo for secret input; use environment variable instead");
    }
    RESTORE_ARMED.store(true, Ordering::Release);
    let _guard = EchoRestoreGuard { handle, orig_mode };

    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(unix)]
fn read_masked_line() -> Result<String> {
    use std::os::fd::AsRawFd;

    struct TermiosRestoreGuard {
        fd: libc::c_int,
        orig: libc::termios,
    }
    impl Drop for TermiosRestoreGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
        }
    }

    let fd = std::io::stdin().as_raw_fd();
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    let _guard = if unsafe { libc::tcgetattr(fd, &mut orig) } == 0 {
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
            bail!(
                "Cannot disable terminal echo for secret input; use environment variable instead"
            );
        }
        Some(TermiosRestoreGuard { fd, orig })
    } else {
        None
    };

    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(not(any(windows, unix)))]
fn read_masked_line() -> Result<String> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn write_uac_result_exclusive(result_file: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut f = opts
        .open(result_file)
        .with_context(|| format!("Create UAC result file {}", result_file.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn run_monitor_exec(target: &str, proxy: &str, work_dir: Option<&std::path::Path>, cmd: &[String]) {
    runtime_core::ensure_console_stdio_attached();
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Console::{SetConsoleOutputCP, SetConsoleTitleW};
        unsafe {
            SetConsoleOutputCP(65001);
        }
        let title: Vec<u16> = OsStr::new(&format!("AgDeck Monitor - {target}"))
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            SetConsoleTitleW(title.as_ptr());
        }
    }

    println!("============================================================");
    println!(" AgDeck TUN-Free Monitor ({target})");
    println!(" Proxy: {proxy}");
    println!("============================================================\n");

    let exit_code = if let Some((exe, args)) = cmd.split_first() {
        let mut proc = std::process::Command::new(exe);
        proc.args(args);
        if let Some(dir) = work_dir {
            proc.current_dir(dir);
        }
        match proc.status() {
            Ok(st) => {
                let code = st.code().unwrap_or(1);
                println!("\n[AgDeck Monitor] Process exited with status {code}.");
                code
            }
            Err(e) => {
                eprintln!("\n[AgDeck Monitor] Failed to start {exe}: {e}");
                1
            }
        }
    } else {
        eprintln!("[AgDeck Monitor] Missing command executable.");
        1
    };

    print!("Press Enter to close monitor window...");
    let _ = std::io::stdout().flush();
    let mut _pause = String::new();
    let _ = std::io::stdin().read_line(&mut _pause);
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

fn main() -> Result<()> {
    if let Some(code) = proxy_core::try_run_ssh_askpass_helper() {
        std::process::exit(code);
    }

    let cli = Cli::parse();

    // Handle hidden internal subprocesses first so they never initialize TUI/config unnecessarily.
    if let Some(Commands::MonitorExec {
        target,
        proxy,
        work_dir,
        cmd,
    }) = cli.command
    {
        run_monitor_exec(&target, &proxy, work_dir.as_deref(), &cmd);
        return Ok(());
    }

    if let Some(Commands::UacWorker {
        op,
        target,
        path,
        result_file,
        user_home,
        force,
    }) = cli.command
    {
        if let Some(home) = user_home {
            // Safe here: single-threaded process startup before spawning any worker threads.
            unsafe {
                std::env::set_var("AGDECK_INVOKING_USER_HOME", home);
            }
        }
        if std::fs::symlink_metadata(&result_file).is_ok() {
            bail!(
                "Refusing to overwrite pre-existing UAC result file: {}",
                result_file.display()
            );
        }
        let envelope = (|| -> Result<patcher_core::PatchReport> {
            let op_enum = PatchOp::parse(&op).context("Invalid UAC op")?;
            let kind = TargetKind::parse(&target).context("Invalid UAC target")?;
            execute_patch_op_direct(op_enum, kind, &path, force).map_err(Into::into)
        })();
        let payload = match envelope {
            Ok(report) => UacWorkerEnvelope {
                ok: true,
                report: Some(report),
                error: None,
            },
            Err(err) => UacWorkerEnvelope {
                ok: false,
                report: None,
                error: Some(err.to_string()),
            },
        };
        let bytes = serde_json::to_vec_pretty(&payload)?;
        write_uac_result_exclusive(&result_file, &bytes)?;
        return Ok(());
    }

    let paths = AppPaths::resolve(cli.data_dir.as_deref())?;
    paths.ensure_dirs()?;
    let _ = runtime_core::cleanup_stale_old_binaries(None);
    let mut config = AppConfig::load_or_default(&paths)?;
    let mut secrets = SecretStore::load_or_default(&paths)?;

    let lang_pref = cli.lang.as_deref().or(config.ui.language.as_deref());
    let i18n = I18n::load(lang_pref)?;

    let Some(cmd) = cli.command else {
        let relaunch = tui::run_tui(
            paths,
            cli.data_dir,
            config,
            secrets,
            i18n,
            cli.theme.as_deref(),
            cli.style.as_deref(),
        )?;
        if let Some(next) = relaunch {
            relaunch_updated_cli_in_place(&next)?;
        }
        return Ok(());
    };

    match cmd {
        Commands::Status {
            remote,
            refresh_patch,
        } => {
            let proxy = proxy_core::sample_live_status(&paths, &config, &secrets, remote);
            let active_keyring_email = account_core::read_active_email();
            let store = account_core::load_vault(&paths)?;
            let accounts_count = store.accounts.len();
            let mut cache = PatchCache::load_or_default(&paths.patch_cache_file());
            let overrides = target_patch_overrides(&config);
            let patch_targets = cache.inspect_all(&overrides, refresh_patch);
            cache.save(&paths.patch_cache_file());

            let update = runtime_core::UpdateCheckCache::load_cached(&paths);
            let status = UnifiedStatus {
                proxy,
                active_keyring_email,
                current_account_id: store.current_account_id,
                accounts_count,
                patch_targets,
                update,
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                if status.proxy.proxy_mode == ProxyMode::DirectLocal {
                    println!(
                        "Proxy   : Direct Local TUN-Free (http://127.0.0.1:{}, port_open={}) | routed_ip={:?}",
                        status.proxy.client.mixed_port,
                        status.proxy.mixed_port_open,
                        status.proxy.direct_ip
                    );
                } else {
                    println!(
                        "Proxy   : {} (127.0.0.1:{}, port_open={}) | route={} | guard=[{}]",
                        status.proxy.client.kind.display_name(),
                        status.proxy.client.mixed_port,
                        status.proxy.mixed_port_open,
                        status.proxy.client.route_state.as_str(),
                        status.proxy.guard_badge
                    );
                    if status.proxy.client.both_running {
                        eprintln!(
                            "[WARN] Both FlClash and Clash Verge Rev are running simultaneously; stop one or pin client_type."
                        );
                    }
                    println!(
                        "Exit    : {:?} | state={:?} | direct_ip={:?}",
                        status.proxy.active_exit.as_ref().map(|e| &e.name),
                        status.proxy.exit_state,
                        status.proxy.direct_ip
                    );
                }
                if let Some(current) = store.current_account() {
                    println!("AgDeck  : #{} {}", current.index, current.email);
                }
                println!(
                    "Keyring : {} (vault={} accounts)",
                    status.active_keyring_email.as_deref().unwrap_or("(empty)"),
                    status.accounts_count
                );
                if let Some(ref upd) = status.update
                    && upd.has_available_update()
                {
                    println!(
                        "Update  : {} available (current v{}) -> {}",
                        upd.display_latest_label().unwrap_or_default(),
                        upd.current_version,
                        upd.release_url
                    );
                }
                for t in &status.patch_targets {
                    let mut flags = Vec::new();
                    if let Some(ls) = t.bundled_loader_state {
                        flags.push(format!("loader={}", ls.as_str()));
                    }
                    if let Some(bs) = t.bundled_backend_state {
                        flags.push(format!("backend={}", bs.as_str()));
                    }
                    if t.backup_stale {
                        flags.push("backup=STALE".into());
                    }
                    let extra = if flags.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", flags.join(", "))
                    };
                    println!(
                        "Patch   : {:<22} elig={:<14} orch={:<14} path={}{}",
                        t.kind.display_name(),
                        t.eligibility_state.as_str(),
                        t.orchestrator_state.as_str(),
                        t.path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "(not found)".into()),
                        extra
                    );
                }
            }
        }
        Commands::Tray { action } => match action {
            TrayCmd::Status => {
                let st = runtime_core::inspect_tray_status(&paths);
                emit(&st, cli.json, |s| {
                    println!("running           = {}", s.running);
                    println!("running_outdated  = {}", s.running_outdated);
                    println!("autostart_enabled = {}", s.autostart_enabled);
                    println!("auto_start_tray   = {}", config.ui.auto_start_tray);
                    println!(
                        "tray_exe          = {}",
                        s.exe_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "(not found)".into())
                    );
                    if let Some(ref running_exe) = s.running_exe_path {
                        println!("running_tray_exe  = {}", running_exe.display());
                    }
                })?;
            }
            TrayCmd::Start => {
                let outcome =
                    runtime_core::ensure_tray_started(&paths, cli.data_dir.as_deref(), true)?;
                let st = runtime_core::inspect_tray_status(&paths);
                emit(&st, cli.json, |_| match outcome {
                    runtime_core::TrayStartOutcome::Started => {
                        println!("[OK] Started AgDeck system tray icon.");
                    }
                    runtime_core::TrayStartOutcome::ReplacedOutdated => {
                        println!(
                            "[OK] Replaced outdated AgDeck system tray icon with current build."
                        );
                    }
                    runtime_core::TrayStartOutcome::AlreadyUpToDate => {
                        println!("[OK] AgDeck system tray icon is already running (up to date).");
                    }
                })?;
            }
            TrayCmd::Stop => {
                let stopped = runtime_core::stop_tray_helper(&paths)?;
                let st = runtime_core::inspect_tray_status(&paths);
                emit(&st, cli.json, |_| {
                    if stopped {
                        println!("[OK] Stopped AgDeck system tray icon.");
                    } else {
                        println!("AgDeck system tray icon was not running.");
                    }
                })?;
            }
            TrayCmd::Autostart { state } => {
                let enable = match state.trim().to_ascii_lowercase().as_str() {
                    "on" | "true" | "1" | "enable" => true,
                    "off" | "false" | "0" | "disable" => false,
                    other => bail!("Invalid autostart state '{other}' (expected on | off)"),
                };
                runtime_core::set_tray_autostart(cli.data_dir.as_deref(), enable)?;
                let st = runtime_core::inspect_tray_status(&paths);
                emit(&st, cli.json, |s| {
                    println!(
                        "[OK] Sign-in tray autostart -> {}",
                        if s.autostart_enabled { "ON" } else { "OFF" }
                    );
                })?;
            }
        },
        Commands::Update { action } => match action {
            UpdateCmd::Check { force } => {
                let info = runtime_core::check_github_release_update(&paths, &config, force)?;
                emit(&info, cli.json, |u| {
                    println!("repo            = {}", runtime_core::GITHUB_REPO);
                    println!("current_version = v{}", u.current_version);
                    if u.no_release_yet {
                        println!("status          = No GitHub Release published yet");
                        println!("releases_url    = {}", u.release_url);
                    } else if u.has_available_update() {
                        println!(
                            "latest_version  = {} [UPDATE AVAILABLE]",
                            u.display_latest_label().unwrap_or_default()
                        );
                        if let Some(ref pub_at) = u.published_at {
                            println!("published_at    = {pub_at}");
                        }
                        println!("release_url     = {}", u.release_url);
                        if !u.assets.is_empty() {
                            println!("assets          = {} file(s)", u.assets.len());
                            for a in &u.assets {
                                println!("  - {} ({:.1} MB)", a.name, a.size as f64 / 1_048_576.0);
                            }
                        }
                        println!(
                            "hint            = Run `agdeck update apply` to auto-download & replace binaries"
                        );
                    } else if let Some(ref err) = u.last_error {
                        println!("status          = [CACHED ERROR] {err}");
                        println!("hint            = Run `agdeck update check --force` to retry");
                        println!("releases_url    = {}", u.release_url);
                    } else {
                        println!(
                            "latest_version  = {} [UP TO DATE]",
                            u.display_latest_label()
                                .unwrap_or_else(|| format!("v{}", u.current_version))
                        );
                        println!("release_url     = {}", u.release_url);
                    }
                    if let Some(ref via) = u.via_proxy {
                        println!("checked_via     = {via}");
                    }
                })?;
            }
            UpdateCmd::Apply {
                force,
                no_restart_tray,
            } => {
                if !cli.json {
                    eprintln!(
                        "Checking GitHub Releases ({}) and downloading latest package...",
                        runtime_core::GITHUB_REPO
                    );
                }
                let opts = runtime_core::UpdateApplyOptions {
                    force_reinstall: force,
                    allow_cargo_dir: force,
                    restart_tray: !no_restart_tray,
                    custom_data_dir: cli.data_dir.clone(),
                    override_current_exe: None,
                };
                let rep = runtime_core::apply_github_release_update(&paths, &config, &opts)?;
                emit(&rep, cli.json, |r| {
                    if !r.updated {
                        println!(
                            "[OK] Already on the latest release: v{} (GitHub latest: {})",
                            r.previous_version, r.target_tag
                        );
                        println!("     Pass `--force` to re-download and reinstall.");
                    } else {
                        println!(
                            "[OK] Updated AgDeck v{} -> {}",
                            r.previous_version, r.target_tag
                        );
                        if let Some(ref asset) = r.asset_name {
                            println!(
                                "     Asset   : {} ({:.2} MB, via {})",
                                asset,
                                r.asset_size as f64 / 1_048_576.0,
                                r.via_proxy.as_deref().unwrap_or("direct")
                            );
                        }
                        if let Some(ref sha) = r.sha256 {
                            println!(
                                "     SHA-256 : {} ({})",
                                sha,
                                if r.sha256_verified {
                                    "verified"
                                } else {
                                    "unverified — no manifest published"
                                }
                            );
                        }
                        for f in &r.replaced_files {
                            println!("     Replaced: {}", f.display());
                        }
                        if r.tray_restarted {
                            println!("     Tray    : Restarted system tray helper with new build");
                        } else if r.tray_was_running && no_restart_tray {
                            println!("     Tray    : Stopped previous tray (--no-restart-tray)");
                        }
                    }
                    for w in &r.warnings {
                        eprintln!("[WARN] {w}");
                    }
                })?;
            }
            UpdateCmd::Open => {
                let cached = runtime_core::UpdateCheckCache::load_cached(&paths);
                let url = runtime_core::open_release_page(
                    cached.as_ref().map(|u| u.release_url.as_str()),
                )?;
                let payload = serde_json::json!({ "opened_url": url });
                emit(&payload, cli.json, |_| {
                    println!("[OK] Opened release page: {url}");
                })?;
            }
        },
        Commands::Config { action } => match action {
            ConfigCmd::Show => {
                emit(&config, cli.json, |c| {
                    println!("proxy_mode           = {}", c.proxy.mode.as_str());
                    println!("client_type          = {:?}", c.proxy.client_type);
                    println!("mixed_port           = {:?}", c.proxy.mixed_port);
                    println!("active_exit_id       = {:?}", c.proxy.active_exit_id);
                    println!("auto_reconnect_exit  = {}", c.proxy.auto_reconnect_exit);
                    println!("guard_badge          = [{}]", c.proxy.guard_badge());
                    println!("pin_shared_saas      = {}", c.proxy.pin_shared_saas);
                    println!("disable_telemetry    = {}", c.targets.disable_telemetry);
                    println!("bypass_telemetry     = {}", c.proxy.bypass_telemetry);
                    println!("turbo_auto_confirm   = {}", c.targets.turbo_auto_confirm);
                    println!("auto_check_updates   = {}", c.ui.auto_check_updates);
                    println!("force_http1          = {}", c.targets.force_http1);
                    println!(
                        "hot_switch_kill_ls   = {}",
                        c.targets.hot_switch_kill_ls_only
                    );
                    println!(
                        "quota_refresh_mins   = {}",
                        c.quota.auto_refresh_interval_mins
                    );
                    println!("account_sort         = {}", c.quota.account_sort.as_str());
                    println!(
                        "hub_user_agent       = {:?}",
                        c.quota.hub_user_agent_override
                    );
                    println!("flclash_exe          = {:?}", c.proxy.flclash_exe);
                    println!("clash_verge_exe      = {:?}", c.proxy.clash_verge_exe);
                    println!("clash_verge_home     = {:?}", c.proxy.clash_verge_home);
                    println!("antigravity_app_exe  = {:?}", c.targets.antigravity_app_exe);
                    println!("antigravity_ide_exe  = {:?}", c.targets.antigravity_ide_exe);
                    println!("agy_exe              = {:?}", c.targets.agy_exe);
                    println!("vscode_extension_js  = {:?}", c.targets.vscode_extension_js);
                })?;
            }
            ConfigCmd::Set(args) => {
                let cli::ConfigSetArgs {
                    proxy_mode,
                    client_type,
                    mixed_port,
                    auto_reconnect_exit,
                    force_http1,
                    disable_telemetry,
                    bypass_telemetry,
                    turbo_auto_confirm,
                    hot_switch,
                    auto_check_updates,
                    quota_refresh_mins,
                    account_sort,
                    flclash_exe,
                    clash_verge_exe,
                    clash_verge_home,
                    app_exe,
                    ide_exe,
                    agy_exe,
                    vscode_js,
                } = *args;
                let parsed_pm = match proxy_mode {
                    Some(pm) => Some(ProxyMode::parse_strict(&pm)?),
                    None => None,
                };
                let parsed_ct = match client_type {
                    Some(ct) => Some(ClientType::parse_strict(&ct)?),
                    None => None,
                };
                let parsed_sort = match account_sort {
                    Some(s) => Some(AccountSortMode::parse_strict(&s)?),
                    None => None,
                };
                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                if let Some(pm) = parsed_pm {
                    config.proxy.mode = pm;
                }
                if let Some(ct) = parsed_ct {
                    config.proxy.client_type = ct;
                }
                if let Some(mp) = mixed_port {
                    config.proxy.mixed_port = (mp > 0).then_some(mp);
                }
                if let Some(v) = auto_reconnect_exit {
                    config.proxy.auto_reconnect_exit = v;
                    if v {
                        proxy_core::reset_auto_reconnect_backoff(&paths);
                    }
                }
                let prev_bypass_telemetry = config.proxy.bypass_telemetry;
                if let Some(v) = force_http1 {
                    config.targets.force_http1 = v;
                }
                if let Some(v) = disable_telemetry {
                    config.targets.disable_telemetry = v;
                    if bypass_telemetry.is_none() {
                        config.proxy.bypass_telemetry = v;
                    }
                }
                if let Some(v) = bypass_telemetry {
                    config.proxy.bypass_telemetry = v;
                }
                if let Some(v) = turbo_auto_confirm {
                    config.targets.turbo_auto_confirm = v;
                }
                if let Some(v) = hot_switch {
                    config.targets.hot_switch_kill_ls_only = v;
                }
                if let Some(v) = auto_check_updates {
                    config.ui.auto_check_updates = v;
                }
                if let Some(mins) = quota_refresh_mins {
                    config.quota.auto_refresh_interval_mins = mins;
                }
                if let Some(sort) = parsed_sort {
                    config.quota.account_sort = sort;
                }
                if let Some(v) = flclash_exe {
                    config.proxy.flclash_exe = v;
                }
                if let Some(v) = clash_verge_exe {
                    config.proxy.clash_verge_exe = v;
                }
                if let Some(v) = clash_verge_home {
                    config.proxy.clash_verge_home = v;
                }
                if let Some(v) = app_exe {
                    config.targets.antigravity_app_exe = v;
                }
                if let Some(v) = ide_exe {
                    config.targets.antigravity_ide_exe = v;
                }
                if let Some(v) = agy_exe {
                    config.targets.agy_exe = v;
                }
                if let Some(v) = vscode_js {
                    config.targets.vscode_extension_js = v;
                }
                config.save(&paths)?;
                if config.targets.disable_telemetry && disable_telemetry == Some(true) {
                    let app_p = find_antigravity_app_exe(&config.targets.antigravity_app_exe);
                    let ide_p = find_antigravity_ide_exe(&config.targets.antigravity_ide_exe);
                    let _ = account_core::sync_client_telemetry_opt_out(
                        account_core::CredentialTargetScope::All,
                        app_p.as_deref(),
                        ide_p.as_deref(),
                        None,
                    );
                }
                if let Some(turbo) = turbo_auto_confirm {
                    let rep = account_core::sync_client_turbo_mode(
                        account_core::CredentialTargetScope::All,
                        turbo,
                        None,
                    );
                    for w in rep.warnings {
                        eprintln!("[WARN] {w}");
                    }
                }
                if config.proxy.bypass_telemetry != prev_bypass_telemetry {
                    let ctx = proxy_core::resolve_client_context(&config.proxy);
                    if ctx.route_state == proxy_core::RouteState::On
                        && config.active_exit().is_some_and(|e| e.is_configured())
                    {
                        secrets = SecretStore::load_or_default(&paths)?;
                        if let Err(e) = proxy_core::install_rules_only(&config, &secrets) {
                            eprintln!(
                                "[WARN] Config saved, but live Fail-Closed rule reload failed: {e}"
                            );
                        }
                    }
                }
                append_runtime_log(&paths, "Updated config.toml via `agdeck config set`");
                emit(&config, cli.json, |_| {
                    println!(
                        "[OK] Configuration saved to {}",
                        paths.config_file().display()
                    );
                })?;
            }
        },
        Commands::Exit { action } => match action {
            ExitCmd::Enable { id, takeover_ssh } => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                secrets = SecretStore::load_or_default(&paths)?;
                // Resolve override exit WITHOUT mutating active_exit_id until enable_exit_flow succeeds.
                let override_exit = match id.as_deref() {
                    Some(target_id) => Some(
                        config
                            .find_exit(target_id)
                            .cloned()
                            .with_context(|| format!("Exit profile '{target_id}' not found"))?,
                    ),
                    None => None,
                };
                let rep = if takeover_ssh {
                    proxy_core::takeover_external_ssh_and_enable_exit_flow(
                        &paths,
                        &config,
                        &secrets,
                        override_exit.as_ref(),
                    )?
                } else {
                    proxy_core::enable_exit_flow(&paths, &config, &secrets, override_exit.as_ref())?
                };
                if let Some(ref target) = override_exit {
                    config.set_active_exit(&target.id)?;
                    config.save(&paths)?;
                }
                append_runtime_log(
                    &paths,
                    &format!("exit enable -> direct_ip={:?}", rep.direct_ip),
                );
                emit(&rep, cli.json, |r| {
                    for l in &r.logs {
                        println!("  {l}");
                    }
                })?;
            }
            ExitCmd::Disable => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                let rep = proxy_core::disable_exit_flow(&paths, &config)?;
                append_runtime_log(&paths, "exit disable");
                emit(&rep, cli.json, |r| {
                    for l in &r.logs {
                        println!("  {l}");
                    }
                })?;
            }
            ExitCmd::RulesOnly => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                secrets = SecretStore::load_or_default(&paths)?;
                let rep = proxy_core::install_rules_only(&config, &secrets)?;
                if !config.active_exit().is_some_and(|e| {
                    matches!(
                        proxy_core::quick_exit_state(&paths, e),
                        proxy_core::ExitLinkState::Listening | proxy_core::ExitLinkState::Connected
                    )
                }) {
                    let _ = proxy_core::set_armed_exit(&paths, None);
                }
                append_runtime_log(&paths, "exit rules-only");
                emit(&rep, cli.json, |r| {
                    for l in &r.logs {
                        println!("  {l}");
                    }
                })?;
            }
            ExitCmd::RestoreAll => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                let rep = proxy_core::restore_all_flow(&paths, &config)?;
                append_runtime_log(&paths, "exit restore-all");
                emit(&rep, cli.json, |r| {
                    for l in &r.logs {
                        println!("  {l}");
                    }
                })?;
            }
            ExitCmd::List => {
                emit(&config.exits, cli.json, |list| {
                    for e in list {
                        let active = config
                            .proxy
                            .active_exit_id
                            .as_deref()
                            .is_some_and(|a| a.eq_ignore_ascii_case(&e.id));
                        println!(
                            "{} {:<16} {:<18} [{}] {}",
                            if active { "*" } else { " " },
                            e.id,
                            e.name,
                            e.mode.as_str(),
                            e.display_endpoint()
                        );
                    }
                })?;
            }
            ExitCmd::Use { id_or_name } => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                let hit = config.set_active_exit(&id_or_name)?;
                config.save(&paths)?;
                append_runtime_log(&paths, &format!("exit use -> {}", hit.id));
                emit(&hit, cli.json, |e| {
                    println!("[OK] Active exit -> {} ({})", e.name, e.display_endpoint());
                })?;
            }
            ExitCmd::AddSsh {
                id,
                name,
                host,
                port,
                user,
                local_port,
                with_password,
                clear_pass,
            } => {
                let id = id.trim().to_string();
                let name = name.trim().to_string();
                if id.is_empty() || name.is_empty() {
                    bail!("SSH exit --id and --name cannot be empty");
                }
                if port == 0 || local_port == 0 {
                    bail!("SSH exit --port and --local-port must be 1..=65535");
                }
                proxy_core::tunnel::validate_ssh_user(&user)?;
                proxy_core::tunnel::validate_ssh_host(&host)?;

                let secret_key = exit_ssh_pass_key(&id);
                let final_pass: Option<String> = if clear_pass {
                    Some(String::new())
                } else if let Ok(env_val) = std::env::var("AGDECK_SSH_PASS")
                    && !env_val.is_empty()
                {
                    Some(env_val)
                } else if with_password {
                    let has_existing = secrets.get(&secret_key).is_some();
                    let label = if has_existing {
                        "SSH password (leave empty to keep existing; use --clear-pass to remove)"
                    } else {
                        "SSH password (encrypted via DPAPI for automated key-push & login)"
                    };
                    let entered = resolve_secret_input(None, "AGDECK_SSH_PASS", label, true)?;
                    (!entered.is_empty()).then_some(entered)
                } else {
                    None
                };

                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                secrets = SecretStore::load_or_default(&paths)?;

                let mut profile = ExitProfile::default_ssh(&id, name);
                profile.host = host;
                profile.port = port;
                profile.user = user;
                profile.local_port = local_port;
                if let Some(p) = final_pass {
                    if p.is_empty() {
                        secrets.remove(&secret_key);
                        profile.has_secret = false;
                    } else {
                        secrets.set(&secret_key, p);
                        profile.has_secret = true;
                    }
                    secrets.save(&paths)?;
                } else {
                    profile.has_secret = secrets.get(&secret_key).is_some();
                }

                config.upsert_exit(profile.clone());
                config.save(&paths)?;
                emit(&profile, cli.json, |e| {
                    println!(
                        "[OK] Saved SSH exit '{}' ({}, password_saved={})",
                        e.name,
                        e.display_endpoint(),
                        e.has_secret
                    );
                })?;
            }
            ExitCmd::AddSocks5 {
                id,
                name,
                host,
                port,
                user,
                pass,
                clear_pass,
            } => {
                let id = id.trim().to_string();
                let name = name.trim().to_string();
                if id.is_empty() || name.is_empty() {
                    bail!("SOCKS5 exit --id and --name cannot be empty");
                }
                if port == 0 {
                    bail!("SOCKS5 exit --port must be 1..=65535");
                }
                proxy_core::tunnel::validate_ssh_host(&host)?;

                let secret_key = exit_socks_pass_key(&id);
                // Preserve existing saved secret unless `--clear-pass`, explicit `--pass`,
                // `AGDECK_SOCKS_PASS`, or non-empty interactive TTY entry is supplied.
                let final_pass: Option<String> = if clear_pass {
                    Some(String::new())
                } else if let Some(p) = pass {
                    Some(p)
                } else if !user.is_empty() {
                    if let Ok(env_val) = std::env::var("AGDECK_SOCKS_PASS") {
                        (!env_val.is_empty()).then_some(env_val)
                    } else if std::io::stdin().is_terminal() {
                        let has_existing = secrets.get(&secret_key).is_some();
                        let label = if has_existing {
                            "SOCKS5 password (leave empty to keep existing; use --clear-pass to remove)"
                        } else {
                            "SOCKS5 password (leave empty for none)"
                        };
                        let entered = resolve_secret_input(None, "AGDECK_SOCKS_PASS", label, true)?;
                        (!entered.is_empty()).then_some(entered)
                    } else {
                        None
                    }
                } else {
                    None
                };

                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                secrets = SecretStore::load_or_default(&paths)?;

                let mut profile = ExitProfile::default_socks5(&id, name);
                profile.host = host;
                profile.port = port;
                profile.user = user;

                if let Some(p) = final_pass {
                    if p.is_empty() {
                        secrets.remove(&secret_key);
                        profile.has_secret = false;
                    } else {
                        secrets.set(&secret_key, p);
                        profile.has_secret = true;
                    }
                    secrets.save(&paths)?;
                } else {
                    profile.has_secret = secrets.get(&secret_key).is_some();
                }

                config.upsert_exit(profile.clone());
                config.save(&paths)?;
                emit(&profile, cli.json, |e| {
                    println!(
                        "[OK] Saved SOCKS5 exit '{}' ({}, secret={})",
                        e.name,
                        e.display_endpoint(),
                        e.has_secret
                    );
                })?;
            }
            ExitCmd::Remove { id } => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                secrets = SecretStore::load_or_default(&paths)?;
                let removed = config.remove_exit(&id);
                if removed {
                    proxy_core::disarm_exit_if_matching(&paths, &id);
                    secrets.remove(&exit_socks_pass_key(&id));
                    secrets.remove(&exit_ssh_pass_key(&id));
                    secrets.save(&paths)?;
                    config.save(&paths)?;
                }
                let payload = serde_json::json!({ "id": id, "removed": removed });
                emit(&payload, cli.json, |_| {
                    println!("[OK] removed={removed}");
                })?;
            }
            ExitCmd::Pin {
                google,
                claude,
                chatgpt,
                shared_saas,
            } => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                secrets = SecretStore::load_or_default(&paths)?;
                if let Some(v) = google {
                    config.proxy.pin_google = v;
                }
                if let Some(v) = claude {
                    config.proxy.pin_claude = v;
                }
                if let Some(v) = chatgpt {
                    config.proxy.pin_chatgpt = v;
                }
                if let Some(v) = shared_saas {
                    config.proxy.pin_shared_saas = v;
                }
                let ctx = proxy_core::resolve_client_context(&config.proxy);
                if ctx.route_state == proxy_core::RouteState::On
                    && !config.proxy.pin_google
                    && !config.proxy.pin_claude
                    && !config.proxy.pin_chatgpt
                {
                    bail!(
                        "Cannot disable all AI service pins (Google/Claude/ChatGPT) while Fail-Closed rules are active. Keep at least one pin or run `agdeck exit restore-all` first."
                    );
                }
                config.save(&paths)?;
                let mut synced = false;
                if ctx.route_state == proxy_core::RouteState::On
                    && config.active_exit().is_some_and(|e| e.is_configured())
                {
                    proxy_core::install_rules_only(&config, &secrets).context(
                        "Pin settings saved to config.toml, but live Fail-Closed rule reload failed",
                    )?;
                    synced = true;
                }
                let payload = serde_json::json!({
                    "proxy": &config.proxy,
                    "live_rules_reloaded": synced,
                });
                emit(&payload, cli.json, |_| {
                    println!(
                        "[OK] Pins updated: guard=[{}] (shared_saas={}, live_reloaded={})",
                        config.proxy.guard_badge(),
                        config.proxy.pin_shared_saas,
                        synced
                    );
                })?;
            }
            ExitCmd::Probe => {
                let ctx = proxy_core::resolve_client_context(&config.proxy);
                let sum = if config.proxy.mode == ProxyMode::DirectLocal {
                    proxy_core::run_local_proxy_probes(ctx.mixed_port)
                } else {
                    let exit = config.active_exit().context("No active exit configured")?;
                    let pass = secrets.get(&exit_socks_pass_key(&exit.id));
                    proxy_core::run_concurrent_probes(exit, pass, &config.proxy, ctx.mixed_port)
                };
                emit(&sum, cli.json, |s| {
                    for svc in &s.services {
                        println!(
                            "  {:<10}: {} ({})",
                            svc.service, svc.status_code, svc.detail
                        );
                    }
                    if config.proxy.mode == ProxyMode::DirectLocal {
                        println!(
                            "  Local Proxy=127.0.0.1:{} | Routed IP={:?} | Reachable={}",
                            ctx.mixed_port, s.routed_exit_ip, s.consistent
                        );
                    } else {
                        println!(
                            "  Direct IP={:?} | Routed IP={:?} | Consistent={}",
                            s.direct_exit_ip, s.routed_exit_ip, s.consistent
                        );
                    }
                    for w in &s.warnings {
                        eprintln!("  [WARN] {w}");
                    }
                })?;
            }
            ExitCmd::AiCheck { args } => {
                let ctx = proxy_core::resolve_client_context(&config.proxy);
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let out = proxy_core::run_ipforai_check(ctx.mixed_port, &refs)?;
                let payload = serde_json::json!({
                    "mixed_port": ctx.mixed_port,
                    "output": proxy_core::strip_ansi_escapes(&out),
                });
                emit(&payload, cli.json, |_| {
                    println!("{out}");
                })?;
            }
            ExitCmd::InitSshKey { push } => {
                let saved_ssh_pass = config
                    .active_exit()
                    .filter(|e| e.mode == ExitMode::Ssh && e.is_configured())
                    .and_then(|e| secrets.get(&exit_ssh_pass_key(&e.id)).map(str::to_string))
                    .filter(|s| !s.is_empty());
                if push && cli.json && saved_ssh_pass.is_none() {
                    bail!(
                        "`init-ssh-key --push` requires a saved SSH password or interactive TTY input and cannot be combined with `--json`"
                    );
                }
                let kp = proxy_core::ensure_ssh_keypair()?;
                let mut pushed = false;
                let mut key_login_ok = None;
                if push {
                    let exit = config
                        .active_exit()
                        .filter(|e| e.mode == ExitMode::Ssh && e.is_configured())
                        .context("Active exit must be a configured SSH profile to push key")?;
                    if proxy_core::test_ssh_key_login(exit)? {
                        key_login_ok = Some(true);
                    } else {
                        if let Some(ref pw) = saved_ssh_pass {
                            proxy_core::push_ssh_pubkey_with_password(exit, pw)?;
                        } else {
                            proxy_core::push_ssh_pubkey_interactive(exit)?;
                        }
                        pushed = true;
                        key_login_ok = Some(proxy_core::test_ssh_key_login(exit)?);
                    }
                }
                let payload = serde_json::json!({
                    "key_path": kp,
                    "pushed": pushed,
                    "key_login_ok": key_login_ok,
                });
                emit(&payload, cli.json, |_| {
                    println!("[OK] SSH key ready at {}", kp.display());
                    if push {
                        println!("     pushed={pushed} passwordless_login_ok={key_login_ok:?}");
                    }
                })?;
            }
        },
        Commands::Account { action } => match action {
            AccountCmd::List => {
                #[derive(Serialize)]
                struct AccountListEntryJson {
                    #[serde(flatten)]
                    account: AccountPublicView,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    quota: Option<AccountQuotaSnapshot>,
                }
                #[derive(Serialize)]
                struct AccountListJson {
                    version: u32,
                    current_account_id: Option<u32>,
                    accounts: Vec<AccountListEntryJson>,
                }
                let store = account_core::load_vault(&paths)?;
                let cache = QuotaCacheFile::load_or_default(&paths);
                let active = store
                    .current_account()
                    .map(|account| account.email.clone())
                    .or_else(account_core::read_active_email);
                let now_ts = chrono::Utc::now().timestamp();
                let payload = AccountListJson {
                    version: store.version,
                    current_account_id: store.current_account_id,
                    accounts: store
                        .accounts
                        .iter()
                        .map(|a| AccountListEntryJson {
                            quota: cache.get(&a.email).cloned(),
                            account: AccountPublicView::from_record(a),
                        })
                        .collect(),
                };
                emit(&payload, cli.json, |s| {
                    for entry in &s.accounts {
                        let a = &entry.account;
                        let mark = if active
                            .as_deref()
                            .is_some_and(|e| e.eq_ignore_ascii_case(&a.email))
                        {
                            "*"
                        } else {
                            " "
                        };
                        let q_str = entry
                            .quota
                            .as_ref()
                            .map(|q| q.dual_window_summary(false, now_ts))
                            .unwrap_or_else(|| "--".into());
                        println!(
                            "{mark} #{:<2} {:<30} alias={:<10} exit={:<12} [{}] ({})  {}",
                            a.index,
                            a.email,
                            a.alias.as_deref().unwrap_or("-"),
                            a.bound_exit_id.as_deref().unwrap_or("global"),
                            a.client_kind.as_str(),
                            a.token_status,
                            q_str
                        );
                    }
                })?;
            }
            AccountCmd::Show => {
                let raw = account_core::read_windows_credential(account_core::KEYRING_TARGET)?;
                let summary = raw.as_deref().map(account_core::summarize_credential);
                emit(&summary, cli.json, |s| match s {
                    Some(sum) => {
                        println!(
                            "Keyring {}: email={:?} expiry={:?} refresh={:?} bytes={}",
                            account_core::KEYRING_TARGET,
                            sum.email,
                            sum.expiry,
                            sum.refresh_token_prefix,
                            sum.raw_length
                        );
                        if sum.unparsed {
                            eprintln!("[WARN] Keyring payload is not valid JSON");
                        }
                    }
                    None => println!("No credential stored at {}", account_core::KEYRING_TARGET),
                })?;
            }
            AccountCmd::Capture { alias, offline } => {
                let rep = runtime_core::capture_or_import_local_accounts(
                    &paths,
                    &config,
                    &secrets,
                    None,
                    alias.as_deref(),
                    offline,
                )?;
                let primary = rep.imported[0].clone();
                let missing_refresh = primary.refresh_token.is_none();
                let quota_snap = if offline {
                    Err(runtime_core::RuntimeError::NotFound("offline".into()))
                } else {
                    refresh_single_account_quota(&paths, &config, &secrets, &primary.email)
                };
                for acc in &rep.imported {
                    append_runtime_log(
                        &paths,
                        &format!("account capture -> #{} {}", acc.index, acc.email),
                    );
                }
                let view = AccountPublicView::from_record(&primary);
                emit(&view, cli.json, |v| {
                    for line in &rep.logs {
                        println!("  {line}");
                    }
                    if rep.imported.len() > 1 {
                        println!(
                            "[OK] Imported {} local accounts into encrypted vault (primary: #{} {})",
                            rep.imported.len(),
                            v.index,
                            v.email
                        );
                    } else {
                        println!(
                            "[OK] Captured active account #{} {} into encrypted vault",
                            v.index, v.email
                        );
                    }
                    if !offline {
                        print_initial_quota(&quota_snap);
                    }
                    if missing_refresh {
                        eprintln!(
                            "[WARN] Captured entry has no refresh_token; offline switching requires OAuth re-login."
                        );
                    }
                })?;
            }
            AccountCmd::Switch {
                query,
                no_keyring,
                no_files,
                no_vscdb,
                no_device,
                offline,
                kill,
                no_launch,
                monitor,
                target,
            } => {
                let lt = if target.trim().is_empty() || target.trim().eq_ignore_ascii_case("auto") {
                    runtime_core::resolve_smart_switch_target(None, &config)
                } else {
                    LaunchTarget::parse(&target)
                        .context("Invalid switch target (expected auto | app | ide | cli)")?
                };
                let opts = SwitchOptions {
                    write_keyring: !no_keyring,
                    write_files: !no_files,
                    write_vscdb: !no_vscdb,
                    write_device: !no_device,
                    offline,
                    hot_kill_ls_only: kill || config.targets.hot_switch_kill_ls_only,
                    no_launch,
                    monitor_window: monitor,
                    target: lt,
                };
                let q_str = query.unwrap_or_default();
                let rep = switch_account_fail_closed(&paths, &mut config, &secrets, &q_str, &opts)?;
                append_runtime_log(
                    &paths,
                    &format!(
                        "account switch ({}) -> #{} {}",
                        lt.as_str(),
                        rep.account_index,
                        rep.email
                    ),
                );
                emit(&rep, cli.json, |r| {
                    for l in &r.logs {
                        println!("  {l}");
                    }
                    let mode_tag = if lt == LaunchTarget::Cli {
                        " [agy CLI]"
                    } else if r.hot_switched {
                        " [hot-switch]"
                    } else {
                        ""
                    };
                    let note = r
                        .quota_summary
                        .as_ref()
                        .map(|summary| format!("  ({summary})"))
                        .unwrap_or_default();
                    println!(
                        "[OK] Switched to #{} {}{mode_tag}{note}",
                        r.account_index, r.email
                    );
                })?;
            }
            AccountCmd::Login {
                client,
                timeout,
                manual,
            } => {
                let mixed_port = verify_fail_closed_gate(&paths, &config)?;
                let kind =
                    OAuthClientKind::parse_strict(&client).map_err(|e| anyhow::anyhow!(e))?;
                let auto_found = runtime_core::ensure_oauth_clients_available(
                    &paths,
                    &config,
                    &mut secrets,
                    Some(kind),
                );
                if !auto_found.is_empty() && !cli.json {
                    println!(
                        "[OK] Auto-discovered OAuth client credentials from local Antigravity installation."
                    );
                }
                let creds = account_core::resolve_oauth_client(kind, &secrets)?;
                let rec = if manual {
                    let session = account_core::PreparedOAuthSession::start(kind, creds)?;
                    if !cli.json {
                        println!(
                            "Open this URL in any browser (local callback {} is also listening):\n  {}\n",
                            session.redirect_uri, session.auth_url
                        );
                        eprint!(
                            "Or paste the redirected callback URL / authorization code here and press Enter: "
                        );
                        let _ = std::io::stderr().flush();
                    }
                    let (tx, rx) = std::sync::mpsc::channel::<String>();
                    std::thread::spawn(move || {
                        let mut line = String::new();
                        if std::io::stdin().read_line(&mut line).is_ok() {
                            let trimmed = line.trim().to_string();
                            if !trimmed.is_empty() {
                                let _ = tx.send(trimmed);
                            }
                        }
                    });
                    let code = session.wait_for_code(timeout, Some(&rx), None)?;
                    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
                    session.exchange_code(&code, &proxy_url)?
                } else {
                    account_core::run_oauth_login_via_proxy(
                        kind,
                        &creds,
                        mixed_port,
                        timeout,
                        |url, redir| {
                            if !cli.json {
                                println!(
                                    "Open browser to authorize (callback {redir}):\n  {url}\n"
                                );
                            }
                        },
                    )?
                };
                let saved = {
                    let _lock = app_core::acquire_process_lock(&paths)?;
                    let mut store = account_core::load_vault(&paths)?;
                    let saved = store.upsert_and_get(rec).clone();
                    account_core::save_vault(&paths, &store)?;
                    saved
                };
                let quota_snap =
                    refresh_single_account_quota(&paths, &config, &secrets, &saved.email);
                append_runtime_log(
                    &paths,
                    &format!("account login -> #{} {}", saved.index, saved.email),
                );
                let view = AccountPublicView::from_record(&saved);
                emit(&view, cli.json, |r| {
                    println!(
                        "[OK] Saved account #{} {} into encrypted local vault",
                        r.index, r.email
                    );
                    print_initial_quota(&quota_snap);
                })?;
            }
            AccountCmd::ImportToken {
                client,
                alias,
                stdin,
            } => {
                let mixed_port = verify_fail_closed_gate(&paths, &config)?;
                let kind =
                    OAuthClientKind::parse_strict(&client).map_err(|e| anyhow::anyhow!(e))?;
                let raw_rt = if stdin {
                    let mut buf = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)?;
                    let trimmed = buf.trim().to_string();
                    if trimmed.is_empty() {
                        bail!("No refresh_token received from stdin");
                    }
                    trimmed
                } else {
                    resolve_secret_input(
                        None,
                        "AGDECK_REFRESH_TOKEN",
                        "Google OAuth refresh_token",
                        false,
                    )?
                };
                let proxy_url = format!("http://127.0.0.1:{mixed_port}");
                let _ = runtime_core::ensure_oauth_clients_available(
                    &paths,
                    &config,
                    &mut secrets,
                    Some(kind),
                );
                let tokens = account_core::extract_refresh_tokens_from_input(&raw_rt);
                if tokens.is_empty() {
                    bail!("No valid refresh_token found in input");
                }

                let mut imported_records = Vec::new();
                let mut import_errors = Vec::new();
                let single_alias = (tokens.len() == 1)
                    .then(|| alias.filter(|s| !s.trim().is_empty()))
                    .flatten();

                for token in &tokens {
                    match account_core::import_account_from_refresh_token(
                        token, kind, &secrets, &proxy_url,
                    ) {
                        Ok(mut rec) => {
                            if let Some(ref a) = single_alias {
                                rec.alias = Some(a.trim().to_string());
                            }
                            let saved = {
                                let _lock = app_core::acquire_process_lock(&paths)?;
                                let mut store = account_core::load_vault(&paths)?;
                                let saved = store.upsert_and_get(rec).clone();
                                account_core::save_vault(&paths, &store)?;
                                saved
                            };
                            append_runtime_log(
                                &paths,
                                &format!(
                                    "account import-token -> #{} {}",
                                    saved.index, saved.email
                                ),
                            );
                            imported_records.push(saved);
                        }
                        Err(e) => import_errors.push(e.to_string()),
                    }
                }

                if imported_records.is_empty() {
                    bail!(
                        "Failed to import refresh_token(s): {}",
                        import_errors.join("; ")
                    );
                }

                if imported_records.len() == 1 && tokens.len() == 1 {
                    let saved = &imported_records[0];
                    let quota_snap =
                        refresh_single_account_quota(&paths, &config, &secrets, &saved.email);
                    let view = AccountPublicView::from_record(saved);
                    emit(&view, cli.json, |r| {
                        println!(
                            "[OK] Imported account #{} {} ({}) into encrypted local vault",
                            r.index,
                            r.email,
                            r.client_kind.as_str()
                        );
                        print_initial_quota(&quota_snap);
                    })?;
                } else {
                    let views: Vec<AccountPublicView> = imported_records
                        .iter()
                        .map(AccountPublicView::from_record)
                        .collect();
                    let _ = refresh_all_accounts_quota(&paths, &config, &secrets, true);
                    emit(&views, cli.json, |vs| {
                        println!(
                            "[OK] Batch imported {}/{} account(s) into encrypted local vault:",
                            vs.len(),
                            tokens.len()
                        );
                        for v in vs {
                            println!("  #{} {} ({})", v.index, v.email, v.client_kind.as_str());
                        }
                        for err in &import_errors {
                            eprintln!("  [WARN] Skipped token: {err}");
                        }
                    })?;
                }
            }
            AccountCmd::Quota {
                query,
                all,
                refresh,
            } => {
                if !all && let Some(q) = query {
                    let snap = if refresh {
                        refresh_single_account_quota(&paths, &config, &secrets, &q)?
                    } else {
                        let store = account_core::load_vault(&paths)?;
                        let acc = store
                            .find(&q)
                            .map_err(|e| anyhow::anyhow!(e))?
                            .with_context(|| format!("Account not found: {q}"))?;
                        let cache = QuotaCacheFile::load_or_default(&paths);
                        cache.get(&acc.email).cloned().ok_or_else(|| {
                            anyhow::anyhow!(
                                "No cached quota for {}; pass --refresh to fetch live via proxy",
                                acc.email
                            )
                        })?
                    };
                    emit(&snap, cli.json, |s| {
                        print_quota_snapshot_detail(s);
                    })?;
                } else if refresh {
                    let rep = refresh_all_accounts_quota(&paths, &config, &secrets, true)?;
                    let store = account_core::load_vault(&paths)?;
                    emit(&rep, cli.json, |r| {
                        for l in &r.logs {
                            println!("  {l}");
                        }
                        println!(
                            "[OK] Quota refresh finished: refreshed={} skipped_inactive_exit={} failed={}",
                            r.refreshed, r.skipped_inactive_exit, r.failed
                        );
                        print_quota_cache_table(&store, &r.cache);
                    })?;
                } else {
                    let store = account_core::load_vault(&paths)?;
                    let cache = QuotaCacheFile::load_or_default(&paths);
                    emit(&cache, cli.json, |c| {
                        print_quota_cache_table(&store, c);
                    })?;
                }
            }
            AccountCmd::ProbeBan { query } => {
                let rep = probe_single_account_ban(&paths, &config, &secrets, &query)?;
                append_runtime_log(
                    &paths,
                    &format!("account probe-ban -> {} ({})", rep.email, rep.outcome),
                );
                emit(&rep, cli.json, |r| {
                    println!(
                        "[{}] {} -> {}",
                        r.outcome.to_ascii_uppercase(),
                        r.email,
                        r.detail
                    );
                    if let Some(url) = &r.appeal_url {
                        println!("  Action URL: {url}");
                    }
                })?;
            }
            AccountCmd::Device { action } => {
                let app_exe = find_antigravity_app_exe(&config.targets.antigravity_app_exe);
                let ide_exe = find_antigravity_ide_exe(&config.targets.antigravity_ide_exe);
                match action {
                    DeviceCmd::Show { account } => {
                        let baseline = account_core::load_device_baseline(&paths);
                        let store = account_core::load_vault(&paths)?;
                        let accounts: Vec<_> = if let Some(q) = account {
                            let hit = store
                                .find(&q)
                                .map_err(|e| anyhow::anyhow!(e))?
                                .with_context(|| format!("Account not found: {q}"))?
                                .clone();
                            vec![hit]
                        } else {
                            store.accounts.clone()
                        };
                        let payload = serde_json::json!({
                            "baseline": baseline,
                            "accounts": accounts.iter().map(|a| serde_json::json!({
                                "index": a.index,
                                "email": a.email,
                                "device_profile": a.device_profile,
                                "history_count": a.device_history.len(),
                            })).collect::<Vec<_>>(),
                        });
                        emit(&payload, cli.json, |_| {
                            match &baseline {
                                Some(b) => println!(
                                    "Baseline (device_original.json): dev={} machine={} sqm={}",
                                    b.dev_device_id, b.machine_id, b.sqm_id
                                ),
                                None => {
                                    println!("Baseline (device_original.json): not captured yet")
                                }
                            }
                            for a in &accounts {
                                match &a.device_profile {
                                    Some(p) => println!(
                                        "  #{:<2} {:<30} dev={} (history={})",
                                        a.index,
                                        a.email,
                                        p.dev_device_id,
                                        a.device_history.len()
                                    ),
                                    None => println!(
                                        "  #{:<2} {:<30} (unbound; auto-generated on next switch)",
                                        a.index, a.email
                                    ),
                                }
                            }
                        })?;
                    }
                    DeviceCmd::Generate { account } => {
                        let _lock = app_core::acquire_process_lock(&paths)?;
                        let mut store = account_core::load_vault(&paths)?;
                        let target_idx = store
                            .find(&account)
                            .map_err(|e| anyhow::anyhow!(e))?
                            .context("Account not found")?
                            .index;
                        let baseline_captured = account_core::ensure_machine_baseline_captured(
                            &paths,
                            app_exe.as_deref(),
                            ide_exe.as_deref(),
                        );
                        let profile = account_core::generate_device_profile();
                        let mut email = String::new();
                        if let Some(rec) = store.accounts.iter_mut().find(|a| a.index == target_idx)
                        {
                            email = rec.email.clone();
                            account_core::bind_profile_to_account(
                                rec,
                                profile.clone(),
                                "manual_generate",
                            );
                        }
                        account_core::save_vault(&paths, &store)?;
                        let payload = serde_json::json!({
                            "account_index": target_idx,
                            "email": email,
                            "baseline_captured": baseline_captured,
                            "device_profile": profile,
                        });
                        emit(&payload, cli.json, |_| {
                            println!(
                                "[OK] Generated isolated device profile for #{target_idx} {email}: dev={}",
                                profile.dev_device_id
                            );
                        })?;
                    }
                    DeviceCmd::Capture { account } => {
                        let _lock = app_core::acquire_process_lock(&paths)?;
                        let profile = account_core::capture_current_machine_profile(
                            app_exe.as_deref(),
                            ide_exe.as_deref(),
                        )?;
                        let _ = account_core::save_device_baseline_once(&paths, &profile);
                        let mut store = account_core::load_vault(&paths)?;
                        let target_idx = store
                            .find(&account)
                            .map_err(|e| anyhow::anyhow!(e))?
                            .context("Account not found")?
                            .index;
                        let mut email = String::new();
                        if let Some(rec) = store.accounts.iter_mut().find(|a| a.index == target_idx)
                        {
                            email = rec.email.clone();
                            account_core::bind_profile_to_account(
                                rec,
                                profile.clone(),
                                "captured_current",
                            );
                        }
                        account_core::save_vault(&paths, &store)?;
                        let payload = serde_json::json!({
                            "account_index": target_idx,
                            "email": email,
                            "device_profile": profile,
                        });
                        emit(&payload, cli.json, |_| {
                            println!(
                                "[OK] Captured current machine device profile into #{target_idx} {email}: dev={}",
                                profile.dev_device_id
                            );
                        })?;
                    }
                    DeviceCmd::RestoreBaseline => {
                        let _lock = app_core::acquire_process_lock(&paths)?;
                        let (baseline, restored) = account_core::restore_machine_baseline_to_disk(
                            &paths,
                            app_exe.as_deref(),
                            ide_exe.as_deref(),
                        )?;
                        let payload = serde_json::json!({
                            "baseline": baseline,
                            "restored_paths": restored,
                        });
                        emit(&payload, cli.json, |_| {
                            println!(
                                "[OK] Restored original device baseline (dev={}) to {} file(s)",
                                baseline.dev_device_id,
                                restored.len()
                            );
                            for p in &restored {
                                println!("  - {}", p.display());
                            }
                        })?;
                    }
                }
            }
            AccountCmd::BindExit {
                account,
                exit,
                clear,
            } => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                let mut store = account_core::load_vault(&paths)?;
                let target_idx = store
                    .find(&account)
                    .map_err(|e| anyhow::anyhow!(e))?
                    .context("Account not found")?
                    .index;
                let bound = if clear {
                    None
                } else {
                    let q = exit.as_deref().context("Provide --exit <id> or --clear")?;
                    let hit = config.find_exit(q).context("Exit profile not found")?;
                    Some(hit.id.clone())
                };
                if let Some(rec) = store.accounts.iter_mut().find(|a| a.index == target_idx) {
                    rec.bound_exit_id = bound.clone();
                }
                account_core::save_vault(&paths, &store)?;
                let payload =
                    serde_json::json!({ "account_index": target_idx, "bound_exit_id": bound });
                emit(&payload, cli.json, |_| {
                    println!("[OK] Account #{target_idx} bound_exit={bound:?}");
                })?;
            }
            AccountCmd::Rename { account, alias } => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                let mut store = account_core::load_vault(&paths)?;
                let target_idx = store
                    .find(&account)
                    .map_err(|e| anyhow::anyhow!(e))?
                    .context("Account not found")?
                    .index;
                let new_alias = (!alias.trim().is_empty()).then(|| alias.trim().to_string());
                if let Some(rec) = store.accounts.iter_mut().find(|a| a.index == target_idx) {
                    rec.alias = new_alias.clone();
                }
                account_core::save_vault(&paths, &store)?;
                let payload =
                    serde_json::json!({ "account_index": target_idx, "alias": new_alias });
                emit(&payload, cli.json, |_| {
                    println!("[OK] Updated alias for account #{target_idx} -> {new_alias:?}");
                })?;
            }
            AccountCmd::Delete { account } => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                let mut store = account_core::load_vault(&paths)?;
                let hit = store
                    .find(&account)
                    .map_err(|e| anyhow::anyhow!(e))?
                    .context("Account not found")?
                    .clone();
                store.remove_account(hit.index);
                account_core::save_vault(&paths, &store)?;
                let mut cache = QuotaCacheFile::load_or_default(&paths);
                if cache.remove(&hit.email) {
                    let _ = cache.save(&paths);
                }
                let payload = serde_json::json!({ "account_index": hit.index, "deleted": true });
                emit(&payload, cli.json, |_| {
                    println!(
                        "[OK] Removed account #{} ({}) from vault",
                        hit.index, hit.email
                    );
                })?;
            }
            AccountCmd::Backups => {
                let list = account_core::list_keyring_backups(&paths)?;
                emit(&list, cli.json, |items| {
                    for (i, b) in items.iter().enumerate() {
                        println!("  [{i}] {}  ({:?})", b.filename, b.summary.email);
                    }
                })?;
            }
            AccountCmd::RestoreBackup {
                index,
                no_launch,
                target,
            } => {
                let lt = if no_launch {
                    LaunchTarget::parse(&target).context("Invalid target")?
                } else {
                    parse_gui_target(&target)?
                };
                let rep = restore_keyring_backup_safe(&paths, &config, index, no_launch, lt)?;
                append_runtime_log(
                    &paths,
                    &format!("account restore-backup -> {}", rep.backup_filename),
                );
                emit(&rep, cli.json, |r| {
                    for l in &r.logs {
                        println!("  {l}");
                    }
                    println!(
                        "[OK] Restored {} ({:?}, synced {} ~/.gemini file(s))",
                        r.backup_filename, r.email, r.files_synced
                    );
                })?;
            }
            AccountCmd::OauthSet {
                client,
                client_id,
                client_secret,
            } => {
                let kind =
                    OAuthClientKind::parse_strict(&client).map_err(|e| anyhow::anyhow!(e))?;
                let client_id = client_id.trim().to_string();
                if client_id.is_empty() {
                    bail!("OAuth --client-id cannot be empty");
                }
                let secret = resolve_secret_input(
                    client_secret,
                    "AGDECK_OAUTH_CLIENT_SECRET",
                    "OAuth client_secret",
                    false,
                )?;
                let _lock = app_core::acquire_process_lock(&paths)?;
                secrets = SecretStore::load_or_default(&paths)?;
                let (k_id, k_sec) = account_core::oauth::oauth_id_secret_keys(kind);
                secrets.set(k_id, client_id);
                secrets.set(k_sec, secret);
                secrets.save(&paths)?;
                let payload = serde_json::json!({ "client": kind.as_str(), "saved": true });
                emit(&payload, cli.json, |_| {
                    println!(
                        "[OK] Saved {} OAuth client credentials into DPAPI vault",
                        kind.as_str()
                    );
                })?;
            }
        },
        Commands::Launch {
            target,
            monitor,
            restart,
            skip_probe,
        } => {
            let lt = parse_gui_target(&target)?;
            let rep = launch_gui_target(
                &paths,
                &config,
                lt,
                &LaunchOptions {
                    monitor_window: monitor,
                    restart_if_running: restart,
                    skip_probe,
                },
            )?;
            append_runtime_log(
                &paths,
                &format!("launch {} via {}", rep.target.as_str(), rep.proxy_url),
            );
            emit(&rep, cli.json, |r| {
                println!("[OK] Launched {} via {}", r.exe.display(), r.proxy_url);
                if let Some(ref w) = r.patch_warning {
                    eprintln!("[WARN] {w}");
                }
                if let Some(ref w) = r.probe_warning {
                    eprintln!("[WARN] {w}");
                }
            })?;
        }
        Commands::Shortcut { action } => match action {
            ShortcutCmd::Status => {
                let list = vec![
                    inspect_shortcut(LaunchTarget::App)?,
                    inspect_shortcut(LaunchTarget::Ide)?,
                ];
                emit(&list, cli.json, |items| {
                    for s in items {
                        println!(
                            "  {:<4} exists={:<5} owned={:<5} tray={:<5} {}",
                            s.target.as_str(),
                            s.exists,
                            s.owned,
                            s.using_tray_helper,
                            s.path.display()
                        );
                    }
                })?;
            }
            ShortcutCmd::Create { target } => {
                let lt = parse_gui_target(&target)?;
                let p = create_desktop_shortcut_at(lt, &config, cli.data_dir.as_deref())?;
                let payload = serde_json::json!({ "target": lt.as_str(), "path": p });
                emit(&payload, cli.json, |_| {
                    println!("[OK] Shortcut created: {}", p.display());
                })?;
            }
            ShortcutCmd::Remove { target } => {
                let lt = parse_gui_target(&target)?;
                let ok = remove_desktop_shortcut(lt)?;
                let payload = serde_json::json!({ "target": lt.as_str(), "removed": ok });
                emit(&payload, cli.json, |_| {
                    println!("[OK] Shortcut removed={ok}");
                })?;
            }
            ShortcutCmd::SyncPowertools => {
                let ctx = proxy_core::resolve_client_context(&config.proxy);
                let url = format!("http://127.0.0.1:{}", ctx.mixed_port);
                let p = sync_powertools_proxy(
                    &url,
                    effective_bypass_csv(config.proxy.bypass_telemetry),
                    config.targets.force_http1,
                )?;
                let payload = serde_json::json!({ "path": p, "proxy_url": url });
                emit(&payload, cli.json, |_| {
                    println!("[OK] Synced agy-powertools -> {}", p.display());
                })?;
            }
        },
        Commands::Run { tool, args } => {
            if !tool.eq_ignore_ascii_case("agy") {
                bail!("Unsupported tool '{tool}'. Currently supported: agy");
            }
            let code = run_agy_with_proxy(&paths, &config, &args)?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Env { shell } => {
            let ctx = proxy_core::resolve_client_context(&config.proxy);
            let script = format_shell_proxy_env_with_options(
                &shell,
                ctx.mixed_port,
                config.targets.force_http1,
                config.targets.disable_telemetry,
                config.proxy.bypass_telemetry,
            )?;
            if cli.json {
                let payload = serde_json::json!({
                    "shell": shell.trim().to_ascii_lowercase(),
                    "mixed_port": ctx.mixed_port,
                    "proxy_url": format!("http://127.0.0.1:{}", ctx.mixed_port),
                    "force_http1": config.targets.force_http1,
                    "disable_telemetry": config.targets.disable_telemetry,
                    "bypass_telemetry": config.proxy.bypass_telemetry,
                    "script": script,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                print!("{script}");
            }
        }
        Commands::Patch { action } => match action {
            PatchCmd::Status { refresh } => {
                let mut cache = PatchCache::load_or_default(&paths.patch_cache_file());
                let overrides = target_patch_overrides(&config);
                let list = cache.inspect_all(&overrides, refresh);
                cache.save(&paths.patch_cache_file());
                emit(&list, cli.json, |items| {
                    for t in items {
                        println!(
                            "{:<22} elig={:<14} orch={:<14} path={}",
                            t.kind.display_name(),
                            t.eligibility_state.as_str(),
                            t.orchestrator_state.as_str(),
                            t.path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "(not found)".into())
                        );
                    }
                })?;
            }
            PatchCmd::Apply {
                target,
                path,
                force,
            } => {
                let kind = TargetKind::parse(&target).context("Expected app|ide|cli|vscode")?;
                let eff_path = path
                    .as_deref()
                    .or_else(|| target_override_for(&config, kind));
                let rep = run_patch_with_ondemand_uac(PatchOp::Patch, kind, eff_path, force)?;
                let mut cache = PatchCache::load_or_default(&paths.patch_cache_file());
                cache.invalidate_all();
                cache.save(&paths.patch_cache_file());
                append_runtime_log(
                    &paths,
                    &format!("patch apply {} changed={}", kind.as_str(), rep.changed),
                );
                emit(&rep, cli.json, |r| {
                    println!(
                        "[OK] Patched {} ({:?})",
                        r.kind.display_name(),
                        r.applied_items
                    );
                    for w in &r.warnings {
                        eprintln!("[WARN] {w}");
                    }
                })?;
            }
            PatchCmd::Orchestrator { target, path } => {
                let kind = TargetKind::parse(&target).context("Expected app|ide|cli|vscode")?;
                let eff_path = path
                    .as_deref()
                    .or_else(|| target_override_for(&config, kind));
                let rep =
                    run_patch_with_ondemand_uac(PatchOp::Orchestrator, kind, eff_path, false)?;
                let mut cache = PatchCache::load_or_default(&paths.patch_cache_file());
                cache.invalidate_all();
                cache.save(&paths.patch_cache_file());
                append_runtime_log(
                    &paths,
                    &format!(
                        "patch orchestrator {} changed={}",
                        kind.as_str(),
                        rep.changed
                    ),
                );
                emit(&rep, cli.json, |r| {
                    println!(
                        "[OK] Orchestrator unlock {} ({:?})",
                        r.kind.display_name(),
                        r.applied_items
                    );
                    for w in &r.warnings {
                        eprintln!("[WARN] {w}");
                    }
                })?;
            }
            PatchCmd::Restore {
                target,
                path,
                force,
            } => {
                let kind = TargetKind::parse(&target).context("Expected app|ide|cli|vscode")?;
                let eff_path = path
                    .as_deref()
                    .or_else(|| target_override_for(&config, kind));
                let rep = run_patch_with_ondemand_uac(PatchOp::Restore, kind, eff_path, force)?;
                let mut cache = PatchCache::load_or_default(&paths.patch_cache_file());
                cache.invalidate_all();
                cache.save(&paths.patch_cache_file());
                append_runtime_log(
                    &paths,
                    &format!("patch restore {} changed={}", kind.as_str(), rep.changed),
                );
                emit(&rep, cli.json, |r| {
                    println!(
                        "[OK] Restored {} ({:?})",
                        r.kind.display_name(),
                        r.applied_items
                    );
                    for w in &r.warnings {
                        eprintln!("[WARN] {w}");
                    }
                })?;
            }
        },
        Commands::Vault { action } => match action {
            VaultCmd::Export { file, passphrase } => {
                let pass = resolve_secret_input(
                    passphrase,
                    "AGDECK_BUNDLE_PASSPHRASE",
                    "Bundle encryption passphrase (min 6 chars)",
                    false,
                )?;
                let accounts = account_core::load_vault(&paths)?;
                bundle::export_encrypted_bundle(&config, &secrets, &accounts, &pass, &file)?;
                let payload = serde_json::json!({
                    "file": file,
                    "exits": config.exits.len(),
                    "accounts": accounts.accounts.len(),
                });
                emit(&payload, cli.json, |_| {
                    println!("[OK] Exported encrypted bundle -> {}", file.display());
                })?;
            }
            VaultCmd::Import { file, passphrase } => {
                let pass = resolve_secret_input(
                    passphrase,
                    "AGDECK_BUNDLE_PASSPHRASE",
                    "Bundle decryption passphrase",
                    false,
                )?;
                let _lock = app_core::acquire_process_lock(&paths)?;
                let b = bundle::import_encrypted_bundle(&file, &pass, &paths)?;
                let payload = serde_json::json!({
                    "file": file,
                    "exits_imported": b.config.exits.len(),
                    "accounts_imported": b.accounts.accounts.len(),
                });
                emit(&payload, cli.json, |_| {
                    println!(
                        "[OK] Imported {} exit(s) and {} account(s) into local DPAPI vault",
                        b.config.exits.len(),
                        b.accounts.accounts.len()
                    );
                })?;
            }
        },
        Commands::UacWorker { .. } | Commands::MonitorExec { .. } => unreachable!(),
    }

    Ok(())
}

fn emit<T: Serialize>(value: &T, json: bool, text_fn: impl FnOnce(&T)) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else {
        text_fn(value);
    }
    Ok(())
}

fn format_ascii_bar(pct: i32, width: usize) -> String {
    let clamped = pct.clamp(0, 100) as usize;
    let filled = (clamped * width + 50) / 100;
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "#".repeat(filled), "-".repeat(empty))
}

fn print_initial_quota(result: &runtime_core::Result<AccountQuotaSnapshot>) {
    match result {
        Ok(snapshot) => {
            let summary = snapshot.dual_window_summary(false, chrono::Utc::now().timestamp());
            println!("     Quota: {summary}");
        }
        Err(error) => eprintln!("[WARN] Account saved. Quota lookup failed: {error}"),
    }
}

fn print_quota_snapshot_detail(snap: &AccountQuotaSnapshot) {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let now_ts = now_ms / 1000;
    let tier = snap.tier_badge().unwrap_or("-");
    println!(
        "Account: {}  [{}]  (updated: {})",
        snap.email,
        tier,
        snap.last_success_ms
            .map(|ms| format_relative_age(ms, now_ms, false))
            .unwrap_or_else(|| "never".into())
    );
    if let Some(pid) = &snap.project_id {
        println!("Project: {pid}");
    }
    match &snap.status {
        QuotaAccountStatus::Healthy => {}
        QuotaAccountStatus::Banned {
            code,
            message,
            appeal_url,
        } => {
            println!("Status : [BANNED] {code} — {message}");
            if let Some(u) = appeal_url {
                println!("Appeal : {u}");
            }
        }
        QuotaAccountStatus::ValidationBlocked { reason, url, .. } => {
            println!("Status : [VERIFY REQUIRED] {reason}");
            if let Some(u) = url {
                println!("Verify : {u}");
            }
        }
        QuotaAccountStatus::Forbidden { reason } => {
            println!("Status : [FORBIDDEN 403] {reason}");
        }
        QuotaAccountStatus::TokenInvalid { reason } => {
            println!("Status : [TOKEN INVALID] {reason}");
        }
        QuotaAccountStatus::SkippedInactiveExit { exit_name, .. } => {
            println!(
                "Status : [SKIPPED] Bound SSH exit '{exit_name}' is not active (showing cached quota)"
            );
        }
        QuotaAccountStatus::TransientError { message } => {
            println!("Status : [WARN] Last refresh failed: {message}");
        }
    }

    let pools = snap.pool_window_summaries(now_ts, false);
    if pools.is_empty() {
        println!("Pools  : {}", snap.compact_summary(false, now_ts));
    } else {
        for pool in &pools {
            println!("Pool   : {}", pool.pool_name);
            if let Some(p) = pool.pct_5h {
                let rst = pool.reset_5h.as_deref().unwrap_or("-");
                println!(
                    "  5-Hour Remaining {} {:>3}%   reset {}",
                    format_ascii_bar(p, 12),
                    p,
                    rst
                );
            }
            if let Some(p) = pool.pct_weekly {
                let rst = pool.reset_weekly.as_deref().unwrap_or("-");
                let cap = if pool.weekly_tripped {
                    " [WEEKLY CAP]"
                } else {
                    ""
                };
                println!(
                    "  Weekly Remaining {} {:>3}%   reset {}{cap}",
                    format_ascii_bar(p, 12),
                    p,
                    rst
                );
            }
        }
    }

    let km = &snap.key_models;
    let mut kparts = Vec::new();
    if let Some(v) = km.gemini_pro {
        kparts.push(format!("Gemini Pro {v}%"));
    }
    if let Some(v) = km.gemini_flash {
        kparts.push(format!("Gemini Flash {v}%"));
    }
    if let Some(v) = km.gemini_image {
        kparts.push(format!("Gemini Image {v}%"));
    }
    if let Some(v) = km.claude {
        kparts.push(format!("Claude {v}%"));
    }
    if !kparts.is_empty() {
        println!("Models : {}", kparts.join("  "));
    }
}

fn print_quota_cache_table(store: &app_core::AccountStore, cache: &QuotaCacheFile) {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let now_ts = now_ms / 1000;
    if store.accounts.is_empty() {
        println!("No accounts stored in vault.");
        return;
    }
    for acc in &store.accounts {
        match cache.get(&acc.email) {
            Some(snap) => {
                let age = snap
                    .last_success_ms
                    .map(|ms| format_relative_age(ms, now_ms, false))
                    .unwrap_or_else(|| "-".into());
                println!(
                    "  #{:<2} {:<30} {:<24} (updated {})",
                    acc.index,
                    acc.email,
                    snap.dual_window_summary(false, now_ts),
                    age
                );
            }
            None => {
                println!(
                    "  #{:<2} {:<30} {:<24}",
                    acc.index, acc.email, "-- (not fetched)"
                );
            }
        }
    }
}

fn relaunch_updated_cli_in_place(next: &tui::TuiRelaunchRequest) -> Result<()> {
    let forwarded_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let mut cmd = std::process::Command::new(&next.cli_exe);
    cmd.args(&forwarded_args)
        .env("AGDECK_POST_UPDATE_BANNER", &next.banner);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = cmd.exec();
        bail!(
            "Updated binaries installed, but failed to exec {}: {err}",
            next.cli_exe.display()
        );
    }
    #[cfg(not(unix))]
    {
        let status = cmd.status().with_context(|| {
            format!(
                "Updated binaries installed, but failed to launch {}",
                next.cli_exe.display()
            )
        })?;
        std::process::exit(status.code().unwrap_or(0));
    }
}
