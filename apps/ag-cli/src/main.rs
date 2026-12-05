mod cli;
mod theme;
mod tui;

use anyhow::{Context, Result, bail};
use app_core::crypto::exit_socks_pass_key;
use app_core::{
    AccountPublicView, AccountStorePublicView, AppConfig, AppPaths, ClientType, ExitMode,
    ExitProfile, I18n, OAuthClientKind, SecretStore, append_runtime_log, bundle, migrate,
};
use clap::Parser;
use cli::{
    AccountCmd, Cli, Commands, ConfigCmd, ExitCmd, PatchCmd, ShortcutCmd, TrayCmd, VaultCmd,
};
use patcher_core::{PatchCache, TargetKind};
use runtime_core::{
    LaunchOptions, LaunchTarget, PatchOp, SwitchOptions, UacWorkerEnvelope,
    create_desktop_shortcut_at, execute_patch_op_direct, format_shell_proxy_env_strict,
    inspect_shortcut, launch_gui_target, remove_desktop_shortcut, resolve_desktop_dir,
    restore_keyring_backup_safe, run_agy_with_proxy, run_patch_with_ondemand_uac,
    switch_account_fail_closed, sync_powertools_proxy, verify_fail_closed_gate,
};
use serde::Serialize;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;

#[derive(Serialize)]
struct UnifiedStatus {
    proxy: proxy_core::ProxyLiveSnapshot,
    active_keyring_email: Option<String>,
    accounts_count: usize,
    patch_targets: Vec<patcher_core::TargetInspection>,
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

#[cfg(not(windows))]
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
    let mut config = AppConfig::load_or_default(&paths)?;
    let mut secrets = SecretStore::load_or_default(&paths)?;

    let lang_pref = cli.lang.as_deref().or(config.ui.language.as_deref());
    let i18n = I18n::load(lang_pref)?;

    let Some(cmd) = cli.command else {
        return tui::run_tui(
            paths,
            cli.data_dir,
            config,
            secrets,
            i18n,
            cli.theme.as_deref(),
            cli.style.as_deref(),
        );
    };

    match cmd {
        Commands::Status {
            remote,
            refresh_patch,
        } => {
            let proxy = proxy_core::sample_live_status(&paths, &config, &secrets, remote);
            let active_keyring_email = account_core::read_active_email();
            let accounts_count = account_core::load_vault(&paths)
                .map(|s| s.accounts.len())
                .unwrap_or(0);
            let mut cache = PatchCache::load_or_default(&paths.patch_cache_file());
            let overrides = target_patch_overrides(&config);
            let patch_targets = cache.inspect_all(&overrides, refresh_patch);
            cache.save(&paths.patch_cache_file());

            let status = UnifiedStatus {
                proxy,
                active_keyring_email,
                accounts_count,
                patch_targets,
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&status)?);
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
                println!(
                    "Account : {} (vault={} accounts)",
                    status.active_keyring_email.as_deref().unwrap_or("(empty)"),
                    status.accounts_count
                );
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
                    println!("autostart_enabled = {}", s.autostart_enabled);
                    println!("auto_start_tray   = {}", config.ui.auto_start_tray);
                    println!(
                        "tray_exe          = {}",
                        s.exe_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "(not found)".into())
                    );
                })?;
            }
            TrayCmd::Start => {
                let started =
                    runtime_core::ensure_tray_started(&paths, cli.data_dir.as_deref(), true)?;
                let st = runtime_core::inspect_tray_status(&paths);
                emit(&st, cli.json, |_| {
                    if started {
                        println!("[OK] Started AgDeck system tray icon.");
                    } else {
                        println!("[OK] AgDeck system tray icon is already running.");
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
                        "[OK] Windows sign-in tray autostart -> {}",
                        if s.autostart_enabled { "ON" } else { "OFF" }
                    );
                })?;
            }
        },
        Commands::Config { action } => match action {
            ConfigCmd::Show => {
                emit(&config, cli.json, |c| {
                    println!("client_type          = {:?}", c.proxy.client_type);
                    println!("mixed_port           = {:?}", c.proxy.mixed_port);
                    println!("active_exit_id       = {:?}", c.proxy.active_exit_id);
                    println!("guard_badge          = [{}]", c.proxy.guard_badge());
                    println!("force_http1          = {}", c.targets.force_http1);
                    println!(
                        "hot_switch_kill_ls   = {}",
                        c.targets.hot_switch_kill_ls_only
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
            ConfigCmd::Set {
                client_type,
                mixed_port,
                force_http1,
                hot_switch,
                flclash_exe,
                clash_verge_exe,
                clash_verge_home,
                app_exe,
                ide_exe,
                agy_exe,
                vscode_js,
            } => {
                let parsed_ct = match client_type {
                    Some(ct) => Some(ClientType::parse_strict(&ct)?),
                    None => None,
                };
                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                if let Some(ct) = parsed_ct {
                    config.proxy.client_type = ct;
                }
                if let Some(mp) = mixed_port {
                    config.proxy.mixed_port = (mp > 0).then_some(mp);
                }
                if let Some(v) = force_http1 {
                    config.targets.force_http1 = v;
                }
                if let Some(v) = hot_switch {
                    config.targets.hot_switch_kill_ls_only = v;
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

                let _lock = app_core::acquire_process_lock(&paths)?;
                config = AppConfig::load_or_default(&paths)?;
                let mut profile = ExitProfile::default_ssh(id, name);
                profile.host = host;
                profile.port = port;
                profile.user = user;
                profile.local_port = local_port;
                config.upsert_exit(profile.clone());
                config.save(&paths)?;
                emit(&profile, cli.json, |e| {
                    println!(
                        "[OK] Saved SSH exit '{}' ({})",
                        e.name,
                        e.display_endpoint()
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
                    secrets.remove(&exit_socks_pass_key(&id));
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
                let exit = config.active_exit().context("No active exit configured")?;
                let pass = secrets.get(&exit_socks_pass_key(&exit.id));
                let ctx = proxy_core::resolve_client_context(&config.proxy);
                let sum =
                    proxy_core::run_concurrent_probes(exit, pass, &config.proxy, ctx.mixed_port);
                emit(&sum, cli.json, |s| {
                    for svc in &s.services {
                        println!(
                            "  {:<10}: {} ({})",
                            svc.service, svc.status_code, svc.detail
                        );
                    }
                    println!(
                        "  Direct IP={:?} | Routed IP={:?} | Consistent={}",
                        s.direct_exit_ip, s.routed_exit_ip, s.consistent
                    );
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
                if push && cli.json {
                    bail!(
                        "`init-ssh-key --push` requires interactive TTY input and cannot be combined with `--json`"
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
                        proxy_core::push_ssh_pubkey_interactive(exit)?;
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
                let store = account_core::load_vault(&paths)?;
                let active = account_core::read_active_email();
                let public_view = AccountStorePublicView::from_store(&store);
                emit(&public_view, cli.json, |s| {
                    for a in &s.accounts {
                        let mark = if active
                            .as_deref()
                            .is_some_and(|e| e.eq_ignore_ascii_case(&a.email))
                        {
                            "*"
                        } else {
                            " "
                        };
                        println!(
                            "{mark} #{:<2} {:<32} alias={:<10} exit={:<12} [{}] ({})",
                            a.index,
                            a.email,
                            a.alias.as_deref().unwrap_or("-"),
                            a.bound_exit_id.as_deref().unwrap_or("global"),
                            a.client_kind.as_str(),
                            a.token_status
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
            AccountCmd::Capture { alias } => {
                let _lock = app_core::acquire_process_lock(&paths)?;
                let mut rec = account_core::capture_active_account()?;
                if let Some(a) = alias.filter(|s| !s.trim().is_empty()) {
                    rec.alias = Some(a.trim().to_string());
                }
                let mut store = account_core::load_vault(&paths)?;
                let saved = store.upsert_and_get(rec).clone();
                let missing_refresh = saved.refresh_token.is_none();
                account_core::save_vault(&paths, &store)?;
                append_runtime_log(
                    &paths,
                    &format!("account capture -> #{} {}", saved.index, saved.email),
                );
                let view = AccountPublicView::from_record(&saved);
                emit(&view, cli.json, |v| {
                    println!(
                        "[OK] Captured active account #{} {} into DPAPI vault",
                        v.index, v.email
                    );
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
                kill,
                no_launch,
                monitor,
                target,
            } => {
                let lt = if no_launch {
                    LaunchTarget::parse(&target).context("Invalid launch target")?
                } else {
                    parse_gui_target(&target)?
                };
                let opts = SwitchOptions {
                    write_keyring: !no_keyring,
                    write_files: !no_files,
                    hot_kill_ls_only: kill || config.targets.hot_switch_kill_ls_only,
                    no_launch,
                    monitor_window: monitor,
                    target: lt,
                };
                let rep = switch_account_fail_closed(&paths, &mut config, &secrets, &query, &opts)?;
                append_runtime_log(
                    &paths,
                    &format!("account switch -> #{} {}", rep.account_index, rep.email),
                );
                emit(&rep, cli.json, |r| {
                    for l in &r.logs {
                        println!("  {l}");
                    }
                    println!("[OK] Switched to #{} {}", r.account_index, r.email);
                })?;
            }
            AccountCmd::Login { client, timeout } => {
                let mixed_port = verify_fail_closed_gate(&paths, &config)?;
                let kind =
                    OAuthClientKind::parse_strict(&client).map_err(|e| anyhow::anyhow!(e))?;
                let creds = account_core::resolve_oauth_client(kind, &secrets)?;
                let rec = account_core::run_oauth_login_via_proxy(
                    kind,
                    &creds,
                    mixed_port,
                    timeout,
                    |url, redir| {
                        if !cli.json {
                            println!("Open browser to authorize (callback {redir}):\n  {url}\n");
                        }
                    },
                )?;
                let _lock = app_core::acquire_process_lock(&paths)?;
                let mut store = account_core::load_vault(&paths)?;
                let saved = store.upsert_and_get(rec).clone();
                let missing_refresh = saved.refresh_token.is_none();
                account_core::save_vault(&paths, &store)?;
                append_runtime_log(
                    &paths,
                    &format!("account login -> #{} {}", saved.index, saved.email),
                );
                let view = AccountPublicView::from_record(&saved);
                emit(&view, cli.json, |r| {
                    println!(
                        "[OK] Saved account #{} {} into DPAPI vault",
                        r.index, r.email
                    );
                    if missing_refresh {
                        eprintln!(
                            "[WARN] Account still has no refresh_token; re-authorize with consent if offline switching is needed."
                        );
                    }
                })?;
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
                let target_idx = store
                    .find(&account)
                    .map_err(|e| anyhow::anyhow!(e))?
                    .context("Account not found")?
                    .index;
                store.accounts.retain(|a| a.index != target_idx);
                account_core::save_vault(&paths, &store)?;
                let payload = serde_json::json!({ "account_index": target_idx, "deleted": true });
                emit(&payload, cli.json, |_| {
                    println!("[OK] Removed account #{target_idx} from vault");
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
                    runtime_core::BYPASS_CSV,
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
            let script =
                format_shell_proxy_env_strict(&shell, ctx.mixed_port, config.targets.force_http1)?;
            if cli.json {
                let payload = serde_json::json!({
                    "shell": shell.trim().to_ascii_lowercase(),
                    "mixed_port": ctx.mixed_port,
                    "proxy_url": format!("http://127.0.0.1:{}", ctx.mixed_port),
                    "force_http1": config.targets.force_http1,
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
        Commands::Migrate {
            mut settings_ini,
            mut accounts_json,
            mut switch_js,
        } => {
            // Auto-detect portable local legacy paths when invoked without explicit flags.
            if settings_ini.is_none() && accounts_json.is_none() && switch_js.is_none() {
                if let Ok(desktop) = resolve_desktop_dir() {
                    let sjs = desktop.join("switch.js");
                    if sjs.is_file() {
                        switch_js = Some(sjs);
                    }
                    let acc = desktop.join("data").join("accounts.json");
                    if acc.is_file() {
                        accounts_json = Some(acc);
                    }
                }
                let mut ini_candidates = vec![PathBuf::from("settings.ini")];
                for var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
                    if let Ok(od) = std::env::var(var)
                        && !od.trim().is_empty()
                    {
                        ini_candidates.push(
                            PathBuf::from(od)
                                .join("FlClash-VPS-Switch")
                                .join("settings.ini"),
                        );
                    }
                }
                if let Ok(home) = app_core::paths::user_home_dir() {
                    ini_candidates.push(home.join("FlClash-VPS-Switch").join("settings.ini"));
                }
                for cand in ini_candidates {
                    if cand.is_file() {
                        settings_ini = Some(cand);
                        break;
                    }
                }
                if settings_ini.is_none() && accounts_json.is_none() && switch_js.is_none() {
                    bail!(
                        "No legacy files detected automatically. Specify --settings-ini, --accounts-json, and/or --switch-js."
                    );
                }
            }

            let _lock = app_core::acquire_process_lock(&paths)?;
            config = AppConfig::load_or_default(&paths)?;
            secrets = SecretStore::load_or_default(&paths)?;

            let mut exits_imported = 0usize;
            let mut accounts_imported = 0usize;
            let mut accounts_updated = 0usize;
            let mut oauth_clients_imported = 0usize;
            let mut warnings: Vec<String> = Vec::new();

            if let Some(ini) = settings_ini {
                let r = migrate::import_legacy_settings_ini(&ini, &mut config, &mut secrets)?;
                config.save(&paths)?;
                secrets.save(&paths)?;
                exits_imported += r.exits_imported;
                warnings.extend(r.warnings);
                if !cli.json {
                    println!(
                        "[OK] Imported {} exit profile(s) from {}",
                        r.exits_imported,
                        ini.display()
                    );
                }
            }
            if let Some(acc) = accounts_json {
                let mut store = account_core::load_vault(&paths)?;
                let r = migrate::import_legacy_switch_accounts(&acc, &mut store)?;
                account_core::save_vault(&paths, &store)?;
                accounts_imported += r.accounts_imported;
                accounts_updated += r.accounts_updated;
                warnings.extend(r.warnings);
                if !cli.json {
                    println!(
                        "[OK] Imported {} account(s) (updated {}) from {} into DPAPI vault",
                        r.accounts_imported,
                        r.accounts_updated,
                        acc.display()
                    );
                }
            }
            if let Some(sjs) = switch_js {
                let n = account_core::import_oauth_clients_from_switch_js(&sjs, &mut secrets)?;
                secrets.save(&paths)?;
                oauth_clients_imported += n;
                if !cli.json {
                    println!(
                        "[OK] Imported {n} OAuth client configuration(s) from {} into DPAPI vault",
                        sjs.display()
                    );
                }
            }

            let payload = serde_json::json!({
                "exits_imported": exits_imported,
                "accounts_imported": accounts_imported,
                "accounts_updated": accounts_updated,
                "oauth_clients_imported": oauth_clients_imported,
                "warnings": warnings,
            });
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                for w in &warnings {
                    eprintln!("[WARN] {w}");
                }
            }
        }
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
