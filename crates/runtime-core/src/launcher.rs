use crate::discovery::{find_agy_cli_exe, find_antigravity_app_exe, find_antigravity_ide_exe};
use crate::error::{Result, RuntimeError};
use crate::powertools::{PowertoolsStatus, inspect_powertools_proxy, is_powertools_installed};
use crate::process::{
    is_antigravity_app_running_at, is_antigravity_ide_running_at, stop_antigravity_graceful_at,
    stop_antigravity_ide_graceful_at,
};
use app_core::{AppConfig, AppPaths, ClientType, ProxyMode};
use patcher_core::{PatchCache, TargetKind};
use proxy_core::{
    ExitLinkState, RouteState, live_config_matches_exit_and_pins, probe::probe_google_gen204,
    resolve_client_context, win_tcp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const BYPASS_CSV: &str = "localhost,127.0.0.1,::1";
pub const BYPASS_CSV_NO_TELEMETRY: &str = "localhost,127.0.0.1,::1,play.googleapis.com";
pub const BYPASS_CHROMIUM: &str = "localhost;127.0.0.1;[::1]";
pub const BYPASS_CHROMIUM_NO_TELEMETRY: &str = "localhost;127.0.0.1;[::1];play.googleapis.com";

pub fn effective_bypass_csv(bypass_telemetry: bool) -> &'static str {
    if bypass_telemetry {
        BYPASS_CSV_NO_TELEMETRY
    } else {
        BYPASS_CSV
    }
}

pub fn effective_bypass_chromium(bypass_telemetry: bool) -> &'static str {
    if bypass_telemetry {
        BYPASS_CHROMIUM_NO_TELEMETRY
    } else {
        BYPASS_CHROMIUM
    }
}

const SCRUB_EXACT: &[&str] = &[
    "ELECTRON_RUN_AS_NODE",
    "NODE_OPTIONS",
    "NODE_USE_ENV_PROXY",
    "ANTIGRAVITY_LS_ADDRESS",
    "ANTIGRAVITY_CSRF_TOKEN",
    "ANTIGRAVITY_AGENTAPI_EXE",
    "AGY_POWERTOOLS_VERSION",
    "AGY_POWERTOOLS_PROXY_SPEC",
    "AGY_RELAUNCH_FROM_CMD",
];

const SCRUB_PREFIXES: &[&str] = &[
    "ANTIGRAVITY_SIDECAR_",
    "AGY_PROXY_",
    "AGY_RELAUNCH_",
    "AGY_ONBOARDING_",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LaunchTarget {
    App,
    Ide,
    Cli,
}

impl LaunchTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Ide => "ide",
            Self::Cli => "cli",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "app" | "desktop" => Some(Self::App),
            "ide" => Some(Self::Ide),
            "cli" | "agy" => Some(Self::Cli),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub monitor_window: bool,
    pub restart_if_running: bool,
    pub skip_probe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchPlan {
    pub target: LaunchTarget,
    pub exe: PathBuf,
    pub work_dir: PathBuf,
    pub args: Vec<String>,
    pub proxy_url: String,
    pub force_http1: bool,
    pub env_overrides: BTreeMap<String, String>,
    pub powertools: Option<PowertoolsStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchReport {
    pub target: LaunchTarget,
    pub exe: PathBuf,
    pub proxy_url: String,
    pub monitor_window: bool,
    pub patch_warning: Option<String>,
    pub probe_warning: Option<String>,
}

/// Verify proxy readiness before allowing Antigravity launch / OAuth / CLI sessions:
/// - In `ProxyMode::DirectLocal`: verifies `127.0.0.1:<mixed_port>` is actively listening (works
///   with Clash, FlClash, Clash Verge, v2rayN, Mihomo, sing-box, etc. without SSH or TUN).
/// - In `ProxyMode::FailClosed`: strictly enforces FlClash/Clash Verge running, no dual-client
///   ambiguity, live Fail-Closed routing rules (`LA-EXIT` + `LA-VPS-ONLY`), and active exclusive exit.
pub fn verify_fail_closed_gate(paths: &AppPaths, config: &AppConfig) -> Result<u16> {
    let ctx = resolve_client_context(&config.proxy);
    if config.proxy.mode == ProxyMode::DirectLocal {
        if !win_tcp::is_local_port_open(ctx.mixed_port, 500) {
            return Err(RuntimeError::FailClosedBlocked(format!(
                "Local proxy port 127.0.0.1:{} is not listening (Direct Local Proxy mode); start your proxy software (e.g. Clash/FlClash/v2rayN) or update `mixed_port`.",
                ctx.mixed_port
            )));
        }
        return Ok(ctx.mixed_port);
    }
    if ctx.both_running && config.proxy.client_type == ClientType::Auto {
        return Err(RuntimeError::FailClosedBlocked(
            "Both FlClash and Clash Verge Rev are running under client_type=auto; close one or run `agdeck config set --client-type flclash|clash-verge`.".into(),
        ));
    }
    if !ctx.is_running || !win_tcp::is_local_port_open(ctx.mixed_port, 500) {
        return Err(RuntimeError::FailClosedBlocked(format!(
            "{} is not running or mixed port 127.0.0.1:{} is not listening; refusing to launch without proxy.",
            ctx.kind.short_name(),
            ctx.mixed_port
        )));
    }
    if config.proxy.pin_google {
        if ctx.route_state != RouteState::On {
            return Err(RuntimeError::FailClosedBlocked(
                "Fail-Closed routing rules are not enabled (traffic would leak to airport nodes); enable exclusive exit first.".into(),
            ));
        }
        let Some(active_exit) = config.active_exit() else {
            return Err(RuntimeError::FailClosedBlocked(
                "No active exclusive exit configured; configure and enable an exit first.".into(),
            ));
        };
        let live_yaml = std::fs::read_to_string(&ctx.live_config_path).unwrap_or_default();
        if !live_config_matches_exit_and_pins(&live_yaml, active_exit, &config.proxy) {
            return Err(RuntimeError::FailClosedBlocked(format!(
                "Live {} config does not match active exit '{}' or Google Fail-Closed pins; run `agdeck exit enable` first.",
                ctx.kind.short_name(),
                active_exit.name
            )));
        }
        let exit_state = proxy_core::quick_exit_state(paths, active_exit);
        match exit_state {
            ExitLinkState::Listening | ExitLinkState::Connected => {}
            ExitLinkState::PortOccupied => {
                return Err(RuntimeError::FailClosedBlocked(format!(
                    "Local SSH port {} for '{}' is occupied by an unmanaged external process (e.g. external ssh.exe); click 'Take Over SSH' in Exits [1] or run `agdeck exit enable --takeover-ssh`.",
                    active_exit.local_port, active_exit.name
                )));
            }
            ExitLinkState::Unconfigured => {
                return Err(RuntimeError::FailClosedBlocked(format!(
                    "Active exit '{}' is not configured; edit it in Exits [1] first.",
                    active_exit.name
                )));
            }
            ExitLinkState::Disconnected | ExitLinkState::ProbeFailed => {
                return Err(RuntimeError::FailClosedBlocked(format!(
                    "Exclusive exit '{}' is disconnected; enable exit first.",
                    active_exit.name
                )));
            }
        }
    }
    Ok(ctx.mixed_port)
}

fn filter_godebug_value(existing: &str, force_http1: bool) -> Option<String> {
    let mut parts: Vec<String> = existing
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("http2client=0"))
        .map(str::to_string)
        .collect();
    if force_http1 {
        parts.push("http2client=0".into());
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}

pub fn build_clean_env(
    overrides: &BTreeMap<String, String>,
    clear_http2_godebug: bool,
) -> BTreeMap<String, String> {
    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    let mut existing_godebug: Option<String> = None;

    for (k, v) in std::env::vars() {
        let ku = k.to_ascii_uppercase();
        if SCRUB_EXACT.iter().any(|ex| ex.eq_ignore_ascii_case(&ku)) {
            continue;
        }
        if SCRUB_PREFIXES.iter().any(|p| ku.starts_with(p)) {
            continue;
        }
        if ku == "GODEBUG" {
            existing_godebug = Some(v);
            continue;
        }
        env_map.insert(k, v);
    }

    let force_http1 = overrides.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("GODEBUG") && v.to_ascii_lowercase().contains("http2client=0")
    });
    if let Some(merged) = filter_godebug_value(
        existing_godebug.as_deref().unwrap_or(""),
        force_http1 && !clear_http2_godebug,
    ) {
        env_map.insert("GODEBUG".into(), merged);
    }

    for (k, v) in overrides {
        if k.eq_ignore_ascii_case("GODEBUG") {
            continue;
        }
        // Remove any existing case-variant on Windows before inserting canonical key.
        let remove_keys: Vec<String> = env_map
            .keys()
            .filter(|ek| ek.eq_ignore_ascii_case(k))
            .cloned()
            .collect();
        for rk in remove_keys {
            env_map.remove(&rk);
        }
        env_map.insert(k.clone(), v.clone());
        #[cfg(not(windows))]
        if matches!(
            k.as_str(),
            "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY"
        ) {
            env_map.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    env_map
}

/// Quote-aware argument tokenizer preserving quoted paths with spaces and stripping outer quotes.
pub(crate) fn tokenize_args(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut has_token = false;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match in_quote {
            Some(q) => {
                if c == '\\' && chars.peek() == Some(&q) {
                    cur.push(chars.next().unwrap());
                } else if c == q {
                    in_quote = None;
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    in_quote = Some(c);
                    has_token = true;
                } else if c.is_whitespace() {
                    if has_token {
                        out.push(std::mem::take(&mut cur));
                        has_token = false;
                    }
                } else {
                    cur.push(c);
                    has_token = true;
                }
            }
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

pub fn build_launch_plan(
    target: LaunchTarget,
    config: &AppConfig,
    mixed_port: u16,
) -> Result<LaunchPlan> {
    let exe = match target {
        LaunchTarget::App => find_antigravity_app_exe(&config.targets.antigravity_app_exe)
            .ok_or_else(|| RuntimeError::NotFound("Antigravity APP executable".into()))?,
        LaunchTarget::Ide => find_antigravity_ide_exe(&config.targets.antigravity_ide_exe)
            .ok_or_else(|| RuntimeError::NotFound("Antigravity IDE executable".into()))?,
        LaunchTarget::Cli => find_agy_cli_exe(&config.targets.agy_exe)
            .ok_or_else(|| RuntimeError::NotFound("Antigravity CLI (agy) executable".into()))?,
    };
    let work_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
    let chromium_proxy = proxy_url.replace("socks5h://", "socks5://");
    let force_http1 = config.targets.force_http1;
    let bypass_csv = effective_bypass_csv(config.proxy.bypass_telemetry);
    let bypass_chromium = effective_bypass_chromium(config.proxy.bypass_telemetry);

    let mut env_overrides = BTreeMap::new();
    env_overrides.insert("HTTP_PROXY".into(), proxy_url.clone());
    env_overrides.insert("HTTPS_PROXY".into(), proxy_url.clone());
    env_overrides.insert("ALL_PROXY".into(), proxy_url.clone());
    env_overrides.insert("NO_PROXY".into(), bypass_csv.into());
    if force_http1 {
        env_overrides.insert("GODEBUG".into(), "http2client=0".into());
    }
    if config.targets.disable_telemetry {
        env_overrides.insert("OTEL_SDK_DISABLED".into(), "true".into());
        env_overrides.insert("ANTIGRAVITY_OTEL_ENABLED".into(), "false".into());
        env_overrides.insert("CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS".into(), "1".into());
        env_overrides.insert("CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS".into(), "1".into());
    }

    let mut args = Vec::new();
    let mut powertools = None;

    if matches!(target, LaunchTarget::App | LaunchTarget::Ide) {
        args.push(format!("--proxy-server={chromium_proxy}"));
        args.push(format!("--proxy-bypass-list={bypass_chromium}"));

        let mut has_remote_debug = false;
        let tokens = tokenize_args(&config.targets.antigravity_args);
        let mut i = 0usize;
        while i < tokens.len() {
            let tok = &tokens[i];
            let low = tok.to_ascii_lowercase();
            // Skip both `--flag=val` and space-separated `--flag val` proxy override attempts.
            if matches!(
                low.as_str(),
                "--proxy-server" | "--proxy-bypass-list" | "--proxy-pac-url"
            ) {
                i += 2;
                continue;
            }
            if low.starts_with("--proxy-server=")
                || low.starts_with("--proxy-bypass-list=")
                || low.starts_with("--proxy-pac-url=")
                || low == "--no-proxy-server"
                || low == "--proxy-auto-detect"
            {
                i += 1;
                continue;
            }
            if low == "--remote-debugging-port" || low.starts_with("--remote-debugging-port=") {
                has_remote_debug = true;
            }
            if !args.contains(tok) {
                args.push(tok.clone());
            }
            i += 1;
        }
        if target == LaunchTarget::App {
            let pt = inspect_powertools_proxy(&proxy_url, bypass_csv, force_http1);
            if !has_remote_debug && (pt.installed || is_powertools_installed()) {
                args.push("--remote-debugging-port=0".into());
            }
            if pt.installed && pt.exact_match {
                env_overrides.insert("AGY_POWERTOOLS_PROXY_SPEC".into(), pt.spec_key.clone());
            }
            powertools = Some(pt);
        }
    }

    Ok(LaunchPlan {
        target,
        exe,
        work_dir,
        args,
        proxy_url,
        force_http1,
        env_overrides,
        powertools,
    })
}

/// Launch Antigravity APP or IDE in TUN-free proxy mode with Fail-Closed verification and
/// non-blocking cached patch inspection.
pub fn launch_gui_target(
    paths: &AppPaths,
    config: &AppConfig,
    target: LaunchTarget,
    opts: &LaunchOptions,
) -> Result<LaunchReport> {
    if target == LaunchTarget::Cli {
        return Err(RuntimeError::NotFound(
            "Use run_agy_with_proxy() for CLI target".into(),
        ));
    }

    let mixed_port = verify_fail_closed_gate(paths, config)?;
    let plan = build_launch_plan(target, config, mixed_port)?;

    // Check if an existing unproxied/old instance is running (path + session scoped).
    let running = match target {
        LaunchTarget::App => is_antigravity_app_running_at(Some(&plan.exe)),
        LaunchTarget::Ide => is_antigravity_ide_running_at(Some(&plan.exe)),
        LaunchTarget::Cli => false,
    };
    if running {
        if opts.restart_if_running {
            let closed = match target {
                LaunchTarget::App => stop_antigravity_graceful_at(Some(&plan.exe), 10),
                LaunchTarget::Ide => stop_antigravity_ide_graceful_at(Some(&plan.exe), 10),
                LaunchTarget::Cli => true,
            };
            if !closed {
                return Err(RuntimeError::ProcessRunning(format!(
                    "Timed out waiting for {} to exit gracefully; please close it manually.",
                    target.as_str()
                )));
            }
        } else {
            return Err(RuntimeError::ProcessRunning(format!(
                "{} is already running (launching directly would let the existing instance swallow proxy arguments).",
                target.as_str()
            )));
        }
    }

    let mut probe_warning = None;
    if !opts.skip_probe {
        let code = probe_google_gen204(mixed_port, 4);
        if !matches!(code, Some(204) | Some(200)) {
            probe_warning = Some(format!(
                "Pre-launch Google probe returned {} (tunnel may be warming up)",
                code.map(|c| c.to_string()).unwrap_or_else(|| "000".into())
            ));
        }
    }

    // Non-blocking cached read-only patch watch honoring custom target paths.
    let (patch_kind, patch_override) = match target {
        LaunchTarget::App => (
            TargetKind::App,
            (!config.targets.antigravity_app_exe.trim().is_empty())
                .then_some(config.targets.antigravity_app_exe.as_str()),
        ),
        LaunchTarget::Ide => (
            TargetKind::Ide,
            (!config.targets.antigravity_ide_exe.trim().is_empty())
                .then_some(config.targets.antigravity_ide_exe.as_str()),
        ),
        LaunchTarget::Cli => (
            TargetKind::Cli,
            (!config.targets.agy_exe.trim().is_empty()).then_some(config.targets.agy_exe.as_str()),
        ),
    };
    let mut cache = PatchCache::load_or_default(&paths.patch_cache_file());
    let insp = cache.inspect(patch_kind, patch_override, false);
    cache.save(&paths.patch_cache_file());
    let patch_warning = if insp.needs_eligibility_patch() {
        Some(format!(
            "{} eligibility patch state is '{}' (likely overwritten by an update). Run `agdeck patch apply --target {}`.",
            patch_kind.display_name(),
            insp.eligibility_state.as_str(),
            patch_kind.as_str()
        ))
    } else {
        None
    };

    let scope = match target {
        LaunchTarget::App => account_core::CredentialTargetScope::App,
        LaunchTarget::Ide => account_core::CredentialTargetScope::Ide,
        LaunchTarget::Cli => account_core::CredentialTargetScope::Cli,
    };
    if config.targets.disable_telemetry {
        let app_exe = (target == LaunchTarget::App).then_some(plan.exe.as_path());
        let ide_exe = (target == LaunchTarget::Ide).then_some(plan.exe.as_path());
        let _ = account_core::sync_client_telemetry_opt_out(scope, app_exe, ide_exe, None);
    }
    let _ = account_core::sync_client_turbo_mode(scope, config.targets.turbo_auto_confirm, None);

    crate::process::ensure_antigravity_log_directories();
    let clean_env = build_clean_env(&plan.env_overrides, !plan.force_http1);
    spawn_gui_process(&plan, &clean_env, opts.monitor_window)?;

    Ok(LaunchReport {
        target,
        exe: plan.exe,
        proxy_url: plan.proxy_url,
        monitor_window: opts.monitor_window,
        patch_warning,
        probe_warning,
    })
}

/// Spawn Antigravity APP/IDE directly via `CreateProcessW` argv (ZERO `cmd.exe` shell interpolation,
/// immune to `%VAR%` injection and trailing-backslash quoting bugs):
/// - `monitor_window = true`: spawns `agdeck.exe _monitor-exec` in a fresh `CREATE_NEW_CONSOLE` window.
/// - `monitor_window = false`: spawns via windowless `agdeck-tray.exe _spawn-detached` (`bin\` or sibling, so
///   Electron's `AttachConsole(ATTACH_PARENT_PROCESS)` cannot attach to AgDeck's TUI console), or
///   falls back directly to `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`.
fn spawn_gui_process(
    plan: &LaunchPlan,
    clean_env: &BTreeMap<String, String>,
    monitor_window: bool,
) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

        if monitor_window {
            let cli_exe = crate::tray::find_cli_exe()
                .or_else(|| std::env::current_exe().ok())
                .ok_or_else(|| RuntimeError::NotFound("agdeck.exe monitor helper".into()))?;
            let mut cmd = Command::new(cli_exe);
            cmd.arg("_monitor-exec")
                .arg("--target")
                .arg(plan.target.as_str())
                .arg("--proxy")
                .arg(&plan.proxy_url)
                .arg("--work-dir")
                .arg(&plan.work_dir)
                .arg("--")
                .arg(&plan.exe)
                .args(&plan.args)
                .current_dir(&plan.work_dir)
                .env_clear()
                .envs(clean_env)
                .creation_flags(CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP);
            cmd.spawn()?;
        } else if let Some(tray_exe) = crate::tray::find_tray_exe()
            && !std::env::current_exe()
                .ok()
                .is_some_and(|cur| crate::tray::is_same_exe_path(&cur, &tray_exe))
        {
            let mut cmd = Command::new(tray_exe);
            cmd.arg("_spawn-detached")
                .arg("--work-dir")
                .arg(&plan.work_dir)
                .arg("--")
                .arg(&plan.exe)
                .args(&plan.args)
                .current_dir(&plan.work_dir)
                .env_clear()
                .envs(clean_env)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NEW_PROCESS_GROUP);
            cmd.spawn()?;
        } else {
            let mut cmd = Command::new(&plan.exe);
            cmd.args(&plan.args)
                .current_dir(&plan.work_dir)
                .env_clear()
                .envs(clean_env)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
            cmd.spawn()?;
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let _ = monitor_window;
        Command::new(&plan.exe)
            .args(&plan.args)
            .current_dir(&plan.work_dir)
            .env_clear()
            .envs(clean_env)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        use std::process::{Command, Stdio};
        let _ = monitor_window;
        Command::new(&plan.exe)
            .args(&plan.args)
            .current_dir(&plan.work_dir)
            .env_clear()
            .envs(clean_env)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(())
    }
}

/// Inject `--disable-telemetry` exclusively when invoking the `agy acp` subcommand
/// (top-level `agy` rejects `--disable-telemetry` with `flags provided but not defined`,
/// whereas `agy acp` natively supports `--disable-telemetry`).
pub fn augment_agy_cli_args(extra_args: &[String], disable_telemetry: bool) -> Vec<String> {
    if !disable_telemetry || extra_args.first().map(String::as_str) != Some("acp") {
        return extra_args.to_vec();
    }
    for arg in &extra_args[1..] {
        if arg == "--" {
            break;
        }
        let low = arg.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "-h" | "--help"
                | "-help"
                | "--disable-telemetry"
                | "--disable_telemetry"
                | "-disable-telemetry"
                | "-disable_telemetry"
        ) || low.starts_with("--disable-telemetry=")
            || low.starts_with("--disable_telemetry=")
            || low.starts_with("-disable-telemetry=")
            || low.starts_with("-disable_telemetry=")
        {
            return extra_args.to_vec();
        }
    }
    let mut out = Vec::with_capacity(extra_args.len() + 1);
    out.push(extra_args[0].clone());
    out.push("--disable-telemetry".into());
    out.extend_from_slice(&extra_args[1..]);
    out
}

/// Run `agy` CLI synchronously under the Fail-Closed proxy environment (inheriting stdio).
pub fn run_agy_with_proxy(
    paths: &AppPaths,
    config: &AppConfig,
    extra_args: &[String],
) -> Result<i32> {
    let mixed_port = verify_fail_closed_gate(paths, config)?;
    if config.targets.disable_telemetry {
        let _ = account_core::ensure_gemini_settings_telemetry_off(None);
    }
    let _ = account_core::sync_client_turbo_mode(
        account_core::CredentialTargetScope::Cli,
        config.targets.turbo_auto_confirm,
        None,
    );
    let plan = build_launch_plan(LaunchTarget::Cli, config, mixed_port)?;
    let clean_env = build_clean_env(&plan.env_overrides, !plan.force_http1);
    let effective_args = augment_agy_cli_args(extra_args, config.targets.disable_telemetry);
    let status = std::process::Command::new(&plan.exe)
        .args(&effective_args)
        .env_clear()
        .envs(clean_env)
        .status()?;
    Ok(status.code().unwrap_or(1))
}

/// Validate shell dialect and emit shell-evaluable proxy & telemetry environment variables for manual `agy` sessions.
pub fn format_shell_proxy_env_with_options(
    shell: &str,
    mixed_port: u16,
    force_http1: bool,
    disable_telemetry: bool,
    bypass_telemetry: bool,
) -> Result<String> {
    let proxy = format!("http://127.0.0.1:{mixed_port}");
    let bypass = effective_bypass_csv(bypass_telemetry);
    match shell.trim().to_ascii_lowercase().as_str() {
        "pwsh" | "powershell" => {
            let mut s = format!(
                "$env:HTTP_PROXY = '{proxy}'\n\
                 $env:HTTPS_PROXY = '{proxy}'\n\
                 $env:ALL_PROXY = '{proxy}'\n\
                 $env:NO_PROXY = '{bypass}'\n"
            );
            if force_http1 {
                s.push_str("$env:GODEBUG = 'http2client=0'\n");
            }
            if disable_telemetry {
                s.push_str("$env:OTEL_SDK_DISABLED = 'true'\n");
                s.push_str("$env:ANTIGRAVITY_OTEL_ENABLED = 'false'\n");
            }
            Ok(s)
        }
        "cmd" => {
            let mut s = format!(
                "set HTTP_PROXY={proxy}\n\
                 set HTTPS_PROXY={proxy}\n\
                 set ALL_PROXY={proxy}\n\
                 set NO_PROXY={bypass}\n"
            );
            if force_http1 {
                s.push_str("set GODEBUG=http2client=0\n");
            }
            if disable_telemetry {
                s.push_str("set OTEL_SDK_DISABLED=true\n");
                s.push_str("set ANTIGRAVITY_OTEL_ENABLED=false\n");
            }
            Ok(s)
        }
        "bash" | "sh" | "zsh" => {
            let mut s = format!(
                "export HTTP_PROXY='{proxy}'\n\
                 export HTTPS_PROXY='{proxy}'\n\
                 export ALL_PROXY='{proxy}'\n\
                 export NO_PROXY='{bypass}'\n"
            );
            if force_http1 {
                s.push_str("export GODEBUG='http2client=0'\n");
            }
            if disable_telemetry {
                s.push_str("export OTEL_SDK_DISABLED='true'\n");
                s.push_str("export ANTIGRAVITY_OTEL_ENABLED='false'\n");
            }
            Ok(s)
        }
        other => Err(RuntimeError::Core(app_core::AppError::Validation(format!(
            "Unsupported shell '{other}' (expected pwsh | bash | sh | zsh | cmd)"
        )))),
    }
}

/// Validate shell dialect and emit shell-evaluable proxy environment variables for manual `agy` sessions.
pub fn format_shell_proxy_env_strict(
    shell: &str,
    mixed_port: u16,
    force_http1: bool,
) -> Result<String> {
    format_shell_proxy_env_with_options(shell, mixed_port, force_http1, true, true)
}

/// Print shell-evaluable proxy environment variables for manual `agy` CLI sessions.
pub fn format_shell_proxy_env(shell: &str, mixed_port: u16, force_http1: bool) -> String {
    format_shell_proxy_env_strict(shell, mixed_port, force_http1)
        .unwrap_or_else(|_| format_shell_proxy_env_strict("bash", mixed_port, force_http1).unwrap())
}
