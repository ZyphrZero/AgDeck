pub mod askpass;
pub mod clash_verge;
pub mod client;
pub mod error;
pub mod flclash;
pub mod probe;
pub mod routing;
pub mod tunnel;
pub mod win_tcp;

use app_core::{
    AppConfig, AppPaths, ClientType, ExitMode, ExitProfile, ProxyMode, SecretStore,
    acquire_process_lock,
    crypto::{exit_socks_pass_key, exit_ssh_pass_key},
};
use serde::{Deserialize, Serialize};
use std::fs;

pub use askpass::{AskpassServerGuard, ENV_ASKPASS_TOKEN, try_run_ssh_askpass_helper};
pub use client::{ActiveClientKind, ClientContext, resolve_client_context};
pub use error::{ProxyError, Result};
pub use probe::{
    ProbeSummary, ServiceProbeItem, run_concurrent_probes, run_ipforai_check,
    run_local_proxy_probes, strip_ansi_escapes,
};
pub use routing::{
    RouteState, live_config_matches_exit_and_pins, live_config_matches_target,
    render_routing_script,
};
pub use tunnel::{
    ExitLinkState, PortOccupier, ensure_ssh_keypair, inspect_port_occupiers,
    push_ssh_pubkey_interactive, push_ssh_pubkey_with_password, quick_exit_state,
    stop_external_ssh_on_port, test_ssh_key_login, validate_exit_preconditions,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyLiveSnapshot {
    #[serde(default)]
    pub proxy_mode: ProxyMode,
    pub client: ClientContext,
    pub active_exit: Option<ExitProfile>,
    pub exit_state: ExitLinkState,
    #[serde(default)]
    pub port_occupiers: Vec<PortOccupier>,
    pub mixed_port_open: bool,
    #[serde(default)]
    pub route_matches_active_exit: bool,
    pub guard_badge: String,
    pub direct_ip: Option<String>,
}

impl ProxyLiveSnapshot {
    /// True when the local SSH tunnel port is occupied exclusively by external `ssh.exe` process(es)
    /// that can be safely taken over after user confirmation.
    pub fn is_external_ssh_only_occupier(&self) -> bool {
        self.exit_state == ExitLinkState::PortOccupied
            && !self.port_occupiers.is_empty()
            && self.port_occupiers.iter().all(|o| o.is_ssh)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitActionReport {
    pub action: String,
    pub exit_id: Option<String>,
    pub direct_ip: Option<String>,
    pub probe: Option<ProbeSummary>,
    pub logs: Vec<String>,
}

pub fn sample_live_status(
    paths: &AppPaths,
    config: &AppConfig,
    secrets: &SecretStore,
    probe_remote: bool,
) -> ProxyLiveSnapshot {
    let client = resolve_client_context(&config.proxy);
    let mixed_port_open = win_tcp::is_local_port_open(client.mixed_port, 250);
    let active_exit = config.active_exit().cloned();
    let route_matches_active_exit = active_exit.as_ref().is_some_and(|e| {
        fs::read_to_string(&client.live_config_path)
            .map(|raw| live_config_matches_exit_and_pins(&raw, e, &config.proxy))
            .unwrap_or(false)
    });
    let mut exit_state = active_exit
        .as_ref()
        .map(|e| quick_exit_state(paths, e))
        .unwrap_or(ExitLinkState::Unconfigured);
    let port_occupiers = if exit_state == ExitLinkState::PortOccupied
        && let Some(ref exit) = active_exit
        && exit.mode == ExitMode::Ssh
    {
        tunnel::inspect_port_occupiers(exit.local_port)
    } else {
        Vec::new()
    };
    let mut direct_ip = None;
    if probe_remote {
        if config.proxy.mode == ProxyMode::DirectLocal {
            if mixed_port_open {
                direct_ip = probe::probe_routed_exit_ip(client.mixed_port, 5);
            }
        } else if matches!(
            exit_state,
            ExitLinkState::Listening | ExitLinkState::Connected
        ) && let Some(ref exit) = active_exit
        {
            let pass = secrets.get(&exit_socks_pass_key(&exit.id));
            if let Some(ip) = probe::probe_direct_exit_ip(exit, pass, 5) {
                direct_ip = Some(ip);
                exit_state = ExitLinkState::Connected;
            } else {
                exit_state = ExitLinkState::ProbeFailed;
            }
        }
    }

    ProxyLiveSnapshot {
        proxy_mode: config.proxy.mode,
        client,
        active_exit,
        exit_state,
        port_occupiers,
        mixed_port_open,
        route_matches_active_exit,
        guard_badge: config.proxy.guard_badge(),
        direct_ip,
    }
}

fn check_dual_client_hazard(ctx: &ClientContext, proxy_cfg: &app_core::ProxyConfig) -> Result<()> {
    if ctx.both_running && proxy_cfg.client_type == ClientType::Auto {
        return Err(ProxyError::Client(
            "Both FlClash and Clash Verge Rev are running under client_type=auto. Close one proxy client or explicitly run `agdeck config set --client-type flclash|clash-verge` to prevent unprotected traffic leaks.".into(),
        ));
    }
    Ok(())
}

/// Fail-Closed Rule 1: ALWAYS validate preconditions & install/verify Fail-Closed routing rules
/// BEFORE establishing the tunnel, and NEVER return `Ok` on a confirmed IP leak.
pub fn enable_exit_flow(
    paths: &AppPaths,
    config: &AppConfig,
    secrets: &SecretStore,
    exit_override: Option<&ExitProfile>,
) -> Result<ExitActionReport> {
    let _lock = acquire_process_lock(paths)?;

    let exit = exit_override
        .or_else(|| config.active_exit())
        .ok_or_else(|| ProxyError::ExitConfig("No active exit profile configured".into()))?;
    let socks_pass = secrets.get(&exit_socks_pass_key(&exit.id));
    let ssh_pass = secrets.get(&exit_ssh_pass_key(&exit.id));
    validate_exit_preconditions(exit, ssh_pass.is_some_and(|s| !s.is_empty()))?;
    if !config.proxy.pin_google && !config.proxy.pin_claude && !config.proxy.pin_chatgpt {
        return Err(ProxyError::ExitConfig(
            "All AI service pins (Google / Claude / ChatGPT) are disabled; enable at least one pin before activating Fail-Closed exit".into(),
        ));
    }
    let ctx = resolve_client_context(&config.proxy);
    check_dual_client_hazard(&ctx, &config.proxy)?;

    // Stop any previously managed SSH tunnels that do not match the target exit BEFORE restarting
    // the proxy client (prevents an old SSH tunnel on a colliding local_port from carrying traffic).
    let mut logs = Vec::new();
    for old_port in tunnel::stop_mismatched_managed_tunnels(paths, Some(exit))? {
        logs.push(format!(
            "Stopped previous managed SSH tunnel on 127.0.0.1:{old_port}"
        ));
    }

    let (mut route_logs, live_mixed_port) =
        install_route_for_client(&ctx, exit, socks_pass, &config.proxy, true)?;
    logs.append(&mut route_logs);

    let (direct_ip, mut tunnel_logs) =
        match tunnel::start_and_verify_exit(paths, exit, socks_pass, ssh_pass) {
            Ok(res) => res,
            Err(err) => {
                // If we were switching to an override exit and startup failed, try to restore the
                // previous active exit's route so `config.toml` and Clash live YAML stay aligned.
                if let Some(prev_exit) = exit_override.and_then(|_| config.active_exit())
                    && !prev_exit.id.eq_ignore_ascii_case(&exit.id)
                    && prev_exit.is_configured()
                {
                    let prev_pass = secrets.get(&exit_socks_pass_key(&prev_exit.id));
                    let fresh_ctx = resolve_client_context(&config.proxy);
                    let _ = install_route_for_client(
                        &fresh_ctx,
                        prev_exit,
                        prev_pass,
                        &config.proxy,
                        true,
                    );
                }
                return Err(err);
            }
        };
    logs.append(&mut tunnel_logs);
    logs.push(format!(
        "Exit '{}' verified -> direct IP {direct_ip}",
        exit.name
    ));
    let probe = run_concurrent_probes(exit, socks_pass, &config.proxy, live_mixed_port);
    logs.push(format!(
        "Dual-end probe: direct={} routed={} claude={} consistent={}",
        probe.direct_exit_ip.as_deref().unwrap_or("none"),
        probe.routed_exit_ip.as_deref().unwrap_or("none"),
        probe.claude_trace_ip.as_deref().unwrap_or("none"),
        probe.consistent
    ));
    for svc in &probe.services {
        logs.push(format!(
            "  {} HTTP {} ({}) {}",
            svc.service,
            svc.status_code,
            if svc.ok { "OK" } else { "FAIL" },
            svc.detail
        ));
    }
    for w in &probe.warnings {
        logs.push(format!("[WARN] {w}"));
    }

    if probe.confirmed_leak {
        if exit.mode == ExitMode::Ssh {
            let _ = tunnel::stop_ssh_tunnel(paths, exit.local_port);
        }
        return Err(ProxyError::Probe(format!(
            "FAIL-CLOSED LEAK DETECTED (aborting enable): {}",
            probe.warnings.join(" | ")
        )));
    }

    Ok(ExitActionReport {
        action: "enable".into(),
        exit_id: Some(exit.id.clone()),
        direct_ip: Some(direct_ip),
        probe: Some(probe),
        logs,
    })
}

/// Take over an unmanaged external `ssh.exe` occupying the target exit's local port (strictly
/// refusing any non-SSH process), then run the full Fail-Closed `enable_exit_flow`.
pub fn takeover_external_ssh_and_enable_exit_flow(
    paths: &AppPaths,
    config: &AppConfig,
    secrets: &SecretStore,
    override_exit: Option<&ExitProfile>,
) -> Result<ExitActionReport> {
    let _lock = acquire_process_lock(paths)?;
    let exit = override_exit
        .or_else(|| config.active_exit())
        .ok_or_else(|| ProxyError::ExitConfig("No active exit profile configured".into()))?;
    let has_ssh_pass = secrets
        .get(&exit_ssh_pass_key(&exit.id))
        .is_some_and(|s| !s.is_empty());
    tunnel::validate_exit_preconditions(exit, has_ssh_pass)?;

    let mut pre_logs = Vec::new();
    if exit.mode == ExitMode::Ssh {
        let stopped = tunnel::stop_external_ssh_on_port(exit.local_port)?;
        if !stopped.is_empty() {
            pre_logs.push(format!(
                "Terminated external ssh.exe PID(s) {:?} occupying 127.0.0.1:{} for AgDeck takeover",
                stopped, exit.local_port
            ));
        }
    }
    let mut rep = enable_exit_flow(paths, config, secrets, override_exit)?;
    pre_logs.append(&mut rep.logs);
    rep.logs = pre_logs;
    rep.action = "takeover-enable".into();
    Ok(rep)
}

/// Disconnect the exclusive exit while strictly keeping Fail-Closed rules locked.
pub fn disable_exit_flow(paths: &AppPaths, config: &AppConfig) -> Result<ExitActionReport> {
    let _lock = acquire_process_lock(paths)?;
    let mut logs = Vec::new();
    let ctx = resolve_client_context(&config.proxy);
    let rule_note = if ctx.route_state == RouteState::On {
        "Fail-Closed rules remain locked"
    } else {
        "WARNING: Fail-Closed rules are currently OFF — AI traffic may use default proxy nodes!"
    };
    // Always stop every tracked managed SSH tunnel first so a PortOccupied error on one port never
    // leaves other managed tunnels running.
    let stopped_tracked = tunnel::stop_all_managed_tunnels(paths, None)?;
    let Some(exit) = config.active_exit() else {
        if stopped_tracked.is_empty() {
            logs.push(format!("No active exit configured ({rule_note})."));
        } else {
            logs.push(format!(
                "Stopped managed SSH tunnel(s) {stopped_tracked:?} ({rule_note})."
            ));
        }
        return Ok(ExitActionReport {
            action: "disable".into(),
            exit_id: None,
            direct_ip: None,
            probe: None,
            logs,
        });
    };
    match exit.mode {
        ExitMode::Ssh => {
            if !stopped_tracked.contains(&exit.local_port) {
                let _ = tunnel::stop_ssh_tunnel(paths, exit.local_port)?;
            }
            if !stopped_tracked.is_empty() {
                logs.push(format!(
                    "Stopped SSH tunnel(s) {:?} ({rule_note})",
                    stopped_tracked
                ));
            } else {
                logs.push(format!("SSH tunnel was already disconnected ({rule_note})"));
            }
        }
        ExitMode::Socks5 => {
            if !stopped_tracked.is_empty() {
                logs.push(format!(
                    "Stopped residual managed SSH tunnel(s) {stopped_tracked:?}"
                ));
            }
            logs.push(format!(
                "External SOCKS5 {} cannot be stopped by AgDeck; stop the upstream SOCKS5 app to cut traffic ({rule_note})",
                exit.display_endpoint()
            ));
        }
    }
    Ok(ExitActionReport {
        action: "disable".into(),
        exit_id: Some(exit.id.clone()),
        direct_ip: None,
        probe: None,
        logs,
    })
}

/// Install Fail-Closed routing rules offline without starting the exit tunnel.
pub fn install_rules_only(config: &AppConfig, secrets: &SecretStore) -> Result<ExitActionReport> {
    let exit = config
        .active_exit()
        .ok_or_else(|| ProxyError::ExitConfig("No active exit profile configured".into()))?;
    if !exit.is_configured() {
        return Err(ProxyError::ExitConfig(format!(
            "Exit '{}' has empty host or invalid port/local_port",
            exit.name
        )));
    }
    tunnel::validate_ssh_host(&exit.normalized_host())?;
    if !config.proxy.pin_google && !config.proxy.pin_claude && !config.proxy.pin_chatgpt {
        return Err(ProxyError::ExitConfig(
            "All AI service pins (Google / Claude / ChatGPT) are disabled; enable at least one pin before installing Fail-Closed rules".into(),
        ));
    }
    let socks_pass = secrets.get(&exit_socks_pass_key(&exit.id));
    let ctx = resolve_client_context(&config.proxy);
    check_dual_client_hazard(&ctx, &config.proxy)?;
    let (logs, _) = install_route_for_client(&ctx, exit, socks_pass, &config.proxy, true)?;
    Ok(ExitActionReport {
        action: "rules-only".into(),
        exit_id: Some(exit.id.clone()),
        direct_ip: None,
        probe: None,
        logs,
    })
}

/// Stop the exit tunnel AND remove Fail-Closed rules, restoring all client subscriptions.
pub fn restore_all_flow(paths: &AppPaths, config: &AppConfig) -> Result<ExitActionReport> {
    let _lock = acquire_process_lock(paths)?;
    let mut logs = Vec::new();
    match tunnel::stop_all_managed_tunnels(paths, None) {
        Ok(ports) => {
            for p in ports {
                logs.push(format!("Stopped managed SSH tunnel on 127.0.0.1:{p}"));
            }
        }
        Err(e) => {
            logs.push(format!("[WARN] Failed to stop managed SSH tunnel: {e}"));
        }
    }
    let dummy_exit = config
        .active_exit()
        .cloned()
        .unwrap_or_else(|| ExitProfile::default_ssh("default", "default"));
    let ctx = resolve_client_context(&config.proxy);
    let (mut route_logs, _) =
        install_route_for_client(&ctx, &dummy_exit, None, &config.proxy, false)?;
    logs.append(&mut route_logs);
    Ok(ExitActionReport {
        action: "restore-all".into(),
        exit_id: None,
        direct_ip: None,
        probe: None,
        logs,
    })
}

fn install_route_for_client(
    ctx: &ClientContext,
    exit: &ExitProfile,
    socks_pass: Option<&str>,
    proxy_cfg: &app_core::ProxyConfig,
    on: bool,
) -> Result<(Vec<String>, u16)> {
    match ctx.kind {
        ActiveClientKind::FlClash => {
            let logs = flclash::set_route_flclash(ctx, exit, socks_pass, proxy_cfg, on)?;
            let port = if ctx.mixed_port_auto {
                client::detect_client_mixed_port(ctx.kind, &ctx.data_dir)
            } else {
                ctx.mixed_port
            };
            Ok((logs, port))
        }
        ActiveClientKind::ClashVerge => {
            clash_verge::set_route_clash_verge(ctx, exit, socks_pass, proxy_cfg, on)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flclash::{mutate_flclash_db, query_profiles_status};
    use crate::routing::{
        FLCLASH_SCRIPT_ID, count_verge_pre_rules, is_verge_script_default, is_verge_script_managed,
        live_config_matches_exit_and_pins, live_config_matches_target,
    };
    use rusqlite::Connection;
    use tempfile::TempDir;

    #[test]
    fn routing_script_renders_safely_and_chains_prev_script() {
        let mut exit = ExitProfile::default_socks5("s1", "Home");
        exit.host = "203.0.113.5".into();
        exit.port = 10808;
        exit.user = "u\"quote".into();
        let cfg = app_core::ProxyConfig {
            pin_google: true,
            pin_claude: false,
            pin_chatgpt: true,
            pin_shared_saas: false,
            ..Default::default()
        };
        let prev = "function main(config) { config.foo = \"https://example.com\"; return config; }";
        let rendered = render_routing_script(&exit, Some("p\\ass\"1"), &cfg, Some(prev));
        assert!(rendered.contains("const EXIT_MODE = \"socks5\";"));
        assert!(rendered.contains("const EXIT_HOST = \"203.0.113.5\";"));
        assert!(rendered.contains("const EXIT_PORT = 10808;"));
        assert!(rendered.contains("const EXIT_USER = \"u\\\"quote\";"));
        assert!(rendered.contains("const EXIT_PASS = \"p\\\\ass\\\"1\";"));
        assert!(rendered.contains("const PIN_CLAUDE = false;"));
        assert!(rendered.contains("const PIN_SHARED_SAAS = false;"));
        assert!(rendered.contains("const BYPASS_TELEMETRY = true;"));
        assert!(rendered.contains("DOMAIN,play.googleapis.com,DIRECT"));
        assert!(rendered.contains("function __laRunPrevGlobalScript("));
        assert!(is_verge_script_managed(&rendered));
        assert!(!is_verge_script_default(prev));
        assert!(is_verge_script_default(routing::VERGE_DEFAULT_SCRIPT));
    }

    #[test]
    fn live_yaml_matching_and_pre_rule_detection() {
        let mut exit = ExitProfile::default_ssh("e1", "VPS");
        exit.host = "198.51.100.1".into();
        exit.local_port = 17891;

        let yaml = r#"
proxies:
  - { name: Other, type: socks5, server: 1.1.1.1, port: 443 }
  - { name: LA-EXIT, type: socks5, server: 127.0.0.1, port: 17891, udp: false }
proxy-groups:
  - { name: LA-VPS-ONLY, type: select, proxies: [LA-EXIT] }
rules:
  - IP-CIDR,198.51.100.1/32,DIRECT,no-resolve
  - DOMAIN,play.googleapis.com,DIRECT
  - DOMAIN,custom-hijack.example,DIRECT
  - AND,((NETWORK,UDP),(DOMAIN-SUFFIX,antigravity.google)),REJECT
  - DOMAIN-SUFFIX,antigravity.google,LA-VPS-ONLY
"#;
        assert!(live_config_matches_target(yaml, &exit));
        let pcfg = app_core::ProxyConfig {
            pin_google: true,
            pin_claude: false,
            pin_chatgpt: false,
            ..Default::default()
        };
        assert!(live_config_matches_exit_and_pins(yaml, &exit, &pcfg));
        assert_eq!(count_verge_pre_rules(yaml, &exit), Some(1));

        // Hijacked proxy-group with fallback airport node MUST fail Fail-Closed verification.
        let hijacked = yaml.replace("proxies: [LA-EXIT]", "proxies: [LA-EXIT, AirportFallback]");
        assert!(!live_config_matches_target(&hijacked, &exit));
        assert_eq!(
            routing::detect_route_state_from_yaml(&hijacked),
            RouteState::Off
        );
    }

    #[test]
    fn flclash_sqlite_bind_and_restore_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("database.sqlite");
        let bak_json = tmp.path().join("prev.json");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE scripts (id INTEGER PRIMARY KEY, label TEXT, last_update_time INTEGER, url TEXT, "order" INTEGER);
                CREATE TABLE profiles (id INTEGER PRIMARY KEY, label TEXT, extend_type TEXT, script_id INTEGER);
                INSERT INTO profiles (id, label, extend_type, script_id) VALUES (1, 'AirportA', NULL, NULL);
                INSERT INTO profiles (id, label, extend_type, script_id) VALUES (2, 'AirportB', 'script', 42);
                "#,
            )
            .unwrap();
        }

        let n = mutate_flclash_db(&db, &bak_json, true).unwrap();
        assert_eq!(n, 2);
        let st = query_profiles_status(&db).unwrap();
        assert!(
            st.iter()
                .all(|p| p.protected && p.script_id == Some(FLCLASH_SCRIPT_ID))
        );

        mutate_flclash_db(&db, &bak_json, false).unwrap();
        let st2 = query_profiles_status(&db).unwrap();
        assert_eq!(st2[0].script_id, None);
        assert_eq!(st2[1].script_id, Some(42));
        assert!(!bak_json.exists());
    }

    #[test]
    fn fallback_yaml_handles_cjk_emoji_and_rejects_cross_node_bleed() {
        let mut exit = ExitProfile::default_ssh("e1", "VPS");
        exit.host = "198.51.100.1".into();
        exit.local_port = 17891;

        // Invalid duplicate key forces serde_yaml fallback; CJK + emoji around LA-EXIT must not panic.
        let tricky_yaml = "\
mixed-port: 7890
mixed-port: 7890
proxies:
  - { name: '🇭🇰 香港高速节点01 — 测试中文宽字符边界', type: vmess, server: 127.0.0.1, port: 17891 }
  - { name: LA-EXIT-2, type: socks5, server: 127.0.0.1, port: 17891 }
  - { name: LA-EXIT, type: socks5, server: 10.0.0.2, port: 9999 }
  - { name: '🇺🇸 美国洛杉矶专线节点 — 更多宽字符', type: ss, server: 127.0.0.1, port: 17891 }
proxy-groups:
  - { name: LA-VPS-ONLY, type: select, proxies: [LA-EXIT] }
";
        assert!(!live_config_matches_target(tricky_yaml, &exit));

        let valid_tricky = tricky_yaml.replace(
            "server: 10.0.0.2, port: 9999",
            "server: 127.0.0.1, port: 17891",
        );
        assert!(live_config_matches_target(&valid_tricky, &exit));
    }

    #[test]
    fn ssh_validation_blocks_option_injection_and_curl_strips_crlf() {
        assert!(tunnel::validate_ssh_user("-oProxyCommand=calc").is_err());
        assert!(tunnel::validate_ssh_user(" root").is_err());
        assert!(tunnel::validate_ssh_user("root").is_ok());
        assert!(tunnel::validate_ssh_host("-evil.example").is_err());
        assert!(tunnel::validate_ssh_host("user@evil.example").is_err());
        assert!(tunnel::validate_ssh_host("198.51.100.*").is_err());
        assert!(tunnel::validate_ssh_host("198.51.100.1").is_ok());
        assert!(tunnel::validate_ssh_host("[2001:db8::1]").is_ok());

        let escaped = probe::format_curl_cfg_str("a\r\nb\"c\0d");
        assert!(!escaped.contains('\r') && !escaped.contains('\n') && !escaped.contains('\0'));
        assert_eq!(strip_ansi_escapes("\x1b[32mOK\x1b[0m\x1b(B\r"), "OK");
    }

    #[test]
    fn routing_enforces_pins_and_blocks_udp_bypass() {
        let mut exit = ExitProfile::default_ssh("e1", "VPS");
        exit.host = "198.51.100.1".into();
        exit.local_port = 17891;
        let pcfg = app_core::ProxyConfig {
            pin_google: true,
            pin_claude: true,
            pin_chatgpt: false,
            ..Default::default()
        };

        // Missing Claude rule when pin_claude=true must fail live_config_matches_exit_and_pins.
        let only_google = r#"
proxies:
  - { name: LA-EXIT, type: socks5, server: 127.0.0.1, port: 17891, udp: false }
proxy-groups:
  - { name: LA-VPS-ONLY, type: select, proxies: [LA-EXIT] }
rules:
  - DOMAIN-SUFFIX,antigravity.google,LA-VPS-ONLY
"#;
        assert!(!live_config_matches_exit_and_pins(
            only_google,
            &exit,
            &pcfg
        ));

        // Adding Claude rule satisfies verification; enabling udp: true breaks Fail-Closed verification.
        let both_ok = format!("{only_google}  - DOMAIN-SUFFIX,claude.ai,LA-VPS-ONLY\n");
        assert!(live_config_matches_exit_and_pins(&both_ok, &exit, &pcfg));
        let udp_leak = both_ok.replace("udp: false", "udp: true");
        assert!(!live_config_matches_exit_and_pins(&udp_leak, &exit, &pcfg));
    }

    #[test]
    fn external_ssh_takeover_inspects_listener_and_refuses_non_ssh_process() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let occupiers = inspect_port_occupiers(port);
        #[cfg(windows)]
        assert!(!occupiers.is_empty());
        if !occupiers.is_empty() {
            assert!(occupiers.iter().all(|o| !o.is_ssh));
            assert!(stop_external_ssh_on_port(port).is_err());
        }
        drop(listener);
    }

    #[test]
    fn ssh_tunnel_args_preserve_dynamic_forward_without_clear_all_forwardings() {
        let mut exit = ExitProfile::default_ssh("vps-1", "VPS");
        exit.host = "198.51.100.10".into();
        exit.port = 2222;
        exit.user = "root".into();
        exit.local_port = 17891;
        let args: Vec<String> = tunnel::build_ssh_tunnel_args(
            std::path::Path::new("ssh-17891.log"),
            Some(std::path::Path::new("id_ed25519_la")),
            &exit,
            "198.51.100.10",
            false,
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
        assert!(
            !args
                .iter()
                .any(|a| a.eq_ignore_ascii_case("ClearAllForwardings=yes")),
            "ClearAllForwardings=yes clears OpenSSH CLI -D dynamic forwarding!"
        );
        assert!(args.iter().any(|a| a == "-D"));
        assert!(args.iter().any(|a| a == "127.0.0.1:17891"));
        assert!(args.iter().any(|a| a == "ControlMaster=no"));
        assert!(args.iter().any(|a| a == "ControlPath=none"));
        assert!(args.iter().any(|a| a == "BatchMode=yes"));

        // Password ASKPASS fallback mode must disable BatchMode and keep -D forwarding intact.
        let pw_args: Vec<String> = tunnel::build_ssh_tunnel_args(
            std::path::Path::new("ssh-17891.log"),
            None,
            &exit,
            "198.51.100.10",
            true,
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
        assert!(pw_args.iter().any(|a| a == "-D"));
        assert!(pw_args.iter().any(|a| a == "127.0.0.1:17891"));
        assert!(pw_args.iter().any(|a| a == "BatchMode=no"));
        assert!(pw_args.iter().any(|a| a == "NumberOfPasswordPrompts=1"));
        assert!(
            pw_args
                .iter()
                .any(|a| a == "PreferredAuthentications=publickey,password,keyboard-interactive")
        );
    }
}
