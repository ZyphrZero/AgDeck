use crate::askpass::AskpassServerGuard;
use crate::error::{ProxyError, Result};
use crate::probe::probe_direct_exit_ip_detailed;
use crate::win_tcp::{is_port_open, kill_verified_process, local_listener_pids, process_identity};
use app_core::{AppPaths, ExitMode, ExitProfile};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const SSH_EXE_SUFFIXES: &[&str] = &[r"\ssh.exe", "/ssh", "ssh.exe"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelState {
    pub pid: u32,
    pub creation_ticks: u64,
    pub exit_id: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub local_port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TunnelStateStore {
    #[serde(default)]
    tunnels: Vec<TunnelState>,
    #[serde(default)]
    armed_tracked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    armed_exit_id: Option<String>,
    #[serde(default)]
    reconnect_failures: u32,
    #[serde(default)]
    next_reconnect_after_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitLinkState {
    Connected,
    Listening,
    ProbeFailed,
    Disconnected,
    PortOccupied,
    Unconfigured,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortOccupier {
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub is_ssh: bool,
}

pub fn tunnel_state_file(paths: &AppPaths) -> PathBuf {
    paths.root().join("tunnel-state.json")
}

/// Strictly validate an SSH username (rejects leading/trailing whitespace, control chars,
/// leading `-` option injection, `@`, `:`, quotes, and shell/glob metacharacters).
pub fn validate_ssh_user(user: &str) -> Result<()> {
    if user.is_empty()
        || user.starts_with('-')
        || user.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '@' | ':' | '\'' | '"' | ';' | '&' | '|' | '/' | '\\' | '*' | '?' | '$' | '`'
                )
        })
    {
        return Err(ProxyError::ExitConfig(format!(
            "Invalid SSH username: '{user}'"
        )));
    }
    Ok(())
}

/// Strictly validate an SSH/SOCKS5 host: must be an IPv4/IPv6 literal (optional single `[...]`)
/// or a valid RFC 1123 hostname (blocks option injection, `@` redirection, and MSYS globbing).
pub fn validate_ssh_host(host: &str) -> Result<()> {
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ProxyError::ExitConfig(format!("Invalid host: '{host}'")));
    }
    let clean = if host.starts_with('[') && host.ends_with(']') && host.len() >= 2 {
        &host[1..host.len() - 1]
    } else if host.contains('[') || host.contains(']') {
        return Err(ProxyError::ExitConfig(format!("Invalid host: '{host}'")));
    } else {
        host
    };
    if clean.is_empty() || clean.starts_with('-') {
        return Err(ProxyError::ExitConfig(format!("Invalid host: '{host}'")));
    }
    if clean.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    // Allow link-local IPv6 with safe alphanumeric zone id (e.g. fe80::1%eth0).
    if let Some((ip_part, zone)) = clean.split_once('%')
        && ip_part.parse::<std::net::Ipv6Addr>().is_ok()
        && !zone.is_empty()
        && zone
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Ok(());
    }
    // RFC 1123 hostname: only ASCII letters, digits, hyphens, and dots; no empty labels.
    let valid_hostname = !clean.starts_with('.')
        && !clean.ends_with('.')
        && clean.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if !valid_hostname {
        return Err(ProxyError::ExitConfig(format!("Invalid host: '{host}'")));
    }
    Ok(())
}

/// Validate all static preconditions for an exit profile BEFORE mutating proxy client rules.
pub fn validate_exit_preconditions(exit: &ExitProfile, has_ssh_password: bool) -> Result<()> {
    if !exit.is_configured() {
        return Err(ProxyError::ExitConfig(format!(
            "Exit '{}' has empty host or invalid port/local_port",
            exit.name
        )));
    }
    let host = exit.normalized_host();
    validate_ssh_host(&host)?;
    if exit.mode == ExitMode::Ssh {
        validate_ssh_user(&exit.user)?;
        if find_ssh_exe().is_none() {
            let msg = if cfg!(windows) {
                "ssh.exe not found (install Git for Windows or OpenSSH Client)"
            } else {
                "ssh not found in PATH (install OpenSSH client)"
            };
            return Err(ProxyError::Tunnel(msg.into()));
        }
        let key_path = AppPaths::ssh_key_path()?;
        if !key_path.is_file() && !has_ssh_password {
            return Err(ProxyError::Tunnel(format!(
                "SSH private key not found at {} and no SSH password saved; edit this exit to enter an SSH password for automatic setup, or run `agdeck exit init-ssh-key --push`",
                key_path.display()
            )));
        }
    }
    Ok(())
}

pub fn find_ssh_exe() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let mut cands = vec![
            PathBuf::from(r"C:\Program Files\Git\usr\bin\ssh.exe"),
            PathBuf::from(r"D:\Program Files\Git\usr\bin\ssh.exe"),
        ];
        if let Ok(la) = env::var("LOCALAPPDATA") {
            cands.push(PathBuf::from(la).join(r"Programs\Git\usr\bin\ssh.exe"));
        }
        if let Ok(sr) = env::var("SystemRoot") {
            cands.push(PathBuf::from(sr).join(r"System32\OpenSSH\ssh.exe"));
        }
        if let Some(hit) = cands.into_iter().find(|p| p.is_file()) {
            return Some(hit);
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let p = dir.join(if cfg!(windows) { "ssh.exe" } else { "ssh" });
            if p.is_file() {
                return Some(p);
            }
        }
    }
    #[cfg(not(windows))]
    {
        for p in [
            "/usr/bin/ssh",
            "/usr/local/bin/ssh",
            "/opt/homebrew/bin/ssh",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
    }
    None
}

pub fn find_ssh_keygen_exe() -> Option<PathBuf> {
    let ssh = find_ssh_exe()?;
    let sib = ssh.with_file_name(if cfg!(windows) {
        "ssh-keygen.exe"
    } else {
        "ssh-keygen"
    });
    if sib.is_file() {
        return Some(sib);
    }
    None
}

pub fn ensure_ssh_keypair() -> Result<PathBuf> {
    let key_path = AppPaths::ssh_key_path()?;
    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
    if key_path.is_file() {
        // Regenerate missing `.pub` file from existing private key so `--push` always works.
        if !pub_path.is_file()
            && let Some(keygen) = find_ssh_keygen_exe()
        {
            let mut cmd = Command::new(keygen);
            cmd.args(["-y", "-f"]).arg(&key_path).stdin(Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000);
            }
            if let Ok(out) = cmd.output()
                && out.status.success()
                && !out.stdout.is_empty()
            {
                let _ = app_core::paths::atomic_write_bytes(&pub_path, &out.stdout, false);
            }
        }
        return Ok(key_path);
    }
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let keygen =
        find_ssh_keygen_exe().ok_or_else(|| ProxyError::Tunnel("ssh-keygen not found".into()))?;
    let mut cmd = Command::new(keygen);
    cmd.args(["-t", "ed25519", "-N", "", "-C", "agdeck-la-tunnel", "-f"])
        .arg(&key_path)
        .stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(ProxyError::Tunnel(format!(
            "ssh-keygen failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(key_path)
}

/// Test whether passwordless `BatchMode=yes` SSH key authentication already works against `exit`.
pub fn test_ssh_key_login(exit: &ExitProfile) -> Result<bool> {
    let host = exit.normalized_host();
    validate_ssh_user(&exit.user)?;
    validate_ssh_host(&host)?;
    let key_path = AppPaths::ssh_key_path()?;
    if !key_path.is_file() {
        return Ok(false);
    }
    let ssh_exe = find_ssh_exe().ok_or_else(|| ProxyError::Tunnel("ssh.exe not found".into()))?;
    let mut cmd = Command::new(ssh_exe);
    cmd.args(["-i"])
        .arg(&key_path)
        .args([
            "-p",
            &exit.port.to_string(),
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "--",
            &format!("{}@{}", exit.user, host),
            "true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    Ok(cmd.status()?.success())
}

/// Interactively push `~/.ssh/id_ed25519_la.pub` to the VPS `authorized_keys` (uses TTY password prompt).
pub fn push_ssh_pubkey_interactive(exit: &ExitProfile) -> Result<()> {
    let host = exit.normalized_host();
    validate_ssh_user(&exit.user)?;
    validate_ssh_host(&host)?;
    let remote_cmd = build_pubkey_install_remote_cmd()?;
    let ssh_exe = find_ssh_exe().ok_or_else(|| ProxyError::Tunnel("ssh.exe not found".into()))?;
    let status = Command::new(ssh_exe)
        .args([
            "-p",
            &exit.port.to_string(),
            "-o",
            "ConnectTimeout=15",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "--",
            &format!("{}@{}", exit.user, host),
            &remote_cmd,
        ])
        .status()?;
    if !status.success() {
        return Err(ProxyError::Tunnel(format!(
            "SSH public key push exited with {status}"
        )));
    }
    Ok(())
}

fn build_pubkey_install_remote_cmd() -> Result<String> {
    let key_path = ensure_ssh_keypair()?;
    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
    let pub_key = fs::read_to_string(&pub_path).map_err(|e| {
        ProxyError::Tunnel(format!(
            "Failed to read public key {}: {e}",
            pub_path.display()
        ))
    })?;
    let pub_key = pub_key.trim();
    if pub_key.is_empty() || pub_key.contains('\n') || pub_key.contains('\r') {
        return Err(ProxyError::Tunnel(
            "SSH public key is empty or malformed".into(),
        ));
    }
    let q_key = pub_key.replace('\'', "'\\''");
    Ok(format!(
        "umask 077 && mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && \
         chmod 600 ~/.ssh/authorized_keys && {{ grep -qxF -- '{q_key}' ~/.ssh/authorized_keys || \
         printf '\\n%s\\n' '{q_key}' >> ~/.ssh/authorized_keys; }}"
    ))
}

/// Automatically push `~/.ssh/id_ed25519_la.pub` to the VPS `authorized_keys` non-interactively
/// using a saved SSH password served over AgDeck's one-shot local `SSH_ASKPASS` named pipe.
pub fn push_ssh_pubkey_with_password(exit: &ExitProfile, password: &str) -> Result<()> {
    let host = exit.normalized_host();
    validate_ssh_user(&exit.user)?;
    validate_ssh_host(&host)?;
    let remote_cmd = build_pubkey_install_remote_cmd()?;
    let ssh_exe = find_ssh_exe().ok_or_else(|| ProxyError::Tunnel("ssh.exe not found".into()))?;

    let askpass = AskpassServerGuard::start(password, 2)?;
    let mut cmd = Command::new(ssh_exe);
    cmd.args([
        "-T",
        "-p",
        &exit.port.to_string(),
        "-o",
        "BatchMode=no",
        "-o",
        "NumberOfPasswordPrompts=1",
        "-o",
        "PubkeyAuthentication=no",
        "-o",
        "PreferredAuthentications=password,keyboard-interactive",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ConnectTimeout=12",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "--",
        &format!("{}@{}", exit.user, host),
        &remote_cmd,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    askpass.apply_to_command(&mut cmd);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

    let out = cmd.output()?;
    drop(askpass);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(ProxyError::Tunnel(if stderr.is_empty() {
            format!("Automated SSH public key push exited with {}", out.status)
        } else {
            format!("Automated SSH public key push failed: {stderr}")
        }));
    }
    Ok(())
}

fn load_tunnel_store(paths: &AppPaths) -> TunnelStateStore {
    let Ok(raw) = fs::read_to_string(tunnel_state_file(paths)) else {
        return TunnelStateStore::default();
    };
    if let Ok(mut store) = serde_json::from_str::<TunnelStateStore>(&raw)
        && (store.armed_tracked || !store.tunnels.is_empty())
    {
        if !store.armed_tracked {
            store.armed_exit_id = store.tunnels.last().map(|t| t.exit_id.clone());
            store.armed_tracked = true;
        }
        return store;
    }
    if let Ok(single) = serde_json::from_str::<TunnelState>(&raw) {
        let armed = Some(single.exit_id.clone());
        return TunnelStateStore {
            tunnels: vec![single],
            armed_tracked: true,
            armed_exit_id: armed,
            reconnect_failures: 0,
            next_reconnect_after_ms: 0,
        };
    }
    TunnelStateStore::default()
}

fn save_tunnel_store(paths: &AppPaths, store: &TunnelStateStore) -> Result<()> {
    paths.ensure_dirs()?;
    if store.tunnels.is_empty() && store.armed_exit_id.is_none() {
        let _ = fs::remove_file(tunnel_state_file(paths));
        return Ok(());
    }
    let mut persisted = store.clone();
    persisted.armed_tracked = true;
    let json =
        serde_json::to_string_pretty(&persisted).map_err(|e| ProxyError::Tunnel(e.to_string()))?;
    app_core::paths::atomic_write_bytes(&tunnel_state_file(paths), json.as_bytes(), false)?;
    Ok(())
}

/// Capped exponential backoff delay (in milliseconds) after consecutive auto-reconnect failures.
pub fn auto_reconnect_backoff_ms(failures: u32) -> i64 {
    match failures {
        0 | 1 => 5_000,
        2 => 10_000,
        3 => 20_000,
        4 => 40_000,
        _ => 60_000,
    }
}

/// Record or clear the exit profile ID that should be automatically reconnected if dropped.
pub fn set_armed_exit(paths: &AppPaths, exit_id: Option<&str>) -> Result<()> {
    let mut store = load_tunnel_store(paths);
    store.armed_tracked = true;
    store.armed_exit_id = exit_id.map(str::to_string);
    store.reconnect_failures = 0;
    store.next_reconnect_after_ms = 0;
    save_tunnel_store(paths, &store)
}

/// Disarm auto-reconnect when the currently armed exit profile is removed.
pub fn disarm_exit_if_matching(paths: &AppPaths, exit_id: &str) {
    let mut store = load_tunnel_store(paths);
    if store
        .armed_exit_id
        .as_deref()
        .is_some_and(|cur| cur.eq_ignore_ascii_case(exit_id))
    {
        store.armed_tracked = true;
        store.armed_exit_id = None;
        store.reconnect_failures = 0;
        store.next_reconnect_after_ms = 0;
        let _ = save_tunnel_store(paths, &store);
    }
}

/// Clear any pending auto-reconnect backoff so re-enabling the toggle can retry promptly.
pub fn reset_auto_reconnect_backoff(paths: &AppPaths) {
    let mut store = load_tunnel_store(paths);
    if store.reconnect_failures != 0 || store.next_reconnect_after_ms != 0 {
        store.reconnect_failures = 0;
        store.next_reconnect_after_ms = 0;
        let _ = save_tunnel_store(paths, &store);
    }
}

pub(crate) fn is_exit_armed_and_due(paths: &AppPaths, exit_id: &str, now_ms: i64) -> bool {
    let store = load_tunnel_store(paths);
    store
        .armed_exit_id
        .as_deref()
        .is_some_and(|cur| cur.eq_ignore_ascii_case(exit_id))
        && now_ms >= store.next_reconnect_after_ms
}

pub(crate) fn record_reconnect_failure(paths: &AppPaths, exit_id: &str, now_ms: i64) -> (u32, i64) {
    let mut store = load_tunnel_store(paths);
    if !store
        .armed_exit_id
        .as_deref()
        .is_some_and(|cur| cur.eq_ignore_ascii_case(exit_id))
    {
        return (0, 0);
    }
    store.reconnect_failures = store.reconnect_failures.saturating_add(1);
    let delay_ms = auto_reconnect_backoff_ms(store.reconnect_failures);
    store.next_reconnect_after_ms = now_ms.saturating_add(delay_ms);
    let _ = save_tunnel_store(paths, &store);
    (store.reconnect_failures, delay_ms)
}

pub(crate) fn record_tunnel_state(paths: &AppPaths, st: TunnelState) -> Result<()> {
    let mut store = load_tunnel_store(paths);
    store
        .tunnels
        .retain(|t| t.local_port != st.local_port && t.pid != st.pid);
    store.tunnels.push(st);
    save_tunnel_store(paths, &store)
}

fn remove_tunnel_state_by_pid(paths: &AppPaths, pid: u32, local_port: u16) {
    let mut store = load_tunnel_store(paths);
    let before = store.tunnels.len();
    store
        .tunnels
        .retain(|t| !(t.pid == pid && t.local_port == local_port));
    if store.tunnels.len() != before {
        let _ = save_tunnel_store(paths, &store);
    }
}

fn remove_tunnel_state_for_port(paths: &AppPaths, local_port: u16) {
    let mut store = load_tunnel_store(paths);
    let before = store.tunnels.len();
    store.tunnels.retain(|t| t.local_port != local_port);
    if store.tunnels.len() != before {
        let _ = save_tunnel_store(paths, &store);
    }
}

fn is_ssh_exe_path(exe_path: &str) -> bool {
    let low = exe_path.to_ascii_lowercase();
    SSH_EXE_SUFFIXES.iter().any(|s| low.ends_with(s))
}

fn is_managed_ssh_pid(paths: &AppPaths, pid: u32, local_port: u16) -> Option<TunnelState> {
    let (exe_path, ticks) = process_identity(pid)?;
    if !is_ssh_exe_path(&exe_path) {
        return None;
    }
    let store = load_tunnel_store(paths);
    store
        .tunnels
        .into_iter()
        .find(|st| st.pid == pid && st.creation_ticks == ticks && st.local_port == local_port)
}

/// Fast local check of exit reachability without performing a remote HTTPS round-trip.
pub fn quick_exit_state(paths: &AppPaths, exit: &ExitProfile) -> ExitLinkState {
    if !exit.is_configured() {
        return ExitLinkState::Unconfigured;
    }
    match exit.mode {
        ExitMode::Socks5 => {
            let host = exit.normalized_host();
            let timeout = if matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
                250
            } else {
                700
            };
            if is_port_open(&host, exit.port, timeout) {
                ExitLinkState::Listening
            } else {
                ExitLinkState::Disconnected
            }
        }
        ExitMode::Ssh => {
            let pids = local_listener_pids(exit.local_port);
            if pids.is_empty() {
                return ExitLinkState::Disconnected;
            }
            if pids.len() == 1
                && let Some(st) = is_managed_ssh_pid(paths, pids[0], exit.local_port)
                && st.host.eq_ignore_ascii_case(&exit.normalized_host())
                && st.port == exit.port
                && st.user == exit.user
            {
                return ExitLinkState::Listening;
            }
            ExitLinkState::PortOccupied
        }
    }
}

/// Inspect all local TCP listener processes currently bound to `port` (process name, path, and
/// whether it is verified as an `ssh.exe` / `ssh` binary).
pub fn inspect_port_occupiers(port: u16) -> Vec<PortOccupier> {
    if port == 0 {
        return Vec::new();
    }
    local_listener_pids(port)
        .into_iter()
        .map(|pid| match process_identity(pid) {
            Some((exe_path, _)) => {
                let low = exe_path.to_ascii_lowercase();
                let is_ssh = SSH_EXE_SUFFIXES.iter().any(|s| low.ends_with(s));
                let process_name = Path::new(&exe_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown")
                    .to_string();
                PortOccupier {
                    pid,
                    process_name,
                    exe_path: Some(exe_path),
                    is_ssh,
                }
            }
            None => PortOccupier {
                pid,
                process_name: "unknown".into(),
                exe_path: None,
                is_ssh: false,
            },
        })
        .collect()
}

/// Safely terminate external (unmanaged) `ssh.exe` listeners on `port` after explicit user consent.
/// Strictly refuses to kill anything if ANY listener on `port` is not verified as `ssh.exe`.
pub fn stop_external_ssh_on_port(port: u16) -> Result<Vec<u32>> {
    let pids = local_listener_pids(port);
    if pids.is_empty() {
        return Ok(Vec::new());
    }
    let mut verified: Vec<(u32, u64)> = Vec::new();
    for pid in &pids {
        let Some((exe_path, ticks)) = process_identity(*pid) else {
            return Err(ProxyError::PortOccupied {
                port,
                detail: format!(
                    "PID {pid} on port {port} could not be verified as ssh.exe; refusing to terminate"
                ),
            });
        };
        let low = exe_path.to_ascii_lowercase();
        let is_ssh = SSH_EXE_SUFFIXES.iter().any(|s| low.ends_with(s));
        if !is_ssh {
            let name = Path::new(&exe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&exe_path);
            return Err(ProxyError::PortOccupied {
                port,
                detail: format!(
                    "Port {port} is occupied by non-SSH process '{name}' (PID {pid}); refusing to terminate"
                ),
            });
        }
        verified.push((*pid, ticks));
    }

    let mut terminated = Vec::new();
    for (pid, ticks) in verified {
        match kill_verified_process(pid, ticks, SSH_EXE_SUFFIXES) {
            Ok(true) => terminated.push(pid),
            Ok(false) => {}
            Err(detail) => {
                return Err(ProxyError::Tunnel(format!(
                    "Failed to terminate external ssh.exe PID {pid} on port {port}: {detail}"
                )));
            }
        }
    }

    for _ in 0..20 {
        if local_listener_pids(port).is_empty() {
            return Ok(terminated);
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Err(ProxyError::PortOccupied {
        port,
        detail: format!("Port {port} remained busy after terminating external ssh.exe"),
    })
}

/// Stop any tracked managed SSH tunnel bound to `local_port`, verifying identity atomically on a single OS handle.
pub fn stop_ssh_tunnel(paths: &AppPaths, local_port: u16) -> Result<bool> {
    let store = load_tunnel_store(paths);
    let tracked: Vec<TunnelState> = store
        .tunnels
        .into_iter()
        .filter(|t| t.local_port == local_port)
        .collect();

    let mut stopped_any = false;
    for entry in &tracked {
        match kill_verified_process(entry.pid, entry.creation_ticks, SSH_EXE_SUFFIXES) {
            Ok(true) => {
                stopped_any = true;
                remove_tunnel_state_by_pid(paths, entry.pid, entry.local_port);
            }
            Ok(false) => {
                // Process already exited or PID recycled -> safe to clear stale record.
                remove_tunnel_state_by_pid(paths, entry.pid, entry.local_port);
            }
            Err(detail) => {
                return Err(ProxyError::Tunnel(format!(
                    "Failed to stop managed SSH tunnel PID {}: {detail}",
                    entry.pid
                )));
            }
        }
    }

    if stopped_any {
        for _ in 0..15 {
            let remaining = local_listener_pids(local_port);
            if !remaining
                .iter()
                .any(|pid| tracked.iter().any(|t| t.pid == *pid))
            {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        return Err(ProxyError::Tunnel(format!(
            "Local port {local_port} was not released after stopping managed SSH tunnel"
        )));
    }

    let pids = local_listener_pids(local_port);
    if pids.is_empty() {
        remove_tunnel_state_for_port(paths, local_port);
        return Ok(false);
    }
    Err(ProxyError::PortOccupied {
        port: local_port,
        detail: format!(
            "PIDs {:?} are not verified as an AgDeck-managed SSH tunnel",
            pids
        ),
    })
}

/// Stop every AgDeck-managed SSH tunnel recorded in `tunnel-state.json`, except one that matches
/// `keep_matching` (same `local_port`, `host`, `port`, and `user`).
pub fn stop_mismatched_managed_tunnels(
    paths: &AppPaths,
    keep_matching: Option<&ExitProfile>,
) -> Result<Vec<u16>> {
    let store = load_tunnel_store(paths);
    let mut stopped_ports = Vec::new();
    for entry in store.tunnels {
        let should_keep = keep_matching.is_some_and(|ex| {
            ex.mode == ExitMode::Ssh
                && entry.local_port == ex.local_port
                && entry.host.eq_ignore_ascii_case(&ex.normalized_host())
                && entry.port == ex.port
                && entry.user == ex.user
        });
        if should_keep {
            continue;
        }
        match kill_verified_process(entry.pid, entry.creation_ticks, SSH_EXE_SUFFIXES) {
            Ok(true) => {
                remove_tunnel_state_by_pid(paths, entry.pid, entry.local_port);
                stopped_ports.push(entry.local_port);
            }
            Ok(false) => {
                remove_tunnel_state_by_pid(paths, entry.pid, entry.local_port);
            }
            Err(detail) => {
                return Err(ProxyError::Tunnel(format!(
                    "Failed to terminate previous managed SSH tunnel PID {} (port {}): {detail}",
                    entry.pid, entry.local_port
                )));
            }
        }
    }
    for &p in &stopped_ports {
        for _ in 0..15 {
            if local_listener_pids(p).is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    Ok(stopped_ports)
}

/// Stop every AgDeck-managed SSH tunnel recorded in `tunnel-state.json` except `except_port`.
pub fn stop_all_managed_tunnels(paths: &AppPaths, except_port: Option<u16>) -> Result<Vec<u16>> {
    let store = load_tunnel_store(paths);
    let mut stopped_ports = Vec::new();
    for entry in store.tunnels {
        if except_port == Some(entry.local_port) {
            continue;
        }
        match kill_verified_process(entry.pid, entry.creation_ticks, SSH_EXE_SUFFIXES) {
            Ok(true) => {
                remove_tunnel_state_by_pid(paths, entry.pid, entry.local_port);
                stopped_ports.push(entry.local_port);
            }
            Ok(false) => {
                remove_tunnel_state_by_pid(paths, entry.pid, entry.local_port);
            }
            Err(detail) => {
                return Err(ProxyError::Tunnel(format!(
                    "Failed to stop managed SSH tunnel PID {} (port {}): {detail}",
                    entry.pid, entry.local_port
                )));
            }
        }
    }
    Ok(stopped_ports)
}

/// Start (or verify/self-heal) the active exit and return `(verified_direct_ip, tunnel_logs)`.
pub fn start_and_verify_exit(
    paths: &AppPaths,
    exit: &ExitProfile,
    socks_pass: Option<&str>,
    ssh_pass: Option<&str>,
) -> Result<(String, Vec<String>)> {
    let has_ssh_pass = ssh_pass.is_some_and(|s| !s.is_empty());
    validate_exit_preconditions(exit, has_ssh_pass)?;
    match exit.mode {
        ExitMode::Socks5 => {
            let host = exit.normalized_host();
            if !is_port_open(&host, exit.port, 1500) {
                return Err(ProxyError::Tunnel(format!(
                    "Cannot reach SOCKS5 endpoint {}:{}",
                    host, exit.port
                )));
            }
            let ip = probe_direct_exit_ip_detailed(exit, socks_pass, 8).map_err(|detail| {
                ProxyError::Tunnel(format!(
                    "SOCKS5 port {}:{} is open, but exit IP probe failed ({detail})",
                    host, exit.port
                ))
            })?;
            Ok((ip, Vec::new()))
        }
        ExitMode::Ssh => start_and_verify_ssh_tunnel(paths, exit, ssh_pass),
    }
}

/// Build the SSH argument list for a managed dynamic SOCKS5 tunnel.
///
/// NOTE: Never pass `-o ClearAllForwardings=yes` here — in OpenSSH, `ClearAllForwardings` clears
/// BOTH config-file AND command-line `-D` forwardings, silently preventing `127.0.0.1:<local_port>`
/// from ever listening!
pub(crate) fn build_ssh_tunnel_args(
    ssh_log: &Path,
    key_path: Option<&Path>,
    exit: &ExitProfile,
    host: &str,
    use_password_askpass: bool,
) -> Vec<std::ffi::OsString> {
    let mut args: Vec<std::ffi::OsString> = vec![
        "-NT".into(),
        "-E".into(),
        ssh_log.as_os_str().to_os_string(),
        "-o".into(),
        "ControlMaster=no".into(),
        "-o".into(),
        "ControlPath=none".into(),
        "-D".into(),
        format!("127.0.0.1:{}", exit.local_port).into(),
        "-p".into(),
        exit.port.to_string().into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-o".into(),
        "ConnectTimeout=10".into(),
        "-o".into(),
        "ServerAliveInterval=20".into(),
        "-o".into(),
        "ServerAliveCountMax=3".into(),
        "-o".into(),
        "StrictHostKeyChecking=accept-new".into(),
    ];
    if let Some(kp) = key_path {
        args.push("-o".into());
        args.push("IdentitiesOnly=yes".into());
        args.push("-i".into());
        args.push(kp.as_os_str().to_os_string());
    }
    if use_password_askpass {
        args.push("-o".into());
        args.push("BatchMode=no".into());
        args.push("-o".into());
        args.push("NumberOfPasswordPrompts=1".into());
        args.push("-o".into());
        args.push("PreferredAuthentications=publickey,password,keyboard-interactive".into());
    } else {
        args.push("-o".into());
        args.push("BatchMode=yes".into());
    }
    args.push("--".into());
    args.push(format!("{}@{}", exit.user, host).into());
    args
}

fn start_and_verify_ssh_tunnel(
    paths: &AppPaths,
    exit: &ExitProfile,
    ssh_pass: Option<&str>,
) -> Result<(String, Vec<String>)> {
    let host = exit.normalized_host();
    validate_ssh_user(&exit.user)?;
    validate_ssh_host(&host)?;

    let pids = local_listener_pids(exit.local_port);
    if !pids.is_empty() {
        if pids.len() != 1 {
            return Err(ProxyError::PortOccupied {
                port: exit.local_port,
                detail: format!("Multiple processes listening: {:?}", pids),
            });
        }
        let Some(existing) = is_managed_ssh_pid(paths, pids[0], exit.local_port) else {
            return Err(ProxyError::PortOccupied {
                port: exit.local_port,
                detail: format!("Occupied by unmanaged PID {}", pids[0]),
            });
        };
        if existing.host.eq_ignore_ascii_case(&host)
            && existing.port == exit.port
            && existing.user == exit.user
            && let Ok(ip) = probe_direct_exit_ip_detailed(exit, None, 8)
        {
            return Ok((ip, Vec::new()));
        }
        // Managed tunnel is stale or belongs to a different exit -> rebuild cleanly.
        stop_ssh_tunnel(paths, exit.local_port)?;
    }

    let ssh_exe = find_ssh_exe().ok_or_else(|| {
        ProxyError::Tunnel("ssh.exe not found (install Git for Windows or OpenSSH Client)".into())
    })?;
    let ssh_pass_opt = ssh_pass.filter(|s| !s.is_empty());
    let mut logs = Vec::new();

    // Auto-bootstrap Ed25519 keypair when possible; when a saved SSH password exists, automatically
    // authorize the public key on first connect so subsequent connections are instant & passwordless,
    // and fall back cleanly to SSH_ASKPASS password authentication if pubkey auth is disallowed.
    let key_path_opt = match ensure_ssh_keypair() {
        Ok(kp) => Some(kp),
        Err(e) if ssh_pass_opt.is_some() => {
            logs.push(format!(
                "[WARN] Ed25519 keygen unavailable ({e}); using automated SSH password login"
            ));
            None
        }
        Err(e) => return Err(e),
    };

    let tunnel_password: Option<&str> = match ssh_pass_opt {
        None => None,
        Some(pw) => {
            let key_already_ok =
                key_path_opt.is_some() && test_ssh_key_login(exit).unwrap_or(false);
            if key_already_ok {
                logs.push(
                    "SSH Ed25519 key already authorized on VPS; opening passwordless tunnel".into(),
                );
                None
            } else if key_path_opt.is_some() {
                match push_ssh_pubkey_with_password(exit, pw) {
                    Ok(()) => {
                        if test_ssh_key_login(exit).unwrap_or(false) {
                            logs.push(
                                "[OK] Auto-authorized Ed25519 SSH key on VPS; future connects will be passwordless"
                                    .into(),
                            );
                            None
                        } else {
                            logs.push(
                                "[WARN] Public key pushed but VPS still requires password auth; opening automated SSH_ASKPASS tunnel"
                                    .into(),
                            );
                            Some(pw)
                        }
                    }
                    Err(push_err) => {
                        let low = push_err.to_string().to_ascii_lowercase();
                        if low.contains("permission denied") || low.contains("authentication fail")
                        {
                            return Err(ProxyError::Tunnel(format!(
                                "SSH password authentication failed (Permission denied) for {}@{}:{} — please verify username and password. ({push_err})",
                                exit.user, host, exit.port
                            )));
                        }
                        logs.push(format!(
                            "[WARN] Auto key-push skipped ({push_err}); falling back to automated SSH_ASKPASS tunnel"
                        ));
                        Some(pw)
                    }
                }
            } else {
                Some(pw)
            }
        }
    };

    let ip = spawn_and_wait_ssh_tunnel(
        paths,
        exit,
        &host,
        &ssh_exe,
        key_path_opt.as_deref(),
        tunnel_password,
    )?;
    Ok((ip, logs))
}

fn spawn_and_wait_ssh_tunnel(
    paths: &AppPaths,
    exit: &ExitProfile,
    host: &str,
    ssh_exe: &Path,
    key_path: Option<&Path>,
    password_for_tunnel: Option<&str>,
) -> Result<String> {
    paths.ensure_dirs()?;
    let ssh_log = paths
        .logs_dir()
        .join(format!("ssh-{}.log", exit.local_port));
    let _ = fs::remove_file(&ssh_log);

    let askpass_guard = match password_for_tunnel {
        Some(pw) => Some(AskpassServerGuard::start(pw, 2)?),
        None => None,
    };

    let mut cmd = Command::new(ssh_exe);
    cmd.args(build_ssh_tunnel_args(
        &ssh_log,
        key_path,
        exit,
        host,
        askpass_guard.is_some(),
    ))
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    if let Some(ref guard) = askpass_guard {
        guard.apply_to_command(&mut cmd);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Use CREATE_NO_WINDOW alone (combining with DETACHED_PROCESS causes Windows to ignore CREATE_NO_WINDOW).
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Put the long-lived SSH tunnel in its own process group so closing/SIGINT in TUI never kills it.
        cmd.process_group(0);
    }

    let mut child = cmd.spawn()?;
    let child_pid = child.id();

    // Wait up to ~15.2s (> ConnectTimeout=10s) while keeping `askpass_guard` alive during handshake
    // so slow handshakes complete and real connect failures finish writing `ssh-<port>.log`.
    for _ in 0..38 {
        if let Ok(Some(status)) = child.try_wait() {
            drop(askpass_guard);
            let tail = read_log_tail(&ssh_log);
            let hint = if tail.to_ascii_lowercase().contains("permission denied") {
                if password_for_tunnel.is_some() {
                    " (SSH password rejected — verify username/password)"
                } else {
                    " (SSH key not authorized — edit exit to enter SSH password for auto-setup, or run `agdeck exit init-ssh-key --push`)"
                }
            } else {
                ""
            };
            return Err(ProxyError::Tunnel(format!(
                "SSH exited early ({status}){hint}. {tail}"
            )));
        }
        let owners = local_listener_pids(exit.local_port);
        if !owners.is_empty() {
            drop(askpass_guard);
            if !owners.contains(&child_pid) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ProxyError::PortOccupied {
                    port: exit.local_port,
                    detail: format!("Port hijacked during startup by PIDs {:?}", owners),
                });
            }
            let ip = match probe_direct_exit_ip_detailed(exit, None, 8) {
                Ok(ip) => ip,
                Err(probe_err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let tail = read_log_tail(&ssh_log);
                    return Err(ProxyError::Tunnel(format!(
                        "SSH port opened but direct SOCKS5 probe failed ({probe_err}). {tail}"
                    )));
                }
            };
            if let Ok(Some(status)) = child.try_wait() {
                let tail = read_log_tail(&ssh_log);
                return Err(ProxyError::Tunnel(format!(
                    "SSH exited immediately after probe ({status}). {tail}"
                )));
            }
            let (_, ticks) = match process_identity(child_pid) {
                Some(id) => id,
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ProxyError::Tunnel(format!(
                        "Unable to query process identity for spawned SSH PID {child_pid}"
                    )));
                }
            };
            if let Err(err) = record_tunnel_state(
                paths,
                TunnelState {
                    pid: child_pid,
                    creation_ticks: ticks,
                    exit_id: exit.id.clone(),
                    host: host.to_string(),
                    port: exit.port,
                    user: exit.user.clone(),
                    local_port: exit.local_port,
                },
            ) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
            return Ok(ip);
        }
        std::thread::sleep(Duration::from_millis(400));
    }

    drop(askpass_guard);
    let _ = child.kill();
    let _ = child.wait();
    let tail = read_log_tail(&ssh_log);
    Err(ProxyError::Tunnel(format!(
        "Timed out waiting for SSH tunnel to listen on 127.0.0.1:{}. {tail}",
        exit.local_port
    )))
}

fn read_log_tail(path: &Path) -> String {
    let Ok(raw) = fs::read_to_string(path) else {
        return String::new();
    };
    raw.lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join(" | ")
}
