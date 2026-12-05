use crate::error::{ProxyError, Result};
use app_core::{ExitMode, ExitProfile, ProxyConfig};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceProbeItem {
    pub service: String,
    pub status_code: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeSummary {
    pub direct_exit_ip: Option<String>,
    pub routed_exit_ip: Option<String>,
    #[serde(default)]
    pub claude_trace_ip: Option<String>,
    pub consistent: bool,
    #[serde(default)]
    pub confirmed_leak: bool,
    pub services: Vec<ServiceProbeItem>,
    pub warnings: Vec<String>,
}

pub fn parse_ip_address(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    None
}

fn same_ip_family(a: &str, b: &str) -> bool {
    matches!(
        (a.parse::<IpAddr>(), b.parse::<IpAddr>()),
        (Ok(IpAddr::V4(_)), Ok(IpAddr::V4(_))) | (Ok(IpAddr::V6(_)), Ok(IpAddr::V6(_)))
    )
}

pub(crate) fn format_curl_cfg_str(s: &str) -> String {
    let clean: String = s
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    let escaped = clean.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Strip ANSI escape sequences (CSI, OSC, DCS/APC, 2-byte ESC) and normalize `\r` so external output
/// renders cleanly inside TUI logs.
pub fn strip_ansi_escapes(input: &str) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let re = ANSI_RE.get_or_init(|| {
        Regex::new(
            r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[P^_][^\x1b]*\x1b\\|[\(\)][0-9A-Za-z]|[ -/]*[0-~])",
        )
        .expect("ansi re")
    });
    re.replace_all(input, "").replace('\r', "")
}

/// Probe exit IP directly through the exclusive SOCKS5/SSH exit via `curl -q --config -` (stdin),
/// ignoring `~/.curlrc` and `NO_PROXY`, returning diagnostic stderr on failure.
pub fn probe_direct_exit_ip_detailed(
    exit: &ExitProfile,
    socks_pass: Option<&str>,
    timeout_secs: u64,
) -> std::result::Result<String, String> {
    let proxy_addr = match exit.mode {
        ExitMode::Ssh => format!("socks5h://127.0.0.1:{}", exit.local_port),
        ExitMode::Socks5 => {
            let h = exit.normalized_host();
            if h.contains(':') {
                format!("socks5h://[{h}]:{}", exit.port)
            } else {
                format!("socks5h://{h}:{}", exit.port)
            }
        }
    };

    let mut cfg = format!(
        "url = \"https://api.ipify.org\"\n\
         silent\n\
         show-error\n\
         max-time = {timeout_secs}\n\
         noproxy = \"\"\n\
         proxy = {}\n",
        format_curl_cfg_str(&proxy_addr)
    );
    let has_pass = socks_pass.is_some_and(|p| !p.is_empty());
    if exit.mode == ExitMode::Socks5 && (!exit.user.is_empty() || has_pass) {
        if exit.user.contains(':') {
            return Err("SOCKS5 username must not contain ':'".into());
        }
        let cred = format!("{}:{}", exit.user, socks_pass.unwrap_or_default());
        cfg.push_str(&format!("proxy-user = {}\n", format_curl_cfg_str(&cred)));
    }

    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = Command::new(curl_bin);
    cmd.args(["-q", "--config", "-"])
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch {curl_bin}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("Failed waiting for {curl_bin}: {e}"))?;
    if !out.status.success() {
        let err_msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err_msg.is_empty() {
            format!("{curl_bin} exited with {}", out.status)
        } else {
            err_msg
        });
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ip_address(&text).ok_or_else(|| {
        format!(
            "Unexpected non-IP response from api.ipify.org: '{}'",
            text.trim()
        )
    })
}

pub fn probe_direct_exit_ip(
    exit: &ExitProfile,
    socks_pass: Option<&str>,
    timeout_secs: u64,
) -> Option<String> {
    probe_direct_exit_ip_detailed(exit, socks_pass, timeout_secs).ok()
}

fn build_http_proxy_agent(mixed_port: u16, timeout_secs: u64) -> Result<ureq::Agent> {
    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
    let proxy = ureq::Proxy::new(&proxy_url)
        .map_err(|e| ProxyError::Probe(format!("Invalid proxy URL {proxy_url}: {e}")))?;
    let cfg = ureq::Agent::config_builder()
        .proxy(Some(proxy))
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .http_status_as_error(false)
        .build();
    Ok(cfg.into())
}

pub fn probe_routed_exit_ip(mixed_port: u16, timeout_secs: u64) -> Option<String> {
    let agent = build_http_proxy_agent(mixed_port, timeout_secs).ok()?;
    let mut resp = agent.get("https://api.ipify.org").call().ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    let body = resp.body_mut().read_to_string().ok()?;
    parse_ip_address(&body)
}

pub fn probe_google_gen204(mixed_port: u16, timeout_secs: u64) -> Option<u16> {
    let agent = build_http_proxy_agent(mixed_port, timeout_secs).ok()?;
    let resp = agent.get("https://www.google.com/gen_204").call().ok()?;
    Some(resp.status().as_u16())
}

fn probe_google_service(mixed_port: u16) -> ServiceProbeItem {
    let code = probe_google_gen204(mixed_port, 10);
    match code {
        Some(204) | Some(200) => ServiceProbeItem {
            service: "Google".into(),
            status_code: code.unwrap().to_string(),
            ok: true,
            detail: "Reachable".into(),
        },
        Some(c) => ServiceProbeItem {
            service: "Google".into(),
            status_code: c.to_string(),
            ok: false,
            detail: "Unexpected HTTP status".into(),
        },
        None => ServiceProbeItem {
            service: "Google".into(),
            status_code: "000".into(),
            ok: false,
            detail: "No HTTP response".into(),
        },
    }
}

fn probe_claude_service(mixed_port: u16) -> (ServiceProbeItem, Option<String>) {
    let h_trace = std::thread::spawn(move || {
        let agent = build_http_proxy_agent(mixed_port, 10).ok()?;
        let body = agent
            .get("https://claude.ai/cdn-cgi/trace")
            .call()
            .ok()?
            .body_mut()
            .read_to_string()
            .ok()?;
        let mut ip = None;
        let mut loc = None;
        let mut colo = None;
        for line in body.lines() {
            if let Some(v) = line.strip_prefix("ip=") {
                ip = parse_ip_address(v);
            } else if let Some(v) = line.strip_prefix("loc=") {
                loc = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("colo=") {
                colo = Some(v.trim().to_string());
            }
        }
        Some((ip, loc, colo))
    });
    let h_page = std::thread::spawn(move || {
        let agent = build_http_proxy_agent(mixed_port, 10).ok()?;
        let resp = agent
            .get("https://claude.ai/")
            .header(
                "User-Agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            )
            .call()
            .ok()?;
        let code = resp.status().as_u16();
        let cf_mitigated = resp
            .headers()
            .get("cf-mitigated")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_ascii_lowercase());
        Some((code, cf_mitigated))
    });

    let (trace_ip, loc, colo) = h_trace.join().ok().flatten().unwrap_or((None, None, None));
    let page = h_page.join().ok().flatten();
    let geo = match (loc.as_deref(), colo.as_deref()) {
        (Some(l), Some(c)) => format!(" ({l}/{c})"),
        (Some(l), None) => format!(" ({l})"),
        _ => String::new(),
    };

    let item = match (trace_ip.clone(), page) {
        (Some(ip), Some((c, cf_mit))) => {
            let is_challenge = cf_mit.as_deref().is_some_and(|v| v.contains("challenge"));
            let ok = matches!(c, 200..=399) || (c == 403 && is_challenge);
            let note = if c == 403 && is_challenge {
                format!("exit {ip}{geo} CF challenge")
            } else if c == 403 {
                format!("exit {ip}{geo} 403 blocked")
            } else {
                format!("exit {ip}{geo}")
            };
            ServiceProbeItem {
                service: "Claude".into(),
                status_code: c.to_string(),
                ok,
                detail: note,
            }
        }
        (_, Some((c, _))) => ServiceProbeItem {
            service: "Claude".into(),
            status_code: c.to_string(),
            ok: false,
            detail: "No Cloudflare trace IP".into(),
        },
        _ => ServiceProbeItem {
            service: "Claude".into(),
            status_code: "000".into(),
            ok: false,
            detail: "Timeout or blocked".into(),
        },
    };
    (item, trace_ip)
}

fn probe_chatgpt_service(mixed_port: u16) -> ServiceProbeItem {
    let Ok(agent) = build_http_proxy_agent(mixed_port, 10) else {
        return ServiceProbeItem {
            service: "ChatGPT".into(),
            status_code: "000".into(),
            ok: false,
            detail: "Proxy client init failed".into(),
        };
    };
    match agent
        .get("https://chatgpt.com")
        .header(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        )
        .call()
    {
        Ok(r) => {
            let c = r.status().as_u16();
            let is_challenge = r
                .headers()
                .get("cf-mitigated")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s.to_ascii_lowercase().contains("challenge"));
            let ok = matches!(c, 200..=399) || (c == 403 && is_challenge);
            let detail = if c == 403 && is_challenge {
                "CF challenge (reachable)"
            } else if c == 403 {
                "403 blocked"
            } else if c == 451 {
                "451 geo-blocked"
            } else if c >= 500 {
                "5xx server error"
            } else if ok {
                "Reachable"
            } else {
                "Unexpected HTTP status"
            };
            ServiceProbeItem {
                service: "ChatGPT".into(),
                status_code: c.to_string(),
                ok,
                detail: detail.into(),
            }
        }
        Err(_) => ServiceProbeItem {
            service: "ChatGPT".into(),
            status_code: "000".into(),
            ok: false,
            detail: "No HTTP response".into(),
        },
    }
}

/// Concurrently probe pinned services and verify dual-end exit IP consistency (including Claude trace IP).
pub fn run_concurrent_probes(
    exit: &ExitProfile,
    socks_pass: Option<&str>,
    proxy_cfg: &ProxyConfig,
    mixed_port: u16,
) -> ProbeSummary {
    let any_pinned = proxy_cfg.pin_google || proxy_cfg.pin_claude || proxy_cfg.pin_chatgpt;
    let exit_clone = exit.clone();
    let pass_clone = socks_pass.map(str::to_string);

    let h_direct = any_pinned.then(|| {
        std::thread::spawn(move || probe_direct_exit_ip(&exit_clone, pass_clone.as_deref(), 8))
    });
    let h_routed =
        any_pinned.then(|| std::thread::spawn(move || probe_routed_exit_ip(mixed_port, 10)));
    let h_google = proxy_cfg
        .pin_google
        .then(|| std::thread::spawn(move || probe_google_service(mixed_port)));
    let h_claude = proxy_cfg
        .pin_claude
        .then(|| std::thread::spawn(move || probe_claude_service(mixed_port)));
    let h_chatgpt = proxy_cfg
        .pin_chatgpt
        .then(|| std::thread::spawn(move || probe_chatgpt_service(mixed_port)));

    let mut services = Vec::new();
    let mut claude_trace_ip = None;
    if let Some(h) = h_google
        && let Ok(item) = h.join()
    {
        services.push(item);
    }
    if let Some(h) = h_claude
        && let Ok((item, tip)) = h.join()
    {
        claude_trace_ip = tip;
        services.push(item);
    }
    if let Some(h) = h_chatgpt
        && let Ok(item) = h.join()
    {
        services.push(item);
    }

    let direct_exit_ip = h_direct.and_then(|h| h.join().ok().flatten());
    let routed_exit_ip = h_routed
        .and_then(|h| h.join().ok().flatten())
        .or_else(|| claude_trace_ip.clone());

    let mut warnings = Vec::new();
    let mut confirmed_leak = false;
    let mut consistent = if !any_pinned {
        true
    } else {
        match (&direct_exit_ip, &routed_exit_ip) {
            (Some(d), Some(r)) if d == r => true,
            (Some(d), Some(r)) if !same_ip_family(d, r) => {
                warnings.push(format!(
                    "IP family mismatch between direct exit ({d}) and routed exit ({r})"
                ));
                false
            }
            (Some(d), Some(r)) => {
                confirmed_leak = true;
                warnings.push(format!(
                    "LEAK ALERT: direct exit IP ({d}) != routed exit IP ({r})! Check subscription pre-rules immediately."
                ));
                false
            }
            (None, Some(_)) => {
                warnings.push("Direct exit IP probe failed; cannot verify consistency".into());
                false
            }
            (_, None) => {
                warnings.push("Routed exit IP probe failed through local proxy client".into());
                false
            }
        }
    };

    // Always cross-check Claude's own Cloudflare trace IP independently (do not mask behind api.ipify.org).
    if proxy_cfg.pin_claude
        && let (Some(d), Some(tip)) = (&direct_exit_ip, &claude_trace_ip)
        && d != tip
    {
        consistent = false;
        if same_ip_family(d, tip) {
            confirmed_leak = true;
            warnings.push(format!(
                "LEAK ALERT: Claude routed exit IP ({tip}) != direct exit IP ({d})! Check per-profile/subscription pre-rules."
            ));
        } else {
            warnings.push(format!(
                "IP family mismatch between direct exit ({d}) and Claude trace IP ({tip})"
            ));
        }
    }

    ProbeSummary {
        direct_exit_ip,
        routed_exit_ip,
        claude_trace_ip,
        consistent,
        confirmed_leak,
        services,
        warnings,
    }
}

/// Probe outbound IP and Google / Claude / ChatGPT reachability directly through the local proxy
/// port (`http://127.0.0.1:<mixed_port>`) in Direct Local Proxy (TUN-free) mode without an SSH/SOCKS5 exit.
pub fn run_local_proxy_probes(mixed_port: u16) -> ProbeSummary {
    let h_routed = std::thread::spawn(move || probe_routed_exit_ip(mixed_port, 10));
    let h_google = std::thread::spawn(move || probe_google_service(mixed_port));
    let h_claude = std::thread::spawn(move || probe_claude_service(mixed_port));
    let h_chatgpt = std::thread::spawn(move || probe_chatgpt_service(mixed_port));

    let mut services = Vec::new();
    let mut claude_trace_ip = None;
    if let Ok(item) = h_google.join() {
        services.push(item);
    }
    if let Ok((item, tip)) = h_claude.join() {
        claude_trace_ip = tip;
        services.push(item);
    }
    if let Ok(item) = h_chatgpt.join() {
        services.push(item);
    }
    let routed_exit_ip = h_routed
        .join()
        .ok()
        .flatten()
        .or_else(|| claude_trace_ip.clone());
    let mut warnings = Vec::new();
    if routed_exit_ip.is_none() {
        warnings.push(format!(
            "Could not reach api.ipify.org via local proxy 127.0.0.1:{mixed_port}"
        ));
    }
    let google_ok = services
        .iter()
        .find(|s| s.service == "Google")
        .is_some_and(|s| s.ok);
    ProbeSummary {
        direct_exit_ip: None,
        routed_exit_ip,
        claude_trace_ip,
        consistent: google_ok && warnings.is_empty(),
        confirmed_leak: false,
        services,
        warnings,
    }
}

pub fn find_git_bash() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let mut cands = vec![
            PathBuf::from(r"C:\Program Files\Git\bin\bash.exe"),
            PathBuf::from(r"D:\Program Files\Git\bin\bash.exe"),
            PathBuf::from(r"C:\Program Files\Git\usr\bin\bash.exe"),
            PathBuf::from(r"D:\Program Files\Git\usr\bin\bash.exe"),
        ];
        if let Ok(la) = std::env::var("LOCALAPPDATA") {
            cands.push(PathBuf::from(&la).join(r"Programs\Git\bin\bash.exe"));
            cands.push(PathBuf::from(&la).join(r"Programs\Git\usr\bin\bash.exe"));
        }
        if let Some(hit) = cands.into_iter().find(|p| p.is_file()) {
            return Some(hit);
        }
    }
    #[cfg(not(windows))]
    {
        for p in [
            "/opt/homebrew/bin/bash",
            "/usr/local/bin/bash",
            "/usr/bin/bash",
            "/bin/bash",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
    }
    // Fallback: locate via PATH (Git's bash.exe or sibling of git.exe), skipping WSL bash stubs.
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let b = dir.join(if cfg!(windows) { "bash.exe" } else { "bash" });
            if b.is_file() {
                let low = b.to_string_lossy().to_ascii_lowercase();
                let is_wsl_stub = cfg!(windows)
                    && (low.contains(r"\system32\bash.exe")
                        || low.contains(r"\syswow64\bash.exe")
                        || low.contains(r"\windowsapps\bash.exe"));
                if !is_wsl_stub {
                    return Some(b);
                }
            }
            if cfg!(windows) {
                let g = dir.join("git.exe");
                if g.is_file()
                    && let Some(root) = dir.parent()
                {
                    for rel in [r"bin\bash.exe", r"usr\bin\bash.exe"] {
                        let cand = root.join(rel);
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Run `ipforai.cc/sh` through bash (`--noprofile --norc`, positional `"$@"`, strict HTTPS-only curl,
/// CRLF stripping, `bash -n` validation, and a 120-second execution timeout).
pub fn run_ipforai_check(mixed_port: u16, extra_args: &[&str]) -> Result<String> {
    const TIMEOUT_SECS: u64 = 120;
    let bash = find_git_bash().ok_or_else(|| {
        let msg = if cfg!(windows) {
            "Git Bash not found; install Git for Windows for ipforai.cc/sh, or use built-in Rust probes"
        } else {
            "bash not found in PATH or /bin/bash; install bash for ipforai.cc/sh, or use built-in Rust probes"
        };
        ProxyError::Probe(msg.into())
    })?;
    let proxy = format!("http://127.0.0.1:{mixed_port}");
    let mut final_args: Vec<String> = Vec::new();
    let has_y = extra_args.iter().any(|a| *a == "-y" || *a == "--yes");
    let wants_share = extra_args.contains(&"--share");
    let has_share_flag = wants_share || extra_args.contains(&"--no-share");
    if !has_y {
        final_args.push("-y".into());
    }
    if !has_share_flag {
        final_args.push("--no-share".into());
    }
    for arg in extra_args {
        final_args.push((*arg).to_string());
    }

    // Build deterministic PATH containing Git's usr/bin and mingw64/bin without running user login profiles.
    let mut path_entries: Vec<PathBuf> = Vec::new();
    if let Some(bash_dir) = bash.parent() {
        path_entries.push(bash_dir.to_path_buf());
        if let Some(git_root) = bash_dir.parent() {
            for rel in [r"usr\bin", r"mingw64\bin", r"bin"] {
                let d = git_root.join(rel);
                if d.is_dir() {
                    path_entries.push(d);
                }
            }
        }
    }
    if let Some(cur) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&cur));
    }
    let joined_path = std::env::join_paths(path_entries).ok();

    let script = concat!(
        "set -euo pipefail; ",
        "tmp=$(mktemp); trap 'rm -f \"$tmp\"' EXIT; ",
        "curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 20 ",
        "--noproxy '' --proxy \"$HTTP_PROXY\" https://ipforai.cc/sh | tr -d '\\r' > \"$tmp\"; ",
        "IFS= read -r first < \"$tmp\" || true; ",
        "[[ \"$first\" == '#!'* ]] || { echo 'Downloaded response is not a shell script' >&2; exit 1; }; ",
        "bash -n \"$tmp\"; ",
        "bash \"$tmp\" \"$@\""
    );

    let mut cmd = Command::new(&bash);
    cmd.args(["--noprofile", "--norc", "-c", script, "_"])
        .args(&final_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("HTTP_PROXY", &proxy)
        .env("HTTPS_PROXY", &proxy)
        .env("ALL_PROXY", &proxy)
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .env("http_proxy", &proxy)
        .env("https_proxy", &proxy)
        .env("all_proxy", &proxy)
        .env("no_proxy", "localhost,127.0.0.1,::1");
    if !wants_share {
        cmd.env("IPFORAI_NO_SHARE", "1");
    } else {
        cmd.env_remove("IPFORAI_NO_SHARE");
    }
    if let Some(p) = joined_path {
        cmd.env("PATH", p);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

    let mut child = cmd.spawn()?;
    let stdout_h = child.stdout.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_h = child.stderr.take().map(|mut s| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + Duration::from_secs(TIMEOUT_SECS);
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ProxyError::Probe(format!(
                        "ipforai.cc/sh timed out after {TIMEOUT_SECS}s"
                    )));
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    };

    let stdout_bytes = stdout_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr_bytes = stderr_h.and_then(|h| h.join().ok()).unwrap_or_default();

    let mut combined = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let err_txt = String::from_utf8_lossy(&stderr_bytes);
    if !err_txt.trim().is_empty() {
        combined.push('\n');
        combined.push_str(&err_txt);
    }
    if !status.success() {
        return Err(ProxyError::Probe(format!(
            "ipforai.cc/sh failed ({status}): {}",
            strip_ansi_escapes(&combined).trim()
        )));
    }
    Ok(combined)
}
