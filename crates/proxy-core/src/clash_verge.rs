use crate::client::ClientContext;
use crate::error::{ProxyError, Result};
use crate::routing::{
    RouteState, VERGE_DEFAULT_SCRIPT, count_verge_pre_rules, detect_route_state_from_yaml,
    is_verge_script_default, is_verge_script_managed, live_config_matches_exit_and_pins,
    render_routing_script,
};
use crate::win_tcp::is_local_port_open;
use app_core::{ExitMode, ExitProfile, ProxyConfig};
use regex::{NoExpand, Regex};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct VergeProfilesInfo {
    pub profiles_path: PathBuf,
    pub profiles_dir: PathBuf,
    pub has_current: bool,
    pub has_global_script_entry: bool,
    pub global_script_file: String,
    pub global_script_path: PathBuf,
}

fn validate_single_filename(raw: &str) -> Result<String> {
    let clean = raw.trim();
    let p = Path::new(clean);
    let mut comps = p.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(clean.to_string()),
        _ => Err(ProxyError::Client(format!(
            "Unsafe Clash Verge global script filename in profiles.yaml: '{clean}'"
        ))),
    }
}

pub fn read_verge_profiles_info(home_dir: &Path) -> Result<VergeProfilesInfo> {
    let profiles_path = home_dir.join("profiles.yaml");
    let profiles_dir = home_dir.join("profiles");
    let raw = fs::read_to_string(&profiles_path).map_err(|_| {
        ProxyError::Client(format!(
            "Clash Verge Rev profiles.yaml not found: {}",
            profiles_path.display()
        ))
    })?;
    let trimmed = raw.trim_start_matches('\u{FEFF}');
    let doc: serde_yaml::Value =
        serde_yaml::from_str(trimmed).map_err(|e| ProxyError::Client(e.to_string()))?;

    let current_uid = doc
        .get("current")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut has_current = false;
    let mut global_script_file = "Script.js".to_string();
    let mut has_global_script_entry = false;
    if let Some(items) = doc.get("items").and_then(|v| v.as_sequence()) {
        for item in items {
            let uid = item.get("uid").and_then(|v| v.as_str()).unwrap_or("");
            if current_uid.is_some_and(|c| c == uid) {
                has_current = true;
            }
            if uid == "Script" {
                has_global_script_entry = true;
                if let Some(f) = item.get("file").and_then(|v| v.as_str())
                    && !f.trim().is_empty()
                {
                    global_script_file = validate_single_filename(f)?;
                }
            }
        }
    }

    let global_script_path = profiles_dir.join(&global_script_file);
    Ok(VergeProfilesInfo {
        profiles_path,
        profiles_dir,
        has_current,
        has_global_script_entry,
        global_script_file,
        global_script_path,
    })
}

pub fn ensure_verge_global_script_entry(info: &VergeProfilesInfo) -> Result<bool> {
    if info.has_global_script_entry {
        return Ok(false);
    }
    let raw_orig = fs::read_to_string(&info.profiles_path)?;
    let raw = raw_orig.trim_start_matches('\u{FEFF}');
    let eol = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let empty_items_re =
        Regex::new(r"(?m)^items\s*:\s*(?:\[\s*\]|null|~)\s*(?:#.*)?\r?$").expect("re");
    let inline_nonempty_re = Regex::new(r"(?m)^items\s*:\s*\[.+\]\s*(?:#.*)?\r?$").expect("re");
    let make_entry = |indent: &str| {
        format!(
            "{indent}- uid: Script{eol}{indent}  type: script{eol}{indent}  file: {}{eol}{indent}  updated: {now_ts}",
            info.global_script_file
        )
    };

    let updated = if empty_items_re.is_match(raw) {
        let rep = format!("items:{eol}{}", make_entry(""));
        empty_items_re.replace(raw, NoExpand(&rep)).into_owned()
    } else if inline_nonempty_re.is_match(raw) {
        let mut doc: serde_yaml::Value =
            serde_yaml::from_str(raw).map_err(|e| ProxyError::Client(e.to_string()))?;
        let mut entry = serde_yaml::Mapping::new();
        entry.insert("uid".into(), "Script".into());
        entry.insert("type".into(), "script".into());
        entry.insert("file".into(), info.global_script_file.clone().into());
        entry.insert("updated".into(), serde_yaml::Value::from(now_ts));
        if let Some(seq) = doc.get_mut("items").and_then(|v| v.as_sequence_mut()) {
            seq.push(serde_yaml::Value::Mapping(entry));
        }
        serde_yaml::to_string(&doc).map_err(|e| ProxyError::Client(e.to_string()))?
    } else {
        let mut lines: Vec<String> = raw
            .lines()
            .map(|l| l.trim_end_matches('\r').to_string())
            .collect();
        if let Some(items_idx) = lines
            .iter()
            .position(|l| !l.starts_with([' ', '\t']) && l.trim_start().starts_with("items:"))
        {
            let mut insert_at = items_idx + 1;
            let mut list_indent = String::new();
            let mut saw_item = false;
            while insert_at < lines.len() {
                let l = &lines[insert_at];
                let trimmed = l.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    insert_at += 1;
                    continue;
                }
                if !l.starts_with([' ', '\t']) && !trimmed.starts_with('-') && trimmed.contains(':')
                {
                    break;
                }
                if !saw_item && (trimmed == "-" || trimmed.starts_with("- ")) {
                    list_indent = l.chars().take_while(|c| *c == ' ' || *c == '\t').collect();
                    saw_item = true;
                }
                insert_at += 1;
            }
            lines.insert(insert_at, make_entry(&list_indent));
            format!("{}{eol}", lines.join(eol))
        } else {
            format!(
                "{}{eol}items:{eol}{}{eol}",
                raw.trim_end_matches(['\r', '\n']),
                make_entry("")
            )
        }
    };
    app_core::paths::atomic_write_bytes(&info.profiles_path, updated.as_bytes(), false)?;
    Ok(true)
}

/// Gracefully then forcibly stop Clash Verge Rev. Returns `Ok(service_mode_core_alive)` or `Err` if
/// `clash-verge.exe` refused to exit (e.g. running elevated while AgDeck is standard user).
pub fn stop_clash_verge(data_dir: &Path) -> Result<bool> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        // 1. Graceful termination attempt first so Clash Verge cleans up Windows system proxy state.
        let _ = Command::new("taskkill")
            .args(["/IM", "clash-verge.exe", "/T"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        let graceful_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < graceful_deadline {
            if !crate::client::is_process_image_running(&["clash-verge"]) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }

        // 2. Force-terminate GUI and non-service Mihomo children if still present.
        for name in [
            "clash-verge.exe",
            "verge-mihomo.exe",
            "verge-mihomo-alpha.exe",
        ] {
            let _ = Command::new("taskkill")
                .args(["/IM", name, "/F", "/T"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
        let lock_file = data_dir.join("singleton-instance.lock");
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while std::time::Instant::now() < deadline {
            let gui_gone = !crate::client::is_process_image_running(&["clash-verge"]);
            let lock_free = !lock_file.exists()
                || fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .open(&lock_file)
                    .is_ok();
            if gui_gone && lock_free {
                let core_still_alive = crate::client::is_process_image_running(&[
                    "verge-mihomo",
                    "verge-mihomo-alpha",
                ]);
                return Ok(core_still_alive);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Err(ProxyError::Client(
            "Clash Verge Rev did not exit within timeout (close it manually if running as Administrator)".into(),
        ))
    }
    #[cfg(unix)]
    {
        let _ = data_dir;
        for (pid, _) in crate::win_tcp::find_running_processes(&["clash-verge"]) {
            let _ = crate::win_tcp::kill_pid_graceful(pid);
        }
        let graceful_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < graceful_deadline {
            if !crate::client::is_process_image_running(&["clash-verge"]) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        for (pid, _) in crate::win_tcp::find_running_processes(&[
            "clash-verge",
            "verge-mihomo",
            "verge-mihomo-alpha",
        ]) {
            let _ = crate::win_tcp::kill_pid(pid);
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(6);
        while std::time::Instant::now() < deadline {
            if !crate::client::is_process_image_running(&["clash-verge"]) {
                let core_still_alive = crate::client::is_process_image_running(&[
                    "verge-mihomo",
                    "verge-mihomo-alpha",
                ]);
                return Ok(core_still_alive);
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        Err(ProxyError::Client(
            "Clash Verge Rev did not exit within timeout (close it manually)".into(),
        ))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = data_dir;
        Ok(false)
    }
}

pub fn start_clash_verge(exe: &Path, data_dir: &Path, mixed_port: u16) -> Result<u16> {
    #[cfg(windows)]
    {
        use std::process::{Command, Stdio};
        let mut cmd = Command::new(exe);
        if let Some(dir) = exe.parent() {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let mut cmd = Command::new(exe);
        if let Some(dir) = exe.parent() {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
    }
    let runtime_yaml = data_dir.join("clash-verge.yaml");
    for _ in 0..125 {
        let gui_up = crate::client::is_process_image_running(&["clash-verge"]);
        if gui_up {
            if is_local_port_open(mixed_port, 200) {
                return Ok(mixed_port);
            }
            if let Some(fallback_port) =
                crate::client::extract_yaml_top_level_port(&runtime_yaml, "mixed-port")
                && fallback_port != mixed_port
                && is_local_port_open(fallback_port, 200)
            {
                return Ok(fallback_port);
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(ProxyError::Client(format!(
        "Clash Verge Rev did not start and open mixed port 127.0.0.1:{mixed_port} within 25s"
    )))
}

/// Apply or remove Fail-Closed global extension script on Clash Verge Rev with full snapshot rollback.
/// Returns `(logs, active_mixed_port)`.
pub fn set_route_clash_verge(
    ctx: &ClientContext,
    exit: &ExitProfile,
    socks_pass: Option<&str>,
    proxy_cfg: &ProxyConfig,
    on: bool,
) -> Result<(Vec<String>, u16)> {
    let mut logs = Vec::new();
    let info = read_verge_profiles_info(&ctx.data_dir)?;
    if on && !info.has_current {
        return Err(ProxyError::Client(
            "Clash Verge Rev has no active subscription selected".into(),
        ));
    }

    let script_file = info.global_script_path.clone();
    let script_bak = ctx.data_dir.join("la-console-prev-script.js");
    let cur_script_text = fs::read_to_string(&script_file).unwrap_or_default();
    let script_managed = is_verge_script_managed(&cur_script_text);

    // If the user replaced Script.js with a new unmanaged custom script, preserve that new script
    // instead of resurrecting a stale backup.
    let new_unmanaged_user_script = !cur_script_text.is_empty()
        && !script_managed
        && !is_verge_script_default(&cur_script_text);
    let prev_user_script = if new_unmanaged_user_script {
        cur_script_text.clone()
    } else if script_bak.is_file() {
        let bak_txt = fs::read_to_string(&script_bak).unwrap_or_default();
        if is_verge_script_managed(&bak_txt) {
            String::new()
        } else {
            bak_txt
        }
    } else if !cur_script_text.is_empty() && !script_managed {
        cur_script_text.clone()
    } else {
        String::new()
    };
    let has_custom_prev =
        !prev_user_script.is_empty() && !is_verge_script_default(&prev_user_script);
    let expected_js = render_routing_script(
        exit,
        socks_pass,
        proxy_cfg,
        has_custom_prev.then_some(prev_user_script.as_str()),
    );

    let live_raw = fs::read_to_string(&ctx.live_config_path).unwrap_or_default();
    let client_up = is_local_port_open(ctx.mixed_port, 300);

    if on
        && client_up
        && ctx.route_state == RouteState::On
        && info.has_global_script_entry
        && cur_script_text == expected_js
        && live_config_matches_exit_and_pins(&live_raw, exit, proxy_cfg)
    {
        logs.push(
            "Clash Verge Rev Fail-Closed global script already up to date; skipped restart.".into(),
        );
        return Ok((logs, ctx.mixed_port));
    }
    if !on && ctx.route_state == RouteState::Off && !script_managed && !script_bak.exists() {
        logs.push("Clash Verge Rev Fail-Closed script already removed; skipped restart.".into());
        return Ok((logs, ctx.mixed_port));
    }

    let exe = ctx.exe_path.as_deref().ok_or_else(|| {
        ProxyError::Client("clash-verge.exe not found; configure CLASH_VERGE_EXE path".into())
    })?;

    let prev_script_bytes = fs::read(&script_file).ok();
    let prev_bak_bytes = fs::read(&script_bak).ok();
    let prev_profiles_bytes = fs::read(&info.profiles_path)?;
    let live_mtime_before = fs::metadata(&ctx.live_config_path)
        .and_then(|m| m.modified())
        .ok();

    let restore_snapshot = || {
        let _ =
            app_core::paths::atomic_write_bytes(&info.profiles_path, &prev_profiles_bytes, false);
        match &prev_script_bytes {
            Some(b) => {
                let _ = app_core::paths::atomic_write_bytes(&script_file, b, false);
            }
            None => {
                let _ = fs::remove_file(&script_file);
            }
        }
        match &prev_bak_bytes {
            Some(b) => {
                let _ = app_core::paths::atomic_write_bytes(&script_bak, b, false);
            }
            None => {
                let _ = fs::remove_file(&script_bak);
            }
        }
    };

    let service_mode_core = stop_clash_verge(&ctx.data_dir)?;
    if service_mode_core {
        logs.push(
            "Detected Clash Verge Service Mode (SYSTEM verge-mihomo); will verify fresh reload."
                .into(),
        );
    }

    let write_res = (|| -> Result<()> {
        fs::create_dir_all(&info.profiles_dir)?;
        if on {
            if let Some(ref b) = prev_script_bytes
                && !script_managed
                && (!script_bak.exists() || new_unmanaged_user_script)
            {
                app_core::paths::atomic_write_bytes(&script_bak, b, false)?;
            }
            ensure_verge_global_script_entry(&info)?;
            let restrict =
                exit.mode == ExitMode::Socks5 && socks_pass.is_some_and(|p| !p.is_empty());
            app_core::paths::atomic_write_bytes(&script_file, expected_js.as_bytes(), restrict)?;
            if has_custom_prev {
                logs.push(format!(
                    "Wrote Clash Verge Rev global script {} (chained previous user script)",
                    info.global_script_file
                ));
            } else {
                logs.push(format!(
                    "Wrote Clash Verge Rev global script {} (applies to all profiles)",
                    info.global_script_file
                ));
            }
        } else {
            if script_bak.is_file() {
                let orig = fs::read(&script_bak)?;
                app_core::paths::atomic_write_bytes(&script_file, &orig, false)?;
                let _ = fs::remove_file(&script_bak);
            } else {
                app_core::paths::atomic_write_bytes(
                    &script_file,
                    VERGE_DEFAULT_SCRIPT.as_bytes(),
                    false,
                )?;
            }
            logs.push("Removed Clash Verge Rev Fail-Closed script and restored original".into());
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        restore_snapshot();
        let _ = start_clash_verge(exe, &ctx.data_dir, ctx.mixed_port);
        return Err(err);
    }

    let active_port = match start_clash_verge(exe, &ctx.data_dir, ctx.mixed_port) {
        Ok(p) => p,
        Err(err) => {
            let _ = stop_clash_verge(&ctx.data_dir);
            restore_snapshot();
            let _ = start_clash_verge(exe, &ctx.data_dir, ctx.mixed_port);
            return Err(err);
        }
    };

    let want = if on { RouteState::On } else { RouteState::Off };
    let mut verified = false;
    for _ in 0..100 {
        let cur_raw = fs::read_to_string(&ctx.live_config_path).unwrap_or_default();
        let st = detect_route_state_from_yaml(&cur_raw);
        let cur_mtime = fs::metadata(&ctx.live_config_path)
            .and_then(|m| m.modified())
            .ok();
        let fresh = live_mtime_before.is_none() || cur_mtime > live_mtime_before;
        if st == want
            && fresh
            && (!on || live_config_matches_exit_and_pins(&cur_raw, exit, proxy_cfg))
        {
            verified = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    if !verified {
        let _ = stop_clash_verge(&ctx.data_dir);
        restore_snapshot();
        let _ = start_clash_verge(exe, &ctx.data_dir, ctx.mixed_port);
        return Err(ProxyError::RouteRollback(format!(
            "Clash Verge Rev live config did not reach expected state '{}' with matching exit & pins",
            want.as_str()
        )));
    }

    // In Service Mode, allow brief IPC settle time for SYSTEM verge-mihomo to load the freshly written YAML.
    if service_mode_core {
        std::thread::sleep(Duration::from_millis(750));
    }

    logs.push(format!(
        "Verified Clash Verge Rev route state = {} (port {})",
        want.as_str(),
        active_port
    ));

    if on && (proxy_cfg.pin_google || proxy_cfg.pin_claude || proxy_cfg.pin_chatgpt) {
        let final_yaml = fs::read_to_string(&ctx.live_config_path).unwrap_or_default();
        match count_verge_pre_rules(&final_yaml, exit) {
            None => {
                let _ = stop_clash_verge(&ctx.data_dir);
                restore_snapshot();
                let _ = start_clash_verge(exe, &ctx.data_dir, ctx.mixed_port);
                return Err(ProxyError::RouteRollback(
                    "Clash Verge Rev generated clash-verge.yaml with zero LA-VPS-ONLY rules; rolled back"
                        .into(),
                ));
            }
            Some(pre) if pre > 0 => {
                logs.push(format!(
                    "[WARN] Detected {pre} rule(s) preceding LA-VPS-ONLY in clash-verge.yaml; check per-profile scripts/merge rules."
                ));
            }
            Some(_) => {}
        }
    }

    Ok((logs, active_port))
}
