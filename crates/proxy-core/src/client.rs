use crate::routing::{RouteState, detect_route_state_from_yaml};
use crate::win_tcp::{find_running_processes, is_local_port_open};
use app_core::{ClientType, ProxyConfig, ProxyMode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const VERGE_APP_ID: &str = "io.github.clash-verge-rev.clash-verge-rev";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActiveClientKind {
    FlClash,
    ClashVerge,
}

impl ActiveClientKind {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::FlClash => "FlClash",
            Self::ClashVerge => "Clash Verge Rev",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            Self::FlClash => "FlClash",
            Self::ClashVerge => "Clash Verge",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientContext {
    pub kind: ActiveClientKind,
    pub exe_path: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub live_config_path: PathBuf,
    pub mixed_port: u16,
    pub mixed_port_auto: bool,
    pub both_running: bool,
    pub is_running: bool,
    pub route_state: RouteState,
}

fn roaming_appdata_dir() -> PathBuf {
    if let Ok(appdata) = env::var("APPDATA")
        && !appdata.trim().is_empty()
    {
        return PathBuf::from(appdata);
    }
    app_core::paths::user_home_dir()
        .map(|h| h.join("AppData").join("Roaming"))
        .unwrap_or_else(|_| PathBuf::from("."))
}

pub fn flclash_data_dir() -> PathBuf {
    roaming_appdata_dir().join("com.follow").join("clash")
}

pub fn verge_default_home_dir() -> PathBuf {
    roaming_appdata_dir().join(VERGE_APP_ID)
}

pub fn resolve_verge_home_dir(exe: Option<&Path>, configured_home: &str) -> PathBuf {
    if !configured_home.trim().is_empty() {
        return PathBuf::from(expand_win_env(configured_home.trim()));
    }
    if let Some(exe_path) = exe
        && let Some(dir) = exe_path.parent()
        && dir.join(".config").join("PORTABLE").exists()
    {
        return dir.join(".config").join(VERGE_APP_ID);
    }
    verge_default_home_dir()
}

fn expand_win_env(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var = &after[..end];
            if !var.is_empty()
                && let Ok(val) = env::var(var)
            {
                out.push_str(&val);
                rest = &after[end + 1..];
                continue;
            }
            out.push('%');
            rest = after;
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn cached_verge_registry_candidates() -> &'static [PathBuf] {
    static CACHE: OnceLock<Vec<PathBuf>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut cands = Vec::new();
        #[cfg(windows)]
        {
            use winreg::RegKey;
            use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
            for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
                for sub in [
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                ] {
                    if let Ok(key) = RegKey::predef(hive).open_subkey(sub) {
                        for name in key.enum_keys().flatten() {
                            if let Ok(sk) = key.open_subkey(name) {
                                let disp: String = sk.get_value("DisplayName").unwrap_or_default();
                                if disp.to_ascii_lowercase().contains("clash verge") {
                                    if let Ok(loc) = sk.get_value::<String, _>("InstallLocation") {
                                        let clean = expand_win_env(loc.trim().trim_matches('"'));
                                        if !clean.is_empty() {
                                            cands
                                                .push(PathBuf::from(clean).join("clash-verge.exe"));
                                        }
                                    }
                                    if let Ok(ico) = sk.get_value::<String, _>("DisplayIcon") {
                                        let part = expand_win_env(
                                            ico.split(',')
                                                .next()
                                                .unwrap_or("")
                                                .trim()
                                                .trim_matches('"'),
                                        );
                                        if part.to_ascii_lowercase().ends_with("clash-verge.exe") {
                                            cands.push(PathBuf::from(part));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        cands
    })
}

pub fn find_flclash_exe(configured: &str) -> Option<PathBuf> {
    let mut cands = Vec::new();
    if !configured.trim().is_empty() {
        cands.push(PathBuf::from(expand_win_env(configured.trim())));
    }
    // Check running FlClash.exe first (supports portable installs anywhere on disk).
    for (_, path_opt) in find_running_processes(&["FlClash"]) {
        if let Some(p) = path_opt
            && p.is_file()
        {
            cands.push(p);
        }
    }
    cands.push(PathBuf::from(r"D:\FlClash\FlClash.exe"));
    cands.push(PathBuf::from(r"C:\Program Files\FlClash\FlClash.exe"));
    cands.push(PathBuf::from(r"D:\Program Files\FlClash\FlClash.exe"));
    if let Ok(la) = env::var("LOCALAPPDATA") {
        cands.push(PathBuf::from(&la).join(r"Programs\FlClash\FlClash.exe"));
        cands.push(PathBuf::from(&la).join(r"FlClash\FlClash.exe"));
    }
    cands.into_iter().find(|p| p.is_file())
}

pub fn find_clash_verge_exe(configured: &str) -> Option<PathBuf> {
    let mut cands = Vec::new();
    if !configured.trim().is_empty() {
        cands.push(PathBuf::from(expand_win_env(configured.trim())));
    }
    // Check running clash-verge.exe first (supports portable installs + .config/PORTABLE).
    for (_, path_opt) in find_running_processes(&["clash-verge"]) {
        if let Some(p) = path_opt
            && p.is_file()
        {
            cands.push(p);
        }
    }
    if let Ok(pf) = env::var("ProgramFiles") {
        cands.push(PathBuf::from(&pf).join(r"Clash Verge\clash-verge.exe"));
    }
    for p in [
        r"C:\Program Files\Clash Verge\clash-verge.exe",
        r"D:\Program Files\Clash Verge\clash-verge.exe",
        r"D:\Clash Verge\clash-verge.exe",
        r"C:\Clash Verge\clash-verge.exe",
    ] {
        cands.push(PathBuf::from(p));
    }
    if let Ok(la) = env::var("LOCALAPPDATA") {
        cands.push(PathBuf::from(&la).join(r"Clash Verge\clash-verge.exe"));
        cands.push(PathBuf::from(&la).join(r"Programs\Clash Verge\clash-verge.exe"));
        cands.push(PathBuf::from(&la).join(r"Programs\clash-verge\clash-verge.exe"));
    }
    cands.extend(cached_verge_registry_candidates().iter().cloned());
    cands.into_iter().find(|p| p.is_file())
}

pub fn is_process_image_running(names: &[&str]) -> bool {
    !find_running_processes(names).is_empty()
}

pub fn extract_yaml_top_level_port(path: &Path, key: &str) -> Option<u16> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim_start_matches('\u{FEFF}');
    let pat = format!(
        r#"(?m)^{}\s*:\s*['"]?(\d{{1,5}})['"]?(?:\s*(?:#.*)?)\r?$"#,
        regex::escape(key)
    );
    let re = Regex::new(&pat).ok()?;
    let caps = re.captures(trimmed)?;
    let p: u16 = caps.get(1)?.as_str().parse().ok()?;
    (p > 0).then_some(p)
}

pub fn detect_client_mixed_port(kind: ActiveClientKind, data_dir: &Path) -> u16 {
    match kind {
        ActiveClientKind::ClashVerge => {
            let runtime = data_dir.join("clash-verge.yaml");
            let verge = data_dir.join("verge.yaml");
            let clash = data_dir.join("config.yaml");
            if let Some(p) = extract_yaml_top_level_port(&runtime, "mixed-port")
                && is_local_port_open(p, 150)
            {
                return p;
            }
            if let Some(p) = extract_yaml_top_level_port(&verge, "verge_mixed_port") {
                return p;
            }
            if let Some(p) = extract_yaml_top_level_port(&clash, "mixed-port") {
                return p;
            }
            if let Some(p) = extract_yaml_top_level_port(&runtime, "mixed-port") {
                return p;
            }
            7897
        }
        ActiveClientKind::FlClash => {
            if let Some(p) =
                extract_yaml_top_level_port(&data_dir.join("config.yaml"), "mixed-port")
            {
                return p;
            }
            if let Ok(raw) = fs::read_to_string(data_dir.join("shared_preferences.json"))
                && let Ok(val) =
                    serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{FEFF}'))
                && let Some(fc) = val.get("flutter.config").and_then(|v| v.as_str())
                && let Ok(cfg) = serde_json::from_str::<serde_json::Value>(fc)
                && let Some(mp_val) = cfg
                    .get("patchClashConfig")
                    .and_then(|v| v.get("mixed-port"))
            {
                let mp = mp_val
                    .as_u64()
                    .or_else(|| mp_val.as_str().and_then(|s| s.trim().parse::<u64>().ok()));
                if let Some(n) = mp
                    && let Ok(port) = u16::try_from(n)
                    && port > 0
                {
                    return port;
                }
            }
            7890
        }
    }
}

pub fn resolve_client_context(cfg: &ProxyConfig) -> ClientContext {
    let fl_exe = find_flclash_exe(&cfg.flclash_exe);
    let cv_exe = find_clash_verge_exe(&cfg.clash_verge_exe);
    let fl_dir = flclash_data_dir();
    let cv_dir = resolve_verge_home_dir(cv_exe.as_deref(), &cfg.clash_verge_home);

    let fl_run = is_process_image_running(&["FlClash", "FlClashCore"]);
    let cv_run = is_process_image_running(&["clash-verge", "verge-mihomo", "verge-mihomo-alpha"]);
    let both_running = fl_run && cv_run;

    let kind = match cfg.client_type {
        ClientType::Flclash => ActiveClientKind::FlClash,
        ClientType::ClashVerge => ActiveClientKind::ClashVerge,
        ClientType::Auto => {
            if cv_run && !fl_run {
                ActiveClientKind::ClashVerge
            } else if fl_run && !cv_run {
                ActiveClientKind::FlClash
            } else {
                let fl_yaml = fl_dir.join("config.yaml");
                let cv_yaml = cv_dir.join("clash-verge.yaml");
                let fl_managed = fs::read_to_string(&fl_yaml)
                    .map(|r| r.contains("LA-VPS-ONLY"))
                    .unwrap_or(false);
                let cv_managed = fs::read_to_string(&cv_yaml)
                    .map(|r| r.contains("LA-VPS-ONLY"))
                    .unwrap_or(false);
                if cv_managed && !fl_managed {
                    ActiveClientKind::ClashVerge
                } else if fl_managed && !cv_managed {
                    ActiveClientKind::FlClash
                } else {
                    let cv_has = cv_dir.join("profiles.yaml").exists()
                        || cv_dir.join("verge.yaml").exists()
                        || cv_yaml.exists();
                    let fl_has = fl_dir.join("database.sqlite").exists()
                        || fl_dir.join("shared_preferences.json").exists();
                    if cv_has && !fl_has {
                        ActiveClientKind::ClashVerge
                    } else if fl_has && !cv_has {
                        ActiveClientKind::FlClash
                    } else {
                        let cv_mtime = fs::metadata(&cv_yaml).and_then(|m| m.modified()).ok();
                        let fl_mtime = fs::metadata(&fl_yaml).and_then(|m| m.modified()).ok();
                        let pick_cv = if cv_mtime != fl_mtime {
                            cv_mtime > fl_mtime
                        } else {
                            cv_exe.is_some() && fl_exe.is_none()
                        };
                        if pick_cv {
                            ActiveClientKind::ClashVerge
                        } else {
                            ActiveClientKind::FlClash
                        }
                    }
                }
            }
        }
    };

    let (exe_path, data_dir, live_config_path, is_running) = match kind {
        ActiveClientKind::FlClash => (fl_exe, fl_dir.clone(), fl_dir.join("config.yaml"), fl_run),
        ActiveClientKind::ClashVerge => (
            cv_exe,
            cv_dir.clone(),
            cv_dir.join("clash-verge.yaml"),
            cv_run,
        ),
    };

    let (mixed_port, mixed_port_auto) = match cfg.mixed_port {
        Some(p) if p > 0 => (p, false),
        _ if cfg.mode == ProxyMode::DirectLocal && !fl_run && !cv_run => {
            // In Direct Local Proxy mode without FlClash/Clash Verge running, probe common local
            // proxy mixed ports (Clash/FlClash 7890, Clash Verge 7897, v2rayN 10809/10808, sing-box 2080).
            const COMMON_PORTS: &[u16] = &[7890, 7897, 10809, 10808, 2080];
            let detected = COMMON_PORTS
                .iter()
                .copied()
                .find(|&p| is_local_port_open(p, 60))
                .unwrap_or(7890);
            (detected, true)
        }
        _ => (detect_client_mixed_port(kind, &data_dir), true),
    };

    let route_state = fs::read_to_string(&live_config_path)
        .map(|raw| detect_route_state_from_yaml(&raw))
        .unwrap_or(RouteState::Unknown);

    ClientContext {
        kind,
        exe_path,
        data_dir,
        live_config_path,
        mixed_port,
        mixed_port_auto,
        both_running,
        is_running,
        route_state,
    }
}
