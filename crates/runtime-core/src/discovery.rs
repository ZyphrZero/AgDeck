use patcher_core::discovery::{AG_IDE_REGISTRY_SUBKEY, find_agy_binary};
use std::env;
use std::path::{Path, PathBuf};

fn expand_win_env_and_tilde(raw: &str) -> String {
    let cleaned = raw.trim().trim_matches('"').trim_matches('\'');
    let mut out = String::with_capacity(cleaned.len());
    let mut rest = cleaned;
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
    if let Some(tail) = out.strip_prefix("~/").or_else(|| out.strip_prefix("~\\"))
        && let Ok(home) = app_core::paths::user_home_dir()
    {
        return home.join(tail).display().to_string();
    }
    if out == "~"
        && let Ok(home) = app_core::paths::user_home_dir()
    {
        return home.display().to_string();
    }
    out
}

pub fn is_valid_antigravity_app_exe(exe: &Path) -> bool {
    if !exe.is_file() {
        return false;
    }
    let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !name.eq_ignore_ascii_case("Antigravity.exe") {
        return false;
    }
    exe.parent()
        .map(|d| {
            d.join("resources")
                .join("bin")
                .join("language_server.exe")
                .is_file()
        })
        .unwrap_or(false)
}

fn is_exe_file(p: &Path) -> bool {
    if !p.is_file() {
        return false;
    }
    #[cfg(windows)]
    {
        p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    }
    #[cfg(not(windows))]
    {
        true
    }
}

pub fn find_antigravity_app_exe(configured: &str) -> Option<PathBuf> {
    if !configured.trim().is_empty() {
        let p = PathBuf::from(expand_win_env_and_tilde(configured));
        if is_valid_antigravity_app_exe(&p) {
            return Some(p);
        }
        if p.is_dir() {
            let exe = p.join("Antigravity.exe");
            if is_valid_antigravity_app_exe(&exe) {
                return Some(exe);
            }
        }
        // If caller configured language_server.exe directly, resolve sibling Antigravity.exe.
        if p.is_file()
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("language_server.exe"))
            && let Some(root) = p.parent().and_then(|d| d.parent()).and_then(|d| d.parent())
        {
            let exe = root.join("Antigravity.exe");
            if is_valid_antigravity_app_exe(&exe) {
                return Some(exe);
            }
        }
        // Never silently fall back to an unrelated install when explicit override fails.
        return None;
    }

    let mut cands = Vec::new();
    if let Ok(la) = env::var("LOCALAPPDATA") {
        cands.push(PathBuf::from(la).join(r"Programs\Antigravity\Antigravity.exe"));
    }
    if let Ok(pf) = env::var("ProgramFiles") {
        cands.push(PathBuf::from(pf).join(r"Antigravity\Antigravity.exe"));
    }
    if let Ok(pf86) = env::var("ProgramFiles(x86)") {
        cands.push(PathBuf::from(pf86).join(r"Antigravity\Antigravity.exe"));
    }
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            if let Ok(key) = RegKey::predef(hive)
                .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\App Paths\Antigravity.exe")
                && let Ok(val) = key.get_value::<String, _>("")
            {
                let clean = expand_win_env_and_tilde(&val);
                if !clean.is_empty() {
                    cands.push(PathBuf::from(clean));
                }
            }
        }
    }
    cands.into_iter().find(|p| is_valid_antigravity_app_exe(p))
}

fn find_ide_exe_in_dir(dir: &Path) -> Option<PathBuf> {
    for name in ["Antigravity IDE.exe", "Antigravity.exe"] {
        let cand = dir.join(name);
        if is_exe_file(&cand) {
            return Some(cand);
        }
    }
    None
}

pub fn find_antigravity_ide_exe(configured: &str) -> Option<PathBuf> {
    if !configured.trim().is_empty() {
        let p = PathBuf::from(expand_win_env_and_tilde(configured));
        if is_exe_file(&p) {
            return Some(p);
        }
        if p.is_dir() {
            return find_ide_exe_in_dir(&p);
        }
        // If user configured IDE's main.js path (shared with patcher override), walk up to install root.
        if p.is_file() {
            let mut cur = p.parent();
            for _ in 0..6 {
                let Some(dir) = cur else {
                    break;
                };
                if let Some(exe) = find_ide_exe_in_dir(dir) {
                    return Some(exe);
                }
                cur = dir.parent();
            }
        }
        // Never silently fall back to an unrelated install when explicit override fails.
        return None;
    }

    let mut cands = Vec::new();
    if let Ok(la) = env::var("LOCALAPPDATA") {
        cands.push(PathBuf::from(&la).join(r"Programs\Antigravity IDE\Antigravity IDE.exe"));
        cands.push(PathBuf::from(&la).join(r"Programs\Antigravity IDE\Antigravity.exe"));
    }
    if let Ok(pf) = env::var("ProgramFiles") {
        cands.push(PathBuf::from(&pf).join(r"Antigravity IDE\Antigravity IDE.exe"));
        cands.push(PathBuf::from(&pf).join(r"Antigravity IDE\Antigravity.exe"));
    }
    if let Ok(pf86) = env::var("ProgramFiles(x86)") {
        cands.push(PathBuf::from(&pf86).join(r"Antigravity IDE\Antigravity IDE.exe"));
        cands.push(PathBuf::from(&pf86).join(r"Antigravity IDE\Antigravity.exe"));
    }
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            if let Ok(key) = RegKey::predef(hive).open_subkey(AG_IDE_REGISTRY_SUBKEY)
                && let Ok(loc) = key.get_value::<String, _>("InstallLocation")
            {
                let dir = PathBuf::from(expand_win_env_and_tilde(&loc));
                cands.push(dir.join("Antigravity IDE.exe"));
                cands.push(dir.join("Antigravity.exe"));
            }
        }
    }
    cands.into_iter().find(|p| is_exe_file(p))
}

pub fn find_agy_cli_exe(configured: &str) -> Option<PathBuf> {
    let ov = (!configured.trim().is_empty()).then_some(configured.trim());
    find_agy_binary(ov)
}
