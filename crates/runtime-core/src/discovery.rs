#[cfg(windows)]
use patcher_core::discovery::AG_IDE_REGISTRY_SUBKEY;
use patcher_core::discovery::find_agy_binary;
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
    #[cfg(windows)]
    {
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
    #[cfg(target_os = "macos")]
    {
        let low = name.to_ascii_lowercase();
        if low != "antigravity" && low != "electron" {
            return false;
        }
        // Standard macOS bundle: Antigravity.app/Contents/MacOS/Antigravity
        if let Some(contents) = exe.parent().and_then(|d| d.parent()) {
            for rel in [
                "Resources/bin/language_server",
                "resources/bin/language_server",
            ] {
                if contents.join(rel).is_file() {
                    return true;
                }
            }
        }
        exe.parent()
            .is_some_and(|d| d.join("resources/bin/language_server").is_file())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let low = name.to_ascii_lowercase();
        if low != "antigravity" {
            return false;
        }
        if exe
            .parent()
            .is_some_and(|d| d.join("resources/bin/language_server").is_file())
        {
            return true;
        }
        // Symlinked launcher in /usr/bin/antigravity -> /opt/Antigravity/antigravity
        if let Ok(canon) = std::fs::canonicalize(exe)
            && canon
                .parent()
                .is_some_and(|d| d.join("resources/bin/language_server").is_file())
        {
            return true;
        }
        false
    }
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

#[cfg(unix)]
fn derive_app_exe_from_language_server(ls_path: &Path) -> Option<PathBuf> {
    // Expected layouts:
    // - macOS: <bundle>.app/Contents/Resources/bin/language_server -> <bundle>.app/Contents/MacOS/Antigravity
    // - Linux: <root>/resources/bin/language_server -> <root>/antigravity (or Antigravity)
    let root = ls_path.parent()?.parent()?.parent()?;
    #[cfg(target_os = "macos")]
    {
        let macos_dir = root.join("MacOS");
        for name in ["Antigravity", "antigravity", "Electron"] {
            let cand = macos_dir.join(name);
            if is_valid_antigravity_app_exe(&cand) {
                return Some(cand);
            }
        }
    }
    for name in ["Antigravity", "antigravity"] {
        let cand = root.join(name);
        if is_valid_antigravity_app_exe(&cand) {
            return Some(cand);
        }
    }
    None
}

pub fn find_antigravity_app_exe(configured: &str) -> Option<PathBuf> {
    if !configured.trim().is_empty() {
        let p = PathBuf::from(expand_win_env_and_tilde(configured));
        if is_valid_antigravity_app_exe(&p) {
            return Some(p);
        }
        if p.is_dir() {
            #[cfg(windows)]
            {
                let exe = p.join("Antigravity.exe");
                if is_valid_antigravity_app_exe(&exe) {
                    return Some(exe);
                }
            }
            #[cfg(target_os = "macos")]
            {
                for rel in [
                    "Contents/MacOS/Antigravity",
                    "Contents/MacOS/antigravity",
                    "Contents/MacOS/Electron",
                    "Antigravity",
                ] {
                    let exe = p.join(rel);
                    if is_valid_antigravity_app_exe(&exe) {
                        return Some(exe);
                    }
                }
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                for name in ["antigravity", "Antigravity"] {
                    let exe = p.join(name);
                    if is_valid_antigravity_app_exe(&exe) {
                        return Some(exe);
                    }
                }
            }
        }
        // If caller configured language_server(.exe) directly, resolve sibling Antigravity executable.
        if p.is_file()
            && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.eq_ignore_ascii_case("language_server.exe")
                    || n.eq_ignore_ascii_case("language_server")
            })
        {
            #[cfg(windows)]
            if let Some(root) = p.parent().and_then(|d| d.parent()).and_then(|d| d.parent()) {
                let exe = root.join("Antigravity.exe");
                if is_valid_antigravity_app_exe(&exe) {
                    return Some(exe);
                }
            }
            #[cfg(unix)]
            if let Some(exe) = derive_app_exe_from_language_server(&p) {
                return Some(exe);
            }
        }
        // Never silently fall back to an unrelated install when explicit override fails.
        return None;
    }

    let mut cands = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(la) = env::var("LOCALAPPDATA") {
            cands.push(PathBuf::from(la).join(r"Programs\Antigravity\Antigravity.exe"));
        }
        if let Ok(pf) = env::var("ProgramFiles") {
            cands.push(PathBuf::from(pf).join(r"Antigravity\Antigravity.exe"));
        }
        if let Ok(pf86) = env::var("ProgramFiles(x86)") {
            cands.push(PathBuf::from(pf86).join(r"Antigravity\Antigravity.exe"));
        }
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
    #[cfg(target_os = "macos")]
    {
        cands.push(PathBuf::from(
            "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
        ));
        if let Ok(home) = app_core::paths::user_home_dir() {
            cands.push(home.join("Applications/Antigravity.app/Contents/MacOS/Antigravity"));
        }
        if let Some(ls) = patcher_core::discovery::find_manager_binary(None)
            && let Some(exe) = derive_app_exe_from_language_server(&ls)
        {
            cands.push(exe);
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for p in [
            "/opt/Antigravity/antigravity",
            "/opt/antigravity/antigravity",
            "/usr/share/antigravity/antigravity",
            "/usr/bin/antigravity",
        ] {
            cands.push(PathBuf::from(p));
        }
        if let Ok(home) = app_core::paths::user_home_dir() {
            cands.push(home.join(".local/share/antigravity/antigravity"));
            cands.push(home.join(".local/share/Antigravity/antigravity"));
        }
        if let Some(ls) = patcher_core::discovery::find_manager_binary(None)
            && let Some(exe) = derive_app_exe_from_language_server(&ls)
        {
            cands.push(exe);
        }
    }
    cands.into_iter().find(|p| is_valid_antigravity_app_exe(p))
}

fn find_ide_exe_in_dir(dir: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    let names: &[&str] = &["Antigravity IDE.exe", "Antigravity.exe"];
    #[cfg(target_os = "macos")]
    let names: &[&str] = &[
        "Contents/MacOS/Antigravity IDE",
        "Contents/MacOS/Antigravity",
        "Contents/MacOS/Electron",
        "Antigravity IDE",
        "Antigravity",
    ];
    #[cfg(all(unix, not(target_os = "macos")))]
    let names: &[&str] = &[
        "antigravity-ide",
        "Antigravity IDE",
        "antigravity",
        "Antigravity",
    ];

    for name in names {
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
        if is_exe_file(&p)
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_none_or(|n| !n.eq_ignore_ascii_case("main.js"))
        {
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
    #[cfg(windows)]
    {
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
    #[cfg(target_os = "macos")]
    {
        for rel in [
            "/Applications/Antigravity IDE.app/Contents/MacOS/Antigravity IDE",
            "/Applications/Antigravity IDE.app/Contents/MacOS/Antigravity",
            "/Applications/Antigravity IDE.app/Contents/MacOS/Electron",
        ] {
            cands.push(PathBuf::from(rel));
        }
        if let Ok(home) = app_core::paths::user_home_dir() {
            for rel in [
                "Applications/Antigravity IDE.app/Contents/MacOS/Antigravity IDE",
                "Applications/Antigravity IDE.app/Contents/MacOS/Antigravity",
                "Applications/Antigravity IDE.app/Contents/MacOS/Electron",
            ] {
                cands.push(home.join(rel));
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for p in [
            "/usr/share/antigravity-ide/antigravity-ide",
            "/opt/Antigravity IDE/antigravity-ide",
            "/opt/antigravity-ide/antigravity-ide",
            "/usr/bin/antigravity-ide",
        ] {
            cands.push(PathBuf::from(p));
        }
    }
    cands.into_iter().find(|p| is_exe_file(p))
}

pub fn find_agy_cli_exe(configured: &str) -> Option<PathBuf> {
    let ov = (!configured.trim().is_empty()).then_some(configured.trim());
    find_agy_binary(ov)
}
