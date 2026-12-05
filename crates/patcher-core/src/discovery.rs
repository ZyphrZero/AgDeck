use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const MIN_AG_IDE_VERSION: &str = "2.5.5";
pub const MIN_ANTIGRAVITY_APP_VERSION: &str = "2.15.0";
pub const AG_IDE_REGISTRY_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{AA73B3E3-C6C8-45C8-B1DC-4AE56C751432}_is1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    App,
    Ide,
    Cli,
    VsCode,
}

impl TargetKind {
    pub const ALL: [Self; 4] = [Self::App, Self::Ide, Self::Cli, Self::VsCode];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Ide => "ide",
            Self::Cli => "cli",
            Self::VsCode => "vscode",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::App => "Antigravity APP",
            Self::Ide => "Antigravity IDE",
            Self::Cli => "Antigravity CLI (agy)",
            Self::VsCode => "VS Code Extension",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "app" | "manager" | "desktop" => Some(Self::App),
            "ide" => Some(Self::Ide),
            "cli" | "agy" => Some(Self::Cli),
            "vscode" | "ext" | "extension" => Some(Self::VsCode),
            _ => None,
        }
    }
}

pub fn user_home_dir() -> Option<PathBuf> {
    // Allow Over-the-Shoulder UAC workers to resolve the invoking standard user's home directory.
    if let Ok(invoking) = env::var("AGDECK_INVOKING_USER_HOME")
        && !invoking.trim().is_empty()
    {
        return Some(PathBuf::from(invoking.trim()));
    }
    #[cfg(unix)]
    if let Ok(sudo_user) = env::var("SUDO_USER")
        && !sudo_user.is_empty()
    {
        #[cfg(target_os = "macos")]
        {
            if let Ok(out) = std::process::Command::new("/usr/bin/dscl")
                .args([
                    ".",
                    "-read",
                    &format!("/Users/{sudo_user}"),
                    "NFSHomeDirectory",
                ])
                .output()
                && out.status.success()
            {
                let txt = String::from_utf8_lossy(&out.stdout);
                if let Some(dir) = txt.trim().strip_prefix("NFSHomeDirectory:").map(str::trim)
                    && dir.starts_with('/')
                {
                    return Some(PathBuf::from(dir));
                }
            }
        }
        if let Ok(content) = fs::read_to_string("/etc/passwd") {
            for line in content.lines() {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 6 && parts[0] == sudo_user {
                    return Some(PathBuf::from(parts[5]));
                }
            }
        }
    }
    #[cfg(windows)]
    if let Ok(v) = env::var("USERPROFILE")
        && !v.trim().is_empty()
    {
        return Some(PathBuf::from(v));
    }
    env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
}

fn expand_env_and_tilde(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').trim_matches('\'').to_string();
    if s.is_empty() {
        return s;
    }
    // Expand Windows `%VAR%` placeholders.
    let mut out = String::with_capacity(s.len());
    let mut rest = s.as_str();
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
            out.push_str(var);
            out.push('%');
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    s = out;

    // Expand leading `~` or `~/` / `~\`.
    if (s == "~" || s.starts_with("~/") || s.starts_with("~\\"))
        && let Some(home) = user_home_dir()
    {
        let tail = s.strip_prefix('~').unwrap_or("");
        let tail = tail.trim_start_matches(['/', '\\']);
        s = if tail.is_empty() {
            home.to_string_lossy().into_owned()
        } else {
            home.join(tail).to_string_lossy().into_owned()
        };
    }
    s
}

fn clean_path_str(raw: &str) -> String {
    expand_env_and_tilde(raw)
}

fn mtime_of(path: &Path) -> SystemTime {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

fn dedup_newest(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut existing: Vec<PathBuf> = paths.into_iter().filter(|p| p.is_file()).collect();
    // Prefer real files over symlinks (e.g. Homebrew /usr/local/bin/agy -> Cellar), then newest mtime.
    existing.sort_by_key(|p| {
        let is_sym = fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
        (is_sym, std::cmp::Reverse(mtime_of(p)))
    });
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in existing {
        let canon = fs::canonicalize(&p)
            .unwrap_or_else(|_| p.clone())
            .to_string_lossy()
            .into_owned();
        let key = if cfg!(any(windows, target_os = "macos")) {
            canon.to_ascii_lowercase()
        } else {
            canon
        };
        if seen.insert(key) {
            out.push(p);
        }
    }
    out
}

fn which_in_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    #[cfg(windows)]
    let exts = [".exe", ".cmd", ".bat", ""];
    #[cfg(not(windows))]
    let exts = [""];
    for dir in env::split_paths(&path_var) {
        for ext in exts {
            let cand = dir.join(format!("{name}{ext}"));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn win_candidate_roots() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for var in [
        "LOCALAPPDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "ProgramData",
        "APPDATA",
    ] {
        if let Ok(v) = env::var(var)
            && !v.trim().is_empty()
        {
            let p = PathBuf::from(v);
            out.push(p.join("Programs"));
            out.push(p);
        }
    }
    if let Some(home) = user_home_dir() {
        out.push(home.join("scoop").join("apps"));
    }
    if let Ok(scoop) = env::var("SCOOP")
        && !scoop.trim().is_empty()
    {
        out.push(PathBuf::from(scoop).join("apps"));
    }

    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            for sub in [
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ] {
                if let Ok(key) = RegKey::predef(hive).open_subkey(sub) {
                    for name in key.enum_keys().flatten() {
                        if let Ok(sk) = key.open_subkey(name) {
                            let disp: String = sk.get_value("DisplayName").unwrap_or_default();
                            if disp.to_ascii_lowercase().contains("antigravity")
                                && let Ok(loc) = sk.get_value::<String, _>("InstallLocation")
                                && !loc.trim().is_empty()
                            {
                                out.push(PathBuf::from(loc.trim()));
                            }
                        }
                    }
                }
            }
        }
    }

    out.into_iter().filter(|p| p.is_dir()).collect()
}

fn posix_candidate_roots() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = [
        "/opt",
        "/usr/share",
        "/usr/lib",
        "/usr/local/share",
        "/usr/local/lib",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    if cfg!(target_os = "macos") {
        out.push(PathBuf::from("/Applications"));
        if let Some(home) = user_home_dir() {
            out.push(home.join("Applications"));
        }
    }
    if let Some(home) = user_home_dir() {
        out.push(home.join(".local").join("share"));
    }
    out.into_iter().filter(|p| p.is_dir()).collect()
}

/// Locate Antigravity APP `language_server(.exe)`.
pub fn find_manager_binary(override_path: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = override_path
        && !raw.trim().is_empty()
    {
        return resolve_manager_path(raw);
    }

    let bin_name = if cfg!(windows) {
        "language_server.exe"
    } else {
        "language_server"
    };
    let rel = Path::new("resources").join("bin").join(bin_name);
    let mut cands = Vec::new();

    let roots = if cfg!(windows) {
        win_candidate_roots()
    } else {
        posix_candidate_roots()
    };

    for root in roots {
        let direct = root.join(&rel);
        if direct.is_file() {
            cands.push(direct);
        }
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                let name_low = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !name_low.contains("ntigravity") {
                    continue;
                }
                let hit = p.join(&rel);
                if hit.is_file() {
                    cands.push(hit);
                }
                if cfg!(target_os = "macos") {
                    for sub in [
                        "Contents/Resources/bin/language_server",
                        "Contents/resources/bin/language_server",
                    ] {
                        let m = p.join(sub);
                        if m.is_file() {
                            cands.push(m);
                        }
                    }
                }
                // Check one level deeper (e.g. Scoop versioned folders).
                if let Ok(sub_entries) = fs::read_dir(&p) {
                    for sub in sub_entries.flatten() {
                        let sp = sub.path().join(&rel);
                        if sp.is_file() {
                            cands.push(sp);
                        }
                    }
                }
            }
        }
    }

    if let Some(home) = user_home_dir() {
        let server_bin = home.join(".antigravity-server").join("bin");
        if let Ok(entries) = fs::read_dir(&server_bin) {
            for entry in entries.flatten() {
                let p = entry.path().join(bin_name);
                if p.is_file() {
                    cands.push(p);
                }
            }
        }
    }

    if let Some(newest) = dedup_newest(cands).into_iter().next() {
        return Some(newest);
    }

    if let Some(w) = which_in_path("language_server") {
        let low = w.to_string_lossy().to_ascii_lowercase();
        if low.contains("antigravity") || find_asar_relative_to_manager(&w).is_some() {
            return Some(w);
        }
    }
    None
}

pub fn resolve_manager_path(raw: &str) -> Option<PathBuf> {
    let cleaned = clean_path_str(raw);
    if cleaned.is_empty() {
        return None;
    }
    let p = PathBuf::from(cleaned);
    if p.is_file() {
        // If user passed Antigravity.exe directly, resolve sibling resources/bin/language_server.exe.
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("Antigravity.exe"))
            && let Some(dir) = p.parent()
        {
            let ls = dir
                .join("resources")
                .join("bin")
                .join("language_server.exe");
            if ls.is_file() {
                return Some(ls);
            }
        }
        return Some(p);
    }
    if p.is_dir() {
        for name in ["language_server.exe", "language_server"] {
            let p1 = p.join("resources").join("bin").join(name);
            if p1.is_file() {
                return Some(p1);
            }
            let p2 = p.join(name);
            if p2.is_file() {
                return Some(p2);
            }
        }
        for sub in [
            "Contents/Resources/bin/language_server",
            "Contents/resources/bin/language_server",
        ] {
            let m = p.join(sub);
            if m.is_file() {
                return Some(m);
            }
        }
    }
    None
}

pub fn find_asar_relative_to_manager(manager_path: &Path) -> Option<PathBuf> {
    let mut cur = manager_path.parent();
    for _ in 0..4 {
        let dir = cur?;
        for sub in [
            "resources/app.asar",
            "resources/app1.asar",
            "app.asar",
            "app1.asar",
            "Contents/Resources/app.asar",
            "Contents/resources/app.asar",
            "Contents/Resources/app1.asar",
            "Contents/resources/app1.asar",
        ] {
            let cand = dir.join(sub);
            if cand.is_file() {
                return Some(cand);
            }
        }
        cur = dir.parent();
    }
    None
}

pub fn read_package_json_version_from_asar(asar_path: &Path) -> Option<String> {
    let mut f = fs::File::open(asar_path).ok()?;
    let mut hdr = [0u8; 16];
    f.read_exact(&mut hdr).ok()?;
    let header_size = u32::from_le_bytes(hdr[4..8].try_into().ok()?) as u64;
    let json_size = u32::from_le_bytes(hdr[12..16].try_into().ok()?) as usize;
    if json_size > 16 * 1024 * 1024 {
        return None;
    }
    let mut json_buf = vec![0u8; json_size];
    f.read_exact(&mut json_buf).ok()?;
    let header: serde_json::Value = serde_json::from_slice(&json_buf).ok()?;
    let pkg = header.get("files")?.get("package.json")?;
    let offset: u64 = pkg.get("offset")?.as_str()?.parse().ok()?;
    let size: usize = usize::try_from(pkg.get("size")?.as_u64()?).ok()?;
    if size > 1024 * 1024 {
        return None;
    }
    let payload_offset = 8u64.checked_add(header_size)?;
    let seek_pos = payload_offset.checked_add(offset)?;
    f.seek(SeekFrom::Start(seek_pos)).ok()?;
    let mut pkg_buf = vec![0u8; size];
    f.read_exact(&mut pkg_buf).ok()?;
    let pkg_json: serde_json::Value = serde_json::from_slice(&pkg_buf).ok()?;
    pkg_json
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

pub fn get_app_version(manager_path: &Path) -> Option<String> {
    find_asar_relative_to_manager(manager_path)
        .and_then(|asar| read_package_json_version_from_asar(&asar))
}

/// Locate Antigravity IDE `main.js`.
pub fn find_ide_main_js(override_path: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = override_path
        && !raw.trim().is_empty()
    {
        return resolve_ide_main_js(raw);
    }

    let mut roots = Vec::new();
    #[cfg(target_os = "macos")]
    {
        roots.push(PathBuf::from(
            "/Applications/Antigravity IDE.app/Contents/Resources/app",
        ));
        roots.push(PathBuf::from(
            "/Applications/antigravity ide.app/Contents/Resources/app",
        ));
        if let Some(h) = user_home_dir() {
            roots.push(h.join("Applications/Antigravity IDE.app/Contents/Resources/app"));
            roots.push(h.join("Applications/antigravity ide.app/Contents/Resources/app"));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        roots.extend([
            PathBuf::from("/usr/share/antigravity-ide"),
            PathBuf::from("/opt/Antigravity IDE"),
            PathBuf::from("/opt/antigravity ide"),
            PathBuf::from("/opt/antigravity-ide"),
        ]);
    }
    #[cfg(windows)]
    {
        if let Ok(la) = env::var("LOCALAPPDATA") {
            roots.push(PathBuf::from(la).join("Programs").join("Antigravity IDE"));
        }
        if let Ok(pf) = env::var("PROGRAMFILES") {
            roots.push(PathBuf::from(pf).join("Antigravity IDE"));
        }
        if let Ok(pf86) = env::var("PROGRAMFILES(X86)") {
            roots.push(PathBuf::from(pf86).join("Antigravity IDE"));
        }
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            if let Ok(key) = RegKey::predef(hive).open_subkey(AG_IDE_REGISTRY_SUBKEY)
                && let Ok(loc) = key.get_value::<String, _>("InstallLocation")
                && !loc.trim().is_empty()
            {
                roots.push(PathBuf::from(loc.trim()));
            }
        }
    }

    for root in roots {
        if let Some(hit) = find_main_js_in_dir(&root) {
            return Some(hit);
        }
    }
    None
}

pub fn find_main_js_in_dir(root: &Path) -> Option<PathBuf> {
    let base = if cfg!(target_os = "macos")
        && root
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        && root.is_dir()
    {
        root.join("Contents").join("Resources").join("app")
    } else {
        root.to_path_buf()
    };

    for sub in [
        "resources/app/out/main.js",
        "resources/app/main.js",
        "out/main.js",
        "main.js",
    ] {
        let cand = base.join(sub);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn resolve_ide_main_js(raw: &str) -> Option<PathBuf> {
    let cleaned = clean_path_str(raw);
    if cleaned.is_empty() {
        return None;
    }
    let p = PathBuf::from(cleaned);
    if p.is_file() {
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("main.js"))
        {
            return Some(p);
        }
        // If user pointed to Antigravity IDE.exe, look in its parent install dir.
        if let Some(dir) = p.parent() {
            return find_main_js_in_dir(dir);
        }
    }
    if p.is_dir() {
        return find_main_js_in_dir(&p);
    }
    None
}

pub fn get_ide_version(main_js: &Path) -> Option<String> {
    let parent = main_js.parent()?;
    for d in [Some(parent), parent.parent()].into_iter().flatten() {
        let prod = d.join("product.json");
        if let Ok(raw) = fs::read_to_string(&prod)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && let Some(ver) = val.get("ideVersion").and_then(|v| v.as_str())
            && !ver.trim().is_empty()
        {
            return Some(ver.trim().to_string());
        }
    }
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            if let Ok(key) = RegKey::predef(hive).open_subkey(AG_IDE_REGISTRY_SUBKEY)
                && let Ok(ver) = key.get_value::<String, _>("DisplayVersion")
                && !ver.trim().is_empty()
            {
                return Some(ver.trim().to_string());
            }
        }
    }
    None
}

/// Locate standalone Antigravity CLI (`agy` / `agy.exe`).
pub fn find_agy_binary(override_path: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = override_path
        && !raw.trim().is_empty()
    {
        return resolve_agy_path(raw);
    }

    let mut cands = Vec::new();
    if let Some(w) = which_in_path("agy") {
        cands.push(w);
    }

    #[cfg(windows)]
    {
        for root in win_candidate_roots() {
            cands.push(root.join("agy").join("bin").join("agy.exe"));
            cands.push(root.join("agy").join("agy.exe"));
            if let Ok(entries) = fs::read_dir(&root) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if name.starts_with("agy") && entry.path().is_dir() {
                        cands.push(entry.path().join("agy.exe"));
                        cands.push(entry.path().join("bin").join("agy.exe"));
                    }
                }
            }
            if let Ok(entries) = fs::read_dir(root.join("agy")) {
                for entry in entries.flatten() {
                    cands.push(entry.path().join("bin").join("agy.exe"));
                }
            }
        }
    }
    #[cfg(not(windows))]
    {
        for dir in [
            "/usr/local/bin",
            "/usr/bin",
            "/opt/antigravity/bin",
            "/opt/antigravity",
        ] {
            cands.push(PathBuf::from(dir).join("agy"));
        }
        if let Some(home) = user_home_dir() {
            cands.push(home.join(".local/bin/agy"));
            cands.push(home.join("bin/agy"));
        }
    }

    dedup_newest(cands).into_iter().next()
}

pub fn resolve_agy_path(raw: &str) -> Option<PathBuf> {
    let cleaned = clean_path_str(raw);
    if cleaned.is_empty() {
        return None;
    }
    let p = PathBuf::from(cleaned);
    if p.is_file() {
        return Some(p);
    }
    if p.is_dir() {
        let bin = if cfg!(windows) { "agy.exe" } else { "agy" };
        for cand in [p.join(bin), p.join("bin").join(bin)] {
            if cand.is_file() {
                return Some(cand);
            }
        }
        if let Ok(entries) = fs::read_dir(&p) {
            let mut nested = Vec::new();
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    let a = entry.path().join(bin);
                    let b = entry.path().join("bin").join(bin);
                    if a.is_file() {
                        nested.push(a);
                    }
                    if b.is_file() {
                        nested.push(b);
                    }
                }
            }
            if let Some(hit) = dedup_newest(nested).into_iter().next() {
                return Some(hit);
            }
        }
    }
    None
}

/// Locate VS Code `google.google-antigravity-*` extension's `extension.js`.
pub fn find_vscode_extension_js(override_path: Option<&str>) -> Option<PathBuf> {
    if let Some(raw) = override_path
        && !raw.trim().is_empty()
    {
        return resolve_vscode_extension_path(raw);
    }

    let mut roots = Vec::new();
    if let Ok(env_dir) = env::var("VSCODE_EXTENSIONS") {
        let p = PathBuf::from(env_dir);
        if p.is_dir() {
            roots.push(p);
        }
    }
    if let Some(home) = user_home_dir() {
        for sub in [
            ".vscode/extensions",
            ".vscode-insiders/extensions",
            ".vscode-oss/extensions",
            ".vscode-server/extensions",
            ".vscode-server-insiders/extensions",
        ] {
            let p = home.join(sub);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }

    let mut hits = Vec::new();
    for root in roots {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with("google.google-antigravity-") {
                    let js = entry.path().join("extension.js");
                    if js.is_file() {
                        hits.push(js);
                    }
                }
            }
        }
    }
    dedup_newest(hits).into_iter().next()
}

pub fn resolve_vscode_extension_path(raw: &str) -> Option<PathBuf> {
    let cleaned = clean_path_str(raw);
    if cleaned.is_empty() {
        return None;
    }
    let p = PathBuf::from(cleaned);
    if p.is_file() {
        return Some(p);
    }
    if p.is_dir() {
        let direct = p.join("extension.js");
        if direct.is_file() {
            return Some(direct);
        }
        if let Ok(entries) = fs::read_dir(&p) {
            let mut hits = Vec::new();
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .starts_with("google.google-antigravity-")
                {
                    let js = entry.path().join("extension.js");
                    if js.is_file() {
                        hits.push(js);
                    }
                }
            }
            return dedup_newest(hits).into_iter().next();
        }
    }
    None
}

/// Locate `~/.gemini/bin/{agy,antigravity}[.exe]` bundled backend shared by IDE 2.9+ and VS Code 1.12+.
pub fn find_gemini_backend_binary() -> Option<PathBuf> {
    let home = user_home_dir()?;
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let mut found = Vec::new();
    for name in ["agy", "antigravity"] {
        let p = home
            .join(".gemini")
            .join("bin")
            .join(format!("{name}{ext}"));
        if p.is_file() {
            found.push(p);
        }
    }
    dedup_newest(found).into_iter().next()
}
