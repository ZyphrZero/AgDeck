use crate::error::{Result, RuntimeError};
use crate::uac_bridge::quote_windows_arg;
use app_core::AppPaths;
use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::time::{SystemTime, UNIX_EPOCH};

pub const TRAY_WINDOW_CLASS: &str = "AgDeckTrayWindowClass";
#[cfg(windows)]
const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_VALUE_NAME: &str = "AgDeckTray";
/// 100-nanosecond ticks between Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01).
#[cfg(not(windows))]
const WINDOWS_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrayInstanceRecord {
    pid: u32,
    exe_path: PathBuf,
    created_ft: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayStartOutcome {
    /// Started a fresh tray process because none was running.
    Started,
    /// Gracefully replaced an already-running tray whose binary path or build time was outdated.
    ReplacedOutdated,
    /// Existing tray process is already running from the current build.
    AlreadyUpToDate,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrayStatus {
    pub exe_path: Option<PathBuf>,
    pub running: bool,
    pub running_exe_path: Option<PathBuf>,
    pub running_outdated: bool,
    pub autostart_enabled: bool,
}

/// Stable 64-bit hash of the canonicalized data root so multiple isolated `--data-dir` instances
/// each get their own tray mutex and window identity.
pub fn tray_instance_hash(paths: &AppPaths) -> u64 {
    let canonical =
        std::fs::canonicalize(paths.root()).unwrap_or_else(|_| paths.root().to_path_buf());
    let mut hasher = DefaultHasher::new();
    canonical
        .to_string_lossy()
        .to_ascii_lowercase()
        .hash(&mut hasher);
    hasher.finish()
}

pub fn tray_mutex_name(paths: &AppPaths) -> String {
    format!(
        "Local\\AgDeckTraySingleInstance_{:016x}",
        tray_instance_hash(paths)
    )
}

pub fn tray_window_title(paths: &AppPaths) -> String {
    format!("AgDeck Tray [{:016x}]", tray_instance_hash(paths))
}

fn tray_instance_record_path(paths: &AppPaths) -> PathBuf {
    paths.root().join("tray-instance.json")
}

#[cfg(unix)]
fn tray_lock_path(paths: &AppPaths) -> PathBuf {
    paths.root().join("tray.lock")
}

#[cfg(unix)]
fn tui_lock_path(paths: &AppPaths) -> PathBuf {
    paths.root().join("tui.lock")
}

/// Cross-platform RAII single-instance guard for the system tray process.
pub struct TraySingleInstanceGuard {
    #[cfg(windows)]
    handle: usize,
    #[cfg(unix)]
    lock_file: std::fs::File,
}

impl Drop for TraySingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if self.handle != 0 {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(
                        self.handle as windows_sys::Win32::Foundation::HANDLE,
                    );
                }
            }
        }
        #[cfg(unix)]
        {
            let _ = fs2::FileExt::unlock(&self.lock_file);
        }
    }
}

/// Acquire a per-data-dir single-instance lock for `agdeck-tray`.
/// Returns `Ok(Some(guard))` if acquired, or `Ok(None)` if another tray instance is already active.
pub fn acquire_tray_single_instance(paths: &AppPaths) -> Result<Option<TraySingleInstanceGuard>> {
    let _ = std::fs::create_dir_all(paths.root());
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let wide = to_wide(&tray_mutex_name(paths));
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
        if handle.is_null() {
            return Err(RuntimeError::Tray(format!(
                "Failed to create tray single-instance mutex: {}",
                std::io::Error::last_os_error()
            )));
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(handle);
            }
            return Ok(None);
        }
        Ok(Some(TraySingleInstanceGuard {
            handle: handle as usize,
        }))
    }
    #[cfg(unix)]
    {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(tray_lock_path(paths))?;
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Some(TraySingleInstanceGuard { lock_file: file })),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(RuntimeError::Io(err)),
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = paths;
        Ok(Some(TraySingleInstanceGuard {}))
    }
}

/// Acquire the per-data-dir single-instance tray lock, optionally polling up to `wait_timeout`
/// so a newly updated `agdeck-tray --wait-for-restart` child smoothly takes over as soon as the
/// outgoing tray instance releases its lock.
pub fn acquire_tray_single_instance_with_retry(
    paths: &AppPaths,
    wait_timeout: std::time::Duration,
) -> Result<Option<TraySingleInstanceGuard>> {
    if wait_timeout.is_zero() {
        return acquire_tray_single_instance(paths);
    }
    let deadline = std::time::Instant::now() + wait_timeout;
    loop {
        if let Some(guard) = acquire_tray_single_instance(paths)? {
            return Ok(Some(guard));
        }
        if std::time::Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    }
}

/// Persist the current tray process identity so status/upgrade checks remain accurate across
/// Windows desktops/UIPI boundaries and Unix sessions.
pub fn write_current_tray_instance_record(paths: &AppPaths) {
    let pid = std::process::id();
    let Some((exe_str, created_ft)) = proxy_core::win_tcp::process_identity(pid) else {
        return;
    };
    let rec = TrayInstanceRecord {
        pid,
        exe_path: PathBuf::from(exe_str),
        created_ft,
    };
    let _ = std::fs::create_dir_all(paths.root());
    if let Ok(json) = serde_json::to_vec(&rec) {
        let _ = std::fs::write(tray_instance_record_path(paths), json);
    }
}

/// Remove the persisted tray instance record if it still points to this process.
pub fn clear_current_tray_instance_record(paths: &AppPaths) {
    let path = tray_instance_record_path(paths);
    let my_pid = std::process::id();
    if let Ok(raw) = std::fs::read(&path)
        && let Ok(rec) = serde_json::from_slice::<TrayInstanceRecord>(&raw)
        && rec.pid != my_pid
    {
        return;
    }
    let _ = std::fs::remove_file(path);
}

fn tray_exe_filename() -> &'static str {
    #[cfg(windows)]
    {
        "agdeck-tray.exe"
    }
    #[cfg(not(windows))]
    {
        "agdeck-tray"
    }
}

fn cli_exe_filename() -> &'static str {
    #[cfg(windows)]
    {
        "agdeck.exe"
    }
    #[cfg(not(windows))]
    {
        "agdeck"
    }
}

/// Locate `agdeck-tray.exe` relative to `current_exe`:
/// 1. `<dir>\bin\agdeck-tray.exe` (single-entry distribution layout with hidden helper dir)
/// 2. `<dir>\agdeck-tray.exe` (flat layout such as `target\release\` or when invoked from tray itself)
pub fn find_tray_exe_near(current_exe: &Path) -> Option<PathBuf> {
    let exe_name = tray_exe_filename();
    let dir = current_exe.parent()?;
    let hidden = dir.join("bin").join(exe_name);
    if hidden.is_file() {
        return Some(hidden);
    }
    let sibling = dir.join(exe_name);
    if sibling.is_file() {
        return Some(sibling);
    }
    None
}

/// Locate `agdeck-tray.exe` in `bin\` next to the current binary, sibling to it, or in `PATH`.
pub fn find_tray_exe() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    if let Ok(cur) = std::env::current_exe().and_then(std::fs::canonicalize)
        && let Some(found) = find_tray_exe_near(&cur)
    {
        return Some(found);
    }
    if let Ok(cur) = std::env::current_exe()
        && let Some(found) = find_tray_exe_near(&cur)
    {
        return Some(found);
    }
    let exe_name = tray_exe_filename();
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let hidden = dir.join("bin").join(exe_name);
            if hidden.is_file() {
                return Some(hidden);
            }
            let cand = dir.join(exe_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Locate `agdeck.exe` relative to `current_exe`:
/// 1. `<dir>\agdeck.exe` (same directory, e.g. `target\release\`)
/// 2. `<dir>\..\agdeck.exe` (parent directory when running from `<root>\bin\agdeck-tray.exe`)
pub fn find_cli_exe_near(current_exe: &Path) -> Option<PathBuf> {
    let exe_name = cli_exe_filename();
    let dir = current_exe.parent()?;
    let sibling = dir.join(exe_name);
    if sibling.is_file() {
        return Some(sibling);
    }
    if let Some(parent) = dir.parent() {
        let up = parent.join(exe_name);
        if up.is_file() {
            return Some(up);
        }
    }
    None
}

/// Locate `agdeck.exe` next to or above the current binary (for `bin\agdeck-tray.exe`), or in `PATH`.
pub fn find_cli_exe() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    if let Ok(cur) = std::env::current_exe().and_then(std::fs::canonicalize)
        && let Some(found) = find_cli_exe_near(&cur)
    {
        return Some(found);
    }
    if let Ok(cur) = std::env::current_exe()
        && let Some(found) = find_cli_exe_near(&cur)
    {
        return Some(found);
    }
    let exe_name = cli_exe_filename();
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(exe_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn normalize_exe_path(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(s) = raw.strip_prefix(r"\\?\") {
        s.to_string()
    } else {
        raw.into_owned()
    };
    #[cfg(windows)]
    {
        stripped.replace('/', "\\").to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        stripped
    }
}

pub fn is_same_exe_path(a: &Path, b: &Path) -> bool {
    normalize_exe_path(a) == normalize_exe_path(b)
}

#[cfg(not(windows))]
fn system_time_to_filetime_100ns(st: SystemTime) -> Option<u64> {
    let dur = st.duration_since(UNIX_EPOCH).ok()?;
    let ticks_since_unix = dur.as_secs().checked_mul(10_000_000)?;
    #[cfg(not(target_os = "macos"))]
    let ticks_since_unix = ticks_since_unix.checked_add(u64::from(dur.subsec_nanos() / 100))?;
    WINDOWS_EPOCH_DIFF_100NS.checked_add(ticks_since_unix)
}

fn file_mtime_filetime_100ns(path: &Path) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        Some(meta.last_write_time())
    }
    #[cfg(not(windows))]
    {
        system_time_to_filetime_100ns(meta.modified().ok()?)
    }
}

/// Returns `true` when the running tray process is from a different executable path (for example
/// `target\debug\` vs `dist\AgDeck\bin\`) or when the target binary on disk was rebuilt more
/// recently than the running process's creation time.
pub fn is_running_tray_stale(
    running_path: &Path,
    running_created_ft: u64,
    target_path: &Path,
    target_mtime_ft: Option<u64>,
) -> bool {
    if !is_same_exe_path(running_path, target_path) {
        return true;
    }
    if let Some(mtime) = target_mtime_ft
        && mtime > running_created_ft
    {
        return true;
    }
    false
}

/// Extract the leading executable token from a Windows `Run` command line (quoted or unquoted).
fn leading_command_exe(cmd: &str) -> Option<&str> {
    let trimmed = cmd.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        Some(&rest[..end])
    } else {
        Some(trimmed.split_whitespace().next().unwrap_or(trimmed))
    }
}

/// Returns `true` when an existing HKCU `Run\AgDeckTray` entry belongs to the default data dir
/// (no `--data-dir` override) but still points to an older/moved `agdeck-tray.exe` location.
pub fn should_sync_autostart_command(
    existing_cmd: &str,
    target_exe: &Path,
    custom_data_dir: Option<&Path>,
) -> bool {
    if custom_data_dir.is_some() {
        return false;
    }
    if existing_cmd.contains("--data-dir") {
        return false;
    }
    let Some(existing_exe) = leading_command_exe(existing_cmd) else {
        return false;
    };
    !is_same_exe_path(Path::new(existing_exe), target_exe)
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn find_tray_window_hwnd(paths: &AppPaths) -> windows_sys::Win32::Foundation::HWND {
    use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;
    let class_w = to_wide(TRAY_WINDOW_CLASS);
    let title_w = to_wide(&tray_window_title(paths));
    let legacy_w = to_wide("AgDeck Tray");
    unsafe {
        let h = FindWindowW(class_w.as_ptr(), title_w.as_ptr());
        if !h.is_null() {
            h
        } else {
            FindWindowW(class_w.as_ptr(), legacy_w.as_ptr())
        }
    }
}

/// Query `(pid, exe_path, creation_filetime_100ns)` of the currently running tray instance for `paths`.
#[cfg(windows)]
fn inspect_running_tray_process(paths: &AppPaths) -> Option<(u32, PathBuf, u64)> {
    use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;

    if !is_tray_running(paths) {
        return None;
    }
    // 1. Preferred exact match via the per-data-dir tray message window on the active desktop.
    let hwnd = find_tray_window_hwnd(paths);
    if !hwnd.is_null() {
        let mut pid: u32 = 0;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }
        if pid != 0
            && let Some((exe_str, created_ft)) = proxy_core::win_tcp::process_identity(pid)
        {
            return Some((pid, PathBuf::from(exe_str), created_ft));
        }
    }
    // 2. Cross-desktop / early-startup fallback via `run/tray-instance.json` verified against live PID.
    if let Ok(raw) = std::fs::read(tray_instance_record_path(paths))
        && let Ok(rec) = serde_json::from_slice::<TrayInstanceRecord>(&raw)
        && let Some((exe_str, live_created_ft)) = proxy_core::win_tcp::process_identity(rec.pid)
        && live_created_ft == rec.created_ft
    {
        return Some((rec.pid, PathBuf::from(exe_str), live_created_ft));
    }
    // 3. Final read-only fallback for legacy tray builds running on another desktop: only match
    //    when exactly one `agdeck-tray.exe` process exists on the system.
    let running_trays = proxy_core::win_tcp::find_running_processes(&["agdeck-tray.exe"]);
    if running_trays.len() == 1 {
        let (pid, _) = &running_trays[0];
        if let Some((exe_str, created_ft)) = proxy_core::win_tcp::process_identity(*pid) {
            return Some((*pid, PathBuf::from(exe_str), created_ft));
        }
    }
    None
}

#[cfg(unix)]
fn inspect_running_tray_process(paths: &AppPaths) -> Option<(u32, PathBuf, u64)> {
    if !is_tray_running(paths) {
        return None;
    }
    if let Ok(raw) = std::fs::read(tray_instance_record_path(paths))
        && let Ok(rec) = serde_json::from_slice::<TrayInstanceRecord>(&raw)
        && let Some((exe_str, live_created_ft)) = proxy_core::win_tcp::process_identity(rec.pid)
        && live_created_ft == rec.created_ft
    {
        return Some((rec.pid, PathBuf::from(exe_str), live_created_ft));
    }
    let running_trays = proxy_core::win_tcp::find_running_processes(&["agdeck-tray"]);
    if running_trays.len() == 1 {
        let (pid, _) = &running_trays[0];
        if let Some((exe_str, created_ft)) = proxy_core::win_tcp::process_identity(*pid) {
            return Some((*pid, PathBuf::from(exe_str), created_ft));
        }
    }
    None
}

#[cfg(not(any(windows, unix)))]
fn inspect_running_tray_process(_paths: &AppPaths) -> Option<(u32, PathBuf, u64)> {
    None
}

pub fn is_tray_running(paths: &AppPaths) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
        use windows_sys::Win32::System::Threading::OpenMutexW;
        let wide = to_wide(&tray_mutex_name(paths));
        unsafe {
            let h = OpenMutexW(SYNCHRONIZE, 0, wide.as_ptr());
            if !h.is_null() {
                CloseHandle(h);
                true
            } else {
                false
            }
        }
    }
    #[cfg(unix)]
    {
        let lock = tray_lock_path(paths);
        if !lock.exists() {
            return false;
        }
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock)
        else {
            return false;
        };
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => {
                let _ = fs2::FileExt::unlock(&file);
                false
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => true,
            Err(_) => false,
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = paths;
        false
    }
}

#[cfg(target_os = "macos")]
pub fn macos_data_dir_override(explicit: Option<&Path>) -> Result<Option<PathBuf>> {
    let overridden = explicit.is_some()
        || ["AGDECK_DATA_DIR", "XDG_DATA_HOME"]
            .iter()
            .any(|key| std::env::var(key).is_ok_and(|value| !value.trim().is_empty()));
    if overridden {
        return Ok(Some(std::path::absolute(
            AppPaths::resolve(explicit)?.root(),
        )?));
    }
    Ok(None)
}

#[cfg(target_os = "macos")]
fn macos_launch_agent_path() -> Result<PathBuf> {
    Ok(app_core::paths::user_home_dir()?
        .join("Library")
        .join("LaunchAgents")
        .join("com.zyphrzero.agdeck.tray.plist"))
}

#[cfg(target_os = "macos")]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_autostart_desktop_path() -> Result<PathBuf> {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            app_core::paths::user_home_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(".config")
        });
    Ok(base.join("autostart").join("agdeck-tray.desktop"))
}

#[cfg(windows)]
fn read_tray_autostart_command() -> Option<String> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey(RUN_KEY_PATH).ok()?;
    let val = key.get_value::<String, _>(RUN_VALUE_NAME).ok()?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn is_tray_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        read_tray_autostart_command().is_some()
    }
    #[cfg(target_os = "macos")]
    {
        macos_launch_agent_path()
            .ok()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .is_some_and(|s| s.contains("agdeck-tray"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_autostart_desktop_path()
            .ok()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .is_some_and(|s| {
                s.contains("agdeck-tray")
                    && !s
                        .lines()
                        .any(|l| l.trim().eq_ignore_ascii_case("Hidden=true"))
            })
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

fn sync_autostart_if_needed(target_exe: &Path, custom_data_dir: Option<&Path>) {
    #[cfg(windows)]
    {
        if let Some(existing) = read_tray_autostart_command()
            && should_sync_autostart_command(&existing, target_exe, custom_data_dir)
        {
            let _ = set_tray_autostart(None, true);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if custom_data_dir.is_none()
            && let Ok(plist_path) = macos_launch_agent_path()
            && let Ok(raw) = std::fs::read_to_string(&plist_path)
            && !raw.contains("--data-dir")
            && !raw.contains(&xml_escape(&target_exe.to_string_lossy()))
        {
            let _ = set_tray_autostart(None, true);
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if custom_data_dir.is_none()
            && let Ok(desk_path) = linux_autostart_desktop_path()
            && let Ok(raw) = std::fs::read_to_string(&desk_path)
            && let Some(exec_line) = raw.lines().find_map(|l| l.trim().strip_prefix("Exec="))
            && should_sync_autostart_command(exec_line, target_exe, None)
        {
            let _ = set_tray_autostart(None, true);
        }
    }
}

pub fn format_tray_autostart_command(tray_exe: &Path, custom_data_dir: Option<&Path>) -> String {
    let mut parts = vec![quote_windows_arg(&tray_exe.to_string_lossy())];
    if let Some(dir) = custom_data_dir {
        parts.push("--data-dir".into());
        parts.push(quote_windows_arg(&dir.to_string_lossy()));
    }
    parts.push("tray".into());
    parts.push("--quiet-if-running".into());
    parts.join(" ")
}

pub fn set_tray_autostart(custom_data_dir: Option<&Path>, enable: bool) -> Result<()> {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if enable {
            let exe = find_tray_exe().ok_or_else(|| {
                RuntimeError::Tray(
                    "agdeck-tray.exe not found in bin\\ or next to agdeck.exe; keep bin\\agdeck-tray.exe with agdeck.exe".into(),
                )
            })?;
            let cmd = format_tray_autostart_command(&exe, custom_data_dir);
            let (key, _) = hkcu
                .create_subkey(RUN_KEY_PATH)
                .map_err(|e| RuntimeError::Tray(format!("Open HKCU Run key: {e}")))?;
            key.set_value(RUN_VALUE_NAME, &cmd)
                .map_err(|e| RuntimeError::Tray(format!("Write HKCU Run entry: {e}")))?;
        } else if let Ok(key) = hkcu.open_subkey_with_flags(RUN_KEY_PATH, KEY_READ | KEY_WRITE) {
            let _ = key.delete_value(RUN_VALUE_NAME);
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let plist_path = macos_launch_agent_path()?;
        if enable {
            let exe = find_tray_exe().ok_or_else(|| {
                RuntimeError::Tray(
                    "agdeck-tray not found in bin/ or next to agdeck; keep bin/agdeck-tray with agdeck".into(),
                )
            })?;
            let mut args = vec![std::fs::canonicalize(exe)?.to_string_lossy().into_owned()];
            if let Some(dir) = macos_data_dir_override(custom_data_dir)? {
                args.push("--data-dir".into());
                args.push(dir.to_string_lossy().into_owned());
            }
            args.push("tray".into());
            args.push("--quiet-if-running".into());
            let mut arg_xml = String::new();
            for a in &args {
                arg_xml.push_str(&format!("        <string>{}</string>\n", xml_escape(a)));
            }
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                 <plist version=\"1.0\">\n\
                 <dict>\n\
                     <key>Label</key>\n\
                     <string>com.zyphrzero.agdeck.tray</string>\n\
                     <key>ProgramArguments</key>\n\
                     <array>\n\
                 {arg_xml}\
                     </array>\n\
                     <key>RunAtLoad</key>\n\
                     <true/>\n\
                     <key>KeepAlive</key>\n\
                     <false/>\n\
                 </dict>\n\
                 </plist>\n"
            );
            app_core::paths::atomic_write_bytes(&plist_path, plist.as_bytes(), false)?;
        } else if plist_path.exists() {
            std::fs::remove_file(&plist_path)?;
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let desk_path = linux_autostart_desktop_path()?;
        if enable {
            let exe = find_tray_exe().ok_or_else(|| {
                RuntimeError::Tray(
                    "agdeck-tray not found in bin/ or next to agdeck; keep bin/agdeck-tray with agdeck".into(),
                )
            })?;
            let desktop_quote = |s: &str| -> String {
                let esc = s
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('$', "\\$")
                    .replace('`', "\\`")
                    .replace('%', "%%");
                format!("\"{esc}\"")
            };
            let mut parts = vec![desktop_quote(&exe.to_string_lossy())];
            if let Some(dir) = custom_data_dir {
                parts.push("--data-dir".into());
                parts.push(desktop_quote(&dir.to_string_lossy()));
            }
            parts.push("tray".into());
            parts.push("--quiet-if-running".into());
            let entry = format!(
                "[Desktop Entry]\nType=Application\nVersion=1.0\nName=AgDeck Tray\nComment=AgDeck system tray companion\nExec={}\nTerminal=false\nHidden=false\nX-GNOME-Autostart-enabled=true\n",
                parts.join(" ")
            );
            app_core::paths::atomic_write_bytes(&desk_path, entry.as_bytes(), false)?;
        } else if desk_path.exists() {
            let _ = std::fs::remove_file(&desk_path);
        }
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (custom_data_dir, enable);
        Err(RuntimeError::Tray(
            "System tray autostart is not supported on this platform".into(),
        ))
    }
}

pub fn inspect_tray_status(paths: &AppPaths) -> TrayStatus {
    let exe_path = find_tray_exe();
    let running = is_tray_running(paths);
    let (running_exe_path, running_outdated) = if running {
        if let Some((_, run_path, created_ft)) = inspect_running_tray_process(paths) {
            let outdated = exe_path.as_ref().is_some_and(|target| {
                is_running_tray_stale(
                    &run_path,
                    created_ft,
                    target,
                    file_mtime_filetime_100ns(target),
                )
            });
            (Some(run_path), outdated)
        } else {
            (None, false)
        }
    } else {
        (None, false)
    };
    TrayStatus {
        exe_path,
        running,
        running_exe_path,
        running_outdated,
        autostart_enabled: is_tray_autostart_enabled(),
    }
}

/// Build a properly escaped Windows command line string for `CreateProcessW`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_windows_command_line(exe: &Path, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(quote_windows_arg(&exe.to_string_lossy()));
    for a in args {
        parts.push(quote_windows_arg(a));
    }
    parts.join(" ")
}

/// Spawn a Windows process via `CreateProcessW` with `bInheritHandles = FALSE` and
/// `STARTUPINFOW.dwFlags = 0` (NO `STARTF_USESTDHANDLES`).
///
/// This prevents two classic Windows stdio handle bugs:
/// - A CUI parent launching a GUI helper (`DETACHED_PROCESS`) will not leak console or `NUL`
///   handles into the background helper.
/// - A GUI helper launching a CUI TUI (`CREATE_NEW_CONSOLE`) will never pass inherited `NUL`/pipe
///   handles that would override the new console's `CONIN$`/`CONOUT$` and produce a blank terminal.
#[cfg(windows)]
fn spawn_windows_clean_stdio(
    exe: &Path,
    args: &[String],
    work_dir: Option<&Path>,
    creation_flags: u32,
) -> Result<()> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW,
    };

    let cmd_line = build_windows_command_line(exe, args);
    let mut cmd_wide = to_wide(&cmd_line);
    // Only pass lpApplicationName when `exe` is a real/qualified path; for a bare executable name
    // like `"agdeck.exe"`, passing NULL lets Windows resolve it via `PATH`.
    let app_wide =
        (exe.is_file() || exe.components().count() > 1).then(|| to_wide(&exe.to_string_lossy()));
    let cwd_wide = work_dir
        .filter(|d| d.is_dir())
        .map(|d| to_wide(&d.to_string_lossy()));

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        CreateProcessW(
            app_wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            cmd_wide.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0, // bInheritHandles = FALSE
            creation_flags,
            std::ptr::null(),
            cwd_wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        return Err(RuntimeError::Tray(format!(
            "Failed to start {}: {}",
            exe.display(),
            std::io::Error::last_os_error()
        )));
    }
    unsafe {
        if !pi.hThread.is_null() {
            CloseHandle(pi.hThread);
        }
        if !pi.hProcess.is_null() {
            CloseHandle(pi.hProcess);
        }
    }
    Ok(())
}

/// Spawn a console executable (such as `agdeck` TUI) in a brand-new interactive terminal window.
pub fn spawn_console_process(exe: &Path, args: &[String], work_dir: Option<&Path>) -> Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{CREATE_NEW_CONSOLE, CREATE_NEW_PROCESS_GROUP};
        spawn_windows_clean_stdio(
            exe,
            args,
            work_dir,
            CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP,
        )
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};
        let sh_quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let mut cmd_parts = Vec::new();
        if let Some(dir) = work_dir.filter(|d| d.is_dir()) {
            cmd_parts.push(format!("cd {} &&", sh_quote(&dir.to_string_lossy())));
        }
        cmd_parts.push(sh_quote(&exe.to_string_lossy()));
        for a in args {
            cmd_parts.push(sh_quote(a));
        }
        let shell_cmd = cmd_parts.join(" ");
        let status = Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "tell application \"Terminal\"",
                "-e",
                "activate",
                "-e",
                "do script (item 1 of argv)",
                "-e",
                "end tell",
                "-e",
                "end run",
                "--",
                &shell_cmd,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(RuntimeError::Tray(format!(
                "Failed to launch Terminal.app via osascript ({status})"
            )));
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let which_term = |name: &str| -> Option<PathBuf> {
            let path_var = std::env::var_os("PATH")?;
            for dir in std::env::split_paths(&path_var) {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
            None
        };
        let candidates: &[(&str, &[&str])] = &[
            ("x-terminal-emulator", &["-e"]),
            ("gnome-terminal", &["--"]),
            ("konsole", &["-e"]),
            ("xfce4-terminal", &["-x"]),
            ("kitty", &["--"]),
            ("alacritty", &["-e"]),
            ("wezterm", &["start", "--"]),
            ("foot", &["--"]),
            ("xterm", &["-T", "AgDeck", "-e"]),
        ];
        for (term, sep) in candidates {
            if let Some(term_path) = which_term(term) {
                let mut cmd = Command::new(term_path);
                cmd.args(*sep)
                    .arg(exe)
                    .args(args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .process_group(0);
                if let Some(dir) = work_dir.filter(|d| d.is_dir()) {
                    cmd.current_dir(dir);
                }
                if cmd.spawn().is_ok() {
                    return Ok(());
                }
            }
        }
        Err(RuntimeError::Tray(
            "No supported Linux terminal emulator found in PATH (tried x-terminal-emulator, gnome-terminal, konsole, xfce4-terminal, kitty, alacritty, wezterm, foot, xterm)".into(),
        ))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (exe, args, work_dir);
        Ok(())
    }
}

/// Defense-in-depth for interactive Windows console sessions (TUI / monitor window): if an external
/// launcher passed `NUL` or invalid standard handles alongside a real console, rebind `STD_INPUT_HANDLE`,
/// `STD_OUTPUT_HANDLE`, and `STD_ERROR_HANDLE` to `CONIN$` / `CONOUT$` so TUI frames render visibly.
pub fn ensure_console_stdio_attached() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            OPEN_EXISTING,
        };
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
            SetStdHandle,
        };

        unsafe {
            let mut mode: u32 = 0;
            let h_out = GetStdHandle(STD_OUTPUT_HANDLE);
            if h_out.is_null()
                || h_out == INVALID_HANDLE_VALUE
                || GetConsoleMode(h_out, &mut mode) == 0
            {
                let conout_w = to_wide("CONOUT$");
                let conout = CreateFileW(
                    conout_w.as_ptr(),
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                if !conout.is_null() && conout != INVALID_HANDLE_VALUE {
                    if GetConsoleMode(conout, &mut mode) != 0 {
                        let _ = SetStdHandle(STD_OUTPUT_HANDLE, conout);
                        let h_err = GetStdHandle(STD_ERROR_HANDLE);
                        if h_err.is_null()
                            || h_err == INVALID_HANDLE_VALUE
                            || GetConsoleMode(h_err, &mut mode) == 0
                        {
                            let _ = SetStdHandle(STD_ERROR_HANDLE, conout);
                        }
                    } else {
                        CloseHandle(conout);
                    }
                }
            }

            let h_in = GetStdHandle(STD_INPUT_HANDLE);
            if h_in.is_null()
                || h_in == INVALID_HANDLE_VALUE
                || GetConsoleMode(h_in, &mut mode) == 0
            {
                let conin_w = to_wide("CONIN$");
                let conin = CreateFileW(
                    conin_w.as_ptr(),
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                if !conin.is_null() && conin != INVALID_HANDLE_VALUE {
                    if GetConsoleMode(conin, &mut mode) != 0 {
                        let _ = SetStdHandle(STD_INPUT_HANDLE, conin);
                    } else {
                        CloseHandle(conin);
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
fn spawn_tray_process(
    exe: &Path,
    custom_data_dir: Option<&Path>,
    quiet_if_running: bool,
) -> Result<()> {
    use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};

    let mut args = Vec::new();
    if let Some(dir) = custom_data_dir {
        args.push("--data-dir".to_string());
        args.push(dir.to_string_lossy().into_owned());
    }
    args.push("tray".to_string());
    if quiet_if_running {
        args.push("--quiet-if-running".to_string());
    }
    spawn_windows_clean_stdio(
        exe,
        &args,
        exe.parent(),
        DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
    )
}

#[cfg(unix)]
fn spawn_tray_process(
    exe: &Path,
    custom_data_dir: Option<&Path>,
    quiet_if_running: bool,
) -> Result<()> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(exe);
    if let Some(dir) = custom_data_dir {
        cmd.arg("--data-dir").arg(dir);
    }
    cmd.arg("tray");
    if quiet_if_running {
        cmd.arg("--quiet-if-running");
    }
    if let Some(parent) = exe.parent().filter(|d| d.is_dir()) {
        cmd.current_dir(parent);
    }
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| RuntimeError::Tray(format!("Failed to start {}: {e}", exe.display())))?;
    #[cfg(target_os = "macos")]
    wait_for_menu_bar(child, &AppPaths::resolve(custom_data_dir)?)?;
    #[cfg(not(target_os = "macos"))]
    drop(child);
    Ok(())
}

/// Start `tray_exe` directly after an in-place binary update (used by CLI/TUI updaters).
pub fn start_tray_from_exe(
    tray_exe: &Path,
    paths: &AppPaths,
    custom_data_dir: Option<&Path>,
    quiet_if_running: bool,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    let data_dir = macos_data_dir_override(custom_data_dir)?;
    #[cfg(target_os = "macos")]
    let custom_data_dir = data_dir.as_deref();
    let _ = paths;
    #[cfg(any(windows, unix))]
    {
        spawn_tray_process(tray_exe, custom_data_dir, quiet_if_running)?;
        sync_autostart_if_needed(tray_exe, custom_data_dir);
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (tray_exe, custom_data_dir, quiet_if_running);
        Ok(())
    }
}

/// Spawn a detached `agdeck-tray --wait-for-restart` replacement process without blocking the
/// outgoing tray instance (allowing the outgoing tray to drop its single-instance lock immediately).
pub fn spawn_tray_restart_process(tray_exe: &Path, custom_data_dir: Option<&Path>) -> Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};
        let mut args = Vec::new();
        if let Some(dir) = custom_data_dir {
            args.push("--data-dir".to_string());
            args.push(dir.to_string_lossy().into_owned());
        }
        args.push("tray".to_string());
        args.push("--quiet-if-running".to_string());
        args.push("--wait-for-restart".to_string());
        spawn_windows_clean_stdio(
            tray_exe,
            &args,
            tray_exe.parent(),
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
        )
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        #[cfg(target_os = "macos")]
        let data_dir = macos_data_dir_override(custom_data_dir)?;
        #[cfg(target_os = "macos")]
        let custom_data_dir = data_dir.as_deref();

        let mut cmd = Command::new(tray_exe);
        if let Some(dir) = custom_data_dir {
            cmd.arg("--data-dir").arg(dir);
        }
        cmd.args(["tray", "--quiet-if-running", "--wait-for-restart"]);
        if let Some(parent) = tray_exe.parent().filter(|d| d.is_dir()) {
            cmd.current_dir(parent);
        }
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| {
                RuntimeError::Tray(format!(
                    "Failed to spawn replacement tray {}: {e}",
                    tray_exe.display()
                ))
            })?;
        drop(child);
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (tray_exe, custom_data_dir);
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn wait_for_menu_bar(mut child: std::process::Child, paths: &AppPaths) -> Result<()> {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(5);
    let record = tray_instance_record_path(paths);
    loop {
        if let Some(status) = child.try_wait()? {
            if status.success() && is_tray_running(paths) {
                return Ok(());
            }
            return Err(RuntimeError::Tray(format!(
                "Menu bar helper exited during startup ({status})"
            )));
        }
        if let Ok(bytes) = std::fs::read(&record)
            && let Ok(instance) = serde_json::from_slice::<TrayInstanceRecord>(&bytes)
            && instance.pid == child.id()
            && is_tray_running(paths)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(RuntimeError::Tray(format!(
                "Menu bar startup not confirmed within 5s. Check {}",
                paths.runtime_log_file().display()
            )));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Ensure the resident system tray icon (`agdeck-tray`) is running and matches the current
/// build/location for this `paths` root. If an older or mismatched tray process is already
/// running, gracefully stops it and launches the current helper automatically.
pub fn ensure_tray_started(
    paths: &AppPaths,
    custom_data_dir: Option<&Path>,
    quiet_if_running: bool,
) -> Result<TrayStartOutcome> {
    #[cfg(target_os = "macos")]
    let data_dir = macos_data_dir_override(custom_data_dir)?;
    #[cfg(target_os = "macos")]
    let custom_data_dir = data_dir.as_deref();
    if is_tray_running(paths) {
        let Some(target_exe) = find_tray_exe() else {
            return Ok(TrayStartOutcome::AlreadyUpToDate);
        };
        if let Some((_, run_path, created_ft)) = inspect_running_tray_process(paths)
            && is_running_tray_stale(
                &run_path,
                created_ft,
                &target_exe,
                file_mtime_filetime_100ns(&target_exe),
            )
        {
            #[cfg(any(windows, unix))]
            {
                let _ = stop_tray_helper(paths)?;
                if is_tray_running(paths) {
                    return Err(RuntimeError::Tray(
                        "Outdated tray instance did not exit in time (it may be busy or showing a dialog); close it and retry".into(),
                    ));
                }
                spawn_tray_process(&target_exe, custom_data_dir, quiet_if_running)?;
                sync_autostart_if_needed(&target_exe, custom_data_dir);
                return Ok(TrayStartOutcome::ReplacedOutdated);
            }
            #[cfg(not(any(windows, unix)))]
            {
                let _ = (custom_data_dir, quiet_if_running);
                return Ok(TrayStartOutcome::AlreadyUpToDate);
            }
        }
        sync_autostart_if_needed(&target_exe, custom_data_dir);
        return Ok(TrayStartOutcome::AlreadyUpToDate);
    }

    #[cfg(any(windows, unix))]
    {
        let exe = find_tray_exe().ok_or_else(|| {
            let name = tray_exe_filename();
            let cli = cli_exe_filename();
            RuntimeError::Tray(format!(
                "{name} not found in bin/ or next to {cli}; keep bin/{name} with {cli}"
            ))
        })?;
        spawn_tray_process(&exe, custom_data_dir, quiet_if_running)?;
        sync_autostart_if_needed(&exe, custom_data_dir);
        Ok(TrayStartOutcome::Started)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (custom_data_dir, quiet_if_running);
        Err(RuntimeError::Tray(
            "System tray icon helper is not supported on this platform".into(),
        ))
    }
}

/// Gracefully stop the resident tray icon for this `paths` root via `WM_CLOSE`, ensuring
/// `Shell_NotifyIconW(NIM_DELETE)` removes the taskbar icon cleanly without leaving a ghost icon.
/// Returns `Ok(true)` if a running tray instance was signalled and exited, `Ok(false)` if none was running.
pub fn stop_tray_helper(paths: &AppPaths) -> Result<bool> {
    #[cfg(windows)]
    {
        use std::time::Duration;
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};

        if !is_tray_running(paths) {
            return Ok(false);
        }
        let mut hwnd = find_tray_window_hwnd(paths);
        for _ in 0..4 {
            if !hwnd.is_null() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            if !is_tray_running(paths) {
                return Ok(true);
            }
            hwnd = find_tray_window_hwnd(paths);
        }
        if hwnd.is_null() {
            return Err(RuntimeError::Tray(
                "Tray mutex is active, but tray window handle was not found".into(),
            ));
        }
        unsafe {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        // Wait up to 5.5s to allow the tray's 5s in-flight worker drain & mutex cleanup to finish.
        for _ in 0..55 {
            if !is_tray_running(paths) {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(!is_tray_running(paths))
    }
    #[cfg(unix)]
    {
        use std::time::Duration;
        if !is_tray_running(paths) {
            return Ok(false);
        }
        let Some((pid, _, _)) = inspect_running_tray_process(paths) else {
            return Err(RuntimeError::Tray(
                "Tray lock is active, but running tray PID could not be resolved".into(),
            ));
        };
        let _ = proxy_core::win_tcp::kill_pid_graceful(pid);
        for _ in 0..55 {
            if !is_tray_running(paths) {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(!is_tray_running(paths))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = paths;
        Ok(false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TuiInstanceRecord {
    pid: u32,
    created_ft: u64,
    host_hwnd: usize,
}

pub fn tui_mutex_name(paths: &AppPaths) -> String {
    format!(
        "Local\\AgDeckConsoleSingleInstance_{:016x}",
        tray_instance_hash(paths)
    )
}

fn tui_instance_record_path(paths: &AppPaths) -> PathBuf {
    paths.root().join("tui-instance.json")
}

/// RAII single-instance mutex/lock guard for the interactive AgDeck TUI console.
/// Guarantees at most one TUI console per data directory and cleans up `tui-instance.json` on exit.
pub struct TuiSingleInstanceGuard {
    paths: AppPaths,
    #[cfg(windows)]
    handle: usize,
    #[cfg(unix)]
    lock_file: std::fs::File,
}

impl Drop for TuiSingleInstanceGuard {
    fn drop(&mut self) {
        let path = tui_instance_record_path(&self.paths);
        let my_pid = std::process::id();
        let owned_by_me = std::fs::read(&path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<TuiInstanceRecord>(&raw).ok())
            .is_none_or(|rec| rec.pid == my_pid);
        if owned_by_me {
            let _ = std::fs::remove_file(path);
        }
        #[cfg(windows)]
        {
            if self.handle != 0 {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(
                        self.handle as windows_sys::Win32::Foundation::HANDLE,
                    );
                }
            }
        }
        #[cfg(unix)]
        {
            let _ = fs2::FileExt::unlock(&self.lock_file);
        }
    }
}

#[cfg(windows)]
fn collect_ancestor_pids(start_pid: u32) -> Vec<u32> {
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let mut parent_of: HashMap<u32, u32> = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return Vec::new();
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                parent_of.insert(pe.th32ProcessID, pe.th32ParentProcessID);
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }

    let mut ancestors = Vec::new();
    let mut cur = start_pid;
    for _ in 0..10 {
        let Some(&ppid) = parent_of.get(&cur) else {
            break;
        };
        if ppid == 0 || ppid == cur || ancestors.contains(&ppid) {
            break;
        }
        ancestors.push(ppid);
        cur = ppid;
    }
    ancestors
}

#[cfg(windows)]
fn find_visible_window_for_pids(pids: &[u32]) -> usize {
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetWindowThreadProcessId, IsWindowVisible,
    };

    if pids.is_empty() {
        return 0;
    }

    struct SearchCtx<'a> {
        pids: &'a [u32],
        best_wt: usize,
        fallback: usize,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
        let ctx = unsafe { &mut *(lparam as *mut SearchCtx<'_>) };
        if unsafe { IsWindowVisible(hwnd) } == 0 {
            return 1;
        }
        let mut pid: u32 = 0;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }
        if !ctx.pids.contains(&pid) {
            return 1;
        }
        let mut cls_buf = [0u16; 64];
        let len = unsafe { GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32) };
        if len > 0 {
            let cls = String::from_utf16_lossy(&cls_buf[..len as usize]);
            if cls.eq_ignore_ascii_case("CASCADIA_HOSTING_WINDOW_CLASS") {
                ctx.best_wt = hwnd as usize;
                return 0; // Found Windows Terminal host window!
            }
        }
        if ctx.fallback == 0 {
            ctx.fallback = hwnd as usize;
        }
        1
    }

    let mut ctx = SearchCtx {
        pids,
        best_wt: 0,
        fallback: 0,
    };
    unsafe {
        EnumWindows(Some(enum_cb), (&mut ctx as *mut SearchCtx<'_>) as LPARAM);
    }
    if ctx.best_wt != 0 {
        ctx.best_wt
    } else {
        ctx.fallback
    }
}

#[cfg(windows)]
fn find_visible_terminal_window_by_title(title_needle: &str) -> usize {
    use windows_sys::Win32::Foundation::{HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetClassNameW, GetWindowTextW, IsWindowVisible,
    };

    struct TitleSearch {
        needle_lower: String,
        found: usize,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
        let ctx = unsafe { &mut *(lparam as *mut TitleSearch) };
        if unsafe { IsWindowVisible(hwnd) } == 0 {
            return 1;
        }
        let mut cls_buf = [0u16; 64];
        let clen = unsafe { GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32) };
        if clen <= 0 {
            return 1;
        }
        let cls = String::from_utf16_lossy(&cls_buf[..clen as usize]);
        if !cls.eq_ignore_ascii_case("CASCADIA_HOSTING_WINDOW_CLASS")
            && !cls.eq_ignore_ascii_case("ConsoleWindowClass")
        {
            return 1;
        }
        let mut title_buf = [0u16; 256];
        let tlen = unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
        if tlen > 0 {
            let title = String::from_utf16_lossy(&title_buf[..tlen as usize]).to_ascii_lowercase();
            if title.contains(&ctx.needle_lower) {
                ctx.found = hwnd as usize;
                return 0;
            }
        }
        1
    }

    let mut ctx = TitleSearch {
        needle_lower: title_needle.to_ascii_lowercase(),
        found: 0,
    };
    unsafe {
        EnumWindows(Some(enum_cb), (&mut ctx as *mut TitleSearch) as LPARAM);
    }
    ctx.found
}

#[cfg(windows)]
fn detect_console_host_hwnd(pid: u32) -> usize {
    use windows_sys::Win32::System::Console::GetConsoleWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetClassNameW, GetForegroundWindow, IsWindowVisible,
    };

    // 1. Classic conhost.exe: GetConsoleWindow() returns the visible console window directly.
    if pid == std::process::id() {
        let con_hwnd = unsafe { GetConsoleWindow() };
        if !con_hwnd.is_null() && unsafe { IsWindowVisible(con_hwnd) } != 0 {
            return con_hwnd as usize;
        }
    }

    // 2. Windows Terminal / ConEmu / WezTerm / mintty: walk parent PID chain to locate the visible
    //    host window (prioritizing Windows Terminal's `CASCADIA_HOSTING_WINDOW_CLASS`).
    let mut pids = vec![pid];
    pids.extend(collect_ancestor_pids(pid));
    let found = find_visible_window_for_pids(&pids);
    if found != 0 {
        return found;
    }

    // 3. Fallback when launched directly in Windows Terminal as the foreground window.
    if pid == std::process::id() {
        let fg = unsafe { GetForegroundWindow() };
        if !fg.is_null() && unsafe { IsWindowVisible(fg) } != 0 {
            let mut cls_buf = [0u16; 64];
            let len = unsafe { GetClassNameW(fg, cls_buf.as_mut_ptr(), cls_buf.len() as i32) };
            if len > 0 {
                let cls = String::from_utf16_lossy(&cls_buf[..len as usize]);
                if cls.eq_ignore_ascii_case("CASCADIA_HOSTING_WINDOW_CLASS")
                    || cls.eq_ignore_ascii_case("ConsoleWindowClass")
                {
                    return fg as usize;
                }
            }
        }
    }

    // 4. Windows 11 Default Terminal Delegation fallback: WindowsTerminal.exe is a sibling
    //    delegation host rather than an ancestor PID, so locate the visible terminal window
    //    carrying our `"AgDeck"` console title.
    find_visible_terminal_window_by_title("AgDeck")
}

/// Refresh the persisted console host HWND after the TUI has entered alternate screen
/// (captures Windows 11 delegated Windows Terminal windows that finish surfacing slightly after launch).
pub fn refresh_tui_instance_hwnd(paths: &AppPaths) {
    #[cfg(windows)]
    {
        let path = tui_instance_record_path(paths);
        let Ok(raw) = std::fs::read(&path) else {
            return;
        };
        let Ok(mut rec) = serde_json::from_slice::<TuiInstanceRecord>(&raw) else {
            return;
        };
        if rec.pid != std::process::id() {
            return;
        }
        let hwnd = detect_console_host_hwnd(rec.pid);
        if hwnd != 0 && hwnd != rec.host_hwnd {
            rec.host_hwnd = hwnd;
            if let Ok(json) = serde_json::to_vec(&rec) {
                let _ = std::fs::write(&path, json);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
    }
}

/// Check whether an interactive AgDeck TUI console is currently running for this `paths` root.
pub fn is_tui_running(paths: &AppPaths) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
        use windows_sys::Win32::System::Threading::OpenMutexW;
        let wide = to_wide(&tui_mutex_name(paths));
        unsafe {
            let h = OpenMutexW(SYNCHRONIZE, 0, wide.as_ptr());
            if !h.is_null() {
                CloseHandle(h);
                true
            } else {
                false
            }
        }
    }
    #[cfg(unix)]
    {
        let lock = tui_lock_path(paths);
        if !lock.exists() {
            return false;
        }
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock)
        else {
            return false;
        };
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => {
                let _ = fs2::FileExt::unlock(&file);
                false
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => true,
            Err(_) => false,
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = paths;
        false
    }
}

/// Acquire the per-data-dir single-instance mutex for the interactive AgDeck TUI console.
/// Returns `Ok(Some(guard))` if this process is the sole TUI instance, or `Ok(None)` if another
/// TUI console for the same data directory is already running.
pub fn acquire_tui_single_instance(paths: &AppPaths) -> Result<Option<TuiSingleInstanceGuard>> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
        use windows_sys::Win32::System::Console::SetConsoleTitleW;
        use windows_sys::Win32::System::Threading::CreateMutexW;

        // Ensure the data root exists BEFORE computing `tui_mutex_name` so `canonicalize`
        // produces the exact same path hash on first launch and every subsequent check.
        let _ = std::fs::create_dir_all(paths.root());
        let wide = to_wide(&tui_mutex_name(paths));
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
        if handle.is_null() {
            return Err(RuntimeError::Tray(format!(
                "Failed to create console single-instance mutex: {}",
                std::io::Error::last_os_error()
            )));
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(handle);
            }
            return Ok(None);
        }

        let title_w = to_wide("AgDeck");
        unsafe {
            let _ = SetConsoleTitleW(title_w.as_ptr());
        }

        let pid = std::process::id();
        let created_ft = proxy_core::win_tcp::process_identity(pid)
            .map(|(_, ft)| ft)
            .unwrap_or(0);
        let host_hwnd = detect_console_host_hwnd(pid);
        let rec = TuiInstanceRecord {
            pid,
            created_ft,
            host_hwnd,
        };
        let _ = std::fs::create_dir_all(paths.root());
        if let Ok(json) = serde_json::to_vec(&rec) {
            let _ = std::fs::write(tui_instance_record_path(paths), json);
        }

        Ok(Some(TuiSingleInstanceGuard {
            paths: paths.clone(),
            handle: handle as usize,
        }))
    }
    #[cfg(unix)]
    {
        use std::io::{IsTerminal, Write};
        let _ = std::fs::create_dir_all(paths.root());
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(tui_lock_path(paths))?;
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
            Err(err) => return Err(RuntimeError::Io(err)),
        }
        if std::io::stdout().is_terminal() {
            let _ = write!(std::io::stdout(), "\x1b]0;AgDeck\x07");
            let _ = std::io::stdout().flush();
        }
        let pid = std::process::id();
        let created_ft = proxy_core::win_tcp::process_identity(pid)
            .map(|(_, ft)| ft)
            .unwrap_or(0);
        let rec = TuiInstanceRecord {
            pid,
            created_ft,
            host_hwnd: 0,
        };
        if let Ok(json) = serde_json::to_vec(&rec) {
            let _ = std::fs::write(tui_instance_record_path(paths), json);
        }
        Ok(Some(TuiSingleInstanceGuard {
            paths: paths.clone(),
            lock_file: file,
        }))
    }
    #[cfg(not(any(windows, unix)))]
    {
        Ok(Some(TuiSingleInstanceGuard {
            paths: paths.clone(),
        }))
    }
}

/// Restore and bring the already-running AgDeck TUI console window (Windows Terminal or conhost)
/// to the foreground. Returns `true` if a live console host window was found and activated.
pub fn focus_existing_tui_window(paths: &AppPaths) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            BringWindowToTop, GetForegroundWindow, GetWindowThreadProcessId, IsIconic, IsWindow,
            IsWindowVisible, SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindow,
        };

        if !is_tui_running(paths) {
            return false;
        }
        let Ok(raw) = std::fs::read(tui_instance_record_path(paths)) else {
            return false;
        };
        let Ok(rec) = serde_json::from_slice::<TuiInstanceRecord>(&raw) else {
            return false;
        };
        // Verify PID identity so a recycled PID from a stale file is never focused.
        if rec.created_ft != 0 {
            let Some((_, live_ft)) = proxy_core::win_tcp::process_identity(rec.pid) else {
                return false;
            };
            if live_ft != rec.created_ft {
                return false;
            }
        }

        let mut target_raw = rec.host_hwnd;
        let valid_saved = target_raw != 0
            && unsafe { IsWindow(target_raw as HWND) } != 0
            && unsafe { IsWindowVisible(target_raw as HWND) } != 0;
        if !valid_saved {
            target_raw = detect_console_host_hwnd(rec.pid);
        }
        if target_raw == 0 {
            return false;
        }
        let hwnd = target_raw as HWND;
        unsafe {
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else {
                ShowWindow(hwnd, SW_SHOW);
            }
            BringWindowToTop(hwnd);
            if SetForegroundWindow(hwnd) == 0 {
                // Temporarily attach to the current foreground window's input queue so Windows
                // allows transferring focus from a background helper or duplicate launcher.
                let fg = GetForegroundWindow();
                let fg_tid = if !fg.is_null() {
                    GetWindowThreadProcessId(fg, std::ptr::null_mut())
                } else {
                    0
                };
                let cur_tid = GetCurrentThreadId();
                if fg_tid != 0 && fg_tid != cur_tid {
                    let attached = AttachThreadInput(cur_tid, fg_tid, 1) != 0;
                    BringWindowToTop(hwnd);
                    let _ = SetForegroundWindow(hwnd);
                    if attached {
                        AttachThreadInput(cur_tid, fg_tid, 0);
                    }
                }
            }
        }
        true
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};
        if !is_tui_running(paths) {
            return false;
        }
        let out = Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "tell application \"Terminal\"",
                "-e",
                "set matched to false",
                "-e",
                "repeat with w in windows",
                "-e",
                "if (name of w contains \"AgDeck\") then",
                "-e",
                "set index of w to 1",
                "-e",
                "set matched to true",
                "-e",
                "exit repeat",
                "-e",
                "end if",
                "-e",
                "end repeat",
                "-e",
                "if matched then activate",
                "-e",
                "return matched",
                "-e",
                "end tell",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        out.ok().is_some_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true"
        })
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::process::{Command, Stdio};
        if !is_tui_running(paths) {
            return false;
        }
        if Command::new("wmctrl")
            .args(["-a", "AgDeck"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return true;
        }
        Command::new("xdotool")
            .args(["search", "--name", "AgDeck", "windowactivate"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = paths;
        false
    }
}
