use crate::error::{Result, RuntimeError};
use crate::uac_bridge::quote_windows_arg;
use app_core::AppPaths;
use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TRAY_WINDOW_CLASS: &str = "AgDeckTrayWindowClass";
const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "AgDeckTray";
/// 100-nanosecond ticks between Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01).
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

/// Persist the current tray process identity so status/upgrade checks remain accurate even during
/// early startup or across Windows desktops/UIPI boundaries.
pub fn write_current_tray_instance_record(paths: &AppPaths) {
    #[cfg(windows)]
    {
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
    #[cfg(not(windows))]
    {
        let _ = paths;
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

#[cfg_attr(windows, allow(dead_code))]
fn system_time_to_filetime_100ns(st: SystemTime) -> Option<u64> {
    let dur = st.duration_since(UNIX_EPOCH).ok()?;
    let ticks_since_unix = dur
        .as_secs()
        .checked_mul(10_000_000)?
        .checked_add(u64::from(dur.subsec_nanos() / 100))?;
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

#[cfg(not(windows))]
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
    #[cfg(not(windows))]
    {
        let _ = paths;
        false
    }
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
    #[cfg(not(windows))]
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
    #[cfg(not(windows))]
    {
        let _ = (target_exe, custom_data_dir);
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
    #[cfg(not(windows))]
    {
        let _ = (custom_data_dir, enable);
        Err(RuntimeError::Tray(
            "Windows system tray autostart is only supported on Windows".into(),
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

/// Spawn a console executable (such as `agdeck.exe` TUI) in a brand-new interactive console window
/// with fresh `CONIN$`/`CONOUT$` handles guaranteed (never inheriting `NUL` or pipe handles).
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
    #[cfg(not(windows))]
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

/// Ensure the resident system tray icon (`agdeck-tray.exe`) is running and matches the current
/// build/location for this `paths` root. If an older or mismatched tray process is already
/// running, gracefully stops it via `WM_CLOSE` and launches the current helper automatically.
pub fn ensure_tray_started(
    paths: &AppPaths,
    custom_data_dir: Option<&Path>,
    quiet_if_running: bool,
) -> Result<TrayStartOutcome> {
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
            #[cfg(windows)]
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
            #[cfg(not(windows))]
            {
                let _ = (custom_data_dir, quiet_if_running);
                return Ok(TrayStartOutcome::AlreadyUpToDate);
            }
        }
        sync_autostart_if_needed(&target_exe, custom_data_dir);
        return Ok(TrayStartOutcome::AlreadyUpToDate);
    }

    #[cfg(windows)]
    {
        let exe = find_tray_exe().ok_or_else(|| {
            RuntimeError::Tray(
                "agdeck-tray.exe not found in bin\\ or next to agdeck.exe; keep bin\\agdeck-tray.exe with agdeck.exe".into(),
            )
        })?;
        spawn_tray_process(&exe, custom_data_dir, quiet_if_running)?;
        sync_autostart_if_needed(&exe, custom_data_dir);
        Ok(TrayStartOutcome::Started)
    }
    #[cfg(not(windows))]
    {
        let _ = (custom_data_dir, quiet_if_running);
        Err(RuntimeError::Tray(
            "System tray icon helper is only supported on Windows".into(),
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
    #[cfg(not(windows))]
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

/// RAII single-instance mutex guard for the interactive AgDeck TUI console.
/// Guarantees at most one TUI console per data directory and cleans up `tui-instance.json` on exit.
pub struct TuiSingleInstanceGuard {
    paths: AppPaths,
    #[cfg(windows)]
    handle: usize,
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

    struct TitleSearch<'a> {
        needle_lower: String,
        found: usize,
        _marker: std::marker::PhantomData<&'a ()>,
    }

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
        let ctx = unsafe { &mut *(lparam as *mut TitleSearch<'_>) };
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
        _marker: std::marker::PhantomData,
    };
    unsafe {
        EnumWindows(Some(enum_cb), (&mut ctx as *mut TitleSearch<'_>) as LPARAM);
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
    #[cfg(not(windows))]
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
    #[cfg(not(windows))]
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
    #[cfg(not(windows))]
    {
        let _ = paths;
        false
    }
}
