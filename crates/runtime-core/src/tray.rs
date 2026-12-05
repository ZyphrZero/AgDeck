use crate::error::{Result, RuntimeError};
use crate::uac_bridge::quote_windows_arg;
use app_core::AppPaths;
use serde::Serialize;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

pub const TRAY_WINDOW_CLASS: &str = "AgDeckTrayWindowClass";
const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "AgDeckTray";

#[derive(Debug, Clone, Serialize)]
pub struct TrayStatus {
    pub exe_path: Option<PathBuf>,
    pub running: bool,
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

/// Locate the sibling `agdeck-tray.exe` next to the current binary (or in `PATH`).
pub fn find_tray_exe() -> Option<PathBuf> {
    #[cfg(windows)]
    let exe_name = "agdeck-tray.exe";
    #[cfg(not(windows))]
    let exe_name = "agdeck-tray";

    if let Ok(cur) = std::env::current_exe() {
        let sibling = cur.with_file_name(exe_name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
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

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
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

pub fn is_tray_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(key) = hkcu.open_subkey(RUN_KEY_PATH) else {
            return false;
        };
        let Ok(val) = key.get_value::<String, _>(RUN_VALUE_NAME) else {
            return false;
        };
        !val.trim().is_empty()
    }
    #[cfg(not(windows))]
    {
        false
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
                    "agdeck-tray.exe not found next to agdeck.exe; build or place both executables together".into(),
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
    TrayStatus {
        exe_path: find_tray_exe(),
        running: is_tray_running(paths),
        autostart_enabled: is_tray_autostart_enabled(),
    }
}

/// Ensure the resident system tray icon (`agdeck-tray.exe`) is running for this `paths` root.
/// Returns `Ok(true)` if newly started, `Ok(false)` if it was already running.
pub fn ensure_tray_started(
    paths: &AppPaths,
    custom_data_dir: Option<&Path>,
    quiet_if_running: bool,
) -> Result<bool> {
    if is_tray_running(paths) {
        return Ok(false);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

        let exe = find_tray_exe().ok_or_else(|| {
            RuntimeError::Tray(
                "agdeck-tray.exe not found next to agdeck.exe; place both binaries in the same directory".into(),
            )
        })?;
        let mut cmd = std::process::Command::new(&exe);
        if let Some(dir) = custom_data_dir {
            cmd.arg("--data-dir").arg(dir);
        }
        cmd.arg("tray");
        if quiet_if_running {
            cmd.arg("--quiet-if-running");
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NEW_PROCESS_GROUP);
        cmd.spawn()
            .map_err(|e| RuntimeError::Tray(format!("Failed to start {}: {e}", exe.display())))?;
        Ok(true)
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
        use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, WM_CLOSE};

        if !is_tray_running(paths) {
            return Ok(false);
        }
        let class_w = to_wide(TRAY_WINDOW_CLASS);
        let title_w = to_wide(&tray_window_title(paths));
        let legacy_w = to_wide("AgDeck Tray");
        let hwnd = unsafe {
            let h = FindWindowW(class_w.as_ptr(), title_w.as_ptr());
            if !h.is_null() {
                h
            } else {
                FindWindowW(class_w.as_ptr(), legacy_w.as_ptr())
            }
        };
        if hwnd.is_null() {
            return Err(RuntimeError::Tray(
                "Tray mutex is active, but tray window handle was not found".into(),
            ));
        }
        unsafe {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        for _ in 0..20 {
            if !is_tray_running(paths) {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(75));
        }
        Ok(!is_tray_running(paths))
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
        Ok(false)
    }
}
