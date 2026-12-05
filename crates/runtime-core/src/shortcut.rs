use crate::discovery::{find_antigravity_app_exe, find_antigravity_ide_exe};
use crate::error::{Result, RuntimeError};
use crate::launcher::LaunchTarget;
#[cfg(windows)]
use crate::uac_bridge::quote_windows_arg;
use app_core::AppConfig;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};

const MARKER: &str = "[agdeck-direct-launcher]";
const MAX_SHORTCUT_INSPECT_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShortcutStatus {
    pub target: LaunchTarget,
    pub path: PathBuf,
    pub exists: bool,
    pub owned: bool,
    pub is_symlink: bool,
    pub using_tray_helper: bool,
}

#[cfg(windows)]
struct CoTaskMemGuard(*mut u16);

#[cfg(windows)]
impl Drop for CoTaskMemGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::System::Com::CoTaskMemFree(self.0 as *const _);
            }
        }
    }
}

/// Resolve the real user Desktop folder (honors OneDrive Known Folder Move & custom Desktop redirections).
pub fn resolve_desktop_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use std::ptr::null_mut;
        use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, SHGetKnownFolderPath};

        let mut raw_ptr: *mut u16 = null_mut();
        let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_Desktop, 0, null_mut(), &mut raw_ptr) };
        let _guard = CoTaskMemGuard(raw_ptr);
        if hr == 0 && !raw_ptr.is_null() {
            let mut len = 0usize;
            unsafe {
                while *raw_ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(raw_ptr, len);
                if len > 0 {
                    let os = OsString::from_wide(slice);
                    if !os.is_empty() {
                        return Ok(PathBuf::from(os));
                    }
                }
            }
        }
    }
    let home = app_core::paths::user_home_dir()?;
    Ok(home.join("Desktop"))
}

pub fn shortcut_path(target: LaunchTarget) -> Result<PathBuf> {
    #[cfg(windows)]
    {
        let name = match target {
            LaunchTarget::App => "Antigravity APP (AgDeck 免TUN).lnk",
            LaunchTarget::Ide => "Antigravity IDE (AgDeck 免TUN).lnk",
            LaunchTarget::Cli => {
                return Err(RuntimeError::Shortcut(
                    "Desktop shortcuts apply to APP and IDE only".into(),
                ));
            }
        };
        Ok(resolve_desktop_dir()?.join(name))
    }
    #[cfg(target_os = "macos")]
    {
        let name = match target {
            LaunchTarget::App => "Antigravity APP (AgDeck).command",
            LaunchTarget::Ide => "Antigravity IDE (AgDeck).command",
            LaunchTarget::Cli => {
                return Err(RuntimeError::Shortcut(
                    "Desktop shortcuts apply to APP and IDE only".into(),
                ));
            }
        };
        Ok(resolve_desktop_dir()?.join(name))
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let name = match target {
            LaunchTarget::App => "agdeck-antigravity-app.desktop",
            LaunchTarget::Ide => "agdeck-antigravity-ide.desktop",
            LaunchTarget::Cli => {
                return Err(RuntimeError::Shortcut(
                    "Desktop shortcuts apply to APP and IDE only".into(),
                ));
            }
        };
        let apps_dir = std::env::var("XDG_DATA_HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                app_core::paths::user_home_dir()
                    .unwrap_or_else(|_| PathBuf::from("."))
                    .join(".local")
                    .join("share")
            })
            .join("applications");
        Ok(apps_dir.join(name))
    }
}

/// Locate the `agdeck-tray` binary (`bin/agdeck-tray` or sibling).
/// Returns `(path, is_tray_helper)`.
pub fn resolve_tray_helper_exe() -> (PathBuf, bool) {
    if let Some(tray) = crate::tray::find_tray_exe() {
        return (tray, true);
    }
    if let Ok(cur) = std::env::current_exe() {
        return (cur, false);
    }
    let fallback = if cfg!(windows) {
        "agdeck-tray.exe"
    } else {
        "agdeck-tray"
    };
    (PathBuf::from(fallback), false)
}

pub fn inspect_shortcut(target: LaunchTarget) -> Result<ShortcutStatus> {
    let path = shortcut_path(target)?;
    let meta = std::fs::symlink_metadata(&path).ok();
    let is_symlink = meta.as_ref().is_some_and(|m| m.file_type().is_symlink());
    let exists = meta.is_some();
    let owned = exists && !is_symlink && is_shortcut_owned(&path);
    let (_, using_tray_helper) = resolve_tray_helper_exe();
    Ok(ShortcutStatus {
        target,
        path,
        exists,
        owned,
        is_symlink,
        using_tray_helper,
    })
}

fn is_shortcut_owned(path: &Path) -> bool {
    let Ok(f) = std::fs::File::open(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    if f.take(MAX_SHORTCUT_INSPECT_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return false;
    }
    let marker_ascii = MARKER.as_bytes();
    if bytes.windows(marker_ascii.len()).any(|w| w == marker_ascii) {
        return true;
    }
    let marker_utf16: Vec<u8> = MARKER.encode_utf16().flat_map(u16::to_le_bytes).collect();
    bytes
        .windows(marker_utf16.len())
        .any(|w| w == marker_utf16.as_slice())
}

/// Create or update a zero-flash desktop `.lnk` shortcut pointing to `agdeck-tray.exe launch`.
pub fn create_desktop_shortcut(target: LaunchTarget, config: &AppConfig) -> Result<PathBuf> {
    create_desktop_shortcut_at(target, config, None)
}

/// Create or update a zero-flash desktop `.lnk` shortcut, optionally forwarding a custom `--data-dir`.
pub fn create_desktop_shortcut_at(
    target: LaunchTarget,
    config: &AppConfig,
    custom_data_dir: Option<&Path>,
) -> Result<PathBuf> {
    let lnk = shortcut_path(target)?;
    if let Ok(meta) = std::fs::symlink_metadata(&lnk) {
        if meta.file_type().is_symlink() {
            return Err(RuntimeError::Shortcut(format!(
                "Refusing to overwrite symlink: {}",
                lnk.display()
            )));
        }
        if !is_shortcut_owned(&lnk) {
            return Err(RuntimeError::Shortcut(format!(
                "Refusing to overwrite non-AgDeck shortcut: {}",
                lnk.display()
            )));
        }
    }

    let icon_exe = match target {
        LaunchTarget::App => find_antigravity_app_exe(&config.targets.antigravity_app_exe),
        LaunchTarget::Ide => find_antigravity_ide_exe(&config.targets.antigravity_ide_exe),
        LaunchTarget::Cli => None,
    };
    let (helper, is_tray) = resolve_tray_helper_exe();
    let work_dir = {
        let parent = helper.parent();
        let root_from_bin = parent.and_then(|p| {
            let is_bin = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("bin"));
            if is_bin { p.parent() } else { None }
        });
        root_from_bin
            .or(parent)
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };

    let desc = format!(
        "Launch {} via AgDeck TUN-free Fail-Closed proxy {MARKER}",
        target.as_str()
    );

    #[cfg(windows)]
    {
        let mut arg_parts = Vec::new();
        if let Some(dir) = custom_data_dir {
            arg_parts.push("--data-dir".to_string());
            arg_parts.push(quote_windows_arg(&dir.display().to_string()));
        }
        arg_parts.push("launch".to_string());
        arg_parts.push("--target".to_string());
        arg_parts.push(target.as_str().to_string());
        // Only pass `--gui-notify` when targeting `agdeck-tray.exe` (`agdeck.exe` does not accept `--gui-notify`).
        if is_tray {
            arg_parts.push("--gui-notify".to_string());
        }
        let args = arg_parts.join(" ");

        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // 100% static PowerShell script reading all parameters from env vars — completely immune
        // to PowerShell 5.1 ASCII/Unicode smart-quote injection.
        const PS_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$ws = New-Object -ComObject WScript.Shell
$s = $ws.CreateShortcut($env:AGDECK_LNK)
$s.TargetPath = $env:AGDECK_TARGET
$s.Arguments = $env:AGDECK_ARGS
$s.WorkingDirectory = $env:AGDECK_WORKDIR
$s.Description = $env:AGDECK_DESC
if ($env:AGDECK_ICON -and -not $env:AGDECK_ICON.Contains(',')) {
    $s.IconLocation = "$($env:AGDECK_ICON),0"
}
$s.Save()
"#;
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", PS_SCRIPT])
            .env("AGDECK_LNK", &lnk)
            .env("AGDECK_TARGET", &helper)
            .env("AGDECK_ARGS", &args)
            .env("AGDECK_WORKDIR", &work_dir)
            .env("AGDECK_DESC", &desc)
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        if let Some(ref ic) = icon_exe {
            cmd.env("AGDECK_ICON", ic);
        } else {
            cmd.env_remove("AGDECK_ICON");
        }
        let out = cmd.output()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RuntimeError::Shortcut(format!(
                "Failed to save Windows desktop shortcut: {err}"
            )));
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = icon_exe;
        let sh_quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let mut cmd_parts = vec![sh_quote(&helper.display().to_string())];
        if let Some(dir) = custom_data_dir {
            cmd_parts.push("--data-dir".into());
            cmd_parts.push(sh_quote(&dir.display().to_string()));
        }
        cmd_parts.push("launch".into());
        cmd_parts.push("--target".into());
        cmd_parts.push(target.as_str().into());
        if is_tray {
            cmd_parts.push("--gui-notify".into());
        }
        let script = format!(
            "#!/bin/sh\n# {desc}\ncd {} || exit 1\nexec {}\n",
            sh_quote(&work_dir.display().to_string()),
            cmd_parts.join(" ")
        );
        app_core::paths::atomic_write_bytes(&lnk, script.as_bytes(), false)?;
        std::fs::set_permissions(&lnk, std::fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = icon_exe;
        let desktop_quote = |s: &str| -> String {
            let esc = s
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('$', "\\$")
                .replace('`', "\\`")
                .replace('%', "%%");
            format!("\"{esc}\"")
        };
        let mut exec_parts = vec![desktop_quote(&helper.display().to_string())];
        if let Some(dir) = custom_data_dir {
            exec_parts.push("--data-dir".into());
            exec_parts.push(desktop_quote(&dir.display().to_string()));
        }
        exec_parts.push("launch".into());
        exec_parts.push("--target".into());
        exec_parts.push(target.as_str().into());
        if is_tray {
            exec_parts.push("--gui-notify".into());
        }
        let title = match target {
            LaunchTarget::App => "Antigravity APP (AgDeck)",
            LaunchTarget::Ide => "Antigravity IDE (AgDeck)",
            LaunchTarget::Cli => "Antigravity CLI (AgDeck)",
        };
        let entry = format!(
            "[Desktop Entry]\nType=Application\nVersion=1.0\nName={title}\nComment={desc}\nExec={}\nPath={}\nTerminal=false\nCategories=Development;\n",
            exec_parts.join(" "),
            work_dir.display()
        );
        app_core::paths::atomic_write_bytes(&lnk, entry.as_bytes(), false)?;
        std::fs::set_permissions(&lnk, std::fs::Permissions::from_mode(0o755))?;
    }

    Ok(lnk)
}

pub fn remove_desktop_shortcut(target: LaunchTarget) -> Result<bool> {
    let lnk = shortcut_path(target)?;
    let Ok(meta) = std::fs::symlink_metadata(&lnk) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() || !is_shortcut_owned(&lnk) {
        return Err(RuntimeError::Shortcut(format!(
            "Refusing to delete non-AgDeck shortcut: {}",
            lnk.display()
        )));
    }
    std::fs::remove_file(&lnk)?;
    Ok(true)
}
