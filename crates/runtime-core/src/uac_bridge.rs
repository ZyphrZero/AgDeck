use crate::error::Result;
#[cfg(windows)]
use crate::error::RuntimeError;
#[cfg(windows)]
use patcher_core::atomic::reject_symlink;
use patcher_core::{
    PatchError, PatchReport, TargetKind, apply_eligibility_patch, apply_orchestrator_unlock,
    discover_target, restore_target_with_force,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PatchOp {
    Patch,
    Orchestrator,
    Restore,
}

impl PatchOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Orchestrator => "orchestrator",
            Self::Restore => "restore",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "patch" => Some(Self::Patch),
            "orchestrator" | "orch" => Some(Self::Orchestrator),
            "restore" => Some(Self::Restore),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UacWorkerEnvelope {
    pub ok: bool,
    pub report: Option<PatchReport>,
    pub error: Option<String>,
}

/// Escape an argument for Microsoft `CommandLineToArgvW` parsing (handles embedded quotes and trailing backslashes).
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Return true if the current process already holds elevated privileges.
#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()
        .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
}

/// Execute a patcher operation directly inside this process (used both for non-protected paths
/// and inside the short-lived elevated `_uac-worker` subprocess).
pub fn execute_patch_op_direct(
    op: PatchOp,
    kind: TargetKind,
    path: &Path,
    force: bool,
) -> patcher_core::Result<PatchReport> {
    match op {
        PatchOp::Patch => apply_eligibility_patch(kind, path, force),
        PatchOp::Orchestrator => apply_orchestrator_unlock(kind, path),
        PatchOp::Restore => restore_target_with_force(kind, path, force),
    }
}

/// On-demand UAC privilege boundary:
/// 1. Attempts the patch write directly first (many `%LOCALAPPDATA%` installs need NO UAC at all!).
/// 2. Only when `PermissionDenied` occurs on Windows and the process is not elevated, launches
///    a short-lived elevated `agdeck.exe _uac-worker` via `ShellExecuteExW("runas")`, waits with a
///    bounded timeout, checks exit code, and reads back the structured JSON result — never elevating TUI/Tray/APP.
pub fn run_patch_with_ondemand_uac(
    op: PatchOp,
    kind: TargetKind,
    override_path: Option<&str>,
    force: bool,
) -> Result<PatchReport> {
    let discovered = discover_target(kind, override_path)
        .ok_or_else(|| PatchError::TargetNotFound(kind.display_name().into()))?;
    // Canonicalize upfront so relative `--path` overrides remain valid if UAC resets CWD to System32.
    let path = std::fs::canonicalize(&discovered).unwrap_or(discovered);

    match execute_patch_op_direct(op, kind, &path, force) {
        Ok(report) => Ok(report),
        #[cfg(windows)]
        Err(err) if err.is_permission_denied() && !is_elevated() => {
            invoke_elevated_worker(op, kind, &path, force)
        }
        #[cfg(not(windows))]
        Err(err) if err.is_permission_denied() && !is_elevated() => {
            Err(crate::error::RuntimeError::Uac(format!(
                "Permission denied modifying {}. Re-run with sudo: `sudo agdeck patch {} --target {}`",
                path.display(),
                match op {
                    PatchOp::Patch => "apply",
                    PatchOp::Orchestrator => "orchestrator",
                    PatchOp::Restore => "restore",
                },
                kind.as_str()
            )))
        }
        Err(err) => Err(crate::error::RuntimeError::Patcher(err)),
    }
}

#[cfg(windows)]
fn resolve_cli_worker_exe() -> Result<PathBuf> {
    if let Ok(cur) = std::env::current_exe() {
        if let Some(found) = crate::tray::find_cli_exe_near(&cur) {
            return Ok(found);
        }
        // Support renamed agdeck binaries (e.g., agdeck-win64.exe) when not running from tray/patcher.
        let fname = cur
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !fname.contains("tray") && !fname.contains("patcher") && cur.is_file() {
            return Ok(cur);
        }
    }
    Err(RuntimeError::Uac(
        "agdeck.exe not found next to or above current executable; cannot launch elevated UAC worker".into(),
    ))
}

#[cfg(windows)]
struct TempDirGuard(PathBuf);
#[cfg(windows)]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(windows)]
struct ComGuard(bool);

#[cfg(windows)]
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                windows_sys::Win32::System::Com::CoUninitialize();
            }
        }
    }
}

#[cfg(windows)]
fn invoke_elevated_worker(
    op: PatchOp,
    kind: TargetKind,
    path: &Path,
    force: bool,
) -> Result<PatchReport> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx,
    };
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    const WORKER_TIMEOUT_MS: u32 = 300_000; // 5 minutes

    let worker_exe = resolve_cli_worker_exe()?;
    reject_symlink(&worker_exe)?;

    // Create a private per-invocation directory under `%TEMP%` (with tightened ACL) to harden against
    // symlink planting in shared `%TEMP%`.
    let run_dir = std::env::temp_dir().join(format!("agdeck-uac-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&run_dir)?;
    let _cleanup = TempDirGuard(run_dir.clone());
    app_core::paths::tighten_windows_acl(&run_dir);
    let result_file = run_dir.join("result.json");

    // Strip Win32 extended-length prefix `\\?\` when passing path to CLI worker.
    let path_str = path.display().to_string();
    let clean_path = path_str.strip_prefix(r"\\?\").unwrap_or(&path_str);

    // Use `--flag=value` syntax so paths starting with `-` never confuse clap.
    let mut args = vec![
        "_uac-worker".to_string(),
        format!("--op={}", op.as_str()),
        format!("--target={}", kind.as_str()),
        format!("--path={clean_path}"),
        format!("--result-file={}", result_file.display()),
    ];
    if let Ok(home) = app_core::paths::user_home_dir() {
        args.push(format!("--user-home={}", home.display()));
    }
    if force {
        args.push("--force".to_string());
    }
    let params = args
        .iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ");

    let wide = |s: &str| -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let verb_w = wide("runas");
    let file_w = wide(&worker_exe.display().to_string());
    let params_w = wide(&params);

    let hr_com = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };
    let _com_guard = ComGuard(hr_com == 0 || hr_com == 1);

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = verb_w.as_ptr();
    sei.lpFile = file_w.as_ptr();
    sei.lpParameters = params_w.as_ptr();
    sei.nShow = SW_HIDE;

    let launched = unsafe { ShellExecuteExW(&mut sei) };
    if launched == 0 {
        return Err(RuntimeError::Uac(format!(
            "UAC elevation cancelled or failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if sei.hProcess.is_null() {
        return Err(RuntimeError::Uac(
            "UAC shell launched without a waitable process handle".into(),
        ));
    }

    let (wait_rc, exit_code) = unsafe {
        let w = WaitForSingleObject(sei.hProcess, WORKER_TIMEOUT_MS);
        let mut code: u32 = u32::MAX;
        if w == WAIT_OBJECT_0 {
            let _ = GetExitCodeProcess(sei.hProcess, &mut code);
        }
        CloseHandle(sei.hProcess);
        (w, code)
    };

    if wait_rc == WAIT_TIMEOUT {
        return Err(RuntimeError::Uac(
            "Elevated UAC worker timed out after 5 minutes".into(),
        ));
    }
    if wait_rc != WAIT_OBJECT_0 {
        return Err(RuntimeError::Uac(format!(
            "WaitForSingleObject failed on elevated worker (rc={wait_rc}, os_err={})",
            std::io::Error::last_os_error()
        )));
    }

    if std::fs::symlink_metadata(&result_file).is_ok() {
        reject_symlink(&result_file)?;
    }
    let raw = std::fs::read_to_string(&result_file).map_err(|_| {
        RuntimeError::Uac(format!(
            "Elevated worker exited (code {exit_code}) without writing a result file"
        ))
    })?;

    let env: UacWorkerEnvelope = serde_json::from_str(&raw)?;
    if env.ok
        && let Some(report) = env.report
    {
        return Ok(report);
    }
    Err(RuntimeError::Uac(env.error.unwrap_or_else(|| {
        format!("Unknown error in elevated worker (exit code {exit_code})")
    })))
}
