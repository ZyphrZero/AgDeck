use proxy_core::win_tcp::find_running_processes;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn ProcessIdToSessionId(dwProcessId: u32, pSessionId: *mut u32) -> i32;
}

#[cfg(windows)]
fn current_session_id() -> Option<u32> {
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    let mut sid: u32 = 0;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    (ok != 0).then_some(sid)
}

#[cfg(windows)]
fn pid_in_current_session(pid: u32) -> bool {
    let Some(my_sid) = current_session_id() else {
        return true;
    };
    let mut sid: u32 = 0;
    let ok = unsafe { ProcessIdToSessionId(pid, &mut sid) };
    // Fail-closed on inaccessible foreign-session processes so other RDP/elevated sessions
    // never block or get targeted by current-user actions.
    ok != 0 && sid == my_sid
}

#[cfg(not(windows))]
fn pid_in_current_session(_pid: u32) -> bool {
    true
}

fn normalize_win_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

pub(crate) fn path_matches_dir_or_file(
    proc_path: Option<&PathBuf>,
    expected_exe: Option<&Path>,
) -> bool {
    let Some(exp) = expected_exe else {
        return true;
    };
    // When we know the exact install path to scope against, fail-closed on inaccessible processes
    // whose image path could not be queried.
    let Some(pp) = proc_path else {
        return false;
    };
    let p_low = normalize_win_path(pp);
    let e_low = normalize_win_path(exp);
    if p_low == e_low {
        return true;
    }
    if let Some(parent) = exp.parent() {
        // On macOS `.app` bundles (`.../Contents/MacOS/Antigravity`), `language_server` lives
        // under sibling `.../Contents/Resources/bin/`, so scope to `Contents/` when present.
        let scope_dir = if parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("MacOS"))
            && parent
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("Contents"))
        {
            parent.parent().unwrap_or(parent)
        } else {
            parent
        };
        let d_low = normalize_win_path(scope_dir);
        if !d_low.is_empty() && (p_low == d_low || p_low.starts_with(&format!("{d_low}\\"))) {
            return true;
        }
    }
    false
}

/// Return PIDs in the current session for Antigravity APP main GUI (`Antigravity.exe`) matching `app_exe`.
pub fn find_app_gui_pids(app_exe: Option<&Path>) -> Vec<u32> {
    find_running_processes(&["Antigravity"])
        .into_iter()
        .filter(|(pid, p)| {
            pid_in_current_session(*pid) && path_matches_dir_or_file(p.as_ref(), app_exe)
        })
        .map(|(pid, _)| pid)
        .collect()
}

/// Return PIDs in the current session for `language_server.exe` belonging to `app_exe`'s install tree (if known).
pub fn find_app_language_server_pids(app_exe: Option<&Path>) -> Vec<u32> {
    find_running_processes(&["language_server"])
        .into_iter()
        .filter(|(pid, p)| {
            pid_in_current_session(*pid) && path_matches_dir_or_file(p.as_ref(), app_exe)
        })
        .map(|(pid, _)| pid)
        .collect()
}

/// Return PIDs in the current session for Antigravity IDE matching `ide_exe` (supports both `Antigravity IDE.exe` and `Antigravity.exe` under IDE dir).
pub fn find_ide_pids(ide_exe: Option<&Path>) -> Vec<u32> {
    let mut names = vec!["Antigravity IDE", "antigravity-ide"];
    if ide_exe
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| {
            n.eq_ignore_ascii_case("Antigravity.exe") || n.eq_ignore_ascii_case("Antigravity")
        })
    {
        names.push("Antigravity");
    }
    find_running_processes(&names)
        .into_iter()
        .filter(|(pid, p)| {
            pid_in_current_session(*pid) && path_matches_dir_or_file(p.as_ref(), ide_exe)
        })
        .map(|(pid, _)| pid)
        .collect()
}

pub fn is_antigravity_app_gui_running(app_exe: Option<&Path>) -> bool {
    !find_app_gui_pids(app_exe).is_empty()
}

pub fn is_antigravity_app_running_at(app_exe: Option<&Path>) -> bool {
    !find_app_gui_pids(app_exe).is_empty() || !find_app_language_server_pids(app_exe).is_empty()
}

pub fn is_antigravity_ide_running_at(ide_exe: Option<&Path>) -> bool {
    !find_ide_pids(ide_exe).is_empty()
}

pub fn is_antigravity_app_running() -> bool {
    is_antigravity_app_running_at(None)
}

pub fn is_antigravity_ide_running() -> bool {
    is_antigravity_ide_running_at(None)
}

pub fn is_language_server_running() -> bool {
    !find_app_language_server_pids(None).is_empty()
}

#[cfg(windows)]
fn send_taskkill_pid(pid: u32, force: bool) -> bool {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let pid_s = pid.to_string();
    let mut args = vec!["/PID", pid_s.as_str()];
    if force {
        args.push("/F");
        args.push("/T");
    }
    Command::new("taskkill")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success())
}

/// Gracefully close GUI PIDs (`WM_CLOSE`) and wait up to `wait_secs`. Skips waiting if no GUI PID exists.
pub fn stop_pids_graceful(
    query_gui: impl Fn() -> Vec<u32>,
    query_all: impl Fn() -> Vec<u32>,
    wait_secs: u64,
) -> bool {
    let gui_pids = query_gui();
    if gui_pids.is_empty() {
        return query_all().is_empty();
    }
    #[cfg(windows)]
    for pid in gui_pids {
        let _ = send_taskkill_pid(pid, false);
    }
    #[cfg(unix)]
    for pid in gui_pids {
        let _ = proxy_core::win_tcp::kill_pid_graceful(pid);
    }
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    while Instant::now() < deadline {
        if query_all().is_empty() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    query_all().is_empty()
}

/// Force-terminate all PIDs returned by `query` and verify they actually exit within `wait_secs`.
pub fn force_kill_matching(query: impl Fn() -> Vec<u32>, wait_secs: u64) -> bool {
    let pids = query();
    if pids.is_empty() {
        return true;
    }
    for pid in pids {
        #[cfg(windows)]
        {
            if !send_taskkill_pid(pid, true) {
                let _ = proxy_core::win_tcp::kill_pid(pid);
            }
        }
        #[cfg(not(windows))]
        {
            let _ = proxy_core::win_tcp::kill_pid(pid);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    while Instant::now() < deadline {
        if query().is_empty() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    query().is_empty()
}

/// Ask Antigravity APP main windows to close gracefully (`WM_CLOSE`) and wait up to `wait_secs`.
pub fn stop_antigravity_graceful_at(app_exe: Option<&Path>, wait_secs: u64) -> bool {
    stop_pids_graceful(
        || find_app_gui_pids(app_exe),
        || {
            let mut v = find_app_gui_pids(app_exe);
            v.extend(find_app_language_server_pids(app_exe));
            v
        },
        wait_secs,
    )
}

pub fn stop_antigravity_graceful(wait_secs: u64) -> bool {
    stop_antigravity_graceful_at(None, wait_secs)
}

pub fn stop_antigravity_ide_graceful_at(ide_exe: Option<&Path>, wait_secs: u64) -> bool {
    stop_pids_graceful(
        || find_ide_pids(ide_exe),
        || find_ide_pids(ide_exe),
        wait_secs,
    )
}

pub fn force_kill_image(image_name_no_ext: &str, wait_secs: u64) -> bool {
    force_kill_matching(
        || {
            find_running_processes(&[image_name_no_ext])
                .into_iter()
                .filter(|(pid, _)| pid_in_current_session(*pid))
                .map(|(pid, _)| pid)
                .collect()
        },
        wait_secs,
    )
}

/// Wait up to `wait_secs` for the Antigravity APP supervisor to respawn a fresh `language_server`
/// process whose PID is not in `excluded_pids`. Returns `false` if GUI exited or timeout expired.
pub fn wait_for_language_server_respawn_excluding(
    app_exe: Option<&Path>,
    wait_secs: u64,
    excluded_pids: &[u32],
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    while Instant::now() < deadline {
        if find_app_gui_pids(app_exe).is_empty() {
            return false;
        }
        let current = find_app_language_server_pids(app_exe);
        if current.iter().any(|pid| !excluded_pids.contains(pid)) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    false
}
