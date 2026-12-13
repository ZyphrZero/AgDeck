use crate::launcher::LaunchTarget;
use proxy_core::win_tcp::find_running_processes;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ProcSnapshotEntry {
    pub pid: u32,
    pub ppid: u32,
    pub is_stopped: bool,
    pub name_lower: String,
    pub exe_path: Option<PathBuf>,
    pub args_lower: String,
}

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
    ok != 0 && sid == my_sid
}

#[cfg(not(windows))]
fn pid_in_current_session(_pid: u32) -> bool {
    true
}

#[cfg(windows)]
pub fn snapshot_process_tree() -> Vec<ProcSnapshotEntry> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let mut out = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
    while ok != 0 {
        let pid = entry.th32ProcessID;
        let ppid = entry.th32ParentProcessID;
        if pid != 0 && pid_in_current_session(pid) {
            let nul = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
            let name_lower = name.to_ascii_lowercase();
            let exe_path =
                proxy_core::win_tcp::process_identity(pid).map(|(p, _)| PathBuf::from(p));
            out.push(ProcSnapshotEntry {
                pid,
                ppid,
                is_stopped: false,
                name_lower,
                exe_path,
                args_lower: String::new(),
            });
        }
        ok = unsafe { Process32NextW(snap, &mut entry) };
    }
    unsafe {
        CloseHandle(snap);
    }
    out
}

#[cfg(target_os = "linux")]
pub fn snapshot_process_tree() -> Vec<ProcSnapshotEntry> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let Ok(stat_raw) = std::fs::read_to_string(proc_dir.join("stat")) else {
            continue;
        };
        // Format: `<pid> (<comm>) <state> <ppid> ...` where `<comm>` may contain spaces/parens.
        let Some(rparen) = stat_raw.rfind(')') else {
            continue;
        };
        let lparen = stat_raw.find('(').unwrap_or(0);
        let comm_name = stat_raw
            .get(lparen + 1..rparen)
            .unwrap_or("")
            .to_ascii_lowercase();
        let rest = stat_raw.get(rparen + 1..).unwrap_or("").trim_start();
        let mut fields = rest.split_whitespace();
        let state_str = fields.next().unwrap_or("");
        let ppid = fields
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let is_stopped = state_str.starts_with('T') || state_str.starts_with('t');

        let exe_path = std::fs::read_link(proc_dir.join("exe")).ok();
        let cmd_raw = std::fs::read(proc_dir.join("cmdline")).unwrap_or_default();
        let cmd_parts: Vec<String> = cmd_raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        let argv0_base = cmd_parts
            .first()
            .and_then(|a| Path::new(a).file_name())
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase);
        let exe_base = exe_path
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase);
        let name_lower = exe_base
            .or(argv0_base)
            .filter(|s| !s.is_empty())
            .unwrap_or(comm_name);
        let args_lower = cmd_parts.join(" ").to_ascii_lowercase();

        out.push(ProcSnapshotEntry {
            pid,
            ppid,
            is_stopped,
            name_lower,
            exe_path,
            args_lower,
        });
    }
    out
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn snapshot_process_tree() -> Vec<ProcSnapshotEntry> {
    use std::process::{Command, Stdio};

    let Ok(comm_out) = Command::new("ps")
        .args(["-axo", "pid=,ppid=,state=,comm="])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !comm_out.status.success() {
        return Vec::new();
    }

    let mut args_map: HashMap<u32, String> = HashMap::new();
    if let Ok(args_out) = Command::new("ps")
        .args(["-axo", "pid=,args="])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        && args_out.status.success()
    {
        for line in String::from_utf8_lossy(&args_out.stdout).lines() {
            let trimmed = line.trim_start();
            let Some(ws) = trimmed.find(char::is_whitespace) else {
                continue;
            };
            if let Ok(pid) = trimmed[..ws].parse::<u32>() {
                args_map.insert(pid, trimmed[ws..].trim().to_ascii_lowercase());
            }
        }
    }

    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&comm_out.stdout).lines() {
        let trimmed = line.trim_start();
        let Some(ws1) = trimmed.find(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = trimmed[..ws1].parse::<u32>() else {
            continue;
        };
        let after_pid = trimmed[ws1..].trim_start();
        let Some(ws2) = after_pid.find(char::is_whitespace) else {
            continue;
        };
        let Ok(ppid) = after_pid[..ws2].parse::<u32>() else {
            continue;
        };
        let after_ppid = after_pid[ws2..].trim_start();
        let Some(ws3) = after_ppid.find(char::is_whitespace) else {
            continue;
        };
        let state = &after_ppid[..ws3];
        let comm = after_ppid[ws3..].trim();
        if comm.is_empty() {
            continue;
        }
        let is_stopped = state.starts_with('T') || state.starts_with('t');
        let path = PathBuf::from(comm);
        let name_lower = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(comm)
            .to_ascii_lowercase();
        let exe_path = path.is_absolute().then_some(path);
        let args_lower = args_map.remove(&pid).unwrap_or_default();

        out.push(ProcSnapshotEntry {
            pid,
            ppid,
            is_stopped,
            name_lower,
            exe_path,
            args_lower,
        });
    }
    out
}

#[cfg(not(any(windows, unix)))]
pub fn snapshot_process_tree() -> Vec<ProcSnapshotEntry> {
    Vec::new()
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
    let Some(pp) = proc_path else {
        return false;
    };
    let p_low = normalize_win_path(pp);
    let e_low = normalize_win_path(exp);
    if p_low == e_low {
        return true;
    }
    if let Some(parent) = exp.parent() {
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

/// Narrow classifier for `language_server` / `agy` backend subprocesses
/// (`language_server`, `language_server.exe`, `language_server_macos_arm`, `agy`, `agy.exe`).
pub fn is_language_server_binary(name_lower: &str, exe_path: Option<&Path>) -> bool {
    let exe_low = exe_path.map(normalize_win_path).unwrap_or_default();
    name_lower.contains("language_server")
        || exe_low.contains("language_server")
        || name_lower == "agy"
        || name_lower == "agy.exe"
        || exe_low.ends_with("\\agy")
        || exe_low.ends_with("\\agy.exe")
}

/// True if the process is AgDeck itself or another account manager tool (must NEVER be killed).
pub fn is_manager_or_agdeck_process(name_lower: &str, exe_path: Option<&Path>) -> bool {
    let exe_low = exe_path.map(normalize_win_path).unwrap_or_default();
    name_lower.starts_with("agdeck")
        || name_lower.starts_with("ag-cli")
        || name_lower.starts_with("ag-tray")
        || name_lower.starts_with("ag-patcher")
        || name_lower.contains("antigravity-manager")
        || name_lower.contains("antigravity_tools")
        || name_lower.contains("antigravity tools")
        || exe_low.contains("antigravity-manager")
        || exe_low.contains("antigravity tools")
}

/// True if the process is an Electron child/helper/crashpad/language_server process rather than the
/// main GUI root supervisor process.
pub fn is_electron_helper_or_child(entry: &ProcSnapshotEntry) -> bool {
    if is_language_server_binary(&entry.name_lower, entry.exe_path.as_deref()) {
        return true;
    }
    let exe_low = entry
        .exe_path
        .as_deref()
        .map(normalize_win_path)
        .unwrap_or_default();
    entry.args_lower.contains("--type=")
        || entry.name_lower.contains("helper")
        || entry.name_lower.contains("crashpad")
        || entry.name_lower.contains("renderer")
        || entry.name_lower.contains("gpu")
        || entry.name_lower.contains("utility")
        || entry.name_lower.contains("plugin")
        || entry.name_lower.contains("sandbox")
        || exe_low.contains(".app\\contents\\frameworks\\")
}

fn is_ide_install_path(exe_path: Option<&Path>) -> bool {
    let Some(p) = exe_path else {
        return false;
    };
    let low = normalize_win_path(p);
    low.contains("antigravity ide")
        || low.contains("antigravity-ide")
        || low.contains("antigravity_ide")
        || low.contains("antigravityide")
}

fn is_classic_app_install_path(exe_path: Option<&Path>) -> bool {
    let Some(p) = exe_path else {
        return false;
    };
    let low = normalize_win_path(p);
    low.contains("antigravity") && !is_ide_install_path(Some(p))
}

pub(crate) fn find_app_gui_pids_in_snapshot(
    snap: &[ProcSnapshotEntry],
    app_exe: Option<&Path>,
) -> Vec<u32> {
    let candidates: Vec<&ProcSnapshotEntry> = snap
        .iter()
        .filter(|e| {
            if is_manager_or_agdeck_process(&e.name_lower, e.exe_path.as_deref())
                || is_electron_helper_or_child(e)
            {
                return false;
            }
            let name_ok = e.name_lower == "antigravity" || e.name_lower == "antigravity.exe";
            if !name_ok {
                return false;
            }
            if app_exe.is_some() {
                path_matches_dir_or_file(e.exe_path.as_ref(), app_exe)
            } else {
                e.exe_path
                    .as_deref()
                    .is_none_or(|p| is_classic_app_install_path(Some(p)))
            }
        })
        .collect();

    // On Windows (where command-line `--type=` is not read in snapshot), filter out child
    // Electron workers whose `ppid` is another matching `Antigravity.exe` root PID!
    let candidate_set: HashSet<u32> = candidates.iter().map(|e| e.pid).collect();
    candidates
        .into_iter()
        .filter(|e| !candidate_set.contains(&e.ppid))
        .map(|e| e.pid)
        .collect()
}

pub(crate) fn find_ide_pids_in_snapshot(
    snap: &[ProcSnapshotEntry],
    ide_exe: Option<&Path>,
) -> Vec<u32> {
    let allow_antigravity_name = ide_exe.is_none()
        || ide_exe
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                n.eq_ignore_ascii_case("Antigravity.exe") || n.eq_ignore_ascii_case("Antigravity")
            });

    let candidates: Vec<&ProcSnapshotEntry> = snap
        .iter()
        .filter(|e| {
            if is_manager_or_agdeck_process(&e.name_lower, e.exe_path.as_deref())
                || is_electron_helper_or_child(e)
            {
                return false;
            }
            let explicit_ide_name = e.name_lower == "antigravity ide"
                || e.name_lower == "antigravity ide.exe"
                || e.name_lower == "antigravity-ide"
                || e.name_lower == "antigravity-ide.exe";
            let shared_name = allow_antigravity_name
                && (e.name_lower == "antigravity" || e.name_lower == "antigravity.exe");
            if !explicit_ide_name && !shared_name {
                return false;
            }
            if ide_exe.is_some() {
                path_matches_dir_or_file(e.exe_path.as_ref(), ide_exe)
            } else if explicit_ide_name {
                true
            } else {
                is_ide_install_path(e.exe_path.as_deref())
            }
        })
        .collect();

    let candidate_set: HashSet<u32> = candidates.iter().map(|e| e.pid).collect();
    candidates
        .into_iter()
        .filter(|e| !candidate_set.contains(&e.ppid))
        .map(|e| e.pid)
        .collect()
}

/// Walk the process tree downward from `roots` and return all descendant `language_server*` / `agy`
/// subprocess PIDs (`Antigravity-Manager` `#3503` race-free target-isolated locator).
pub fn language_server_pids_from_roots(snap: &[ProcSnapshotEntry], roots: &[u32]) -> Vec<u32> {
    if roots.is_empty() {
        return Vec::new();
    }
    let mut children_by_ppid: HashMap<u32, Vec<&ProcSnapshotEntry>> = HashMap::new();
    for entry in snap {
        children_by_ppid.entry(entry.ppid).or_default().push(entry);
    }

    let mut visited: HashSet<u32> = roots.iter().copied().collect();
    let mut frontier: Vec<u32> = roots.to_vec();
    let mut ls_pids = Vec::new();

    while let Some(parent) = frontier.pop() {
        if let Some(kids) = children_by_ppid.get(&parent) {
            for kid in kids {
                if visited.insert(kid.pid) {
                    frontier.push(kid.pid);
                    if !is_manager_or_agdeck_process(&kid.name_lower, kid.exe_path.as_deref())
                        && is_language_server_binary(&kid.name_lower, kid.exe_path.as_deref())
                    {
                        ls_pids.push(kid.pid);
                    }
                }
            }
        }
    }
    ls_pids
}

/// Return PIDs in the current session for Antigravity APP main GUI root processes matching `app_exe`.
pub fn find_app_gui_pids(app_exe: Option<&Path>) -> Vec<u32> {
    let snap = snapshot_process_tree();
    find_app_gui_pids_in_snapshot(&snap, app_exe)
}

/// Return PIDs in the current session for Antigravity IDE main GUI root processes matching `ide_exe`.
pub fn find_ide_pids(ide_exe: Option<&Path>) -> Vec<u32> {
    let snap = snapshot_process_tree();
    find_ide_pids_in_snapshot(&snap, ide_exe)
}

/// Return language server (`language_server*` / descendant `agy --hub`) PIDs belonging to `target`.
pub fn find_target_language_server_pids(
    target: LaunchTarget,
    target_exe: Option<&Path>,
) -> Vec<u32> {
    if target == LaunchTarget::Cli {
        return Vec::new();
    }
    let snap = snapshot_process_tree();
    let roots = match target {
        LaunchTarget::App => find_app_gui_pids_in_snapshot(&snap, target_exe),
        LaunchTarget::Ide => find_ide_pids_in_snapshot(&snap, target_exe),
        LaunchTarget::Cli => Vec::new(),
    };
    let mut ls_pids = language_server_pids_from_roots(&snap, &roots);

    // Also pick up any orphan `language_server*` inside the target's install directory.
    for entry in &snap {
        if ls_pids.contains(&entry.pid)
            || is_manager_or_agdeck_process(&entry.name_lower, entry.exe_path.as_deref())
            || !entry.name_lower.contains("language_server")
        {
            continue;
        }
        let matches_install = if target_exe.is_some() {
            path_matches_dir_or_file(entry.exe_path.as_ref(), target_exe)
        } else if target == LaunchTarget::Ide {
            is_ide_install_path(entry.exe_path.as_deref())
        } else {
            is_classic_app_install_path(entry.exe_path.as_deref())
        };
        if matches_install {
            ls_pids.push(entry.pid);
        }
    }
    ls_pids
}

/// Return PIDs in the current session for `language_server` / descendant `agy` belonging to Classic APP.
pub fn find_app_language_server_pids(app_exe: Option<&Path>) -> Vec<u32> {
    find_target_language_server_pids(LaunchTarget::App, app_exe)
}

/// Return PIDs of standalone interactive `agy` CLI sessions (excluding `agy --hub` language server
/// descendants of Classic APP or Antigravity IDE, and excluding AgDeck itself).
pub fn find_standalone_agy_cli_pids() -> Vec<u32> {
    let snap = snapshot_process_tree();
    let mut gui_roots = find_app_gui_pids_in_snapshot(&snap, None);
    gui_roots.extend(find_ide_pids_in_snapshot(&snap, None));
    let descendant_ls: HashSet<u32> = language_server_pids_from_roots(&snap, &gui_roots)
        .into_iter()
        .collect();

    snap.into_iter()
        .filter(|e| {
            (e.name_lower == "agy" || e.name_lower == "agy.exe")
                && !descendant_ls.contains(&e.pid)
                && !e.args_lower.contains("--hub")
                && !e.args_lower.contains("language_server")
        })
        .map(|e| e.pid)
        .collect()
}

/// Terminate suspended (`Ctrl+Z`, state `'T'`) standalone `agy` sibling processes in the current
/// parent shell on Unix so resuming with `fg` after `agdeck account switch --target cli` cannot
/// resurrect a stale-credential CLI session (`Antigravity-Manager` `cli_handler.rs` parity).
pub fn cleanup_suspended_agy_in_parent_shell() -> Vec<u32> {
    #[cfg(unix)]
    {
        let my_pid = std::process::id();
        let snap = snapshot_process_tree();
        let Some(me) = snap.iter().find(|e| e.pid == my_pid) else {
            return Vec::new();
        };
        if me.ppid <= 1 {
            return Vec::new();
        }
        let mut cleaned = Vec::new();
        for entry in &snap {
            if entry.ppid == me.ppid
                && entry.pid != my_pid
                && entry.is_stopped
                && entry.name_lower == "agy"
                && !entry.args_lower.contains("--hub")
            {
                let _ = proxy_core::win_tcp::kill_pid(entry.pid);
                cleaned.push(entry.pid);
            }
        }
        cleaned
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

/// Ensure Antigravity log directories exist across platforms before launching GUI targets
/// (`Antigravity-Manager` Fixes #4057: prevents `ENOENT language_server.log` crash on startup).
pub fn ensure_antigravity_log_directories() {
    #[cfg(unix)]
    let Ok(home) = app_core::paths::user_home_dir() else {
        return;
    };
    #[cfg(target_os = "macos")]
    {
        let _ = std::fs::create_dir_all(home.join("Library/Logs/Antigravity"));
        let _ = std::fs::create_dir_all(home.join("Library/Logs/Antigravity IDE"));
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            let base = PathBuf::from(appdata);
            let _ = std::fs::create_dir_all(base.join("Antigravity/logs"));
            let _ = std::fs::create_dir_all(base.join("Antigravity IDE/logs"));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::fs::create_dir_all(home.join(".config/Antigravity/logs"));
        let _ = std::fs::create_dir_all(home.join(".config/Antigravity IDE/logs"));
        let _ = std::fs::create_dir_all(home.join(".local/share/Antigravity/logs"));
        let _ = std::fs::create_dir_all(home.join(".local/state/Antigravity/logs"));
    }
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
        || !find_target_language_server_pids(LaunchTarget::Ide, None).is_empty()
}

#[cfg(windows)]
fn send_taskkill_pid(pid: u32, force: bool, tree: bool) -> bool {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let pid_s = pid.to_string();
    let mut args = vec!["/PID", pid_s.as_str()];
    if force {
        args.push("/F");
    }
    if tree {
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

/// Gracefully close GUI root PIDs (`WM_CLOSE` on Windows, `SIGTERM` on macOS/Linux) and wait up to `wait_secs`.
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
        let _ = send_taskkill_pid(pid, false, false);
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
        std::thread::sleep(Duration::from_millis(150));
    }
    query_all().is_empty()
}

/// Force-terminate a specific set of subprocess PIDs (without `/T` tree kill when targeting individual
/// `language_server` children, or via `kill -9` on Unix) and wait until `query_remaining` is empty.
pub fn force_kill_matching_subprocesses(query: impl Fn() -> Vec<u32>, wait_secs: u64) -> bool {
    let pids = query();
    if pids.is_empty() {
        return true;
    }
    for pid in pids {
        #[cfg(windows)]
        {
            if !send_taskkill_pid(pid, true, false) {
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
        std::thread::sleep(Duration::from_millis(100));
    }
    query().is_empty()
}

/// Force-terminate all PIDs returned by `query` (including process tree on Windows) and verify exit.
pub fn force_kill_matching(query: impl Fn() -> Vec<u32>, wait_secs: u64) -> bool {
    let pids = query();
    if pids.is_empty() {
        return true;
    }
    for pid in pids {
        #[cfg(windows)]
        {
            if !send_taskkill_pid(pid, true, true) {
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
        std::thread::sleep(Duration::from_millis(150));
    }
    query().is_empty()
}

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
        || {
            let mut v = find_ide_pids(ide_exe);
            v.extend(find_target_language_server_pids(LaunchTarget::Ide, ide_exe));
            v
        },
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

/// Fast 100ms polling up to `wait_secs` for the target GUI supervisor (`App` or `Ide`) to respawn
/// a fresh descendant `language_server*` / `agy` subprocess whose PID is not in `excluded_pids`.
pub fn wait_for_target_language_server_respawn_excluding(
    target: LaunchTarget,
    target_exe: Option<&Path>,
    wait_secs: u64,
    excluded_pids: &[u32],
) -> bool {
    if target == LaunchTarget::Cli {
        return false;
    }
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
        let snap = snapshot_process_tree();
        let roots = match target {
            LaunchTarget::App => find_app_gui_pids_in_snapshot(&snap, target_exe),
            LaunchTarget::Ide => find_ide_pids_in_snapshot(&snap, target_exe),
            LaunchTarget::Cli => Vec::new(),
        };
        if roots.is_empty() {
            return false;
        }
        let current = language_server_pids_from_roots(&snap, &roots);
        if current.iter().any(|pid| !excluded_pids.contains(pid)) {
            return true;
        }
    }
    false
}

/// Wait up to `wait_secs` for the Antigravity APP supervisor to respawn a fresh `language_server`
/// process whose PID is not in `excluded_pids`.
pub fn wait_for_language_server_respawn_excluding(
    app_exe: Option<&Path>,
    wait_secs: u64,
    excluded_pids: &[u32],
) -> bool {
    wait_for_target_language_server_respawn_excluding(
        LaunchTarget::App,
        app_exe,
        wait_secs,
        excluded_pids,
    )
}
