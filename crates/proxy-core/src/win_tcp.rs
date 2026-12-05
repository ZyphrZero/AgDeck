use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Fast TCP connect check with a shared overall deadline across all resolved addresses.
pub fn is_port_open(host: &str, port: u16, timeout_ms: u64) -> bool {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.is_empty() || port == 0 {
        return false;
    }
    let addr_str = if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    };
    let Ok(addrs) = addr_str.to_socket_addrs() else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
    for addr in addrs {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        if TcpStream::connect_timeout(&addr, remaining).is_ok() {
            return true;
        }
    }
    false
}

pub fn is_local_port_open(port: u16, timeout_ms: u64) -> bool {
    if port == 0 {
        return false;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)).is_ok()
}

/// Query the Windows kernel TCP listener table (`GetExtendedTcpTable`) for PIDs listening on
/// `127.0.0.1:<port>`, `0.0.0.0:<port>`, or `[::]:<port>` with retry on `ERROR_INSUFFICIENT_BUFFER`.
#[cfg(windows)]
pub fn local_listener_pids(port: u16) -> Vec<u32> {
    use std::collections::BTreeSet;
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    if port == 0 {
        return Vec::new();
    }

    fn decode_port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    /// Returns `(4-byte-aligned backing words, valid byte length >= 4)`.
    fn fetch_table(family: u32) -> Option<(Vec<u32>, usize)> {
        let mut size: u32 = 0;
        unsafe {
            let ret = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                family,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            );
            if ret != 0 && ret != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            for _ in 0..3 {
                if size < 4 {
                    return None;
                }
                let byte_cap = (size as usize).saturating_add(1024);
                let word_len = byte_cap.div_ceil(4);
                let mut words = vec![0u32; word_len];
                let Ok(mut cap) = u32::try_from(word_len.saturating_mul(4)) else {
                    return None;
                };
                let r = GetExtendedTcpTable(
                    words.as_mut_ptr() as *mut _,
                    &mut cap,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                );
                if r == 0 {
                    let valid_bytes = (cap as usize).min(words.len() * 4);
                    if valid_bytes < 4 {
                        return None;
                    }
                    return Some((words, valid_bytes));
                }
                if r == ERROR_INSUFFICIENT_BUFFER {
                    size = cap;
                    continue;
                }
                return None;
            }
        }
        None
    }

    let mut pids = BTreeSet::new();

    if let Some((words, valid_bytes)) = fetch_table(AF_INET as u32) {
        let base = words.as_ptr() as *const u8;
        let count = words[0] as usize;
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        for i in 0..count {
            let Some(off) = i.checked_mul(row_size).and_then(|v| v.checked_add(4)) else {
                break;
            };
            if off.saturating_add(row_size) > valid_bytes {
                break;
            }
            let row =
                unsafe { std::ptr::read_unaligned(base.add(off) as *const MIB_TCPROW_OWNER_PID) };
            if decode_port(row.dwLocalPort) == port {
                let ip = std::net::Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                if ip.is_loopback() || ip.is_unspecified() {
                    pids.insert(row.dwOwningPid);
                }
            }
        }
    }

    if let Some((words, valid_bytes)) = fetch_table(AF_INET6 as u32) {
        let base = words.as_ptr() as *const u8;
        let count = words[0] as usize;
        let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        for i in 0..count {
            let Some(off) = i.checked_mul(row_size).and_then(|v| v.checked_add(4)) else {
                break;
            };
            if off.saturating_add(row_size) > valid_bytes {
                break;
            }
            let row =
                unsafe { std::ptr::read_unaligned(base.add(off) as *const MIB_TCP6ROW_OWNER_PID) };
            if decode_port(row.dwLocalPort) == port {
                let ip = std::net::Ipv6Addr::from(row.ucLocalAddr);
                if ip.is_loopback() || ip.is_unspecified() {
                    pids.insert(row.dwOwningPid);
                }
            }
        }
    }

    pids.into_iter().collect()
}

#[cfg(target_os = "linux")]
pub fn local_listener_pids(port: u16) -> Vec<u32> {
    use std::collections::BTreeSet;
    use std::process::{Command, Stdio};

    if port == 0 {
        return Vec::new();
    }
    let mut pids = BTreeSet::new();
    let sport = format!(":{port}");
    if let Ok(out) = Command::new("ss")
        .args(["-H", "-ltnp", "sport", "=", &sport])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            let local_addr = cols[3];
            let is_local_or_any = local_addr.starts_with("127.")
                || local_addr.starts_with("0.0.0.0:")
                || local_addr.starts_with("*:")
                || local_addr.starts_with("[::1]:")
                || local_addr.starts_with("[::]:")
                || local_addr.starts_with(":::");
            if !is_local_or_any {
                continue;
            }
            let mut rest = line;
            while let Some(idx) = rest.find("pid=") {
                rest = &rest[idx + 4..];
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(pid) = digits.parse::<u32>()
                    && pid > 0
                {
                    pids.insert(pid);
                }
            }
        }
        if !pids.is_empty() {
            return pids.into_iter().collect();
        }
    }
    lsof_listener_pids(port)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn local_listener_pids(port: u16) -> Vec<u32> {
    if port == 0 {
        return Vec::new();
    }
    lsof_listener_pids(port)
}

#[cfg(unix)]
fn lsof_listener_pids(port: u16) -> Vec<u32> {
    use std::collections::BTreeSet;
    use std::process::{Command, Stdio};

    let spec = format!("-iTCP:{port}");
    let Ok(out) = Command::new("lsof")
        .args(["-nP", &spec, "-sTCP:LISTEN", "-Fpn"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut pids = BTreeSet::new();
    let mut cur_pid: Option<u32> = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(p) = line.strip_prefix('p') {
            cur_pid = p.trim().parse::<u32>().ok().filter(|&v| v > 0);
        } else if let Some(n) = line.strip_prefix('n')
            && let Some(pid) = cur_pid
        {
            let addr = n.trim();
            let is_local_or_any = addr.starts_with("127.")
                || addr.starts_with("0.0.0.0:")
                || addr.starts_with("*:")
                || addr.starts_with("[::1]:")
                || addr.starts_with("[::]:")
                || addr.starts_with("localhost:");
            if is_local_or_any {
                pids.insert(pid);
            }
        }
    }
    pids.into_iter().collect()
}

#[cfg(not(any(windows, unix)))]
pub fn local_listener_pids(_port: u16) -> Vec<u32> {
    Vec::new()
}

/// Enumerate running Windows processes matching any base image name (case-insensitive, with or without `.exe`).
/// Returns `(pid, full_image_path_opt)` using ToolHelp32 — zero `tasklist.exe` spawning.
#[cfg(windows)]
pub fn find_running_processes(names: &[&str]) -> Vec<(u32, Option<PathBuf>)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let targets: Vec<String> = names
        .iter()
        .map(|n| {
            let low = n.to_ascii_lowercase();
            if low.ends_with(".exe") {
                low
            } else {
                format!("{low}.exe")
            }
        })
        .collect();

    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name =
                    String::from_utf16_lossy(&entry.szExeFile[..end]).to_ascii_lowercase();
                if targets.iter().any(|t| t == &exe_name) {
                    let pid = entry.th32ProcessID;
                    let path = process_identity(pid).map(|(p, _)| PathBuf::from(p));
                    out.push((pid, path));
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(unix)]
fn normalize_unix_proc_targets(names: &[&str]) -> Vec<String> {
    names
        .iter()
        .map(|n| {
            let low = n.to_ascii_lowercase();
            low.strip_suffix(".exe").unwrap_or(&low).to_string()
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub fn find_running_processes(names: &[&str]) -> Vec<(u32, Option<PathBuf>)> {
    let targets = normalize_unix_proc_targets(names);
    if targets.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Ok(pid) = fname.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let exe_path = std::fs::read_link(proc_dir.join("exe")).ok().map(|p| {
            let s = p.to_string_lossy();
            if let Some(clean) = s.strip_suffix(" (deleted)") {
                PathBuf::from(clean)
            } else {
                p
            }
        });
        let comm = std::fs::read_to_string(proc_dir.join("comm"))
            .ok()
            .map(|s| s.trim().to_ascii_lowercase());
        let exe_base = exe_path
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(|s| s.to_ascii_lowercase());
        let cmd_base = std::fs::read(proc_dir.join("cmdline"))
            .ok()
            .and_then(|raw| raw.split(|&b| b == 0).next().map(|s| s.to_vec()))
            .and_then(|arg0| String::from_utf8(arg0).ok())
            .and_then(|arg0| {
                PathBuf::from(arg0)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_ascii_lowercase())
            });

        let matched = targets.iter().any(|t| {
            exe_base.as_deref() == Some(t.as_str())
                || comm.as_deref() == Some(t.as_str())
                || cmd_base.as_deref() == Some(t.as_str())
        });
        if matched {
            out.push((pid, exe_path));
        }
    }
    out
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn find_running_processes(names: &[&str]) -> Vec<(u32, Option<PathBuf>)> {
    use std::process::{Command, Stdio};

    let targets = normalize_unix_proc_targets(names);
    if targets.is_empty() {
        return Vec::new();
    }
    let Ok(out) = Command::new("ps")
        .args(["-axo", "pid=,comm="])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim_start();
        let Some(ws) = trimmed.find(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = trimmed[..ws].parse::<u32>() else {
            continue;
        };
        let comm = trimmed[ws..].trim();
        if comm.is_empty() {
            continue;
        }
        let path = PathBuf::from(comm);
        let base = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(comm)
            .to_ascii_lowercase();
        if targets.iter().any(|t| t == &base) {
            let full = path.is_absolute().then_some(path);
            found.push((pid, full));
        }
    }
    found
}

#[cfg(not(any(windows, unix)))]
pub fn find_running_processes(_names: &[&str]) -> Vec<(u32, Option<PathBuf>)> {
    Vec::new()
}

#[cfg(windows)]
unsafe fn query_identity_on_handle(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Option<(String, u64)> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FILETIME, GetLastError};
    use windows_sys::Win32::System::Threading::{GetProcessTimes, QueryFullProcessImageNameW};

    let mut cap = 1024usize;
    let mut path_opt = None;
    while cap <= 32_768 {
        let mut buf = vec![0u16; cap];
        let mut len = buf.len() as u32;
        let ok_name = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        if ok_name != 0 {
            path_opt = Some(String::from_utf16_lossy(&buf[..len as usize]));
            break;
        }
        if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
            cap *= 2;
            continue;
        }
        return None;
    }
    let path = path_opt?;

    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = creation;
    let mut kernel = creation;
    let mut user = creation;
    let ok_time =
        unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok_time == 0 {
        return None;
    }
    let ticks = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    Some((path, ticks))
}

/// Inspect a Windows process's executable path and creation timestamp (100ns FILETIME ticks).
#[cfg(windows)]
pub fn process_identity(pid: u32) -> Option<(String, u64)> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let res = query_identity_on_handle(handle);
        CloseHandle(handle);
        res
    }
}

#[cfg(unix)]
const WINDOWS_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

#[cfg(target_os = "linux")]
pub fn process_identity(pid: u32) -> Option<(String, u64)> {
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    let exe = std::fs::read_link(proc_dir.join("exe")).ok().map(|p| {
        let s = p.to_string_lossy();
        s.strip_suffix(" (deleted)").unwrap_or(&s).to_string()
    })?;
    let stat_raw = std::fs::read_to_string(proc_dir.join("stat")).ok()?;
    let rparen = stat_raw.rfind(')')?;
    let after = stat_raw.get(rparen + 2..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // After `)` the fields start at field #3 (state), so field #22 (starttime) is index 19.
    let start_ticks: u64 = fields.get(19)?.parse().ok()?;

    let boot_secs: u64 = std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|raw| {
            raw.lines()
                .find_map(|l| l.strip_prefix("btime ")?.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let hz = if clk_tck > 0 { clk_tck as u128 } else { 100 };
    let since_boot_100ns = (u128::from(start_ticks) * 10_000_000u128) / hz;
    let unix_100ns = u128::from(boot_secs) * 10_000_000u128 + since_boot_100ns;
    let filetime = u128::from(WINDOWS_EPOCH_DIFF_100NS).saturating_add(unix_100ns);
    let ticks = u64::try_from(filetime).unwrap_or(u64::MAX);
    Some((exe, ticks))
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn process_identity(pid: u32) -> Option<(String, u64)> {
    use chrono::TimeZone;
    use std::process::{Command, Stdio};

    let out = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "lstart=,comm="])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    // `lstart` outputs 5 whitespace-separated fields (e.g. `Sat Dec  5 18:10:00 2026`),
    // followed by the full command path in `comm`.
    let mut parts = trimmed.split_whitespace();
    let f1 = parts.next()?;
    let f2 = parts.next()?;
    let f3 = parts.next()?;
    let f4 = parts.next()?;
    let f5 = parts.next()?;
    let lstart_str = format!("{f1} {f2} {f3} {f4} {f5}");

    // Locate where the 5th token ends in the original string to preserve spaces in the path.
    let mut pos = 0usize;
    for _ in 0..5 {
        let rest = &trimmed[pos..];
        let lead = rest.len() - rest.trim_start().len();
        pos += lead;
        let tok_len = trimmed[pos..]
            .find(char::is_whitespace)
            .unwrap_or(trimmed.len() - pos);
        pos += tok_len;
    }
    let comm = trimmed[pos..].trim();
    if comm.is_empty() {
        return None;
    }

    let naive = chrono::NaiveDateTime::parse_from_str(&lstart_str, "%a %b %e %H:%M:%S %Y").ok()?;
    let unix_secs = chrono::Local
        .from_local_datetime(&naive)
        .earliest()
        .map(|dt| dt.timestamp().max(0) as u64)
        .unwrap_or_else(|| naive.and_utc().timestamp().max(0) as u64);
    let ticks = WINDOWS_EPOCH_DIFF_100NS.saturating_add(unix_secs.saturating_mul(10_000_000));
    Some((comm.to_string(), ticks))
}

#[cfg(not(any(windows, unix)))]
pub fn process_identity(_pid: u32) -> Option<(String, u64)> {
    None
}

/// Atomically verify `(exe suffix, creation_ticks)` and terminate `pid` on a single OS process handle,
/// eliminating PID-reuse TOCTOU races. Returns `Ok(true)` if terminated, `Ok(false)` if already exited
/// or identity no longer matches.
#[cfg(windows)]
pub fn kill_verified_process(
    pid: u32,
    expected_ticks: u64,
    expected_suffixes: &[&str],
) -> std::result::Result<bool, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, GetLastError};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, TerminateProcess,
    };

    unsafe {
        let h = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            0,
            pid,
        );
        if h.is_null() {
            let err = GetLastError();
            if err == ERROR_INVALID_PARAMETER {
                return Ok(false);
            }
            return Err(format!("OpenProcess({pid}) failed with Win32 error {err}"));
        }
        let Some((path, ticks)) = query_identity_on_handle(h) else {
            CloseHandle(h);
            return Ok(false);
        };
        let low = path.to_ascii_lowercase();
        let suffix_ok = expected_suffixes.iter().any(|s| low.ends_with(s));
        if ticks != expected_ticks || !suffix_ok {
            CloseHandle(h);
            return Ok(false);
        }
        let ok = TerminateProcess(h, 1) != 0;
        let err = GetLastError();
        CloseHandle(h);
        if ok {
            Ok(true)
        } else {
            // Process may have exited between verify and TerminateProcess.
            if process_identity(pid).is_none_or(|(_, t)| t != expected_ticks) {
                Ok(false)
            } else {
                Err(format!(
                    "TerminateProcess({pid}) failed with Win32 error {err}"
                ))
            }
        }
    }
}

#[cfg(unix)]
pub fn kill_verified_process(
    pid: u32,
    expected_ticks: u64,
    expected_suffixes: &[&str],
) -> std::result::Result<bool, String> {
    let Some((path, ticks)) = process_identity(pid) else {
        return Ok(false);
    };
    let low = path.replace('\\', "/").to_ascii_lowercase();
    let suffix_ok = expected_suffixes.iter().any(|s| {
        let norm = s.replace('\\', "/").to_ascii_lowercase();
        let no_exe = norm.strip_suffix(".exe").unwrap_or(&norm);
        low.ends_with(&norm) || low.ends_with(no_exe)
    });
    if ticks != expected_ticks || !suffix_ok {
        return Ok(false);
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(false);
        }
        return Err(format!("kill(SIGTERM, {pid}) failed: {err}"));
    }
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(50));
        if process_identity(pid).is_none_or(|(_, t)| t != expected_ticks) {
            return Ok(true);
        }
    }
    let _ = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    Ok(true)
}

#[cfg(not(any(windows, unix)))]
pub fn kill_verified_process(
    _pid: u32,
    _expected_ticks: u64,
    _expected_suffixes: &[&str],
) -> std::result::Result<bool, String> {
    Ok(false)
}

#[cfg(windows)]
pub fn kill_pid(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return false;
        }
        let ok = TerminateProcess(h, 1) != 0;
        CloseHandle(h);
        ok
    }
}

#[cfg(unix)]
pub fn kill_pid_graceful(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) == 0 }
}

#[cfg(not(unix))]
pub fn kill_pid_graceful(_pid: u32) -> bool {
    false
}

#[cfg(unix)]
pub fn kill_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) == 0 }
}

#[cfg(not(any(windows, unix)))]
pub fn kill_pid(_pid: u32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_process_identity_and_local_listener_detection_work() {
        let pid = std::process::id();
        let (exe, ticks) = process_identity(pid).expect("current process identity must resolve");
        assert!(!exe.trim().is_empty());
        assert!(ticks > 0);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(is_local_port_open(port, 300));
        let owners = local_listener_pids(port);
        // On minimal containers without `ss`/`lsof`, owners may be empty, but when detected it must include us.
        if !owners.is_empty() {
            assert!(owners.contains(&pid));
        }
        drop(listener);
    }
}
