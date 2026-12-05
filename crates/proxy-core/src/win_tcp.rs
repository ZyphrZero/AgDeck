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

#[cfg(not(windows))]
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

#[cfg(not(windows))]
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

#[cfg(not(windows))]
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

#[cfg(not(windows))]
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

#[cfg(not(windows))]
pub fn kill_pid(_pid: u32) -> bool {
    false
}
