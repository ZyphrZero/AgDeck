use crate::error::{ProxyError, Result};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use zeroize::Zeroizing;

/// Environment variable carrying the pure-hex token for AgDeck's one-shot local `SSH_ASKPASS`
/// named pipe. Using pure hex (never a path starting with `\` or `/`) keeps MSYS2/Git `ssh.exe`
/// from rewriting the value.
pub const ENV_ASKPASS_TOKEN: &str = "AGDECK_ASKPASS_TOKEN";

fn is_valid_token(raw: &str) -> bool {
    let len = raw.len();
    (16..=64).contains(&len) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(windows)]
fn pipe_path_for_token(token: &str) -> String {
    format!(r"\\.\pipe\agdeck-askpass-{token}")
}

#[cfg(unix)]
fn unix_askpass_dir() -> PathBuf {
    let uid = unsafe { libc::getuid() };
    PathBuf::from(format!("/tmp/agdeck-ap-{uid}"))
}

#[cfg(unix)]
fn unix_socket_path_for_token(token: &str) -> PathBuf {
    unix_askpass_dir().join(format!("s-{token}.sock"))
}

/// Guard against ever feeding a saved password into an OpenSSH host-key / MITM confirmation prompt.
pub fn should_emit_password_for_prompt(prompt: Option<&str>) -> bool {
    let Some(p) = prompt.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let lower = p.to_ascii_lowercase();
    !(lower.contains("(yes/no")
        || lower.contains("continue connecting")
        || lower.contains("fingerprint"))
}

/// Entry-point hook for `agdeck.exe` and `agdeck-tray.exe` when OpenSSH invokes the binary as
/// `SSH_ASKPASS`. Returns `Some(exit_code)` if `AGDECK_ASKPASS_TOKEN` is set, or `None` for normal
/// program invocations.
pub fn try_run_ssh_askpass_helper() -> Option<i32> {
    let token = std::env::var(ENV_ASKPASS_TOKEN).ok()?;
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    if !is_valid_token(token) {
        return Some(1);
    }
    let prompt = std::env::args().nth(1);
    if !should_emit_password_for_prompt(prompt.as_deref()) {
        return Some(1);
    }
    match read_password_from_pipe(token) {
        Ok(secret) => {
            let mut out = std::io::stdout().lock();
            if out.write_all(secret.as_bytes()).is_ok()
                && out.write_all(b"\n").is_ok()
                && out.flush().is_ok()
            {
                Some(0)
            } else {
                Some(1)
            }
        }
        Err(_) => Some(1),
    }
}

#[cfg(windows)]
fn read_password_from_pipe(token: &str) -> std::io::Result<Zeroizing<String>> {
    use std::io::Read;
    const ERROR_BROKEN_PIPE: i32 = 109;
    const ERROR_PIPE_BUSY: i32 = 231;
    const ERROR_PIPE_NOT_CONNECTED: i32 = 233;
    let pipe = pipe_path_for_token(token);
    let mut f = {
        let mut attempts = 0usize;
        loop {
            match std::fs::File::open(&pipe) {
                Ok(file) => break file,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 20 => {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
                Err(e) => return Err(e),
            }
        }
    };
    let mut raw = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 512];
    loop {
        match f.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            // Windows returns ERROR_PIPE_NOT_CONNECTED (233) after DisconnectNamedPipe
            // and ERROR_BROKEN_PIPE (109) after CloseHandle — both signal clean EOF.
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)
                ) =>
            {
                break;
            }
            Err(e) => return Err(e),
        }
    }
    let text = String::from_utf8(raw.to_vec())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Zeroizing::new(text))
}

#[cfg(unix)]
fn read_password_from_pipe(token: &str) -> std::io::Result<Zeroizing<String>> {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    let sock_path = unix_socket_path_for_token(token);
    let mut stream = UnixStream::connect(&sock_path)?;
    let mut raw = Zeroizing::new(Vec::new());
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8(raw.to_vec())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Zeroizing::new(text))
}

#[cfg(not(any(windows, unix)))]
fn read_password_from_pipe(_token: &str) -> std::io::Result<Zeroizing<String>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "SSH_ASKPASS helper is not supported on this platform",
    ))
}

/// RAII local-only named pipe server that serves an SSH password in memory to OpenSSH's
/// `SSH_ASKPASS` subprocess without ever writing plaintext secrets to disk or CLI arguments.
///
/// Dropping this guard immediately signals shutdown, wakes any pending `ConnectNamedPipe`, closes
/// the pipe handle, and wipes the password from memory via `Zeroizing`.
pub struct AskpassServerGuard {
    token: String,
    helper_exe: PathBuf,
    stop: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(unix)]
    socket_path: PathBuf,
    thread: Option<JoinHandle<()>>,
}

struct DoneOnDrop(Arc<AtomicBool>);
impl Drop for DoneOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl AskpassServerGuard {
    /// Start a local-only named pipe server bound to a fresh 128-bit random token.
    /// `max_uses` bounds how many times OpenSSH may retrieve the password before the pipe closes.
    pub fn start(password: &str, max_uses: usize) -> Result<Self> {
        let helper_exe = std::env::current_exe().map_err(|e| {
            ProxyError::Tunnel(format!(
                "Unable to resolve current executable for SSH_ASKPASS: {e}"
            ))
        })?;
        Self::start_with_exe(password, max_uses, helper_exe)
    }

    pub(crate) fn start_with_exe(
        password: &str,
        max_uses: usize,
        helper_exe: PathBuf,
    ) -> Result<Self> {
        #[cfg(windows)]
        {
            use std::ffi::OsStr;
            use std::os::windows::ffi::OsStrExt;
            use std::ptr::{null, null_mut};
            use windows_sys::Win32::Foundation::{
                CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE,
            };
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers, PIPE_ACCESS_OUTBOUND, WriteFile,
            };
            use windows_sys::Win32::System::Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe,
                PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
            };

            let token = uuid::Uuid::new_v4().simple().to_string();
            let pipe_name = pipe_path_for_token(&token);
            let wide: Vec<u16> = OsStr::new(&pipe_name)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // Create the named pipe synchronously BEFORE returning so there is zero race condition
            // between `start()` returning and `ssh.exe` spawning the askpass client.
            let h_pipe = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    4096,
                    4096,
                    15_000,
                    null(),
                )
            };
            if h_pipe.is_null() || h_pipe == INVALID_HANDLE_VALUE {
                return Err(ProxyError::Tunnel(format!(
                    "Failed to create SSH_ASKPASS named pipe: {}",
                    std::io::Error::last_os_error()
                )));
            }

            let raw_handle = h_pipe as usize;
            let secret = Zeroizing::new(password.to_string());
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let done = Arc::new(AtomicBool::new(false));
            let done_bg = Arc::clone(&done);
            let uses = max_uses.max(1);

            let thread = std::thread::spawn(move || {
                let _mark_done = DoneOnDrop(done_bg);
                let handle = raw_handle as windows_sys::Win32::Foundation::HANDLE;
                let mut remaining = uses;
                while remaining > 0 && !stop_bg.load(Ordering::Acquire) {
                    let connected = unsafe { ConnectNamedPipe(handle, null_mut()) } != 0
                        || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                    if !connected {
                        break;
                    }
                    if stop_bg.load(Ordering::Acquire) {
                        unsafe {
                            DisconnectNamedPipe(handle);
                        }
                        break;
                    }
                    let bytes = secret.as_bytes();
                    let mut written: u32 = 0;
                    unsafe {
                        let _ = WriteFile(
                            handle,
                            bytes.as_ptr(),
                            bytes.len().min(u32::MAX as usize) as u32,
                            &mut written,
                            null_mut(),
                        );
                        let _ = FlushFileBuffers(handle);
                        DisconnectNamedPipe(handle);
                    }
                    remaining -= 1;
                }
                unsafe {
                    CloseHandle(handle);
                }
                drop(secret);
            });

            Ok(Self {
                token,
                helper_exe,
                stop,
                done,
                pipe_name,
                thread: Some(thread),
            })
        }
        #[cfg(unix)]
        {
            use std::net::Shutdown;
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::net::UnixListener;

            let dir = unix_askpass_dir();
            if let Ok(meta) = std::fs::symlink_metadata(&dir)
                && meta.file_type().is_symlink()
            {
                return Err(ProxyError::Tunnel(format!(
                    "Refusing to use symlinked SSH_ASKPASS socket dir: {}",
                    dir.display()
                )));
            }
            std::fs::create_dir_all(&dir)?;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));

            let token = uuid::Uuid::new_v4().simple().to_string();
            let socket_path = unix_socket_path_for_token(&token);
            let _ = std::fs::remove_file(&socket_path);

            let listener = UnixListener::bind(&socket_path).map_err(|e| {
                ProxyError::Tunnel(format!(
                    "Failed to bind SSH_ASKPASS unix socket {}: {e}",
                    socket_path.display()
                ))
            })?;
            if let Err(e) =
                std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            {
                let _ = std::fs::remove_file(&socket_path);
                return Err(ProxyError::Io(e));
            }

            let secret = Zeroizing::new(password.to_string());
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let done = Arc::new(AtomicBool::new(false));
            let done_bg = Arc::clone(&done);
            let uses = max_uses.max(1);
            let bg_sock = socket_path.clone();

            let thread = std::thread::spawn(move || {
                let _mark_done = DoneOnDrop(done_bg);
                let mut remaining = uses;
                while remaining > 0 && !stop_bg.load(Ordering::Acquire) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = stream.write_all(secret.as_bytes());
                    let _ = stream.flush();
                    let _ = stream.shutdown(Shutdown::Both);
                    remaining -= 1;
                }
                drop(listener);
                let _ = std::fs::remove_file(&bg_sock);
                drop(secret);
            });

            Ok(Self {
                token,
                helper_exe,
                stop,
                done,
                socket_path,
                thread: Some(thread),
            })
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = (password, max_uses, helper_exe);
            Err(ProxyError::Tunnel(
                "Automated SSH password ASKPASS helper is not supported on this platform".into(),
            ))
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// Configure an OpenSSH `Command` to use this one-shot `SSH_ASKPASS` helper non-interactively.
    pub fn apply_to_command(&self, cmd: &mut Command) {
        cmd.env("SSH_ASKPASS", &self.helper_exe)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", "agdeck:0")
            .env(ENV_ASKPASS_TOKEN, &self.token);
    }
}

impl Drop for AskpassServerGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(windows)]
        {
            // Repeatedly nudge the named pipe until the server thread observes `stop` and exits,
            // closing any microsecond race between DisconnectNamedPipe and the next ConnectNamedPipe.
            for _ in 0..100 {
                if self.done.load(Ordering::Acquire) {
                    break;
                }
                let _ = std::fs::File::open(&self.pipe_name);
                if self.done.load(Ordering::Acquire) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream;
            for _ in 0..100 {
                if self.done.load(Ordering::Acquire) {
                    break;
                }
                let _ = UnixStream::connect(&self.socket_path);
                if self.done.load(Ordering::Acquire) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_filter_blocks_host_key_prompts_and_allows_password_prompts() {
        assert!(should_emit_password_for_prompt(Some(
            "root@203.0.113.10's password: "
        )));
        assert!(should_emit_password_for_prompt(Some(
            "(root@vps) Password:"
        )));
        assert!(should_emit_password_for_prompt(None));
        assert!(!should_emit_password_for_prompt(Some(
            "Are you sure you want to continue connecting (yes/no/[fingerprint])?"
        )));
        assert!(!should_emit_password_for_prompt(Some(
            "ED25519 key fingerprint is SHA256:xxxx. Continue connecting?"
        )));
    }

    #[cfg(any(windows, unix))]
    #[test]
    fn named_pipe_serves_password_once_and_shuts_down_cleanly_on_drop() {
        let guard = AskpassServerGuard::start("p@ssw0rd!测试", 1).unwrap();
        let token = guard.token().to_string();
        assert!(is_valid_token(&token));

        let read_back = read_password_from_pipe(&token).unwrap();
        assert_eq!(read_back.as_str(), "p@ssw0rd!测试");
        drop(guard);

        // Pipe must be closed after single use / drop.
        assert!(read_password_from_pipe(&token).is_err());

        // Multi-use pipe must serve two consecutive prompts cleanly, then close.
        let multi = AskpassServerGuard::start("multi-secret-42", 2).unwrap();
        let mtok = multi.token().to_string();
        assert_eq!(
            read_password_from_pipe(&mtok).unwrap().as_str(),
            "multi-secret-42"
        );
        assert_eq!(
            read_password_from_pipe(&mtok).unwrap().as_str(),
            "multi-secret-42"
        );
        drop(multi);
        assert!(read_password_from_pipe(&mtok).is_err());

        // Dropping an unused guard must also wake & join immediately without hanging.
        let unused = AskpassServerGuard::start("never-read", 2).unwrap();
        drop(unused);
    }
}
