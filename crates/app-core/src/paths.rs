use crate::error::{AppError, Result};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock};
use std::thread::ThreadId;

/// Standard local data directory layout (`%LOCALAPPDATA%\AgDeck` on Windows).
/// Never defaults to OneDrive so sensitive DPAPI vaults stay local to this machine.
#[derive(Debug, Clone)]
pub struct AppPaths {
    root: PathBuf,
}

impl AppPaths {
    pub fn resolve(explicit: Option<&Path>) -> Result<Self> {
        if let Some(dir) = explicit {
            return Ok(Self {
                root: dir.to_path_buf(),
            });
        }
        if let Ok(env_dir) = std::env::var("AGDECK_DATA_DIR") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                return Ok(Self {
                    root: PathBuf::from(trimmed),
                });
            }
        }
        let root = default_data_root()?;
        Ok(Self { root })
    }

    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            self.root.as_path(),
            self.keyring_backup_dir().as_path(),
            self.route_backup_dir().as_path(),
            self.logs_dir().as_path(),
        ] {
            fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    pub fn config_file(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    pub fn secrets_file(&self) -> PathBuf {
        self.root.join("secrets.dpapi")
    }

    pub fn accounts_vault_file(&self) -> PathBuf {
        self.root.join("accounts.vault")
    }

    pub fn patch_cache_file(&self) -> PathBuf {
        self.root.join("patch-cache.json")
    }

    pub fn quota_cache_file(&self) -> PathBuf {
        self.root.join("quota-cache.json")
    }

    pub fn update_cache_file(&self) -> PathBuf {
        self.root.join("update-cache.json")
    }

    pub fn device_baseline_file(&self) -> PathBuf {
        self.root.join("device_original.json")
    }

    pub fn keyring_backup_dir(&self) -> PathBuf {
        self.root.join("backups").join("keyring")
    }

    pub fn route_backup_dir(&self) -> PathBuf {
        self.root.join("backups").join("route-prev")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root.join("logs")
    }

    pub fn runtime_log_file(&self) -> PathBuf {
        self.logs_dir().join("runtime.log")
    }

    pub fn lock_file(&self) -> PathBuf {
        self.root.join("agdeck.lock")
    }

    pub fn ssh_key_path() -> Result<PathBuf> {
        let home = user_home_dir()?;
        Ok(home.join(".ssh").join("id_ed25519_la"))
    }
}

pub fn user_home_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        if let Ok(v) = std::env::var("USERPROFILE")
            && !v.trim().is_empty()
        {
            return Ok(PathBuf::from(v));
        }
    }
    if let Ok(v) = std::env::var("HOME")
        && !v.trim().is_empty()
    {
        return Ok(PathBuf::from(v));
    }
    Err(AppError::Config(
        "Unable to resolve user home directory".into(),
    ))
}

fn default_data_root() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA")
            && !local.trim().is_empty()
        {
            return Ok(PathBuf::from(local).join("AgDeck"));
        }
        Ok(user_home_dir()?
            .join("AppData")
            .join("Local")
            .join("AgDeck"))
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return Ok(PathBuf::from(xdg).join("agdeck"));
        }
        let home = user_home_dir()?;
        let legacy = home.join(".local").join("share").join("agdeck");
        let native = home
            .join("Library")
            .join("Application Support")
            .join("AgDeck");
        if legacy.exists() && !native.exists() {
            return Ok(legacy);
        }
        Ok(native)
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return Ok(PathBuf::from(xdg).join("agdeck"));
        }
        Ok(user_home_dir()?.join(".local").join("share").join("agdeck"))
    }
}

/// Atomically write bytes to `path` via a sibling temp file + sync + replace.
pub fn atomic_write_bytes(path: &Path, data: &[u8], restrict_permissions: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("agdeck"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let write_res = (|| -> Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if restrict_permissions { 0o600 } else { 0o644 });
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    if restrict_permissions {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(AppError::Io(err));
        }
    }

    #[cfg(windows)]
    {
        if restrict_permissions {
            tighten_windows_acl(&tmp_path);
        }
        // On Windows, `fs::rename` fails if the target exists in some older filesystems or
        // open-read scenarios; MoveFileExW with MOVEFILE_REPLACE_EXISTING is atomic on NTFS.
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let src: Vec<u16> = tmp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let ok = unsafe {
            MoveFileExW(
                src.as_ptr(),
                dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let io_err = std::io::Error::last_os_error();
            let _ = fs::remove_file(&tmp_path);
            return Err(AppError::Io(io_err));
        }
    }

    #[cfg(not(windows))]
    {
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(AppError::Io(err));
        }
    }

    Ok(())
}

#[cfg(windows)]
pub fn tighten_windows_acl(path: &Path) {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(user) = std::env::var("USERNAME") else {
        return;
    };
    let user = user.trim();
    if user.is_empty() {
        return;
    }
    let principal = match std::env::var("USERDOMAIN") {
        Ok(dom) if !dom.trim().is_empty() => format!("{}\\{user}", dom.trim()),
        _ => user.to_string(),
    };
    let grant = format!("{principal}:F");
    let icacls_exe = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(|r| PathBuf::from(r).join("System32").join("icacls.exe"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\icacls.exe"));
    let ok = Command::new(&icacls_exe)
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .is_ok_and(|s| s.success());
    if !ok && principal.contains('\\') {
        let fallback_grant = format!("{user}:F");
        let _ = Command::new(&icacls_exe)
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &fallback_grant])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
}

struct LockEntry {
    owner: ThreadId,
    depth: usize,
    file: fs::File,
}

static PROCESS_LOCK_TABLE: OnceLock<(Mutex<HashMap<PathBuf, LockEntry>>, Condvar)> =
    OnceLock::new();

fn lock_table() -> &'static (Mutex<HashMap<PathBuf, LockEntry>>, Condvar) {
    PROCESS_LOCK_TABLE.get_or_init(|| (Mutex::new(HashMap::new()), Condvar::new()))
}

fn canonical_lock_key(lock_file: &Path) -> PathBuf {
    let raw = fs::canonicalize(lock_file).unwrap_or_else(|_| lock_file.to_path_buf());
    #[cfg(windows)]
    {
        PathBuf::from(raw.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        raw
    }
}

/// Cross-process + intra-process reentrant exclusive lock guard backed by `agdeck.lock` (`fs2`).
/// Re-acquiring on the same thread increments a recursion counter (preventing Windows `LockFileEx`
/// self-deadlocks), while other threads and external processes serialize properly.
#[derive(Debug)]
pub struct ProcessLock {
    key: PathBuf,
}

impl Drop for ProcessLock {
    fn drop(&mut self) {
        let (mu, cv) = lock_table();
        let mut map = mu.lock().unwrap_or_else(|e| e.into_inner());
        let remove = if let Some(entry) = map.get_mut(&self.key) {
            entry.depth = entry.depth.saturating_sub(1);
            entry.depth == 0
        } else {
            false
        };
        if remove && let Some(entry) = map.remove(&self.key) {
            let _ = fs2::FileExt::unlock(&entry.file);
            cv.notify_all();
        }
    }
}

/// Acquire an exclusive cross-process + intra-process reentrant lock on `paths.lock_file()`.
pub fn acquire_process_lock(paths: &AppPaths) -> Result<ProcessLock> {
    paths.ensure_dirs()?;
    let lock_path = paths.lock_file();
    let me = std::thread::current().id();
    let (mu, cv) = lock_table();

    let mut map = mu.lock().unwrap_or_else(|e| e.into_inner());
    let key = canonical_lock_key(&lock_path);
    loop {
        if let Some(entry) = map.get_mut(&key) {
            if entry.owner == me {
                entry.depth += 1;
                return Ok(ProcessLock { key });
            }
            map = cv.wait(map).unwrap_or_else(|e| e.into_inner());
            continue;
        }
        // Release mutex while blocking on the OS file lock so other lock paths aren't stalled.
        drop(map);
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        fs2::FileExt::lock_exclusive(&file)?;
        let key_after = canonical_lock_key(&lock_path);
        map = mu.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(&key_after) {
            let _ = fs2::FileExt::unlock(&file);
            continue;
        }
        map.insert(
            key_after.clone(),
            LockEntry {
                owner: me,
                depth: 1,
                file,
            },
        );
        return Ok(ProcessLock { key: key_after });
    }
}

/// Try to acquire an exclusive cross-process + intra-process reentrant lock without blocking.
pub fn try_acquire_process_lock(paths: &AppPaths) -> Result<Option<ProcessLock>> {
    paths.ensure_dirs()?;
    let lock_path = paths.lock_file();
    let me = std::thread::current().id();
    let (mu, _) = lock_table();

    let mut map = mu.lock().unwrap_or_else(|e| e.into_inner());
    let key = canonical_lock_key(&lock_path);
    if let Some(entry) = map.get_mut(&key) {
        if entry.owner == me {
            entry.depth += 1;
            return Ok(Some(ProcessLock { key }));
        }
        return Ok(None);
    }

    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    match fs2::FileExt::try_lock_exclusive(&file) {
        Ok(()) => {
            let key_after = canonical_lock_key(&lock_path);
            map.insert(
                key_after.clone(),
                LockEntry {
                    owner: me,
                    depth: 1,
                    file,
                },
            );
            Ok(Some(ProcessLock { key: key_after }))
        }
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        #[cfg(windows)]
        Err(err) if err.raw_os_error() == Some(33) => Ok(None),
        Err(err) => Err(AppError::Io(err)),
    }
}

static RUNTIME_LOG_MU: OnceLock<Mutex<()>> = OnceLock::new();

/// Append a timestamped diagnostic line to `logs/runtime.log` (rotates at 2 MiB).
pub fn append_runtime_log(paths: &AppPaths, line: &str) {
    const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
    let _guard = RUNTIME_LOG_MU
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let log_file = paths.runtime_log_file();
    if let Some(parent) = log_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(&log_file)
        && meta.len() >= MAX_LOG_BYTES
    {
        let backup = log_file.with_extension("log.old");
        let _ = fs::rename(&log_file, &backup).or_else(|_| {
            let _ = fs::remove_file(&backup);
            fs::rename(&log_file, &backup)
        });
    }
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_file)
    {
        let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let _ = writeln!(f, "[{ts}] {line}");
    }
}
