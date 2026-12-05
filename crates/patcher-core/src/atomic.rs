use crate::error::{PatchError, Result};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Reject symlinks to avoid overwriting unintended targets under elevated privileges.
pub fn reject_symlink(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| map_io_err(path, e))?;
    if meta.file_type().is_symlink() {
        return Err(PatchError::SymlinkRejected(path.to_path_buf()));
    }
    Ok(())
}

fn read_full_or_eof(f: &mut fs::File, buf: &mut [u8], path: &Path) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match f.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(map_io_err(path, e)),
        }
    }
    Ok(filled)
}

/// Compare two files using 64 KiB streaming chunks (avoids buffering 500+ MB in RAM).
pub fn files_equal_streaming(a: &Path, b: &Path) -> Result<bool> {
    let ma = fs::metadata(a).map_err(|e| map_io_err(a, e))?;
    let mb = fs::metadata(b).map_err(|e| map_io_err(b, e))?;
    if ma.len() != mb.len() {
        return Ok(false);
    }
    let mut fa = fs::File::open(a).map_err(|e| map_io_err(a, e))?;
    let mut fb = fs::File::open(b).map_err(|e| map_io_err(b, e))?;
    let mut buf_a = vec![0u8; 64 * 1024];
    let mut buf_b = vec![0u8; 64 * 1024];
    loop {
        let na = read_full_or_eof(&mut fa, &mut buf_a, a)?;
        let nb = read_full_or_eof(&mut fb, &mut buf_b, b)?;
        if na != nb {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
        if buf_a[..na] != buf_b[..nb] {
            return Ok(false);
        }
    }
}

/// On Windows, check whether a running process holds a lock on `path`.
pub fn is_file_locked(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(path)
        {
            Ok(_) => false,
            Err(e) if matches!(e.raw_os_error(), Some(32 | 33)) => true,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

pub fn map_io_err(path: &Path, err: std::io::Error) -> PatchError {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        return PatchError::PermissionDenied {
            path: path.to_path_buf(),
            detail: err.to_string(),
        };
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(32 | 33)) {
        return PatchError::FileLocked(path.to_path_buf());
    }
    PatchError::Io(err)
}

#[cfg(target_os = "macos")]
fn clear_macos_immutable_flags(path: &Path) {
    let _ = std::process::Command::new("/usr/bin/chflags")
        .args(["nouchg"])
        .arg(path)
        .output();
}

#[cfg(unix)]
fn capture_unix_owner(path: &Path, fallback_parent: &Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path)
        .or_else(|_| fs::metadata(fallback_parent))
        .ok()
        .map(|m| (m.uid(), m.gid()))
}

#[cfg(unix)]
fn restore_unix_owner(path: &Path, owner: Option<(u32, u32)>) {
    if let Some((uid, gid)) = owner {
        let _ = std::os::unix::fs::chown(path, Some(uid), Some(gid));
    }
}

#[cfg(windows)]
fn move_file_replace_with_retry(
    src_path: &Path,
    dst_path: &Path,
    was_readonly: bool,
) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    if was_readonly && let Ok(mut p) = fs::metadata(dst_path).map(|m| m.permissions()) {
        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        let _ = fs::set_permissions(dst_path, p);
    }

    let src: Vec<u16> = src_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst: Vec<u16> = dst_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut last_err = None;
    for attempt in 0..3 {
        let ok = unsafe {
            MoveFileExW(
                src.as_ptr(),
                dst.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let transient = matches!(err.raw_os_error(), Some(5 | 32 | 33));
        last_err = Some(err);
        if !transient || attempt == 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }

    let _ = fs::remove_file(src_path);
    if was_readonly && let Ok(mut p) = fs::metadata(dst_path).map(|m| m.permissions()) {
        p.set_readonly(true);
        let _ = fs::set_permissions(dst_path, p);
    }
    Err(map_io_err(
        dst_path,
        last_err.unwrap_or_else(std::io::Error::last_os_error),
    ))
}

/// Atomically replace `path` with `data`, preserving permissions/ownership, clearing read-only safely, and rejecting symlinks.
pub fn atomic_replace(path: &Path, data: &[u8]) -> Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        reject_symlink(path)?;
        if is_file_locked(path) {
            return Err(PatchError::FileLocked(path.to_path_buf()));
        }
    }
    let orig_perms = fs::metadata(path).ok().map(|m| m.permissions());
    let was_readonly = orig_perms.as_ref().is_some_and(|p| p.readonly());

    #[cfg(target_os = "macos")]
    clear_macos_immutable_flags(path);

    let parent = path.parent().ok_or_else(|| {
        PatchError::UnsupportedFormat(format!("No parent dir: {}", path.display()))
    })?;
    #[cfg(unix)]
    let orig_owner = capture_unix_owner(path, parent);

    let tmp_name = format!(
        ".{}.agpatch-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("bin"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| map_io_err(&tmp_path, e))?;
        f.write_all(data).map_err(|e| map_io_err(&tmp_path, e))?;
        f.sync_all().map_err(|e| map_io_err(&tmp_path, e))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    {
        if let Some(perms) = orig_perms {
            let _ = fs::set_permissions(&tmp_path, perms);
        }
        restore_unix_owner(&tmp_path, orig_owner);
    }

    #[cfg(windows)]
    {
        move_file_replace_with_retry(&tmp_path, path, was_readonly)?;
        if let Some(perms) = orig_perms {
            let _ = fs::set_permissions(path, perms);
        }
    }

    #[cfg(not(windows))]
    {
        let _ = was_readonly;
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(map_io_err(path, err));
        }
    }

    Ok(())
}

/// Atomically copy `src` to `dst` using streaming I/O (safe for 250+ MB binaries, zero RAM bloat).
pub fn atomic_copy_file(src: &Path, dst: &Path) -> Result<()> {
    reject_symlink(src)?;
    if fs::symlink_metadata(dst).is_ok() {
        reject_symlink(dst)?;
    }
    let parent = dst.parent().ok_or_else(|| {
        PatchError::UnsupportedFormat(format!("No parent dir: {}", dst.display()))
    })?;
    let src_perms = fs::metadata(src).ok().map(|m| m.permissions());
    let dst_was_readonly = fs::metadata(dst)
        .ok()
        .is_some_and(|m| m.permissions().readonly());
    #[cfg(unix)]
    let orig_owner = capture_unix_owner(dst, parent);

    let tmp_path = parent.join(format!(
        ".{}.agbak-{}",
        dst.file_name().and_then(|n| n.to_str()).unwrap_or("bak"),
        uuid::Uuid::new_v4()
    ));
    let copy_res = (|| -> Result<()> {
        let mut reader = fs::File::open(src).map_err(|e| map_io_err(src, e))?;
        let mut writer = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| map_io_err(&tmp_path, e))?;
        std::io::copy(&mut reader, &mut writer).map_err(|e| map_io_err(&tmp_path, e))?;
        writer.sync_all().map_err(|e| map_io_err(&tmp_path, e))?;
        Ok(())
    })();
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    {
        if let Some(perms) = src_perms {
            let _ = fs::set_permissions(&tmp_path, perms);
        }
        restore_unix_owner(&tmp_path, orig_owner);
    }

    #[cfg(windows)]
    {
        let _ = src_perms;
        move_file_replace_with_retry(&tmp_path, dst, dst_was_readonly)?;
    }

    #[cfg(not(windows))]
    {
        let _ = dst_was_readonly;
        if let Err(err) = fs::rename(&tmp_path, dst) {
            let _ = fs::remove_file(&tmp_path);
            return Err(map_io_err(dst, err));
        }
    }

    Ok(())
}

pub fn backup_path_for(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Create or refresh a pristine backup alongside `path`.
/// When `refresh_allowed` is `false`:
/// - if a backup already exists, returns immediately without reading large files into RAM;
/// - if no backup exists, refuses to snapshot a partially patched file.
pub fn ensure_backup(
    path: &Path,
    suffix: &str,
    refresh_allowed: bool,
    archive_old: bool,
) -> Result<PathBuf> {
    reject_symlink(path)?;
    let bak = backup_path_for(path, suffix);
    if fs::symlink_metadata(&bak).is_ok() {
        reject_symlink(&bak)?;
        if !refresh_allowed {
            return Ok(bak);
        }
        if files_equal_streaming(path, &bak)? {
            return Ok(bak);
        }
        if archive_old {
            let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
            let mut archive = backup_path_for(&bak, &format!(".{stamp}"));
            let mut n = 1u32;
            while fs::symlink_metadata(&archive).is_ok() {
                archive = backup_path_for(&bak, &format!(".{stamp}.{n}"));
                n += 1;
            }
            atomic_copy_file(&bak, &archive)?;
        }
    } else if !refresh_allowed {
        return Err(PatchError::BackupError(format!(
            "Refusing to create pristine backup from partially modified file (missing {})",
            bak.display()
        )));
    }
    #[cfg(target_os = "macos")]
    clear_macos_immutable_flags(&bak);
    atomic_copy_file(path, &bak)?;
    Ok(bak)
}

#[cfg(target_os = "macos")]
fn verify_macos_codesign_valid(path: &Path) -> bool {
    std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(path)
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Ad-hoc re-sign modified Mach-O binaries / enclosing `.app` bundles on macOS.
/// When `preserve_valid_sig` is true (during backup restore), skips re-signing targets whose
/// original Developer ID signature still verifies cleanly.
pub fn resign_macos_with_policy(
    path: &Path,
    is_binary: bool,
    preserve_valid_sig: bool,
) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut warnings = Vec::new();
        if is_binary && (!preserve_valid_sig || !verify_macos_codesign_valid(&canonical)) {
            let _ = Command::new("/usr/bin/xattr")
                .args(["-dr", "com.apple.quarantine"])
                .arg(&canonical)
                .output();
            match Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-"])
                .arg(&canonical)
                .output()
            {
                Ok(out) if !out.status.success() => warnings.push(format!(
                    "macOS codesign failed for {}: {}",
                    canonical.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
                Err(e) => warnings.push(format!("macOS codesign spawn error: {e}")),
                _ => {}
            }
        }
        let mut cur = canonical.parent();
        while let Some(dir) = cur {
            if dir
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
            {
                if !preserve_valid_sig || !verify_macos_codesign_valid(dir) {
                    let _ = Command::new("/usr/bin/xattr")
                        .args(["-dr", "com.apple.quarantine"])
                        .arg(dir)
                        .output();
                    match Command::new("/usr/bin/codesign")
                        .args(["--force", "--deep", "--sign", "-"])
                        .arg(dir)
                        .output()
                    {
                        Ok(out) if !out.status.success() => warnings.push(format!(
                            "macOS bundle codesign failed for {}: {}",
                            dir.display(),
                            String::from_utf8_lossy(&out.stderr).trim()
                        )),
                        Err(e) => warnings.push(format!("macOS bundle codesign spawn error: {e}")),
                        _ => {}
                    }
                }
                break;
            }
            cur = dir.parent();
        }
        if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("; "))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (path, is_binary, preserve_valid_sig);
        None
    }
}

/// Ad-hoc re-sign modified Mach-O binaries / enclosing `.app` bundles on macOS.
pub fn resign_macos_if_needed(path: &Path, is_binary: bool) -> Option<String> {
    resign_macos_with_policy(path, is_binary, false)
}
