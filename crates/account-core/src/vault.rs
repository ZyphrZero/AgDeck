use crate::error::Result;
use crate::keyring::{
    CredentialSummary, KEYRING_TARGET, decode_credential_bytes, read_windows_credential_raw,
    summarize_credential,
};
use app_core::crypto::{dpapi_protect, dpapi_unprotect};
use app_core::paths::atomic_write_bytes;
use app_core::{AccountStore, AppPaths};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAX_KEYRING_BACKUPS: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyringBackupInfo {
    pub path: PathBuf,
    pub filename: String,
    pub summary: CredentialSummary,
}

pub fn load_vault(paths: &AppPaths) -> Result<AccountStore> {
    let file = paths.accounts_vault_file();
    if !file.exists() {
        return Ok(AccountStore::default());
    }
    let raw = fs::read(&file)?;
    let plain = Zeroizing::new(dpapi_unprotect(&raw)?);
    let store: AccountStore = serde_json::from_slice(&plain)?;
    Ok(store)
}

pub fn save_vault(paths: &AppPaths, store: &AccountStore) -> Result<()> {
    paths.ensure_dirs()?;
    let json = Zeroizing::new(serde_json::to_vec(store)?);
    let protected = dpapi_protect(&json)?;
    atomic_write_bytes(&paths.accounts_vault_file(), &protected, true)?;
    Ok(())
}

/// Snapshot the current Windows Credential Manager `gemini:antigravity` payload losslessly into a
/// DPAPI-encrypted backup file under `%LOCALAPPDATA%\AgDeck\backups\keyring\`, keeping the latest 20 snapshots.
pub fn backup_current_keyring(paths: &AppPaths) -> Result<Option<PathBuf>> {
    let Some(raw) = read_windows_credential_raw(KEYRING_TARGET)? else {
        return Ok(None);
    };
    let raw = Zeroizing::new(raw);
    if raw.is_empty() || raw.iter().all(|b| b.is_ascii_whitespace() || *b == 0) {
        return Ok(None);
    }
    paths.ensure_dirs()?;
    let dir = paths.keyring_backup_dir();
    let stamp = chrono::Utc::now().format("%Y-%m-%dT%H-%M-%S-%3fZ");
    let file = dir.join(format!("keyring-{stamp}.dpapi"));
    let protected = dpapi_protect(&raw)?;
    atomic_write_bytes(&file, &protected, true)?;

    let mut files: Vec<PathBuf> = fs::read_dir(&dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("keyring-") && n.ends_with(".dpapi"))
        })
        .collect();
    files.sort();
    while files.len() > MAX_KEYRING_BACKUPS {
        let victim = files.remove(0);
        let _ = fs::remove_file(victim);
    }
    Ok(Some(file))
}

pub fn list_keyring_backups(paths: &AppPaths) -> Result<Vec<KeyringBackupInfo>> {
    let dir = paths.keyring_backup_dir();
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("keyring-") && n.ends_with(".dpapi"))
        })
        .collect();
    files.sort();
    files.reverse();

    let mut out = Vec::new();
    for path in files {
        if let Ok(raw) = read_keyring_backup(&path) {
            let raw = Zeroizing::new(raw);
            let filename = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            out.push(KeyringBackupInfo {
                path,
                filename,
                summary: summarize_credential(&raw),
            });
        }
    }
    Ok(out)
}

pub fn read_keyring_backup_raw(file: &Path) -> Result<Vec<u8>> {
    let enc = fs::read(file)?;
    Ok(dpapi_unprotect(&enc)?)
}

pub fn read_keyring_backup(file: &Path) -> Result<String> {
    let raw = Zeroizing::new(read_keyring_backup_raw(file)?);
    Ok(decode_credential_bytes(&raw))
}
