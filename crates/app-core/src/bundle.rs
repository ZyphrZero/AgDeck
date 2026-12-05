use crate::config::AppConfig;
use crate::crypto::{SecretStore, open_bundle, seal_bundle};
use crate::error::Result;
use crate::models::{AccountStore, ExportBundle};
use crate::paths::{AppPaths, acquire_process_lock, atomic_write_bytes};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use zeroize::Zeroizing;

pub const BUNDLE_FORMAT_VERSION: u32 = 1;

fn read_optional_bytes(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match fs::read(path) {
        Ok(b) => Ok(Some(Zeroizing::new(b))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn export_encrypted_bundle(
    config: &AppConfig,
    secrets: &SecretStore,
    accounts: &AccountStore,
    passphrase: &str,
    dest: &Path,
) -> Result<()> {
    let bundle = ExportBundle {
        format_version: BUNDLE_FORMAT_VERSION,
        exported_at: chrono::Utc::now().to_rfc3339(),
        config: config.clone(),
        secrets: secrets.entries().clone(),
        accounts: accounts.clone(),
    };
    let json = Zeroizing::new(serde_json::to_vec(&bundle)?);
    let sealed = seal_bundle(passphrase, &json)?;
    atomic_write_bytes(dest, &sealed, true)
}

pub fn import_encrypted_bundle(
    src: &Path,
    passphrase: &str,
    paths: &AppPaths,
) -> Result<ExportBundle> {
    let raw = fs::read(src)?;
    let plain = Zeroizing::new(open_bundle(passphrase, &raw)?);
    let bundle: ExportBundle = serde_json::from_slice(&plain)?;
    if bundle.format_version != BUNDLE_FORMAT_VERSION {
        return Err(crate::error::AppError::Validation(format!(
            "Unsupported bundle format_version {} (expected {})",
            bundle.format_version, BUNDLE_FORMAT_VERSION
        )));
    }

    let _lock = acquire_process_lock(paths)?;
    paths.ensure_dirs()?;
    let cfg_path = paths.config_file();
    let sec_path = paths.secrets_file();
    let acc_path = paths.accounts_vault_file();

    // Propagate transient I/O errors before touching disk so rollback never deletes existing vaults.
    let prev_cfg = read_optional_bytes(&cfg_path)?;
    let prev_sec = read_optional_bytes(&sec_path)?;
    let prev_acc = read_optional_bytes(&acc_path)?;

    let acc_json = Zeroizing::new(serde_json::to_vec(&bundle.accounts)?);
    let acc_protected = crate::crypto::dpapi_protect(&acc_json)?;

    let mut wrote_cfg = false;
    let mut wrote_sec = false;
    let mut wrote_acc = false;

    let commit = (|| -> Result<()> {
        bundle.config.save(paths)?;
        wrote_cfg = true;
        let secrets = SecretStore::from_entries(bundle.secrets.clone());
        secrets.save(paths)?;
        wrote_sec = true;
        atomic_write_bytes(&acc_path, &acc_protected, true)?;
        wrote_acc = true;
        Ok(())
    })();

    if let Err(err) = commit {
        // Roll back only files actually mutated during this import.
        let mut rollback_errs = Vec::new();
        let mut restore = |p: &Path, prev: Option<Zeroizing<Vec<u8>>>, restrict: bool| {
            let res = if let Some(bytes) = prev {
                atomic_write_bytes(p, &bytes, restrict)
            } else {
                match fs::remove_file(p) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e.into()),
                }
            };
            if let Err(re) = res {
                rollback_errs.push(format!("{}: {re}", p.display()));
            }
        };
        if wrote_acc {
            restore(&acc_path, prev_acc, true);
        }
        if wrote_sec {
            restore(&sec_path, prev_sec, true);
        }
        if wrote_cfg {
            restore(&cfg_path, prev_cfg, false);
        }
        if !rollback_errs.is_empty() {
            return Err(crate::error::AppError::Config(format!(
                "{err} (rollback errors: {})",
                rollback_errs.join("; ")
            )));
        }
        return Err(err);
    }

    Ok(bundle)
}
