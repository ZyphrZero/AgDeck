use crate::error::{AccountError, Result};
use crate::vscdb::{
    CredentialTargetScope, discover_client_data_roots, discover_client_data_roots_scoped,
    write_service_machine_ids,
};
use app_core::paths::atomic_write_bytes;
use app_core::{AccountRecord, AppPaths, DeviceProfile, DeviceProfileVersion};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const MAX_DEVICE_HISTORY: usize = 10;

#[derive(Debug, Clone, Default)]
pub struct DeviceSyncReport {
    pub storage_written: Vec<PathBuf>,
    pub app_storage_written: Vec<PathBuf>,
    pub baseline_captured: bool,
    pub warnings: Vec<String>,
}

/// Generate a fresh VS Code / Antigravity-compatible isolated device profile.
pub fn generate_device_profile() -> DeviceProfile {
    let hex_a = Uuid::new_v4().simple().to_string();
    DeviceProfile {
        machine_id: format!("auth0|user_{hex_a}"),
        mac_machine_id: Uuid::new_v4().to_string(),
        dev_device_id: Uuid::new_v4().to_string(),
        sqm_id: format!("{{{}}}", Uuid::new_v4().to_string().to_uppercase()),
    }
}

/// Read an existing `DeviceProfile` from `User/globalStorage/storage.json`.
pub fn read_storage_profile(storage_path: &Path) -> Result<DeviceProfile> {
    let content = fs::read_to_string(storage_path)?;
    let json: Value = serde_json::from_str(content.trim_start_matches('\u{FEFF}'))?;
    let get_field = |key: &str| -> Option<String> {
        json.get("telemetry")
            .and_then(|v| v.as_object())
            .and_then(|obj| obj.get(key))
            .and_then(|v| v.as_str())
            .or_else(|| {
                json.get(format!("telemetry.{key}"))
                    .and_then(|v| v.as_str())
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    Ok(DeviceProfile {
        machine_id: get_field("machineId").ok_or_else(|| {
            AccountError::Device("storage.json missing telemetry.machineId".into())
        })?,
        mac_machine_id: get_field("macMachineId").ok_or_else(|| {
            AccountError::Device("storage.json missing telemetry.macMachineId".into())
        })?,
        dev_device_id: get_field("devDeviceId").ok_or_else(|| {
            AccountError::Device("storage.json missing telemetry.devDeviceId".into())
        })?,
        sqm_id: get_field("sqmId")
            .ok_or_else(|| AccountError::Device("storage.json missing telemetry.sqmId".into()))?,
    })
}

/// Write `DeviceProfile` into `storage.json` (both nested and flat keys + `storage.serviceMachineId`)
/// and synchronize sibling `state.vscdb` service machine IDs.
pub fn write_storage_profile(storage_path: &Path, profile: &DeviceProfile) -> Result<()> {
    let mut json: Value = if storage_path.is_file() {
        let content = fs::read_to_string(storage_path)?;
        serde_json::from_str(content.trim_start_matches('\u{FEFF}'))
            .unwrap_or_else(|_| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };

    if !json.is_object() {
        json = serde_json::json!({});
    }
    if !json.get("telemetry").is_some_and(Value::is_object) {
        json["telemetry"] = serde_json::json!({});
    }
    if let Some(tel) = json.get_mut("telemetry").and_then(Value::as_object_mut) {
        tel.insert(
            "machineId".into(),
            Value::String(profile.machine_id.clone()),
        );
        tel.insert(
            "macMachineId".into(),
            Value::String(profile.mac_machine_id.clone()),
        );
        tel.insert(
            "devDeviceId".into(),
            Value::String(profile.dev_device_id.clone()),
        );
        tel.insert("sqmId".into(), Value::String(profile.sqm_id.clone()));
    }
    if let Some(root) = json.as_object_mut() {
        root.insert(
            "telemetry.machineId".into(),
            Value::String(profile.machine_id.clone()),
        );
        root.insert(
            "telemetry.macMachineId".into(),
            Value::String(profile.mac_machine_id.clone()),
        );
        root.insert(
            "telemetry.devDeviceId".into(),
            Value::String(profile.dev_device_id.clone()),
        );
        root.insert(
            "telemetry.sqmId".into(),
            Value::String(profile.sqm_id.clone()),
        );
        root.insert(
            "storage.serviceMachineId".into(),
            Value::String(profile.dev_device_id.clone()),
        );
    }

    let serialized = serde_json::to_string_pretty(&json)?;
    atomic_write_bytes(storage_path, serialized.as_bytes(), false)?;

    if let Some(parent) = storage_path.parent() {
        let _ = write_service_machine_ids(
            &parent.join("state.vscdb"),
            &profile.mac_machine_id,
            &profile.dev_device_id,
        );
    }
    Ok(())
}

/// Sync onboarding / Terms of Service flags into Electron `app_storage.json` so switching accounts
/// does not trigger repeated Terms of Service confirmation dialogs.
pub fn sync_app_storage_onboarding(
    app_storage_path: &Path,
    email: &str,
    is_gcp_tos: bool,
) -> Result<()> {
    if !app_storage_path.is_file() {
        return Ok(());
    }
    let content = fs::read_to_string(app_storage_path)?;
    let mut map: serde_json::Map<String, Value> =
        serde_json::from_str(content.trim_start_matches('\u{FEFF}')).unwrap_or_default();
    let tos_str = if is_gcp_tos { "true" } else { "false" };
    map.insert(
        "agy.onboarding.lastLoginUsername".into(),
        Value::String(email.to_string()),
    );
    map.insert(
        "agy.onboarding.lastLoginIsGcpTos".into(),
        Value::String(tos_str.to_string()),
    );
    map.insert(
        "jetski.onboarding.lastLoginUsername".into(),
        Value::String(email.to_string()),
    );
    map.insert(
        "jetski.onboarding.lastLoginIsGcpTos".into(),
        Value::String(tos_str.to_string()),
    );
    map.insert(
        "ide-install-wizard-shown".into(),
        Value::String("true".into()),
    );
    let serialized = serde_json::to_string_pretty(&map)?;
    atomic_write_bytes(app_storage_path, serialized.as_bytes(), false)?;
    Ok(())
}

pub fn load_device_baseline(paths: &AppPaths) -> Option<DeviceProfile> {
    let file = paths.device_baseline_file();
    if !file.is_file() {
        return None;
    }
    fs::read_to_string(&file)
        .ok()
        .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{FEFF}')).ok())
}

/// Save the machine's original `DeviceProfile` once to `%LOCALAPPDATA%\AgDeck\device_original.json`.
/// Never overwrites an existing baseline.
pub fn save_device_baseline_once(paths: &AppPaths, profile: &DeviceProfile) -> Result<bool> {
    let file = paths.device_baseline_file();
    if file.is_file() {
        return Ok(false);
    }
    paths.ensure_dirs()?;
    let text = serde_json::to_string_pretty(profile)?;
    atomic_write_bytes(&file, text.as_bytes(), false)?;
    Ok(true)
}

/// Capture the currently active machine `DeviceProfile` from existing Antigravity APP / IDE `storage.json`.
pub fn capture_current_machine_profile(
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> Result<DeviceProfile> {
    for root in discover_client_data_roots(app_exe, ide_exe) {
        let storage = root.join("User").join("globalStorage").join("storage.json");
        if storage.is_file()
            && let Ok(p) = read_storage_profile(&storage)
        {
            return Ok(p);
        }
    }
    Err(AccountError::Device(
        "No readable Antigravity storage.json found on this PC".into(),
    ))
}

/// Ensure the original machine baseline is snapshotted before any device fingerprint rewrite.
pub fn ensure_machine_baseline_captured(
    paths: &AppPaths,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> bool {
    if load_device_baseline(paths).is_some() {
        return false;
    }
    if let Ok(orig) = capture_current_machine_profile(app_exe, ide_exe) {
        return save_device_baseline_once(paths, &orig).unwrap_or(false);
    }
    false
}

/// Bind a `DeviceProfile` to an account and record history (capped at `MAX_DEVICE_HISTORY`).
pub fn bind_profile_to_account(
    acc: &mut AccountRecord,
    profile: DeviceProfile,
    label: impl Into<String>,
) {
    for h in &mut acc.device_history {
        h.is_current = false;
    }
    acc.device_history.push(DeviceProfileVersion {
        id: Uuid::new_v4().to_string(),
        created_at: chrono::Utc::now().timestamp(),
        label: label.into(),
        profile: profile.clone(),
        is_current: true,
    });
    if acc.device_history.len() > MAX_DEVICE_HISTORY {
        let drop_n = acc.device_history.len() - MAX_DEVICE_HISTORY;
        acc.device_history.drain(0..drop_n);
    }
    acc.device_profile = Some(profile);
}

/// Ensure `acc` has a bound `DeviceProfile` (backing up original baseline first, then generating if absent).
/// Returns `(profile, newly_generated)`.
pub fn ensure_account_device_profile(
    paths: &AppPaths,
    acc: &mut AccountRecord,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> (DeviceProfile, bool) {
    let _ = ensure_machine_baseline_captured(paths, app_exe, ide_exe);
    if let Some(ref existing) = acc.device_profile {
        return (existing.clone(), false);
    }
    let generated = generate_device_profile();
    bind_profile_to_account(acc, generated.clone(), "auto_generated");
    (generated, true)
}

/// Apply `acc.device_profile` (if present) and onboarding state to ALL existing APP & IDE data roots.
pub fn sync_all_existing_device_and_onboarding(
    paths: &AppPaths,
    acc: &AccountRecord,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> DeviceSyncReport {
    sync_scoped_device_and_onboarding(CredentialTargetScope::All, paths, acc, app_exe, ide_exe)
}

/// Apply `acc.device_profile` (if present) and onboarding state to data roots matching `scope`.
pub fn sync_scoped_device_and_onboarding(
    scope: CredentialTargetScope,
    paths: &AppPaths,
    acc: &AccountRecord,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> DeviceSyncReport {
    if scope.is_cli_only() {
        return DeviceSyncReport::default();
    }
    let mut rep = DeviceSyncReport {
        baseline_captured: ensure_machine_baseline_captured(paths, app_exe, ide_exe),
        ..Default::default()
    };

    let roots = discover_client_data_roots_scoped(scope, app_exe, ide_exe);
    let is_gcp = acc.is_gcp_tos && !crate::protobuf::is_consumer_personal_email(&acc.email);

    for root in roots {
        if let Some(ref profile) = acc.device_profile {
            let gs_dir = root.join("User").join("globalStorage");
            if scope == CredentialTargetScope::Ide && !gs_dir.is_dir() {
                let _ = fs::create_dir_all(&gs_dir);
            }
            let storage = gs_dir.join("storage.json");
            if storage.is_file() || gs_dir.is_dir() {
                match write_storage_profile(&storage, profile) {
                    Ok(()) => rep.storage_written.push(storage),
                    Err(e) => rep.warnings.push(format!(
                        "storage.json fingerprint sync failed ({}): {e}",
                        storage.display()
                    )),
                }
            }
        }
        let app_storage = root.join("app_storage.json");
        if app_storage.is_file() {
            match sync_app_storage_onboarding(&app_storage, &acc.email, is_gcp) {
                Ok(()) => rep.app_storage_written.push(app_storage),
                Err(e) => rep.warnings.push(format!(
                    "app_storage.json onboarding sync failed ({}): {e}",
                    app_storage.display()
                )),
            }
        }
    }
    rep
}

/// Restore the saved original machine baseline to all existing APP & IDE `storage.json` files.
pub fn restore_machine_baseline_to_disk(
    paths: &AppPaths,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> Result<(DeviceProfile, Vec<PathBuf>)> {
    let baseline = load_device_baseline(paths).ok_or_else(|| {
        AccountError::Device(
            "No saved original device baseline (device_original.json) found".into(),
        )
    })?;
    let mut restored = Vec::new();
    for root in discover_client_data_roots(app_exe, ide_exe) {
        let storage = root.join("User").join("globalStorage").join("storage.json");
        if storage.is_file() {
            write_storage_profile(&storage, &baseline)?;
            restored.push(storage);
        }
    }
    Ok((baseline, restored))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn device_profile_roundtrip_baseline_and_onboarding() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("agdeck-data"));
        let storage = tmp.path().join("User/globalStorage/storage.json");
        let app_storage = tmp.path().join("app_storage.json");

        let p = generate_device_profile();
        assert!(p.machine_id.starts_with("auth0|user_"));
        assert!(p.sqm_id.starts_with('{') && p.sqm_id.ends_with('}'));

        write_storage_profile(&storage, &p).unwrap();
        let read_back = read_storage_profile(&storage).unwrap();
        assert_eq!(read_back, p);

        assert!(save_device_baseline_once(&paths, &p).unwrap());
        let p2 = generate_device_profile();
        // Second call must NEVER overwrite existing original baseline.
        assert!(!save_device_baseline_once(&paths, &p2).unwrap());
        assert_eq!(load_device_baseline(&paths), Some(p));

        fs::write(&app_storage, r#"{"keep":1}"#).unwrap();
        sync_app_storage_onboarding(&app_storage, "bob@gmail.com", false).unwrap();
        let raw = fs::read_to_string(&app_storage).unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["keep"], 1);
        assert_eq!(v["agy.onboarding.lastLoginUsername"], "bob@gmail.com");
        assert_eq!(v["ide-install-wizard-shown"], "true");
    }
}
