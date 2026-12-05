use crate::error::{AccountError, Result};
use crate::protobuf;
use app_core::{AccountRecord, OAuthClientKind};
use base64::Engine;
use base64::engine::general_purpose;
use rusqlite::{Connection, OptionalExtension};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const APP_DATA_FOLDERS: &[&str] = &["Antigravity", "antigravity"];
const IDE_DATA_FOLDERS: &[&str] = &[
    "Antigravity IDE",
    "antigravity-ide",
    "AntigravityIDE",
    "antigravity_ide",
];

/// Return all candidate user-data roots for both Antigravity APP and Antigravity IDE
/// (including portable `data/user-data` layouts next to the given executables).
pub fn discover_client_data_roots(app_exe: Option<&Path>, ide_exe: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    for exe in [app_exe, ide_exe].into_iter().flatten() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("data").join("user-data"));
        }
    }

    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA")
        && !appdata.trim().is_empty()
    {
        let base = PathBuf::from(appdata);
        for folder in APP_DATA_FOLDERS.iter().chain(IDE_DATA_FOLDERS.iter()) {
            candidates.push(base.join(folder));
        }
    }

    #[cfg(target_os = "macos")]
    if let Ok(home) = app_core::paths::user_home_dir() {
        let base = home.join("Library").join("Application Support");
        for folder in APP_DATA_FOLDERS.iter().chain(IDE_DATA_FOLDERS.iter()) {
            candidates.push(base.join(folder));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    if let Ok(home) = app_core::paths::user_home_dir() {
        let base = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        for folder in APP_DATA_FOLDERS.iter().chain(IDE_DATA_FOLDERS.iter()) {
            candidates.push(base.join(folder));
        }
    }

    let mut seen = HashSet::new();
    let mut existing = Vec::new();
    for root in candidates {
        if root.is_dir() {
            let key = normalize_path_key(&root);
            if seen.insert(key) {
                existing.push(root);
            }
        }
    }
    existing
}

fn normalize_path_key(p: &Path) -> String {
    let s = fs::canonicalize(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .to_string_lossy()
        .to_string();
    #[cfg(windows)]
    {
        s.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s
    }
}

/// Find all existing `User/globalStorage/state.vscdb` files across installed APP and IDE profiles.
pub fn discover_existing_state_dbs(app_exe: Option<&Path>, ide_exe: Option<&Path>) -> Vec<PathBuf> {
    discover_client_data_roots(app_exe, ide_exe)
        .into_iter()
        .map(|root| root.join("User").join("globalStorage").join("state.vscdb"))
        .filter(|p| p.is_file())
        .collect()
}

fn resolve_effective_gcp_tos(acc: &AccountRecord) -> bool {
    if let Some(ref key) = acc.oauth_client_key {
        let low = key.trim().to_ascii_lowercase();
        if low == "antigravity_gcp" || low.contains("gcp") || low.contains("vertex") {
            return !protobuf::is_consumer_personal_email(&acc.email);
        }
        if low == "antigravity_personal" || low == "antigravity_enterprise" {
            return false;
        }
    }
    if acc.client_kind == OAuthClientKind::Gcp || acc.is_gcp_tos {
        !protobuf::is_consumer_personal_email(&acc.email)
    } else {
        false
    }
}

/// Inject account OAuth token, user status, cloudcode state, onboarding flags, and optional device
/// service machine ID into a VS Code / Antigravity `state.vscdb` SQLite database.
pub fn inject_token_to_vscdb(db_path: &Path, acc: &AccountRecord) -> Result<()> {
    let refresh_token = acc
        .refresh_token
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| AccountError::Db(format!("Account {} missing refresh_token", acc.email)))?;

    if db_path.is_file() {
        let backup_path = db_path.with_extension("vscdb.backup");
        let _ = fs::copy(db_path, &backup_path);
    }

    let conn = Connection::open(db_path)
        .map_err(|e| AccountError::Db(format!("Failed to open {}: {e}", db_path.display())))?;
    conn.busy_timeout(Duration::from_millis(2000))
        .map_err(|e| AccountError::Db(format!("Failed to set SQLite busy_timeout: {e}")))?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS ItemTable (key TEXT PRIMARY KEY, value TEXT);",
        [],
    )
    .map_err(|e| AccountError::Db(format!("Failed to ensure ItemTable: {e}")))?;

    let is_gcp_tos = resolve_effective_gcp_tos(acc);
    let expiry_ms = acc.expires_at_ms;
    let expiry_secs = if expiry_ms > 10_000_000_000 {
        expiry_ms / 1000
    } else {
        expiry_ms
    };

    let oauth_info = protobuf::create_oauth_info(
        &acc.access_token,
        refresh_token,
        expiry_secs,
        is_gcp_tos,
        acc.id_token.as_deref(),
        Some(&acc.email),
    );

    let current_topic = conn
        .query_row(
            "SELECT value FROM ItemTable WHERE key = ?",
            ["antigravityUnifiedStateSync.oauthToken"],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| AccountError::Db(format!("Failed to read oauthToken topic: {e}")))?
        .and_then(|val| general_purpose::STANDARD.decode(val).ok())
        .unwrap_or_default();

    let mut topic =
        protobuf::remove_unified_topic_entry(&current_topic, "oauthTokenInfoSentinelKey")
            .unwrap_or_default();
    topic = protobuf::remove_unified_topic_entry(&topic, "authStateWithContextSentinelKey")
        .unwrap_or(topic);

    // 1. JSON authStateWithContextSentinelKey keeps frontend state aligned (prevents /onboarding loop).
    let project_str = acc
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("aicode-consumers");
    let auth_state_json = serde_json::json!({
        "state": "signedIn",
        "context": {
            "project": project_str,
            "showProjectError": false,
            "errorMessage": "",
            "ineligibleMessage": ""
        },
        "token": {
            "accessToken": acc.access_token,
            "refreshToken": refresh_token,
            "expiry": expiry_ms
        }
    });
    if let Ok(auth_bytes) = serde_json::to_vec(&auth_state_json) {
        topic.extend(protobuf::create_unified_raw_topic_entry(
            "authStateWithContextSentinelKey",
            &auth_bytes,
        ));
    }

    // 2. Protobuf oauthTokenInfoSentinelKey.
    topic.extend(protobuf::create_unified_topic_entry(
        "oauthTokenInfoSentinelKey",
        &oauth_info,
    ));

    let topic_b64 = general_purpose::STANDARD.encode(&topic);
    conn.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
        ["antigravityUnifiedStateSync.oauthToken", &topic_b64],
    )
    .map_err(|e| AccountError::Db(format!("Failed to write oauthToken: {e}")))?;

    // 3. User status sentinel.
    let user_status_payload = protobuf::create_minimal_user_status_payload(&acc.email);
    let user_status_b64 =
        protobuf::create_unified_state_entry("userStatusSentinelKey", &user_status_payload);
    conn.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
        ["antigravityUnifiedStateSync.userStatus", &user_status_b64],
    )
    .map_err(|e| AccountError::Db(format!("Failed to write userStatus: {e}")))?;

    // 4. Extension-layer cloudcode.userState.
    let cloudcode_state = serde_json::json!({
        "state": "signedIn",
        "context": {
            "project": acc.project_id.as_deref().unwrap_or(""),
            "showProjectError": false,
            "errorMessage": ""
        },
        "user": {
            "email": acc.email,
            "name": acc.email
        }
    });
    let _ = conn.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
        ["cloudcode.userState", &cloudcode_state.to_string()],
    );

    // 5. Enterprise project preference.
    if let Some(pid) = acc
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let payload = protobuf::create_string_value_payload(pid);
        let entry_b64 = protobuf::create_unified_state_entry("enterpriseGcpProjectId", &payload);
        let _ = conn.execute(
            "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
            [
                "antigravityUnifiedStateSync.enterprisePreferences",
                &entry_b64,
            ],
        );
    } else {
        let _ = conn.execute(
            "DELETE FROM ItemTable WHERE key = ?",
            ["antigravityUnifiedStateSync.enterprisePreferences"],
        );
    }

    // 6. Onboarding & TOS confirmation flags.
    let tos_str = if is_gcp_tos { "true" } else { "false" };
    for (k, v) in [
        ("antigravityOnboarding", "true"),
        ("agy.onboarding.lastLoginUsername", acc.email.as_str()),
        ("agy.onboarding.lastLoginIsGcpTos", tos_str),
        ("jetski.onboarding.lastLoginUsername", acc.email.as_str()),
        ("jetski.onboarding.lastLoginIsGcpTos", tos_str),
    ] {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?, ?)",
            [k, v],
        );
    }

    // 7. Clear stale agentManagerInitState so history fetching doesn't stick to old UserID.
    let _ = conn.execute(
        "DELETE FROM ItemTable WHERE key = ?",
        ["jetskiStateSync.agentManagerInitState"],
    );

    // 8. Sync device profile machine IDs if bound.
    if let Some(ref profile) = acc.device_profile {
        let _ = conn.execute(
            "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ('telemetry.serviceMachineId', ?1)",
            [&profile.mac_machine_id],
        );
        let _ = conn.execute(
            "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ('storage.serviceMachineId', ?1)",
            [&profile.dev_device_id],
        );
    }

    Ok(())
}

/// Write `telemetry.serviceMachineId` and `storage.serviceMachineId` into `state.vscdb` if it exists.
pub fn write_service_machine_ids(
    db_path: &Path,
    mac_machine_id: &str,
    dev_device_id: &str,
) -> Result<()> {
    if !db_path.is_file() {
        return Ok(());
    }
    let conn = Connection::open(db_path)
        .map_err(|e| AccountError::Db(format!("Failed to open {}: {e}", db_path.display())))?;
    conn.busy_timeout(Duration::from_millis(2000))
        .map_err(|e| AccountError::Db(format!("Failed to set SQLite busy_timeout: {e}")))?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS ItemTable (key TEXT PRIMARY KEY, value TEXT);",
        [],
    )
    .map_err(|e| AccountError::Db(format!("Failed to ensure ItemTable: {e}")))?;
    conn.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ('telemetry.serviceMachineId', ?1)",
        [mac_machine_id],
    )
    .map_err(|e| AccountError::Db(format!("Failed to write telemetry.serviceMachineId: {e}")))?;
    conn.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES ('storage.serviceMachineId', ?1)",
        [dev_device_id],
    )
    .map_err(|e| AccountError::Db(format!("Failed to write storage.serviceMachineId: {e}")))?;
    Ok(())
}

/// Synchronize account credentials to ALL existing `state.vscdb` files across APP and IDE directories.
pub fn sync_all_existing_vscdb(
    acc: &AccountRecord,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> (Vec<PathBuf>, Vec<String>) {
    let mut updated = Vec::new();
    let mut warnings = Vec::new();
    for db_path in discover_existing_state_dbs(app_exe, ide_exe) {
        match inject_token_to_vscdb(&db_path, acc) {
            Ok(()) => updated.push(db_path),
            Err(e) => warnings.push(format!(
                "state.vscdb sync skipped ({}): {e}",
                db_path.display()
            )),
        }
    }
    (updated, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use app_core::DeviceProfile;
    use tempfile::TempDir;

    #[test]
    fn inject_token_to_vscdb_writes_unified_state_and_device_ids() {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("state.vscdb");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute(
                "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ItemTable (key, value) VALUES ('jetskiStateSync.agentManagerInitState', 'stale')",
                [],
            )
            .unwrap();
        }

        let acc = AccountRecord {
            index: 1,
            email: "alice@gmail.com".into(),
            alias: None,
            bound_exit_id: None,
            refresh_token: Some("1//ref-token".into()),
            access_token: "ya29.acc-token".into(),
            expires_at_ms: 1_900_000_000_000,
            id_token: Some("eyJ.id".into()),
            client_kind: OAuthClientKind::Personal,
            oauth_client_key: Some("antigravity_personal".into()),
            is_gcp_tos: false,
            project_id: Some("proj-123".into()),
            device_profile: Some(DeviceProfile {
                machine_id: "auth0|user_abc".into(),
                mac_machine_id: "mac-111".into(),
                dev_device_id: "dev-222".into(),
                sqm_id: "{SQM}".into(),
            }),
            device_history: Vec::new(),
            created_at: "2026-12-05T00:00:00Z".into(),
            last_used_at: None,
        };

        inject_token_to_vscdb(&db, &acc).unwrap();
        assert!(db.with_extension("vscdb.backup").is_file());

        let conn = Connection::open(&db).unwrap();
        let get = |k: &str| -> Option<String> {
            conn.query_row("SELECT value FROM ItemTable WHERE key = ?", [k], |r| {
                r.get(0)
            })
            .optional()
            .unwrap()
        };
        assert!(get("antigravityUnifiedStateSync.oauthToken").is_some());
        assert!(get("antigravityUnifiedStateSync.userStatus").is_some());
        assert!(get("antigravityUnifiedStateSync.enterprisePreferences").is_some());
        assert_eq!(get("antigravityOnboarding").as_deref(), Some("true"));
        assert_eq!(
            get("agy.onboarding.lastLoginUsername").as_deref(),
            Some("alice@gmail.com")
        );
        assert_eq!(get("jetskiStateSync.agentManagerInitState"), None);
        assert_eq!(
            get("telemetry.serviceMachineId").as_deref(),
            Some("mac-111")
        );
        assert_eq!(get("storage.serviceMachineId").as_deref(), Some("dev-222"));
    }
}
