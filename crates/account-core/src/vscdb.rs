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

/// Client scope for credential/DB/device isolation (`Antigravity-Manager` parity:
/// `App` = Classic Antigravity 2.x, `Ide` = Antigravity IDE, `Cli` = `agy` CLI isolated,
/// `All` = sync across all local targets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CredentialTargetScope {
    #[default]
    All,
    App,
    Ide,
    Cli,
}

impl CredentialTargetScope {
    pub fn includes_app(self) -> bool {
        matches!(self, Self::All | Self::App)
    }

    pub fn includes_ide(self) -> bool {
        matches!(self, Self::All | Self::Ide)
    }

    pub fn is_cli_only(self) -> bool {
        matches!(self, Self::Cli)
    }
}

/// OAuth state recovered from a local SQLite `state.vscdb`, Keyring, or CLI/ACP credential file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedOAuthState {
    pub source: String,
    pub refresh_token: String,
    pub access_token: Option<String>,
    pub expires_at_ms: Option<i64>,
    pub id_token: Option<String>,
    pub email: Option<String>,
    pub is_gcp_tos: bool,
    pub project_id: Option<String>,
}

/// Return all candidate user-data roots for both Antigravity APP and Antigravity IDE
/// (including portable `data/user-data` layouts next to the given executables).
pub fn discover_client_data_roots(app_exe: Option<&Path>, ide_exe: Option<&Path>) -> Vec<PathBuf> {
    discover_client_data_roots_scoped(CredentialTargetScope::All, app_exe, ide_exe)
}

/// Return existing user-data roots filtered by [`CredentialTargetScope`].
pub fn discover_client_data_roots_scoped(
    scope: CredentialTargetScope,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> Vec<PathBuf> {
    if scope.is_cli_only() {
        return Vec::new();
    }
    let mut candidates = Vec::new();
    if scope.includes_app()
        && let Some(exe) = app_exe
        && let Some(parent) = exe.parent()
    {
        candidates.push(parent.join("data").join("user-data"));
    }
    if scope.includes_ide()
        && let Some(exe) = ide_exe
        && let Some(parent) = exe.parent()
    {
        candidates.push(parent.join("data").join("user-data"));
    }

    let push_folders = |base: &Path, out: &mut Vec<PathBuf>| {
        if scope.includes_app() {
            for folder in APP_DATA_FOLDERS {
                out.push(base.join(folder));
            }
        }
        if scope.includes_ide() {
            for folder in IDE_DATA_FOLDERS {
                out.push(base.join(folder));
            }
        }
    };

    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA")
        && !appdata.trim().is_empty()
    {
        push_folders(Path::new(&appdata), &mut candidates);
    }

    #[cfg(target_os = "macos")]
    if let Ok(home) = app_core::paths::user_home_dir() {
        let base = home.join("Library").join("Application Support");
        push_folders(&base, &mut candidates);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    if let Ok(home) = app_core::paths::user_home_dir() {
        let base = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        push_folders(&base, &mut candidates);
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
    discover_existing_state_dbs_scoped(CredentialTargetScope::All, app_exe, ide_exe)
}

/// Find existing `User/globalStorage/state.vscdb` files filtered by [`CredentialTargetScope`].
pub fn discover_existing_state_dbs_scoped(
    scope: CredentialTargetScope,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> Vec<PathBuf> {
    discover_client_data_roots_scoped(scope, app_exe, ide_exe)
        .into_iter()
        .map(|root| root.join("User").join("globalStorage").join("state.vscdb"))
        .filter(|p| p.is_file())
        .collect()
}

fn extract_enterprise_project_id_from_conn(conn: &Connection) -> Option<String> {
    let entry_b64: String = conn
        .query_row(
            "SELECT value FROM ItemTable WHERE key = ?",
            ["antigravityUnifiedStateSync.enterprisePreferences"],
            |row| row.get(0),
        )
        .ok()?;
    let (sentinel_key, payload) = protobuf::decode_unified_state_entry(&entry_b64).ok()?;
    if sentinel_key != "enterpriseGcpProjectId" {
        return None;
    }
    let project_bytes = protobuf::find_field(&payload, 3).ok()??;
    let project_id = String::from_utf8(project_bytes).ok()?;
    let trimmed = project_id.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn extract_email_from_conn(conn: &Connection) -> Option<String> {
    for key in [
        "agy.onboarding.lastLoginUsername",
        "jetski.onboarding.lastLoginUsername",
    ] {
        if let Ok(val) = conn.query_row("SELECT value FROM ItemTable WHERE key = ?", [key], |row| {
            row.get::<_, String>(0)
        }) {
            let trimmed = val.trim();
            if trimmed.contains('@') {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Ok(raw_json) = conn.query_row(
        "SELECT value FROM ItemTable WHERE key = ?",
        ["cloudcode.userState"],
        |row| row.get::<_, String>(0),
    ) && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw_json)
        && let Some(em) = val
            .get("user")
            .and_then(|u| u.get("email"))
            .and_then(|e| e.as_str())
            .map(str::trim)
            .filter(|s| s.contains('@'))
    {
        return Some(em.to_string());
    }
    if let Ok(us_b64) = conn.query_row(
        "SELECT value FROM ItemTable WHERE key = ?",
        ["antigravityUnifiedStateSync.userStatus"],
        |row| row.get::<_, String>(0),
    ) && let Ok((sentinel, payload)) = protobuf::decode_unified_state_entry(&us_b64)
        && sentinel == "userStatusSentinelKey"
    {
        for field_no in [7u32, 3u32] {
            if let Ok(Some(bytes)) = protobuf::find_field(&payload, field_no)
                && let Ok(s) = String::from_utf8(bytes)
            {
                let trimmed = s.trim();
                if trimmed.contains('@') {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

/// Extract OAuth refresh/access token state from a local `state.vscdb` SQLite database,
/// supporting both `antigravityUnifiedStateSync.oauthToken` (`>= 1.16.5` / `2.x`) and legacy
/// `jetskiStateSync.agentManagerInitState` (`< 1.16.5`).
pub fn extract_oauth_state_from_vscdb(db_path: &Path) -> Result<ImportedOAuthState> {
    if !db_path.is_file() {
        return Err(AccountError::Db(format!(
            "state.vscdb not found: {}",
            db_path.display()
        )));
    }
    let conn = Connection::open(db_path)
        .map_err(|e| AccountError::Db(format!("Failed to open {}: {e}", db_path.display())))?;
    let _ = conn.busy_timeout(Duration::from_millis(1500));

    let project_id = extract_enterprise_project_id_from_conn(&conn);
    let db_email = extract_email_from_conn(&conn);
    let source = format!("vscdb:{}", db_path.display());

    // 1. Modern unified state sync (`antigravityUnifiedStateSync.oauthToken`).
    if let Ok(Some(outer_b64)) = conn
        .query_row(
            "SELECT value FROM ItemTable WHERE key = ?",
            ["antigravityUnifiedStateSync.oauthToken"],
            |row| row.get::<_, String>(0),
        )
        .optional()
        && let Ok((sentinel_key, oauth_info_blob)) =
            protobuf::decode_unified_state_entry_with_target(
                &outer_b64,
                Some("oauthTokenInfoSentinelKey"),
            )
        && sentinel_key == "oauthTokenInfoSentinelKey"
    {
        let refresh_bytes = protobuf::find_field(&oauth_info_blob, 3)
            .map_err(AccountError::Db)?
            .ok_or_else(|| {
                AccountError::Db(
                    "Refresh token missing in oauthTokenInfoSentinelKey (field 3)".into(),
                )
            })?;
        let refresh_token = String::from_utf8(refresh_bytes)
            .map_err(|_| AccountError::Db("Refresh token in state.vscdb is not UTF-8".into()))?;
        let trimmed_rt = refresh_token.trim().to_string();
        if trimmed_rt.is_empty() {
            return Err(AccountError::Db(
                "Empty refresh_token in state.vscdb".into(),
            ));
        }
        let access_token = protobuf::find_field(&oauth_info_blob, 1)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let expires_at_ms = protobuf::find_field(&oauth_info_blob, 4)
            .ok()
            .flatten()
            .and_then(|ts| protobuf::find_varint_field(&ts, 1).ok().flatten())
            .map(|secs| (secs as i64).saturating_mul(1000));
        let id_token = protobuf::find_field(&oauth_info_blob, 5)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let id_email = id_token
            .as_deref()
            .and_then(crate::keyring::decode_id_token_email);
        let email = id_email.or(db_email);
        let raw_gcp = protobuf::find_varint_field(&oauth_info_blob, 6)
            .ok()
            .flatten()
            .unwrap_or(0)
            != 0;
        let is_gcp_tos = raw_gcp
            && email
                .as_deref()
                .is_none_or(|em| !protobuf::is_consumer_personal_email(em));
        return Ok(ImportedOAuthState {
            source,
            refresh_token: trimmed_rt,
            access_token,
            expires_at_ms,
            id_token,
            email,
            is_gcp_tos,
            project_id,
        });
    }

    // 2. Legacy format (`jetskiStateSync.agentManagerInitState`, field 6 -> field 3).
    let legacy_b64: String = conn
        .query_row(
            "SELECT value FROM ItemTable WHERE key = ?",
            ["jetskiStateSync.agentManagerInitState"],
            |row| row.get(0),
        )
        .map_err(|_| {
            AccountError::Db(format!(
                "No OAuth token state found in {}",
                db_path.display()
            ))
        })?;
    let blob = general_purpose::STANDARD
        .decode(legacy_b64.trim())
        .map_err(|e| AccountError::Db(format!("Legacy Base64 decode failed: {e}")))?;
    let oauth_data = protobuf::find_field(&blob, 6)
        .map_err(AccountError::Db)?
        .ok_or_else(|| AccountError::Db("Legacy OAuth field 6 not found".into()))?;
    let refresh_bytes = protobuf::find_field(&oauth_data, 3)
        .map_err(AccountError::Db)?
        .ok_or_else(|| AccountError::Db("Legacy refresh_token field 3 not found".into()))?;
    let refresh_token = String::from_utf8(refresh_bytes)
        .map_err(|_| AccountError::Db("Legacy refresh_token is not UTF-8".into()))?;
    let trimmed_rt = refresh_token.trim().to_string();
    if trimmed_rt.is_empty() {
        return Err(AccountError::Db("Empty legacy refresh_token".into()));
    }
    let legacy_email = protobuf::find_field(&blob, 2)
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| s.contains('@'))
        .or(db_email);

    Ok(ImportedOAuthState {
        source,
        refresh_token: trimmed_rt,
        access_token: None,
        expires_at_ms: None,
        id_token: None,
        email: legacy_email,
        is_gcp_tos: false,
        project_id,
    })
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
    sync_scoped_vscdb(CredentialTargetScope::All, acc, app_exe, ide_exe)
}

/// Synchronize account credentials to `state.vscdb` files within `scope`.
/// When `scope == CredentialTargetScope::Ide`, initializes `User/globalStorage/state.vscdb` inside
/// existing IDE data roots even if IDE has not created `state.vscdb` yet (preventing first-launch onboarding).
pub fn sync_scoped_vscdb(
    scope: CredentialTargetScope,
    acc: &AccountRecord,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> (Vec<PathBuf>, Vec<String>) {
    if scope.is_cli_only() {
        return (Vec::new(), Vec::new());
    }
    let mut updated = Vec::new();
    let mut warnings = Vec::new();

    let mut target_dbs = discover_existing_state_dbs_scoped(scope, app_exe, ide_exe);
    if scope == CredentialTargetScope::Ide && target_dbs.is_empty() {
        for root in discover_client_data_roots_scoped(CredentialTargetScope::Ide, app_exe, ide_exe)
        {
            let gs_dir = root.join("User").join("globalStorage");
            if fs::create_dir_all(&gs_dir).is_ok() {
                target_dbs.push(gs_dir.join("state.vscdb"));
            }
        }
    }

    for db_path in target_dbs {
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
