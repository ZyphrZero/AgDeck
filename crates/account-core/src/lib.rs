pub mod device;
pub mod error;
pub mod gemini_files;
pub mod keyring;
pub mod oauth;
pub mod protobuf;
pub mod quota;
pub mod vault;
pub mod vscdb;

use app_core::{AccountRecord, AppPaths};
use std::path::{Path, PathBuf};

pub use device::{
    DeviceSyncReport, bind_profile_to_account, capture_current_machine_profile,
    ensure_account_device_profile, ensure_machine_baseline_captured, generate_device_profile,
    load_device_baseline, read_storage_profile, restore_machine_baseline_to_disk,
    save_device_baseline_once, sync_all_existing_device_and_onboarding,
    sync_app_storage_onboarding, write_storage_profile,
};
pub use error::{AccountError, Result};
pub use gemini_files::write_gemini_files;
pub use keyring::{
    CRED_MAX_BLOB_BYTES, CredentialSummary, KEYRING_TARGET, KEYRING_USER, build_keyring_payload,
    build_keyring_payload_bounded, capture_active_account, decode_credential_bytes,
    parse_keyring_account, parse_keyring_account_with_fallback, read_active_email,
    read_windows_credential, read_windows_credential_raw, summarize_credential,
    write_windows_credential, write_windows_credential_raw,
};
pub use oauth::{
    BUILTIN_GCP_CLIENT_KEY, BUILTIN_PERSONAL_CLIENT_KEY, OAuthClientCreds, PreparedOAuthSession,
    RefreshTokenError, RefreshedToken, build_proxy_agent, builtin_oauth_client,
    ensure_fresh_token_via_proxy, extract_code_from_manual_input,
    import_account_from_refresh_token, open_browser_safe, redact_proxy_url,
    refresh_access_token_via_proxy, resolve_candidate_oauth_clients, resolve_custom_oauth_client,
    resolve_oauth_client, run_oauth_login_via_proxy,
};
pub use quota::{
    BanProbeOutcome, DEFAULT_HUB_USER_AGENT, classify_ban_probe_response,
    classify_control_plane_403, classify_tos_ban_403, extract_action_url,
    fetch_account_quota_via_proxy, is_location_unsupported_error, is_validation_challenge_body,
    probe_account_ban_via_proxy, resolve_hub_user_agent, resolve_project_and_tier_via_proxy,
};
pub use vault::{
    KeyringBackupInfo, backup_current_keyring, list_keyring_backups, load_vault,
    read_keyring_backup, read_keyring_backup_raw, save_vault,
};
pub use vscdb::{
    discover_client_data_roots, discover_existing_state_dbs, inject_token_to_vscdb,
    sync_all_existing_vscdb, write_service_machine_ids,
};

#[derive(Debug, Clone)]
pub struct WriteCredentialsOptions {
    pub write_keyring: bool,
    pub write_files: bool,
    pub write_vscdb: bool,
    pub write_device: bool,
}

impl Default for WriteCredentialsOptions {
    fn default() -> Self {
        Self {
            write_keyring: true,
            write_files: true,
            write_vscdb: true,
            write_device: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WriteCredentialsReport {
    pub backup_file: Option<PathBuf>,
    pub keyring_written: bool,
    pub files_written: Vec<PathBuf>,
    pub vscdb_written: Vec<PathBuf>,
    pub storage_written: Vec<PathBuf>,
    pub app_storage_written: Vec<PathBuf>,
    pub baseline_captured: bool,
    pub warnings: Vec<String>,
}

/// Full local credential commit (ZERO network requests):
/// 1. Backup existing Windows Credential Manager entry via DPAPI
/// 2. Write target account into Windows Credential Manager and/or `~/.gemini/*` (including Hub 2.x fallback)
/// 3. Synchronize all existing APP & IDE `state.vscdb`, `storage.json` (device profile), and `app_storage.json`
pub fn apply_account_credentials_offline(
    paths: &AppPaths,
    acc: &AccountRecord,
    opts: &WriteCredentialsOptions,
) -> Result<WriteCredentialsReport> {
    apply_account_credentials_with_roots(paths, acc, opts, None, None)
}

pub fn apply_account_credentials_with_roots(
    paths: &AppPaths,
    acc: &AccountRecord,
    opts: &WriteCredentialsOptions,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> Result<WriteCredentialsReport> {
    if acc
        .refresh_token
        .as_deref()
        .is_none_or(|t| t.trim().is_empty())
    {
        return Err(AccountError::Account(format!(
            "Account {} is missing refresh_token; please re-login",
            acc.email
        )));
    }
    if !opts.write_keyring && !opts.write_files && !opts.write_vscdb {
        return Err(AccountError::Account(
            "All credential targets (keyring, ~/.gemini, state.vscdb) are disabled".into(),
        ));
    }

    let mut warnings = Vec::new();
    let backup_file = if opts.write_keyring {
        backup_current_keyring(paths)?
    } else {
        None
    };

    let mut keyring_written = false;
    if opts.write_keyring {
        let (payload, trimmed_optional) = build_keyring_payload_bounded(acc);
        if trimmed_optional {
            warnings.push(
                "Trimmed optional fields (id_token / ephemeral access_token) from OS keyring entry to stay within 2560-byte limit."
                    .into(),
            );
        }
        match write_windows_credential(KEYRING_TARGET, KEYRING_USER, &payload) {
            Ok(()) => {
                keyring_written = true;
            }
            Err(err) if !cfg!(windows) && (opts.write_files || opts.write_vscdb) => {
                warnings.push(format!(
                    "OS keyring sync skipped ({err}); credentials will still be synchronized via ~/.gemini/* and state.vscdb."
                ));
            }
            Err(err) => return Err(err),
        }
    }
    let files_written = if opts.write_files {
        match write_gemini_files(acc, None) {
            Ok(written) => written,
            Err(err) => {
                // Roll back Keyring from the backup we just captured to avoid split-brain state.
                if keyring_written
                    && let Some(ref bak) = backup_file
                    && let Ok(prev_raw) = read_keyring_backup_raw(bak)
                {
                    let _ = write_windows_credential_raw(KEYRING_TARGET, KEYRING_USER, &prev_raw);
                }
                return Err(err);
            }
        }
    } else {
        Vec::new()
    };

    let mut storage_written = Vec::new();
    let mut app_storage_written = Vec::new();
    let mut baseline_captured = false;
    if opts.write_device {
        let drep = sync_all_existing_device_and_onboarding(paths, acc, app_exe, ide_exe);
        storage_written = drep.storage_written;
        app_storage_written = drep.app_storage_written;
        baseline_captured = drep.baseline_captured;
        warnings.extend(drep.warnings);
    }

    let vscdb_written = if opts.write_vscdb {
        let (dbs, db_warns) = sync_all_existing_vscdb(acc, app_exe, ide_exe);
        warnings.extend(db_warns);
        dbs
    } else {
        Vec::new()
    };

    Ok(WriteCredentialsReport {
        backup_file,
        keyring_written,
        files_written,
        vscdb_written,
        storage_written,
        app_storage_written,
        baseline_captured,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use app_core::{AccountStore, OAuthClientKind, SecretStore};
    use tempfile::TempDir;

    #[test]
    fn keyring_payload_and_gemini_files_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let acc = AccountRecord {
            index: 1,
            email: "alice@example.com".into(),
            alias: Some("main".into()),
            bound_exit_id: None,
            refresh_token: Some("1//test-refresh-token".into()),
            access_token: "ya29.test-access".into(),
            expires_at_ms: 1_900_000_000_123,
            id_token: None,
            client_kind: OAuthClientKind::Personal,
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
            created_at: "2026-12-04T00:00:00Z".into(),
            last_used_at: None,
        };

        let payload = build_keyring_payload(&acc);
        let summary = summarize_credential(&payload);
        assert_eq!(summary.email.as_deref(), Some("alice@example.com"));
        assert!(!summary.unparsed);
        assert!(summary.expiry.as_deref().unwrap().ends_with("123000Z"));

        let written = write_gemini_files(&acc, Some(tmp.path())).unwrap();
        assert_eq!(written.len(), 4);
        assert!(
            tmp.path()
                .join(".gemini/jetski-standalone-oauth-token")
                .is_file()
        );
        assert!(
            tmp.path()
                .join(".gemini/antigravity-cli/antigravity-oauth-token")
                .is_file()
        );
        assert!(tmp.path().join(".gemini/oauth_creds.json").is_file());
        assert!(tmp.path().join(".gemini/google_accounts.json").is_file());
    }

    #[test]
    fn browser_login_requests_offline_consent_with_pkce() {
        let kind = OAuthClientKind::Personal;
        let session = PreparedOAuthSession::start(
            kind,
            OAuthClientCreds {
                kind,
                key: "test".into(),
                client_id: "test".into(),
                client_secret: String::new(),
                is_builtin: false,
            },
        )
        .unwrap();
        let url = url::Url::parse(&session.auth_url).unwrap();
        let params = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(params["prompt"], "consent");
        assert_eq!(params["access_type"], "offline");
        assert_eq!(params["include_granted_scopes"], "true");
        assert!(
            url.query_pairs()
                .any(|(key, value)| key == "code_challenge_method" && value == "S256")
        );
    }

    #[test]
    fn vault_dpapi_persistence_and_oauth_client_resolution() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        let mut store = AccountStore::default();
        store.upsert(AccountRecord {
            index: 0,
            email: "bob@example.com".into(),
            alias: None,
            bound_exit_id: Some("exit-1".into()),
            refresh_token: Some("1//r".into()),
            access_token: "ya29.a".into(),
            expires_at_ms: 1_900_000_000_000,
            id_token: None,
            client_kind: OAuthClientKind::Gcp,
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
            created_at: "2026-12-04T00:00:00Z".into(),
            last_used_at: None,
        });
        save_vault(&paths, &store).unwrap();
        let loaded = load_vault(&paths).unwrap();
        assert_eq!(loaded.accounts.len(), 1);
        assert_eq!(loaded.accounts[0].bound_exit_id.as_deref(), Some("exit-1"));

        // No hardcoded OAuth secrets in source: empty vault resolves only if optional compile-time
        // AGDECK_BUILTIN_* env vars were supplied; custom DPAPI vault credentials always work.
        let mut secrets = SecretStore::default();
        assert!(resolve_custom_oauth_client(OAuthClientKind::Personal, &secrets).is_none());
        if builtin_oauth_client(OAuthClientKind::Personal).is_some() {
            assert!(
                resolve_oauth_client(OAuthClientKind::Personal, &secrets)
                    .unwrap()
                    .is_builtin
            );
        } else {
            assert!(resolve_oauth_client(OAuthClientKind::Personal, &secrets).is_err());
        }
        let (k_id, k_sec) = oauth::oauth_id_secret_keys(OAuthClientKind::Gcp);
        secrets.set(k_id, "gcp-id");
        secrets.set(k_sec, "gcp-sec");
        let gcp = resolve_oauth_client(OAuthClientKind::Gcp, &secrets).unwrap();
        assert_eq!(gcp.client_id, "gcp-id");
        assert_eq!(gcp.client_secret, "gcp-sec");
        assert!(!gcp.is_builtin);
    }

    #[test]
    fn keyring_payload_is_bounded_for_oversized_id_token() {
        // Oversized id_token is trimmed to stay <= 2560 bytes while preserving email & refresh_token.
        let huge_acc = AccountRecord {
            index: 1,
            email: "corp@example.com".into(),
            alias: None,
            bound_exit_id: None,
            refresh_token: Some("1//中文测试刷新令牌123456".into()),
            access_token: "ya29.token".into(),
            expires_at_ms: 1_900_000_000_000,
            id_token: Some("x".repeat(2600)),
            client_kind: OAuthClientKind::Gcp,
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
            created_at: "2026-12-04T00:00:00Z".into(),
            last_used_at: None,
        };
        let (bounded, omitted) = build_keyring_payload_bounded(&huge_acc);
        assert!(omitted);
        assert!(bounded.len() <= CRED_MAX_BLOB_BYTES);
        let summary = summarize_credential(&bounded);
        assert_eq!(summary.email.as_deref(), Some("corp@example.com"));
        let captured = parse_keyring_account(&bounded).unwrap();
        assert_eq!(captured.email, "corp@example.com");
        assert_eq!(
            captured.refresh_token.as_deref(),
            Some("1//中文测试刷新令牌123456")
        );
    }

    #[test]
    fn keyring_nul_trim_accounts_history_browser_scheme_and_oauth_csrf_callback() {
        // 1. Trailing NUL bytes in both UTF-8 and UTF-16LE credential blobs must be stripped cleanly.
        assert_eq!(decode_credential_bytes(b"{\"a\":1}\0\0"), "{\"a\":1}");
        let utf16: Vec<u8> = "{\"a\":1}\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_credential_bytes(&utf16), "{\"a\":1}");

        // 2. Switching accounts preserves previous email in google_accounts.json `"old"` list.
        let tmp = TempDir::new().unwrap();
        let make_acc = |email: &str| AccountRecord {
            index: 1,
            email: email.into(),
            alias: None,
            bound_exit_id: None,
            refresh_token: Some("1//ref".into()),
            access_token: "ya29.tok".into(),
            expires_at_ms: 1_900_000_000_000,
            id_token: None,
            client_kind: OAuthClientKind::Personal,
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
            created_at: "2026-12-04T00:00:00Z".into(),
            last_used_at: None,
        };
        write_gemini_files(&make_acc("first@example.com"), Some(tmp.path())).unwrap();
        write_gemini_files(&make_acc("second@example.com"), Some(tmp.path())).unwrap();
        let ga_raw =
            std::fs::read_to_string(tmp.path().join(".gemini/google_accounts.json")).unwrap();
        let ga: serde_json::Value = serde_json::from_str(&ga_raw).unwrap();
        assert_eq!(ga["active"].as_str(), Some("second@example.com"));
        let old = ga["old"].as_array().unwrap();
        assert!(old.iter().any(|v| v.as_str() == Some("first@example.com")));

        // 3. open_browser_safe rejects non-HTTP(S) schemes before spawning any process.
        assert!(!oauth::open_browser_safe(
            "file:///C:/Windows/System32/calc.exe"
        ));
        assert!(!oauth::open_browser_safe("javascript:alert(1)"));

        // 4. Loopback OAuth callback ignores stray favicon & wrong-state forged error, accepts valid state.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client_thread = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for req in [
                "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                "GET /oauth-callback?error=access_denied&state=WRONG_STATE HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                "GET /oauth-callback?code=auth_code_999&state=GOOD_STATE HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            ] {
                let mut s = std::net::TcpStream::connect(addr).unwrap();
                s.write_all(req.as_bytes()).unwrap();
                let mut resp = Vec::new();
                let _ = s.read_to_end(&mut resp);
            }
        });
        let code = oauth::wait_for_oauth_callback(
            &listener,
            "GOOD_STATE",
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        client_thread.join().unwrap();
        assert_eq!(code, "auth_code_999");
    }
}
