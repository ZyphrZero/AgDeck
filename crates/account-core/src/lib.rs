pub mod error;
pub mod gemini_files;
pub mod keyring;
pub mod oauth;
pub mod vault;

use app_core::{AccountRecord, AppPaths};
use std::path::PathBuf;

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
    OAuthClientCreds, import_oauth_clients_from_switch_js, resolve_oauth_client,
    run_oauth_login_via_proxy,
};
pub use vault::{
    KeyringBackupInfo, backup_current_keyring, list_keyring_backups, load_vault,
    read_keyring_backup, read_keyring_backup_raw, save_vault,
};

#[derive(Debug, Clone)]
pub struct WriteCredentialsOptions {
    pub write_keyring: bool,
    pub write_files: bool,
}

impl Default for WriteCredentialsOptions {
    fn default() -> Self {
        Self {
            write_keyring: cfg!(windows),
            write_files: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WriteCredentialsReport {
    pub backup_file: Option<PathBuf>,
    pub keyring_written: bool,
    pub files_written: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

/// Pure offline credential commit (ZERO network requests):
/// 1. Backup existing Windows Credential Manager entry via DPAPI
/// 2. Write target account into Windows Credential Manager and/or `~/.gemini/*`
pub fn apply_account_credentials_offline(
    paths: &AppPaths,
    acc: &AccountRecord,
    opts: &WriteCredentialsOptions,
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
    if !opts.write_keyring && !opts.write_files {
        return Err(AccountError::Account(
            "Both keyring and ~/.gemini file targets are disabled".into(),
        ));
    }

    let mut warnings = Vec::new();
    let backup_file = if opts.write_keyring {
        backup_current_keyring(paths)?
    } else {
        None
    };

    if opts.write_keyring {
        let (payload, trimmed_optional) = build_keyring_payload_bounded(acc);
        if trimmed_optional {
            warnings.push(
                "Trimmed optional fields (id_token / ephemeral access_token) from Windows Credential Manager entry to stay within 2560-byte OS limit."
                    .into(),
            );
        }
        write_windows_credential(KEYRING_TARGET, KEYRING_USER, &payload)?;
    }
    let files_written = if opts.write_files {
        match write_gemini_files(acc, None) {
            Ok(written) => written,
            Err(err) => {
                // Roll back Keyring from the backup we just captured to avoid split-brain state.
                if opts.write_keyring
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

    Ok(WriteCredentialsReport {
        backup_file,
        keyring_written: opts.write_keyring,
        files_written,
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
            project_id: None,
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
    fn vault_dpapi_persistence_and_switch_js_oauth_extract() {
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
            project_id: None,
            created_at: "2026-12-04T00:00:00Z".into(),
            last_used_at: None,
        });
        save_vault(&paths, &store).unwrap();
        let loaded = load_vault(&paths).unwrap();
        assert_eq!(loaded.accounts.len(), 1);
        assert_eq!(loaded.accounts[0].bound_exit_id.as_deref(), Some("exit-1"));

        // Verify extracting OAuth client placeholders from synthetic switch.js
        let fake_js = tmp.path().join("switch.js");
        std::fs::write(
            &fake_js,
            "const OAUTH = { personal: { key: 'antigravity_personal', clientId: 'id-p', clientSecret: 'sec-p' }, gcp: { key: 'antigravity_gcp', clientId: 'id-g', clientSecret: 'sec-g' } };",
        )
        .unwrap();
        let mut secrets = SecretStore::default();
        let n = import_oauth_clients_from_switch_js(&fake_js, &mut secrets).unwrap();
        assert_eq!(n, 2);
        let creds = resolve_oauth_client(OAuthClientKind::Personal, &secrets).unwrap();
        assert_eq!(creds.client_id, "id-p");
        assert_eq!(creds.client_secret, "sec-p");
    }

    #[test]
    fn switch_js_extractor_is_utf8_safe_and_isolated_and_keyring_is_bounded() {
        let tmp = TempDir::new().unwrap();
        let js_path = tmp.path().join("switch_cjk.js");
        // Heavy Chinese comments around objects + missing personal secret must NOT bleed from gcp!
        let cjk_pad = "中文注释测试边界".repeat(40);
        std::fs::write(
            &js_path,
            format!(
                "// {cjk_pad}\nconst OAUTH_CLIENTS = {{\n  personal: {{ key: 'antigravity_personal', clientId: 'only-id' /* {cjk_pad} */ }},\n  gcp: {{ key: 'antigravity_gcp', clientId: 'gcp-id', clientSecret: 'gcp-sec' }}\n}};"
            ),
        )
        .unwrap();
        let mut secrets = SecretStore::default();
        let n = import_oauth_clients_from_switch_js(&js_path, &mut secrets).unwrap();
        assert_eq!(n, 1);
        assert!(resolve_oauth_client(OAuthClientKind::Personal, &secrets).is_err());
        let gcp = resolve_oauth_client(OAuthClientKind::Gcp, &secrets).unwrap();
        assert_eq!(gcp.client_id, "gcp-id");
        assert_eq!(gcp.client_secret, "gcp-sec");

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
            project_id: None,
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
            project_id: None,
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

        // 3. switch.js extractor handles apostrophes in comments without corrupting quote scanning.
        let js_path = tmp.path().join("switch_comments.js");
        std::fs::write(
            &js_path,
            "// don't break string parsing!\nconst C = { personal: { clientId: `p-id`, clientSecret: \"p-sec\" } };",
        )
        .unwrap();
        let mut secrets = SecretStore::default();
        assert_eq!(
            import_oauth_clients_from_switch_js(&js_path, &mut secrets).unwrap(),
            1
        );

        // 4. open_browser_safe rejects non-HTTP(S) schemes before spawning any process.
        assert!(!oauth::open_browser_safe(
            "file:///C:/Windows/System32/calc.exe"
        ));
        assert!(!oauth::open_browser_safe("javascript:alert(1)"));

        // 5. Loopback OAuth callback ignores stray favicon & wrong-state forged error, accepts valid state.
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
