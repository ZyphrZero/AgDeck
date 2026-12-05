pub mod bundle;
pub mod config;
pub mod crypto;
pub mod error;
pub mod i18n;
pub mod migrate;
pub mod models;
pub mod paths;

pub use config::{
    AppConfig, ClientType, ExitMode, ExitProfile, ProxyConfig, TargetsConfig, UiConfig,
};
pub use crypto::SecretStore;
pub use error::{AppError, Result};
pub use i18n::I18n;
pub use models::{
    AccountPublicView, AccountRecord, AccountStore, AccountStorePublicView, ExportBundle,
    OAuthClientKind,
};
pub use paths::{
    AppPaths, ProcessLock, acquire_process_lock, append_runtime_log, try_acquire_process_lock,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        dpapi_protect, dpapi_unprotect, exit_socks_pass_key, open_bundle, seal_bundle,
    };
    use crate::migrate::{import_legacy_settings_ini, import_legacy_switch_accounts};
    use tempfile::TempDir;

    #[test]
    fn i18n_catalogs_are_valid_and_symmetric() {
        let zh = I18n::load(Some("zh-CN")).unwrap();
        let en = I18n::load(Some("en-US")).unwrap();
        assert_eq!(zh.locale(), "zh-CN");
        assert_eq!(en.locale(), "en-US");
        assert!(
            zh.format("status.patch_alert", &[("count", "2")])
                .contains('2')
        );
        assert!(
            en.format("status.patch_alert", &[("count", "2")])
                .contains('2')
        );
    }

    #[test]
    fn dpapi_roundtrip_works() {
        let msg = b"agdeck-super-secret-token";
        let enc = dpapi_protect(msg).unwrap();
        let dec = dpapi_unprotect(&enc).unwrap();
        assert_eq!(dec, msg);
    }

    #[test]
    fn bundle_encryption_roundtrip_and_wrong_passphrase() {
        let plain = br#"{"refresh_token":"1//test-token"}"#;
        let sealed = seal_bundle("correct-horse-battery", plain).unwrap();
        assert_eq!(
            open_bundle("correct-horse-battery", &sealed).unwrap(),
            plain
        );
        assert!(open_bundle("wrong-passphrase", &sealed).is_err());
    }

    #[test]
    fn config_secrets_and_encrypted_export_import_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("src-data"));
        let mut cfg = AppConfig::default();
        let mut exit = ExitProfile::default_socks5("home-us", "US Home");
        exit.host = "203.0.113.10".into();
        exit.port = 10808;
        exit.user = "alice".into();
        exit.has_secret = true;
        cfg.upsert_exit(exit);
        cfg.save(&paths).unwrap();

        let mut secrets = SecretStore::default();
        secrets.set(exit_socks_pass_key("home-us"), "s3cr3t-pass");
        secrets.save(&paths).unwrap();

        let mut accounts = AccountStore::default();
        accounts.upsert(AccountRecord {
            index: 0,
            email: "user@example.com".into(),
            alias: Some("main".into()),
            bound_exit_id: Some("home-us".into()),
            refresh_token: Some("1//refresh".into()),
            access_token: "ya29.access".into(),
            expires_at_ms: 1_900_000_000_000,
            id_token: None,
            client_kind: OAuthClientKind::Personal,
            project_id: None,
            created_at: "2026-12-04T00:00:00Z".into(),
            last_used_at: None,
        });

        let bundle_file = tmp.path().join("backup.agbundle");
        bundle::export_encrypted_bundle(&cfg, &secrets, &accounts, "my-pass-123", &bundle_file)
            .unwrap();

        let dst_paths = AppPaths::from_root(tmp.path().join("dst-data"));
        let imported =
            bundle::import_encrypted_bundle(&bundle_file, "my-pass-123", &dst_paths).unwrap();
        assert_eq!(imported.config.exits.len(), 1);
        assert_eq!(imported.accounts.accounts.len(), 1);

        let loaded_secrets = SecretStore::load_or_default(&dst_paths).unwrap();
        assert_eq!(
            loaded_secrets.get(&exit_socks_pass_key("home-us")),
            Some("s3cr3t-pass")
        );
    }

    #[test]
    fn migrate_legacy_ini_and_accounts_json() {
        let tmp = TempDir::new().unwrap();
        let ini_path = tmp.path().join("settings.ini");
        std::fs::write(
            &ini_path,
            "\
CLIENT_TYPE=clash-verge
EXIT_MODE=socks5
VPS_HOST=vps.example.com
VPS_PORT=2222
VPS_USER=ubuntu
SOCKS_HOST=198.51.100.7
SOCKS_PORT=1080
SOCKS_USER=u1
SOCKS_PASS=p1
MIXED_PORT=7897
PIN_GOOGLE=1
PIN_CLAUDE=0
ANTIGRAVITY_FORCE_HTTP1=1
",
        )
        .unwrap();

        let mut cfg = AppConfig::default();
        let mut secrets = SecretStore::default();
        let r1 = import_legacy_settings_ini(&ini_path, &mut cfg, &mut secrets).unwrap();
        assert_eq!(r1.exits_imported, 2);
        assert_eq!(cfg.proxy.client_type, ClientType::ClashVerge);
        assert_eq!(cfg.proxy.active_exit_id.as_deref(), Some("legacy-socks5"));
        assert!(!cfg.proxy.pin_claude);
        assert!(cfg.targets.force_http1);
        assert_eq!(
            secrets.get(&exit_socks_pass_key("legacy-socks5")),
            Some("p1")
        );

        let acc_path = tmp.path().join("accounts.json");
        std::fs::write(
            &acc_path,
            r#"{
              "version": 1,
              "nextIndex": 2,
              "accounts": [{
                "index": 1,
                "email": "user@example.com",
                "name": "work",
                "refreshToken": "1//abc",
                "accessToken": "ya29.xyz",
                "expiresAt": 1900000000000,
                "clientKey": "gcp"
              }]
            }"#,
        )
        .unwrap();
        let mut store = AccountStore::default();
        let r2 = import_legacy_switch_accounts(&acc_path, &mut store).unwrap();
        assert_eq!(r2.accounts_imported, 1);
        assert_eq!(store.accounts[0].alias.as_deref(), Some("work"));
        assert_eq!(store.accounts[0].client_kind, OAuthClientKind::Gcp);
    }

    #[test]
    fn upsert_preserves_refresh_token_and_sparse_index_and_redacts_public_view() {
        let mut store = AccountStore::default();
        let idx = store.upsert(AccountRecord {
            index: 3,
            email: "alice@example.com".into(),
            alias: Some("primary".into()),
            bound_exit_id: Some("vps-1".into()),
            refresh_token: Some("1//keep-this-refresh".into()),
            access_token: "ya29.secret-access".into(),
            expires_at_ms: chrono::Utc::now().timestamp_millis() + 1_800_000,
            id_token: Some("eyJ.secret-id".into()),
            client_kind: OAuthClientKind::Personal,
            project_id: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            last_used_at: Some("2026-01-02T00:00:00Z".into()),
        });
        assert_eq!(idx, 3);
        assert_eq!(store.next_index, 4);

        // Re-login without refresh_token must NOT wipe existing refresh_token, alias, bound_exit, or timestamps.
        let updated = store.upsert_and_get(AccountRecord {
            index: 0,
            email: "ALICE@example.com".into(),
            alias: None,
            bound_exit_id: None,
            refresh_token: None,
            access_token: "ya29.newer-access".into(),
            expires_at_ms: chrono::Utc::now().timestamp_millis() + 3_600_000,
            id_token: None,
            client_kind: OAuthClientKind::Personal,
            project_id: None,
            created_at: "2026-12-04T00:00:00Z".into(),
            last_used_at: None,
        });
        assert_eq!(updated.index, 3);
        assert_eq!(
            updated.refresh_token.as_deref(),
            Some("1//keep-this-refresh")
        );
        assert_eq!(updated.alias.as_deref(), Some("primary"));
        assert_eq!(updated.bound_exit_id.as_deref(), Some("vps-1"));
        assert_eq!(updated.created_at, "2026-01-01T00:00:00Z");
        assert_eq!(
            updated.last_used_at.as_deref(),
            Some("2026-01-02T00:00:00Z")
        );

        let public_json = serde_json::to_string(&AccountStorePublicView::from_store(&store))
            .expect("serialize public view");
        assert!(!public_json.contains("keep-this-refresh"));
        assert!(!public_json.contains("newer-access"));
        assert!(public_json.contains("\"has_refresh_token\":true"));
    }

    #[test]
    fn migrate_handles_bom_nulls_floats_gcp_key_and_cleared_socks_pass() {
        let tmp = TempDir::new().unwrap();
        let acc_path = tmp.path().join("accounts_nulls.json");
        std::fs::write(
            &acc_path,
            "\u{FEFF}{\"version\":1,\"nextIndex\":7,\"accounts\":[{\"index\":5,\"email\":\"b@example.com\",\"refreshToken\":null,\"accessToken\":null,\"expiresAt\":1900000000000.0,\"idToken\":\"\",\"clientKey\":\"antigravity_gcp\"}]}",
        )
        .unwrap();
        let mut store = AccountStore::default();
        let rep = import_legacy_switch_accounts(&acc_path, &mut store).unwrap();
        assert_eq!(rep.accounts_imported, 1);
        assert_eq!(rep.warnings.len(), 1);
        assert_eq!(store.accounts[0].index, 5);
        assert_eq!(store.next_index, 7);
        assert_eq!(store.accounts[0].client_kind, OAuthClientKind::Gcp);
        assert_eq!(store.accounts[0].id_token, None);
        assert_eq!(store.accounts[0].expires_at_ms, 1_900_000_000_000);

        let ini_path = tmp.path().join("clear_pass.ini");
        std::fs::write(
            &ini_path,
            "EXIT_MODE=socks5\nSOCKS_HOST=198.51.100.9\nSOCKS_PORT=1080\nSOCKS_USER=u\nSOCKS_PASS=\n",
        )
        .unwrap();
        let mut cfg = AppConfig::default();
        let mut secrets = SecretStore::default();
        secrets.set(exit_socks_pass_key("legacy-socks5"), "stale-pass");
        import_legacy_settings_ini(&ini_path, &mut cfg, &mut secrets).unwrap();
        assert_eq!(secrets.get(&exit_socks_pass_key("legacy-socks5")), None);
    }

    #[test]
    fn reentrant_process_lock_strict_parsing_redaction_and_migrate_aliases() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("lock-data"));
        paths.ensure_dirs().unwrap();

        // Nested ProcessLock acquisition on the same thread must NOT self-deadlock on Windows.
        let lock1 = acquire_process_lock(&paths).unwrap();
        let lock2 = acquire_process_lock(&paths).unwrap();
        drop(lock2);
        drop(lock1);

        // Strict ClientType parsing rejects bogus inputs.
        assert_eq!(
            ClientType::parse_strict("flclash").unwrap(),
            ClientType::Flclash
        );
        assert_eq!(
            ClientType::parse_strict("clash-verge").unwrap(),
            ClientType::ClashVerge
        );
        assert!(ClientType::parse_strict("bogus-client").is_err());

        // Whitespace-only passphrase and truncated bundle blobs must be rejected.
        assert!(seal_bundle("      ", b"secret").is_err());
        assert!(open_bundle("valid-pass", b"AGDK\x01short").is_err());

        // Redacted Debug output must never leak secret values or refresh tokens.
        let mut sec = SecretStore::default();
        sec.set("oauth_secret", "super-secret-value-123");
        assert!(!format!("{sec:?}").contains("super-secret-value-123"));

        // Legacy migrate supports `alias`, `clientType`, `accounts: null`, BOM + quotes, and `MODE`.
        let acc_path = tmp.path().join("alias_accounts.json");
        std::fs::write(
            &acc_path,
            r#"{"version":1,"accounts":[{"index":1,"email":"alias@example.com","alias":"主力号","clientType":"antigravity_gcp","refreshToken":"1//ref","accessToken":"ya29.tok","expiresAt":"2029-01-01T00:00:00Z"}]}"#,
        )
        .unwrap();
        let mut store = AccountStore::default();
        let rep = import_legacy_switch_accounts(&acc_path, &mut store).unwrap();
        assert_eq!(rep.accounts_imported, 1);
        assert_eq!(store.accounts[0].alias.as_deref(), Some("主力号"));
        assert_eq!(store.accounts[0].client_kind, OAuthClientKind::Gcp);
        assert!(!format!("{:?}", store.accounts[0]).contains("1//ref"));

        let null_acc = tmp.path().join("null_accounts.json");
        std::fs::write(&null_acc, r#"{"version":1,"accounts":null}"#).unwrap();
        let rep_null = import_legacy_switch_accounts(&null_acc, &mut store).unwrap();
        assert_eq!(rep_null.accounts_imported, 0);

        let quoted_ini = tmp.path().join("quoted.ini");
        std::fs::write(
            &quoted_ini,
            "\u{FEFF}MODE=\"ssh\"\nVPS_HOST='198.51.100.42'\nVPS_PORT=2222\nVPS_USER=\"ubuntu\"\n",
        )
        .unwrap();
        let mut cfg = AppConfig::default();
        import_legacy_settings_ini(&quoted_ini, &mut cfg, &mut sec).unwrap();
        assert_eq!(cfg.active_exit().unwrap().host, "198.51.100.42");
        assert_eq!(cfg.active_exit().unwrap().user, "ubuntu");
    }
}
