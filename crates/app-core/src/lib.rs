pub mod bundle;
pub mod config;
pub mod crypto;
pub mod error;
pub mod i18n;
pub mod models;
pub mod paths;
pub mod quota;

pub use config::{
    AccountSortMode, AppConfig, ClientType, ExitMode, ExitProfile, ProxyConfig, ProxyMode,
    QuotaConfig, TargetsConfig, UiConfig,
};
pub use crypto::SecretStore;
pub use error::{AppError, Result};
pub use i18n::I18n;
pub use models::{
    AccountPublicView, AccountRecord, AccountStore, AccountStorePublicView, DeviceProfile,
    DeviceProfileVersion, ExportBundle, OAuthClientKind,
};
pub use paths::{
    AppPaths, ProcessLock, acquire_process_lock, append_runtime_log, try_acquire_process_lock,
};
pub use quota::{
    AccountQuotaSnapshot, KeyModelQuotas, ModelQuotaEntry, PoolWindowSummary, QuotaAccountStatus,
    QuotaBucket, QuotaCacheFile, QuotaGroup, extract_gemini4_codename, format_relative_age,
    format_reset_countdown, is_known_tier, normalize_subscription_tier, resolve_subscription_tier,
    tier_priority,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        dpapi_protect, dpapi_unprotect, exit_socks_pass_key, open_bundle, seal_bundle,
    };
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

        // Ciphertext must not contain plaintext and must reject bit flips.
        assert!(!enc.windows(msg.len()).any(|w| w == msg));
        let mut tampered = enc.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x01;
        }
        assert!(dpapi_unprotect(&tampered).is_err());

        #[cfg(not(windows))]
        {
            assert!(enc.starts_with(b"AGLOCL01"));
            let mut legacy = b"AGPLAIN0".to_vec();
            legacy.extend_from_slice(msg);
            assert_eq!(dpapi_unprotect(&legacy).unwrap(), msg);
        }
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
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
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
    fn account_index_tracks_selection_across_login_switch_and_removal() {
        let mut store: AccountStore = serde_json::from_str(r#"{"accounts":[]}"#).unwrap();
        assert!(store.current_account().is_none());
        for (index, email) in [(3, "first@example.invalid"), (9, "second@example.invalid")] {
            store.upsert(
                serde_json::from_value(serde_json::json!({
                    "index": index, "email": email, "expires_at_ms": 0
                }))
                .unwrap(),
            );
        }
        assert_eq!(store.current_account().unwrap().index, 3);
        assert!(store.set_current_account_id(8).is_err());
        assert_eq!(store.current_account().unwrap().index, 3);
        store.set_current_account_id(9).unwrap();
        store.upsert(store.accounts[0].clone());
        let saved = serde_json::to_vec(&store).unwrap();
        let mut reloaded: AccountStore = serde_json::from_slice(&saved).unwrap();
        assert_eq!(
            reloaded.current_account().unwrap().email,
            "second@example.invalid"
        );
        reloaded.remove_account(9);
        assert_eq!(reloaded.current_account().unwrap().index, 3);
        reloaded.remove_account(3);
        assert!(reloaded.current_account().is_none());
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
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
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
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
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
    fn reentrant_process_lock_strict_parsing_and_redaction() {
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

        let rec = AccountRecord {
            index: 1,
            email: "alias@example.com".into(),
            alias: Some("主力号".into()),
            bound_exit_id: None,
            refresh_token: Some("1//ref".into()),
            access_token: "ya29.tok".into(),
            expires_at_ms: 1_900_000_000_000,
            id_token: None,
            client_kind: OAuthClientKind::Gcp,
            oauth_client_key: None,
            is_gcp_tos: true,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
            created_at: "2026-12-04T00:00:00Z".into(),
            last_used_at: None,
        };
        assert!(!format!("{rec:?}").contains("1//ref"));
        assert!(!format!("{rec:?}").contains("ya29.tok"));
    }

    #[test]
    fn proxy_mode_parsing_and_default_backwards_compat() {
        assert_eq!(
            ProxyMode::parse_strict("direct-local").unwrap(),
            ProxyMode::DirectLocal
        );
        assert_eq!(
            ProxyMode::parse_strict("tun-free").unwrap(),
            ProxyMode::DirectLocal
        );
        assert_eq!(
            ProxyMode::parse_strict("fail-closed").unwrap(),
            ProxyMode::FailClosed
        );
        assert!(ProxyMode::parse_strict("unknown-mode").is_err());
        assert_eq!(ProxyMode::FailClosed.toggle(), ProxyMode::DirectLocal);
        assert_eq!(ProxyMode::DirectLocal.toggle(), ProxyMode::FailClosed);

        // Legacy config.toml omitting `proxy.mode` must cleanly default to FailClosed.
        let legacy_toml = r#"
version = 1
[proxy]
client_type = "flclash"
mixed_port = 7890
"#;
        let parsed: AppConfig = toml::from_str(legacy_toml).unwrap();
        assert_eq!(parsed.proxy.mode, ProxyMode::FailClosed);
        assert_eq!(parsed.proxy.mixed_port, Some(7890));
    }
}
