use crate::error::Result;
use crate::keyring::build_keyring_payload;
use app_core::AccountRecord;
use app_core::paths::{atomic_write_bytes, user_home_dir};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const OAUTH_SCOPES: &str = "openid https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog https://www.googleapis.com/auth/experimentsandconfigs https://www.googleapis.com/auth/aicode";

pub fn build_oauth_creds_json(acc: &AccountRecord) -> String {
    let mut obj = serde_json::json!({
        "access_token": acc.access_token,
        "refresh_token": acc.refresh_token.clone().unwrap_or_default(),
        "token_type": "Bearer",
        "expiry_date": acc.expires_at_ms,
        "scope": OAUTH_SCOPES,
    });
    if let Some(ref id_tok) = acc.id_token
        && !id_tok.trim().is_empty()
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("id_token".into(), serde_json::Value::String(id_tok.clone()));
    }
    serde_json::to_string_pretty(&obj).unwrap_or_default()
}

fn build_updated_google_accounts_json(existing_path: &Path, new_active: &str) -> Result<String> {
    let mut old_list: Vec<String> = Vec::new();
    if let Ok(raw) = std::fs::read_to_string(existing_path)
        && let Ok(val) =
            serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{FEFF}'))
    {
        if let Some(arr) = val.get("old").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                    && !s.eq_ignore_ascii_case(new_active)
                    && !old_list.iter().any(|x| x.eq_ignore_ascii_case(s))
                {
                    old_list.push(s.to_string());
                }
            }
        }
        if let Some(prev_active) = val
            .get("active")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !prev_active.eq_ignore_ascii_case(new_active)
            && !old_list.iter().any(|x| x.eq_ignore_ascii_case(prev_active))
        {
            old_list.push(prev_active.to_string());
        }
    }
    Ok(serde_json::to_string_pretty(&serde_json::json!({
        "active": new_active,
        "old": old_list,
    }))?)
}

/// Write shared `~/.gemini/*` credential files (effective for APP, CLI `agy`, and IDE 2.9+ bundled backend):
/// 1. `~/.gemini/jetski-standalone-oauth-token`
/// 2. `~/.gemini/antigravity/antigravity-oauth-token` (when `~/.gemini/antigravity/` exists — Hub 2.x fallback)
/// 3. `~/.gemini/antigravity-cli/antigravity-oauth-token`
/// 4. `~/.gemini/oauth_creds.json`
/// 5. `~/.gemini/google_accounts.json` (preserves `"old"` history)
pub fn write_gemini_files(
    acc: &AccountRecord,
    home_override: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    write_gemini_files_scoped(acc, crate::vscdb::CredentialTargetScope::All, home_override)
}

/// Write `~/.gemini/*` credential files isolated by target scope (`Antigravity-Manager` `#3728` & `#4240`):
/// - `Cli` (`agy`): writes **only** `~/.gemini/antigravity-cli/antigravity-oauth-token` so Classic APP / Hub
///   shared files (`jetski-standalone-oauth-token`, `antigravity/antigravity-oauth-token`, `oauth_creds.json`,
///   `google_accounts.json`) are never polluted by standalone `agy` CLI account switches.
/// - `App` / `Ide`: writes Classic/Hub shared files **without** overwriting `~/.gemini/antigravity-cli/antigravity-oauth-token`.
/// - `All`: writes both Classic/Hub shared files and `antigravity-cli/antigravity-oauth-token`.
pub fn write_gemini_files_scoped(
    acc: &AccountRecord,
    scope: crate::vscdb::CredentialTargetScope,
    home_override: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let home = match home_override {
        Some(p) => p.to_path_buf(),
        None => user_home_dir()?,
    };
    let gemini_dir = home.join(".gemini");
    let agy_dir = gemini_dir.join("antigravity-cli");
    let payload = Zeroizing::new(build_keyring_payload(acc));

    if scope.is_cli_only() {
        let agy_token = agy_dir.join("antigravity-oauth-token");
        atomic_write_bytes(&agy_token, payload.as_bytes(), true)?;
        return Ok(vec![agy_token]);
    }

    let mut written = Vec::with_capacity(5);

    let standalone = gemini_dir.join("jetski-standalone-oauth-token");
    atomic_write_bytes(&standalone, payload.as_bytes(), true)?;
    written.push(standalone);

    // Sync Hub desktop 2.x fallback credential file if `~/.gemini/antigravity/` already exists.
    let hub_app_dir = gemini_dir.join("antigravity");
    if hub_app_dir.is_dir() {
        let hub_token = hub_app_dir.join("antigravity-oauth-token");
        atomic_write_bytes(&hub_token, payload.as_bytes(), true)?;
        written.push(hub_token);
    }

    if scope == crate::vscdb::CredentialTargetScope::All {
        let agy_token = agy_dir.join("antigravity-oauth-token");
        atomic_write_bytes(&agy_token, payload.as_bytes(), true)?;
        written.push(agy_token);
    }

    let oauth_creds = gemini_dir.join("oauth_creds.json");
    let oauth_json = Zeroizing::new(build_oauth_creds_json(acc));
    atomic_write_bytes(&oauth_creds, oauth_json.as_bytes(), true)?;
    written.push(oauth_creds);

    let google_accounts = gemini_dir.join("google_accounts.json");
    let ga_json = build_updated_google_accounts_json(&google_accounts, &acc.email)?;
    atomic_write_bytes(&google_accounts, ga_json.as_bytes(), true)?;
    written.push(google_accounts);

    Ok(written)
}

/// Verify that expected `~/.gemini/*` credential files contain the target account's `refresh_token`
/// before killing `language_server` during hot-switch (`Antigravity-Manager` `#4026`).
/// If a concurrent writer or transient flush delay left stale contents, re-writes immediately.
pub fn ensure_gemini_files_flushed(
    acc: &AccountRecord,
    scope: crate::vscdb::CredentialTargetScope,
    home_override: Option<&Path>,
) -> Result<()> {
    let Some(expected_rt) = acc
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    let home = match home_override {
        Some(p) => p.to_path_buf(),
        None => user_home_dir()?,
    };
    let gemini_dir = home.join(".gemini");
    let check_paths: Vec<PathBuf> = if scope.is_cli_only() {
        vec![gemini_dir.join("antigravity-cli/antigravity-oauth-token")]
    } else {
        vec![
            gemini_dir.join("jetski-standalone-oauth-token"),
            gemini_dir.join("oauth_creds.json"),
        ]
    };

    let all_match = check_paths.iter().all(|p| {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|v| {
                v.get("token")
                    .and_then(|t| t.get("refresh_token"))
                    .or_else(|| v.get("refresh_token"))
                    .and_then(|r| r.as_str())
                    .map(|r| r.trim() == expected_rt)
            })
            .unwrap_or(false)
    });

    if !all_match {
        let _ = write_gemini_files_scoped(acc, scope, Some(&home))?;
    }
    Ok(())
}
