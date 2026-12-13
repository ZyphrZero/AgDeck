use crate::error::{AccountError, Result};
use crate::vscdb::{
    CredentialTargetScope, ImportedOAuthState, discover_existing_state_dbs_scoped,
    extract_oauth_state_from_vscdb,
};
use app_core::{AccountRecord, OAuthClientKind};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::sync::OnceLock;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const KEYRING_TARGET: &str = "gemini:antigravity";
pub const KEYRING_SERVICE: &str = "gemini";
pub const KEYRING_USER: &str = "antigravity";
pub const GO_KEYRING_BASE64_PREFIX: &str = "go-keyring-base64:";
/// Hard Windows Credential Manager limit (`CRED_MAX_CREDENTIAL_BLOB_SIZE = 5 * 512`).
pub const CRED_MAX_BLOB_BYTES: usize = 2560;
/// Maximum raw JSON size on macOS that fits inside `/usr/bin/security -i`'s 3900-byte line buffer
/// after `"go-keyring-base64:"` + Base64 encoding (`2800 * 4 / 3 + 80 ≈ 3814 <= 3900`), ensuring
/// writes land in the `apple-tool:` partition readable by `agy` CLI and `Antigravity.app` 2.x.
pub const MACOS_SECURITY_MAX_JSON_BYTES: usize = 2800;

#[cfg(not(windows))]
const KEYCHAIN_PASSIVE_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSummary {
    pub email: Option<String>,
    pub refresh_token_prefix: Option<String>,
    pub expiry: Option<String>,
    pub raw_length: usize,
    pub unparsed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeychainLookupOutcome {
    Found(String),
    NotFound,
    Denied(String),
}

struct KeychainCacheSlot {
    outcome: Option<(KeychainLookupOutcome, Instant)>,
}

type KeychainSlotMap = HashMap<(String, String), Arc<Mutex<KeychainCacheSlot>>>;

/// Cross-platform single-flight Keychain/Secret-Service read cache & denial-suppression coordinator.
/// Serializes concurrent lookups per `(service, account)`, caches `Found`/`NotFound` for 60s, and
/// suppresses passive retries after `Denied` until an explicit write/switch calls `invalidate()`.
pub struct KeychainReadCoordinator {
    slots: Mutex<KeychainSlotMap>,
    success_ttl: Duration,
    denied_cooldown: Option<Duration>,
}

impl KeychainReadCoordinator {
    pub fn new(success_ttl: Duration, denied_cooldown: Option<Duration>) -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
            success_ttl,
            denied_cooldown,
        }
    }

    fn slot_for(&self, service: &str, account: &str) -> Arc<Mutex<KeychainCacheSlot>> {
        let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        map.entry((service.to_string(), account.to_string()))
            .or_insert_with(|| Arc::new(Mutex::new(KeychainCacheSlot { outcome: None })))
            .clone()
    }

    pub fn read_with<F>(
        &self,
        service: &str,
        account: &str,
        bypass_cache: bool,
        fetch: F,
    ) -> KeychainLookupOutcome
    where
        F: FnOnce() -> KeychainLookupOutcome,
    {
        let slot = self.slot_for(service, account);
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());

        if !bypass_cache && let Some((ref cached, at)) = guard.outcome {
            let still_valid = match cached {
                KeychainLookupOutcome::Denied(_) => match self.denied_cooldown {
                    Some(ttl) => at.elapsed() < ttl,
                    None => true,
                },
                KeychainLookupOutcome::Found(_) | KeychainLookupOutcome::NotFound => {
                    at.elapsed() < self.success_ttl
                }
            };
            if still_valid {
                return cached.clone();
            }
        }

        let outcome = fetch();
        guard.outcome = Some((outcome.clone(), Instant::now()));
        outcome
    }

    pub fn invalidate(&self, service: &str, account: &str) {
        let slot = self.slot_for(service, account);
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        guard.outcome = None;
    }
}

pub fn classify_macos_security_failure(
    exit_code: Option<i32>,
    stderr: &str,
) -> KeychainLookupOutcome {
    let trimmed = stderr.trim();
    let lower = trimmed.to_ascii_lowercase();

    if exit_code == Some(44) || lower.contains("could not be found") {
        return KeychainLookupOutcome::NotFound;
    }

    if matches!(exit_code, Some(36 | 51 | 128))
        || lower.contains("user interaction is not allowed")
        || lower.contains("user canceled")
        || lower.contains("user cancelled")
        || lower.contains("canceled")
        || lower.contains("cancelled")
        || lower.contains("denied")
        || lower.contains("authentication failed")
        || lower.contains("authfailed")
        || lower.contains("errsecusercanceled")
        || lower.contains("errsecinteractionnotallowed")
    {
        let reason = if trimmed.is_empty() {
            format!("macOS Keychain access denied (exit {exit_code:?})")
        } else {
            trimmed.to_string()
        };
        return KeychainLookupOutcome::Denied(reason);
    }

    KeychainLookupOutcome::NotFound
}

pub fn classify_linux_secret_tool_failure(
    exit_code: Option<i32>,
    stderr: &str,
) -> KeychainLookupOutcome {
    let _ = exit_code;
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        return KeychainLookupOutcome::NotFound;
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("not found") || lower.contains("no matching item") {
        return KeychainLookupOutcome::NotFound;
    }

    if lower.contains("denied")
        || lower.contains("locked")
        || lower.contains("unlock")
        || lower.contains("canceled")
        || lower.contains("cancelled")
        || lower.contains("dismissed")
        || lower.contains("authentication failed")
        || lower.contains("permission")
        || lower.contains("unauthorized")
        || lower.contains("not allowed")
        || lower.contains("org.freedesktop.secrets")
        || lower.contains("secret service")
        || lower.contains("d-bus")
        || lower.contains("dbus")
        || lower.contains("cannot autolaunch")
        || lower.contains("daemon")
    {
        return KeychainLookupOutcome::Denied(trimmed.to_string());
    }

    KeychainLookupOutcome::NotFound
}

#[cfg(not(windows))]
fn system_keychain_coordinator() -> &'static KeychainReadCoordinator {
    static COORDINATOR: OnceLock<KeychainReadCoordinator> = OnceLock::new();
    COORDINATOR.get_or_init(|| KeychainReadCoordinator::new(KEYCHAIN_PASSIVE_CACHE_TTL, None))
}

#[cfg(not(windows))]
pub fn invalidate_system_keychain_cache(service: &str, account: &str) {
    system_keychain_coordinator().invalidate(service, account);
}

#[cfg(windows)]
pub fn invalidate_system_keychain_cache(_service: &str, _account: &str) {}

/// Map `target` (`"gemini:antigravity"`) and `default_user` (`"antigravity"`) onto `go-keyring`'s
/// `(service, account)` pair (`("gemini", "antigravity")`) used on macOS Keychain and Linux Secret Service.
pub fn resolve_go_keyring_service_account<'a>(
    target: &'a str,
    default_user: &'a str,
) -> (&'a str, &'a str) {
    if let Some((svc, acct)) = target.split_once(':')
        && !svc.is_empty()
        && !acct.is_empty()
    {
        return (svc, acct);
    }
    (target, default_user)
}

/// Encode raw credential JSON bytes in `go-keyring`'s macOS Keychain format (`"go-keyring-base64:<b64>"`).
/// Idempotent when `bytes` is already a lossless `"go-keyring-base64:..."` backup blob.
pub fn encode_macos_go_keyring_secret(bytes: &[u8]) -> String {
    let mut trimmed = bytes;
    while let Some((&last, rest)) = trimmed.split_last() {
        if matches!(last, 0 | b'\r' | b'\n' | b' ' | b'\t') {
            trimmed = rest;
        } else {
            break;
        }
    }
    if trimmed.starts_with(GO_KEYRING_BASE64_PREFIX.as_bytes())
        && let Ok(existing) = std::str::from_utf8(trimmed)
    {
        return existing.to_string();
    }
    format!("{GO_KEYRING_BASE64_PREFIX}{}", STANDARD.encode(trimmed))
}

/// Format epoch milliseconds as microsecond-precision RFC3339 UTC (`YYYY-MM-DDTHH:MM:SS.mmm000Z`),
/// matching official Antigravity desktop client expectations.
pub fn to_rfc3339_micros(ms_epoch: i64) -> String {
    let dt = DateTime::<Utc>::from_timestamp_millis(ms_epoch).unwrap_or_else(Utc::now);
    dt.to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Pure local JWT payload extraction (no network, no signature verification).
pub fn decode_id_token_email(id_token: &str) -> Option<String> {
    let payload_b64 = id_token.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD
        .decode(payload_b64.trim_end_matches('='))
        .ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    val.get("email")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Build the JSON payload written to system Keyring (`gemini:antigravity` / `gemini`+`antigravity`)
/// and `~/.gemini/jetski-standalone-oauth-token` / `~/.gemini/antigravity-cli/antigravity-oauth-token`.
pub fn build_keyring_payload(acc: &AccountRecord) -> String {
    build_keyring_payload_inner(acc, true, true)
}

fn build_keyring_payload_inner(
    acc: &AccountRecord,
    include_id_token: bool,
    include_access_token: bool,
) -> String {
    let access = if include_access_token {
        acc.access_token.as_str()
    } else {
        ""
    };
    let mut obj = serde_json::json!({
        "token": {
            "access_token": access,
            "token_type": "Bearer",
            "refresh_token": acc.refresh_token.clone().unwrap_or_default(),
            "expiry": to_rfc3339_micros(acc.expires_at_ms),
            "expires_in": 3599,
        },
        "auth_method": "consumer",
        "id_token_email": acc.email,
    });
    if include_id_token
        && let Some(ref id_tok) = acc.id_token
        && !id_tok.trim().is_empty()
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("id_token".into(), serde_json::Value::String(id_tok.clone()));
    }
    obj.to_string()
}

pub fn build_keyring_payload_bounded_to(acc: &AccountRecord, max_bytes: usize) -> (String, bool) {
    let full = build_keyring_payload_inner(acc, true, true);
    if full.len() <= max_bytes {
        return (full, false);
    }
    let no_id = build_keyring_payload_inner(acc, false, true);
    if no_id.len() <= max_bytes {
        let trimmed = no_id.len() < full.len();
        return (no_id, trimmed);
    }
    let minimal = build_keyring_payload_inner(acc, false, false);
    let trimmed = minimal.len() < full.len();
    (minimal, trimmed)
}

/// Build a Keyring payload guaranteed to respect Windows Credential Manager's 2560-byte cap:
/// 1. Keep full payload if `<= 2560` bytes;
/// 2. Drop optional `id_token` (keeping `id_token_email`) if needed;
/// 3. If still `> 2560` bytes, also drop ephemeral `access_token` (Antigravity auto-refreshes via `refresh_token`).
///
/// Returns `(payload, trimmed_optional_fields)`.
pub fn build_keyring_payload_bounded(acc: &AccountRecord) -> (String, bool) {
    build_keyring_payload_bounded_to(acc, CRED_MAX_BLOB_BYTES)
}

/// Build a Keyring payload sized appropriately for the current OS credential store:
/// - Windows: `<= 2560` bytes (`CRED_MAX_CREDENTIAL_BLOB_SIZE`)
/// - macOS: `<= 2800` bytes so `"go-keyring-base64:<b64>"` stays within `/usr/bin/security -i` (`apple-tool:` partition)
/// - Linux: unbounded full JSON payload
pub fn build_keyring_payload_for_os(acc: &AccountRecord) -> (String, bool) {
    if cfg!(windows) {
        build_keyring_payload_bounded(acc)
    } else if cfg!(target_os = "macos") {
        build_keyring_payload_bounded_to(acc, MACOS_SECURITY_MAX_JSON_BYTES)
    } else {
        (build_keyring_payload(acc), false)
    }
}

fn try_decode_hex_secret(trimmed: &str) -> Option<String> {
    if trimmed.is_empty()
        || !trimmed.len().is_multiple_of(2)
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut decoded = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        decoded.push(((hi << 4) | lo) as u8);
    }
    let s = String::from_utf8(decoded).ok()?;
    let clean = s.trim_end_matches('\0').trim();
    if clean.starts_with('{') || clean.starts_with(GO_KEYRING_BASE64_PREFIX) {
        Some(clean.to_string())
    } else {
        None
    }
}

/// Decode raw OS credential bytes into a clean UTF-8 JSON string, transparently handling:
/// - UTF-8 and UTF-16LE (with or without BOM) and trailing NUL bytes
/// - macOS `go-keyring` `"go-keyring-base64:<STANDARD_BASE64>"` envelopes
/// - `/usr/bin/security -w` hex-encoded non-ASCII output
pub fn decode_credential_bytes(bytes: &[u8]) -> String {
    let raw =
        if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
            let u16s: Vec<u16> = bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            String::from_utf16_lossy(&u16s)
        } else if bytes.len() >= 4
            && bytes.len().is_multiple_of(2)
            && bytes[1] == 0
            && bytes[3] == 0
            && bytes[0] != 0
        {
            let u16s: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            let decoded = String::from_utf16_lossy(&u16s);
            if decoded.trim_start().starts_with('{') {
                decoded
            } else {
                String::from_utf8_lossy(bytes).into_owned()
            }
        } else {
            String::from_utf8_lossy(bytes).into_owned()
        };

    let nul_trimmed = raw.trim_end_matches('\0');
    let ws_trimmed = nul_trimmed
        .trim_start_matches('\u{FEFF}')
        .trim_matches(['\r', '\n', ' ', '\t']);

    let candidate = try_decode_hex_secret(ws_trimmed).unwrap_or_else(|| nul_trimmed.to_string());
    let cand_clean = candidate
        .trim_start_matches('\u{FEFF}')
        .trim_matches(['\r', '\n', ' ', '\t', '\0']);

    if let Some(b64_part) = cand_clean.strip_prefix(GO_KEYRING_BASE64_PREFIX)
        && let Ok(decoded_b64) = STANDARD.decode(b64_part.trim())
        && let Ok(utf8) = String::from_utf8(decoded_b64)
    {
        return utf8.trim_end_matches('\0').to_string();
    }

    candidate
}

pub fn summarize_credential(raw: &str) -> CredentialSummary {
    let decoded = decode_credential_bytes(raw.as_bytes());
    let clean = decoded
        .trim_start_matches('\u{FEFF}')
        .trim_end_matches('\0');
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(clean) {
        let email = val
            .get("id_token_email")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                val.get("id_token")
                    .or_else(|| val.get("token").and_then(|t| t.get("id_token")))
                    .and_then(|v| v.as_str())
                    .and_then(decode_id_token_email)
            });
        let tok = val.get("token").unwrap_or(&val);
        let refresh_token_prefix = tok
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| {
                let prefix: String = s.chars().take(12).collect();
                format!("{prefix}...")
            });
        let expiry = tok
            .get("expiry")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        CredentialSummary {
            email,
            refresh_token_prefix,
            expiry,
            raw_length: raw.len(),
            unparsed: false,
        }
    } else {
        CredentialSummary {
            email: None,
            refresh_token_prefix: None,
            expiry: None,
            raw_length: raw.len(),
            unparsed: true,
        }
    }
}

/// Parse a raw Keyring / `~/.gemini/*` / ACP JSON credential string into an [`ImportedOAuthState`]
/// (even when `email` is absent, as long as `refresh_token` is present).
pub fn parse_oauth_state_json(
    raw: &str,
    source: impl Into<String>,
    fallback_email: Option<&str>,
) -> Option<ImportedOAuthState> {
    let decoded = decode_credential_bytes(raw.as_bytes());
    let clean = decoded
        .trim_start_matches('\u{FEFF}')
        .trim_end_matches('\0');
    let val: serde_json::Value = serde_json::from_str(clean).ok()?;
    let tok = val.get("token").unwrap_or(&val);

    let refresh_token = tok
        .get("refresh_token")
        .or_else(|| val.get("refresh_token"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();

    let access_token = tok
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let id_token = val
        .get("id_token")
        .or_else(|| tok.get("id_token"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let email = val
        .get("id_token_email")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| id_token.as_deref().and_then(decode_id_token_email))
        .or_else(|| {
            fallback_email
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

    let expires_at_ms = tok
        .get("expiry")
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.timestamp_millis())
        .or_else(|| tok.get("expiry_date").and_then(|v| v.as_i64()));

    let project_id = val
        .get("project_id")
        .or_else(|| tok.get("project_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Some(ImportedOAuthState {
        source: source.into(),
        refresh_token,
        access_token,
        expires_at_ms,
        id_token,
        email,
        is_gcp_tos: false,
        project_id,
    })
}

pub fn oauth_state_to_account_record(state: &ImportedOAuthState) -> Option<AccountRecord> {
    let email = state
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let is_gcp_tos = state.is_gcp_tos && !crate::protobuf::is_consumer_personal_email(&email);
    let client_kind = if is_gcp_tos {
        OAuthClientKind::Gcp
    } else {
        OAuthClientKind::Personal
    };
    Some(AccountRecord {
        index: 0,
        email,
        alias: None,
        bound_exit_id: None,
        refresh_token: Some(state.refresh_token.clone()),
        access_token: state.access_token.clone().unwrap_or_default(),
        expires_at_ms: state
            .expires_at_ms
            .unwrap_or_else(|| Utc::now().timestamp_millis()),
        id_token: state.id_token.clone(),
        client_kind,
        oauth_client_key: None,
        is_gcp_tos,
        project_id: state.project_id.clone(),
        device_profile: None,
        device_history: Vec::new(),
        created_at: Utc::now().to_rfc3339(),
        last_used_at: Some(Utc::now().to_rfc3339()),
    })
}

/// Parse a `gemini:antigravity` Keyring JSON (or `~/.gemini/oauth_creds.json`) blob into an
/// [`AccountRecord`], falling back to `fallback_email` (e.g. from `google_accounts.json`) when
/// `id_token_email` and `id_token` are both absent.
pub fn parse_keyring_account_with_fallback(
    raw: &str,
    fallback_email: Option<&str>,
) -> Option<AccountRecord> {
    let decoded = decode_credential_bytes(raw.as_bytes());
    let clean = decoded
        .trim_start_matches('\u{FEFF}')
        .trim_end_matches('\0');
    let val: serde_json::Value = serde_json::from_str(clean).ok()?;
    let tok = val.get("token").unwrap_or(&val);
    let access_token = tok
        .get("access_token")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let refresh_token = tok
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let id_token = val
        .get("id_token")
        .or_else(|| tok.get("id_token"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let email = val
        .get("id_token_email")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| id_token.as_deref().and_then(decode_id_token_email))
        .or_else(|| {
            fallback_email
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })?;

    let expires_at_ms = tok
        .get("expiry")
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.timestamp_millis())
        .or_else(|| tok.get("expiry_date").and_then(|v| v.as_i64()))
        .unwrap_or_else(|| Utc::now().timestamp_millis());

    let project_id = val
        .get("project_id")
        .or_else(|| tok.get("project_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Some(AccountRecord {
        index: 0,
        email,
        alias: None,
        bound_exit_id: None,
        refresh_token,
        access_token,
        expires_at_ms,
        id_token,
        client_kind: OAuthClientKind::Personal,
        oauth_client_key: None,
        is_gcp_tos: false,
        project_id,
        device_profile: None,
        device_history: Vec::new(),
        created_at: Utc::now().to_rfc3339(),
        last_used_at: Some(Utc::now().to_rfc3339()),
    })
}

/// Parse a `gemini:antigravity` Keyring JSON blob into an [`AccountRecord`].
pub fn parse_keyring_account(raw: &str) -> Option<AccountRecord> {
    parse_keyring_account_with_fallback(raw, None)
}

fn read_google_accounts_active_email(home: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(home.join(".gemini/google_accounts.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(raw.trim_start_matches('\u{FEFF}')).ok()?;
    val.get("active")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Read the system credential store (`gemini:antigravity` on Windows, `service="gemini"` +
/// `account="antigravity"` on macOS/Linux) WITHOUT file fallback and optionally bypassing the
/// 60-second passive cache (used for authoritative post-switch verification of `agy` / APP).
pub fn read_system_keyring_only(bypass_cache: bool) -> Result<Option<ImportedOAuthState>> {
    let Some(bytes) = read_windows_credential_raw_with_cache(KEYRING_TARGET, bypass_cache)? else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(bytes);
    let decoded = Zeroizing::new(decode_credential_bytes(&bytes));
    let fallback_email = app_core::paths::user_home_dir()
        .ok()
        .and_then(|h| read_google_accounts_active_email(&h));
    Ok(parse_oauth_state_json(
        &decoded,
        "system_keyring",
        fallback_email.as_deref(),
    ))
}

/// Discover all unique OAuth refresh-token states across local Antigravity sources
/// (`Antigravity-Manager` `import_all_local_accounts` parity):
/// 1. System Keyring / Keychain / Secret Service (skipped when `scope == Ide` to prevent Classic leak)
/// 2. `~/.gemini/*` CLI, Hub, Classic, `.bak`, and ACP plugin credential files
/// 3. SQLite `state.vscdb` across installed Classic APP and Antigravity IDE profiles
pub fn discover_local_oauth_states(
    scope: CredentialTargetScope,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> Vec<ImportedOAuthState> {
    let mut found = Vec::new();
    let mut seen_rts = HashSet::new();
    let fallback_email = app_core::paths::user_home_dir()
        .ok()
        .and_then(|h| read_google_accounts_active_email(&h));

    let mut push_state = |st: ImportedOAuthState| {
        if !st.refresh_token.trim().is_empty() && seen_rts.insert(st.refresh_token.clone()) {
            found.push(st);
        }
    };

    // 1. System Keyring (not queried when strictly targeting IDE-only).
    if scope != CredentialTargetScope::Ide
        && let Ok(Some(st)) = read_system_keyring_only(false)
    {
        push_state(st);
    }

    // 2. `~/.gemini/*` credential & backup files + `$GEMINI_HOME/antigravity-acp/acp_token.json`.
    if scope != CredentialTargetScope::Ide
        && let Ok(home) = app_core::paths::user_home_dir()
    {
        let rel_files: &[&str] = if scope.is_cli_only() {
            &[
                ".gemini/antigravity-cli/antigravity-oauth-token",
                ".gemini/antigravity-cli/antigravity-oauth-token.antigravity.bak",
                ".gemini/antigravity-cli/antigravity-oauth-token.bak",
            ]
        } else {
            &[
                ".gemini/jetski-standalone-oauth-token",
                ".gemini/antigravity/antigravity-oauth-token",
                ".gemini/antigravity-cli/antigravity-oauth-token",
                ".gemini/antigravity-cli/antigravity-oauth-token.antigravity.bak",
                ".gemini/antigravity-cli/antigravity-oauth-token.bak",
                ".gemini/oauth_creds.json",
                ".gemini/antigravity-acp/acp_token.json",
            ]
        };
        for rel in rel_files {
            let p = home.join(rel);
            if let Ok(raw) = std::fs::read_to_string(&p) {
                let raw = Zeroizing::new(raw);
                // Do not ascribe `google_accounts.json` active email to `.bak` or ACP files when they lack an inline email.
                let fb = if rel.ends_with(".bak") || rel.contains("antigravity-acp") {
                    None
                } else {
                    fallback_email.as_deref()
                };
                if let Some(st) = parse_oauth_state_json(&raw, format!("file:{rel}"), fb) {
                    push_state(st);
                }
            }
        }
        if !scope.is_cli_only()
            && let Ok(gemini_home) = std::env::var("GEMINI_HOME")
            && !gemini_home.trim().is_empty()
        {
            let acp = PathBuf::from(gemini_home.trim()).join("antigravity-acp/acp_token.json");
            if let Ok(raw) = std::fs::read_to_string(&acp) {
                let raw = Zeroizing::new(raw);
                if let Some(st) =
                    parse_oauth_state_json(&raw, format!("file:{}", acp.display()), None)
                {
                    push_state(st);
                }
            }
        }
    }

    // 3. SQLite `state.vscdb` across APP and/or IDE profiles.
    for db_path in discover_existing_state_dbs_scoped(scope, app_exe, ide_exe) {
        if let Ok(mut st) = extract_oauth_state_from_vscdb(&db_path) {
            if st.email.is_none() && scope != CredentialTargetScope::Ide {
                st.email = fallback_email.clone();
            }
            push_state(st);
        }
    }

    found
}

/// Capture the currently active signed-in Antigravity account offline from System Keyring,
/// `~/.gemini/*`, or APP/IDE `state.vscdb` for vault import.
pub fn capture_active_account() -> Result<AccountRecord> {
    capture_active_account_with_roots(None, None)
}

pub fn capture_active_account_with_roots(
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> Result<AccountRecord> {
    let states = discover_local_oauth_states(CredentialTargetScope::All, app_exe, ide_exe);
    for st in &states {
        if let Some(rec) = oauth_state_to_account_record(st) {
            return Ok(rec);
        }
    }
    if let Some(first) = states.first() {
        return Err(AccountError::Account(format!(
            "Found local refresh_token in {}, but email metadata is absent offline; run `agdeck account capture` while your proxy is active to resolve account info online.",
            first.source
        )));
    }
    Err(AccountError::Account(
        "No active signed-in Antigravity credential found in System Keyring, ~/.gemini/*, or state.vscdb"
            .into(),
    ))
}

#[cfg(windows)]
struct CredGuard(*mut windows_sys::Win32::Security::Credentials::CREDENTIALW);

#[cfg(windows)]
impl Drop for CredGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Security::Credentials::CredFree(self.0 as *const _);
            }
        }
    }
}

/// Read the raw exact bytes for `gemini:antigravity` from Windows Credential Manager (lossless for backups).
#[cfg(windows)]
pub fn read_windows_credential_raw_with_cache(
    target: &str,
    _bypass_cache: bool,
) -> Result<Option<Vec<u8>>> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
    use windows_sys::Win32::Security::Credentials::{CRED_TYPE_GENERIC, CREDENTIALW, CredReadW};

    if target.contains('\0') {
        return Err(AccountError::Keyring(
            "Credential target name must not contain NUL bytes".into(),
        ));
    }
    let wide_target: Vec<u16> = OsStr::new(target)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut ptr: *mut CREDENTIALW = std::ptr::null_mut();

    let ok = unsafe { CredReadW(wide_target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
            return Ok(None);
        }
        return Err(AccountError::Keyring(format!("CredReadW failed: {err}")));
    }
    if ptr.is_null() {
        return Ok(None);
    }
    let _guard = CredGuard(ptr);
    let bytes = unsafe {
        let cred = &*ptr;
        if cred.CredentialBlobSize == 0 || cred.CredentialBlob.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
                .to_vec()
        }
    };
    Ok(Some(bytes))
}

#[cfg(target_os = "macos")]
mod macos_keychain_ffi {
    use std::ffi::c_void;

    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type SecAccessRef = *const c_void;
    type SecACLRef = *const c_void;
    type SecTrustedApplicationRef = *const c_void;
    type SecKeychainRef = *const c_void;
    type SecKeychainItemRef = *const c_void;
    type CFIndex = isize;
    type CFStringEncoding = u32;
    type Boolean = u8;
    type OSStatus = i32;
    type SecKeychainStatus = u32;
    type SecKeychainPromptSelector = u16;

    const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
    const ERR_SEC_SUCCESS: OSStatus = 0;
    const ERR_SEC_USER_CANCELED: OSStatus = -128;
    const ERR_SEC_AUTH_FAILED: OSStatus = -25293;
    const ERR_SEC_DUPLICATE_ITEM: OSStatus = -25299;
    const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;
    const ERR_SEC_INTERACTION_NOT_ALLOWED: OSStatus = -25308;
    const K_SEC_UNLOCK_STATE_STATUS: SecKeychainStatus = 1;
    const K_SEC_READ_PERM_STATUS: SecKeychainStatus = 2;
    const K_SEC_WRITE_PERM_STATUS: SecKeychainStatus = 4;
    const K_SEC_KEYCHAIN_PROMPT_REQUIRE_PASSPHRASE: SecKeychainPromptSelector = 1;

    pub(super) struct CfGuard(CFTypeRef);

    impl CfGuard {
        fn from_owned(ptr: CFTypeRef) -> Option<Self> {
            (!ptr.is_null()).then_some(Self(ptr))
        }

        fn as_ptr(&self) -> CFTypeRef {
            self.0
        }
    }

    impl Drop for CfGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        static kCFTypeArrayCallBacks: c_void;
        static kCFBooleanTrue: CFBooleanRef;

        fn CFRelease(cf: CFTypeRef);
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: CFStringEncoding,
            is_external_representation: Boolean,
        ) -> CFStringRef;
        fn CFDataCreate(alloc: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
        fn CFDataGetLength(the_data: CFDataRef) -> CFIndex;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFArrayCreate(
            allocator: CFAllocatorRef,
            values: *const *const c_void,
            num_values: CFIndex,
            callbacks: *const c_void,
        ) -> CFArrayRef;
        fn CFDictionaryCreate(
            allocator: CFAllocatorRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num_values: CFIndex,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        fn CFArrayGetCount(the_array: CFArrayRef) -> CFIndex;
        fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: CFIndex) -> CFTypeRef;
        fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
        fn CFStringGetMaximumSizeForEncoding(
            length: CFIndex,
            encoding: CFStringEncoding,
        ) -> CFIndex;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut std::os::raw::c_char,
            buffer_size: CFIndex,
            encoding: CFStringEncoding,
        ) -> Boolean;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecClass: CFStringRef;
        static kSecClassGenericPassword: CFStringRef;
        static kSecAttrService: CFStringRef;
        static kSecAttrAccount: CFStringRef;
        static kSecAttrLabel: CFStringRef;
        static kSecValueData: CFStringRef;
        static kSecAttrAccess: CFStringRef;
        static kSecReturnData: CFStringRef;
        static kSecReturnRef: CFStringRef;
        static kSecUseAuthenticationUI: CFStringRef;
        static kSecUseAuthenticationUIFail: CFStringRef;
        static kSecACLAuthorizationDecrypt: CFStringRef;
        static kSecACLAuthorizationPartitionID: CFStringRef;

        fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecItemDelete(query: CFDictionaryRef) -> OSStatus;
        fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
        fn SecAccessCreate(
            descriptor: CFStringRef,
            trustedlist: CFArrayRef,
            access_ref: *mut SecAccessRef,
        ) -> OSStatus;
        fn SecAccessCopyMatchingACLList(
            access_ref: SecAccessRef,
            authorization_tag: CFTypeRef,
        ) -> CFArrayRef;
        fn SecACLCopyContents(
            acl: SecACLRef,
            application_list: *mut CFArrayRef,
            description: *mut CFStringRef,
            prompt_selector: *mut SecKeychainPromptSelector,
        ) -> OSStatus;
        fn SecACLSetContents(
            acl: SecACLRef,
            application_list: CFArrayRef,
            description: CFStringRef,
            prompt_selector: SecKeychainPromptSelector,
        ) -> OSStatus;
        fn SecACLCreateWithSimpleContents(
            access: SecAccessRef,
            application_list: CFArrayRef,
            description: CFStringRef,
            prompt_selector: SecKeychainPromptSelector,
            new_acl: *mut SecACLRef,
        ) -> OSStatus;
        fn SecACLUpdateAuthorizations(acl: SecACLRef, authorizations: CFArrayRef) -> OSStatus;
        fn SecKeychainGetUserInteractionAllowed(state: *mut Boolean) -> OSStatus;
        fn SecKeychainSetUserInteractionAllowed(state: Boolean) -> OSStatus;
        fn SecKeychainCopyDefault(keychain: *mut SecKeychainRef) -> OSStatus;
        fn SecKeychainGetStatus(
            keychain: SecKeychainRef,
            keychain_status: *mut SecKeychainStatus,
        ) -> OSStatus;
        fn SecKeychainItemCopyAccess(
            item_ref: SecKeychainItemRef,
            access: *mut SecAccessRef,
        ) -> OSStatus;
        fn SecTrustedApplicationCopyData(
            app_ref: SecTrustedApplicationRef,
            data: *mut CFDataRef,
        ) -> OSStatus;
    }

    static USER_INTERACTION_LOCK: Mutex<()> = Mutex::new(());
    use std::sync::Mutex;

    struct ScopedNoKeychainUi {
        prev_allowed: Boolean,
    }

    impl ScopedNoKeychainUi {
        fn enter() -> Self {
            let mut prev: Boolean = 1;
            unsafe {
                let _ = SecKeychainGetUserInteractionAllowed(&mut prev);
                let _ = SecKeychainSetUserInteractionAllowed(0);
            }
            Self { prev_allowed: prev }
        }
    }

    impl Drop for ScopedNoKeychainUi {
        fn drop(&mut self) {
            unsafe {
                let _ = SecKeychainSetUserInteractionAllowed(self.prev_allowed);
            }
        }
    }

    fn trusted_app_list_allows_security_cli(app_list: CFArrayRef) -> bool {
        let count = unsafe { CFArrayGetCount(app_list) };
        for idx in 0..count {
            let app_ref = unsafe { CFArrayGetValueAtIndex(app_list, idx) };
            if app_ref.is_null() {
                continue;
            }
            let mut data_raw: CFDataRef = std::ptr::null();
            if unsafe { SecTrustedApplicationCopyData(app_ref, &mut data_raw) } != ERR_SEC_SUCCESS
                || data_raw.is_null()
            {
                continue;
            }
            let Some(data_guard) = CfGuard::from_owned(data_raw) else {
                continue;
            };
            let len = unsafe { CFDataGetLength(data_guard.as_ptr()) };
            let ptr = unsafe { CFDataGetBytePtr(data_guard.as_ptr()) };
            if len <= 0 || ptr.is_null() {
                continue;
            }
            let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
            let trimmed = bytes
                .split(|&b| b == 0)
                .next()
                .and_then(|s| std::str::from_utf8(s).ok())
                .unwrap_or("");
            if trimmed == "/usr/bin/security" {
                return true;
            }
        }
        false
    }

    fn cf_string_to_rust(s: CFStringRef) -> Option<String> {
        if s.is_null() {
            return None;
        }
        let len = unsafe { CFStringGetLength(s) };
        let max_size = unsafe { CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) };
        if max_size < 0 {
            return None;
        }
        let mut buf = vec![0u8; max_size as usize + 1];
        let ok = unsafe {
            CFStringGetCString(
                s,
                buf.as_mut_ptr() as *mut std::os::raw::c_char,
                buf.len() as CFIndex,
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Some(String::from_utf8_lossy(&buf[..nul]).to_string())
    }

    fn make_cf_string(s: &str) -> std::result::Result<CfGuard, String> {
        let len = CFIndex::try_from(s.len()).map_err(|_| "Keychain string too long".to_string())?;
        let ptr = unsafe {
            CFStringCreateWithBytes(
                std::ptr::null(),
                s.as_ptr(),
                len,
                K_CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        CfGuard::from_owned(ptr).ok_or_else(|| "CFStringCreateWithBytes failed".to_string())
    }

    fn make_cf_data(bytes: &[u8]) -> std::result::Result<CfGuard, String> {
        let len =
            CFIndex::try_from(bytes.len()).map_err(|_| "Keychain payload too long".to_string())?;
        let ptr = unsafe { CFDataCreate(std::ptr::null(), bytes.as_ptr(), len) };
        CfGuard::from_owned(ptr).ok_or_else(|| "CFDataCreate failed".to_string())
    }

    fn make_cf_dict(
        keys: &[CFTypeRef],
        values: &[CFTypeRef],
    ) -> std::result::Result<CfGuard, String> {
        debug_assert_eq!(keys.len(), values.len());
        let dict = unsafe {
            CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                keys.len() as CFIndex,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        };
        CfGuard::from_owned(dict).ok_or_else(|| "CFDictionaryCreate failed".to_string())
    }

    fn create_unrestricted_access(
        descriptor: &CfGuard,
        include_partition_acl: bool,
    ) -> std::result::Result<CfGuard, String> {
        let mut access_raw: SecAccessRef = std::ptr::null();
        let status =
            unsafe { SecAccessCreate(descriptor.as_ptr(), std::ptr::null(), &mut access_raw) };
        if status != ERR_SEC_SUCCESS || access_raw.is_null() {
            return Err(format!("SecAccessCreate failed (OSStatus {status})"));
        }
        let access = CfGuard::from_owned(access_raw)
            .ok_or_else(|| "SecAccessCreate returned null".to_string())?;

        let acl_list_raw: CFArrayRef = unsafe {
            SecAccessCopyMatchingACLList(access.as_ptr(), kSecACLAuthorizationDecrypt as CFTypeRef)
        };
        let acl_list = CfGuard::from_owned(acl_list_raw)
            .ok_or_else(|| "SecAccessCopyMatchingACLList returned null".to_string())?;

        let count = unsafe { CFArrayGetCount(acl_list.as_ptr()) };
        let mut updated_count = 0isize;
        for idx in 0..count {
            let acl = unsafe { CFArrayGetValueAtIndex(acl_list.as_ptr(), idx) };
            if acl.is_null() {
                continue;
            }
            let mut app_list_raw: CFArrayRef = std::ptr::null();
            let mut desc_raw: CFStringRef = std::ptr::null();
            let mut prompt_selector: SecKeychainPromptSelector = 0;
            let acl_status = unsafe {
                SecACLCopyContents(acl, &mut app_list_raw, &mut desc_raw, &mut prompt_selector)
            };
            if acl_status != ERR_SEC_SUCCESS {
                return Err(format!("SecACLCopyContents failed (OSStatus {acl_status})"));
            }
            let _app_list_guard = CfGuard::from_owned(app_list_raw);
            let desc_guard = CfGuard::from_owned(desc_raw);
            let set_status = unsafe {
                SecACLSetContents(
                    acl,
                    std::ptr::null(),
                    desc_guard
                        .as_ref()
                        .map_or_else(|| descriptor.as_ptr(), CfGuard::as_ptr),
                    0,
                )
            };
            if set_status != ERR_SEC_SUCCESS {
                return Err(format!("SecACLSetContents failed (OSStatus {set_status})"));
            }
            updated_count += 1;
        }
        if updated_count == 0 {
            return Err(
                "SecAccessCopyMatchingACLList returned no decrypt ACLs to relax".to_string(),
            );
        }

        if include_partition_acl {
            const PARTITION_PLIST: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>Partitions</key>\n\t<array>\n\t\t<string>apple-tool:</string>\n\t\t<string>apple:</string>\n\t\t<string>unsigned:</string>\n\t\t<string>teamid:EQHXZ8M8AV</string>\n\t</array>\n</dict>\n</plist>\n";
            let mut hex_plist = String::with_capacity(PARTITION_PLIST.len() * 2);
            for b in PARTITION_PLIST.as_bytes() {
                use std::fmt::Write as _;
                let _ = write!(&mut hex_plist, "{b:02x}");
            }
            let partition_desc = make_cf_string(&hex_plist)?;
            let mut partition_acl_raw: SecACLRef = std::ptr::null();
            let create_acl_status = unsafe {
                SecACLCreateWithSimpleContents(
                    access.as_ptr(),
                    std::ptr::null(),
                    partition_desc.as_ptr(),
                    0,
                    &mut partition_acl_raw,
                )
            };
            if create_acl_status != ERR_SEC_SUCCESS || partition_acl_raw.is_null() {
                return Err(format!(
                    "SecACLCreateWithSimpleContents failed (OSStatus {create_acl_status})"
                ));
            }
            let partition_acl = CfGuard::from_owned(partition_acl_raw)
                .ok_or_else(|| "SecACLCreateWithSimpleContents returned null".to_string())?;
            let tag = unsafe { kSecACLAuthorizationPartitionID };
            let auth_tags_raw = unsafe {
                CFArrayCreate(
                    std::ptr::null(),
                    &raw const tag,
                    1,
                    &raw const kCFTypeArrayCallBacks,
                )
            };
            let auth_tags = CfGuard::from_owned(auth_tags_raw)
                .ok_or_else(|| "CFArrayCreate returned null".to_string())?;
            let update_status =
                unsafe { SecACLUpdateAuthorizations(partition_acl.as_ptr(), auth_tags.as_ptr()) };
            if update_status != ERR_SEC_SUCCESS {
                return Err(format!(
                    "SecACLUpdateAuthorizations failed (OSStatus {update_status})"
                ));
            }
        }
        Ok(access)
    }

    fn try_add_generic_password(
        service_cf: &CfGuard,
        account_cf: &CfGuard,
        secret_cf: &CfGuard,
        access_cf: Option<&CfGuard>,
    ) -> std::result::Result<(), (OSStatus, String)> {
        let (keys, values): (Vec<CFTypeRef>, Vec<CFTypeRef>) = if let Some(access) = access_cf {
            unsafe {
                (
                    vec![
                        kSecClass,
                        kSecAttrService,
                        kSecAttrAccount,
                        kSecAttrLabel,
                        kSecValueData,
                        kSecAttrAccess,
                    ],
                    vec![
                        kSecClassGenericPassword,
                        service_cf.as_ptr(),
                        account_cf.as_ptr(),
                        service_cf.as_ptr(),
                        secret_cf.as_ptr(),
                        access.as_ptr(),
                    ],
                )
            }
        } else {
            unsafe {
                (
                    vec![
                        kSecClass,
                        kSecAttrService,
                        kSecAttrAccount,
                        kSecAttrLabel,
                        kSecValueData,
                    ],
                    vec![
                        kSecClassGenericPassword,
                        service_cf.as_ptr(),
                        account_cf.as_ptr(),
                        service_cf.as_ptr(),
                        secret_cf.as_ptr(),
                    ],
                )
            }
        };

        let attrs = make_cf_dict(&keys, &values).map_err(|e| (0, e))?;
        let mut status = unsafe { SecItemAdd(attrs.as_ptr(), std::ptr::null_mut()) };
        if status == ERR_SEC_DUPLICATE_ITEM {
            let delete_query = unsafe {
                make_cf_dict(
                    &[kSecClass, kSecAttrService, kSecAttrAccount],
                    &[
                        kSecClassGenericPassword,
                        service_cf.as_ptr(),
                        account_cf.as_ptr(),
                    ],
                )
            };
            if let Ok(dq) = delete_query {
                let _ = unsafe { SecItemDelete(dq.as_ptr()) };
            }
            status = unsafe { SecItemAdd(attrs.as_ptr(), std::ptr::null_mut()) };
        }
        if status != ERR_SEC_SUCCESS {
            return Err((
                status,
                format!("macOS Keychain SecItemAdd failed (OSStatus {status})"),
            ));
        }
        Ok(())
    }

    pub(super) fn write_generic_password(
        service: &str,
        account: &str,
        secret: &str,
    ) -> std::result::Result<(), String> {
        let _lock = USER_INTERACTION_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _no_ui = ScopedNoKeychainUi::enter();

        let service_cf = make_cf_string(service)?;
        let account_cf = make_cf_string(account)?;
        let secret_cf = make_cf_data(secret.as_bytes())?;

        let delete_query = unsafe {
            make_cf_dict(
                &[kSecClass, kSecAttrService, kSecAttrAccount],
                &[
                    kSecClassGenericPassword,
                    service_cf.as_ptr(),
                    account_cf.as_ptr(),
                ],
            )?
        };
        let _ = unsafe { SecItemDelete(delete_query.as_ptr()) };

        if let Ok(access_cf) = create_unrestricted_access(&service_cf, true)
            && try_add_generic_password(&service_cf, &account_cf, &secret_cf, Some(&access_cf))
                .is_ok()
        {
            return Ok(());
        }
        if let Ok(fallback_access) = create_unrestricted_access(&service_cf, false)
            && try_add_generic_password(
                &service_cf,
                &account_cf,
                &secret_cf,
                Some(&fallback_access),
            )
            .is_ok()
        {
            return Ok(());
        }
        try_add_generic_password(&service_cf, &account_cf, &secret_cf, None).map_err(|(_, m)| m)
    }

    pub(super) enum SilentKeychainRead {
        Found(String),
        NotFound,
        InteractionRequired(OSStatus),
        NeedsSubprocessFallback,
        Denied(OSStatus),
    }

    pub(super) fn read_generic_password_silent(service: &str, account: &str) -> SilentKeychainRead {
        let Ok(service_cf) = make_cf_string(service) else {
            return SilentKeychainRead::NeedsSubprocessFallback;
        };
        let Ok(account_cf) = make_cf_string(account) else {
            return SilentKeychainRead::NeedsSubprocessFallback;
        };
        let Ok(query) = (unsafe {
            make_cf_dict(
                &[
                    kSecClass,
                    kSecAttrService,
                    kSecAttrAccount,
                    kSecReturnData,
                    kSecUseAuthenticationUI,
                ],
                &[
                    kSecClassGenericPassword,
                    service_cf.as_ptr(),
                    account_cf.as_ptr(),
                    kCFBooleanTrue,
                    kSecUseAuthenticationUIFail,
                ],
            )
        }) else {
            return SilentKeychainRead::NeedsSubprocessFallback;
        };

        let mut result_raw: CFTypeRef = std::ptr::null();
        let status = {
            let _lock = USER_INTERACTION_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let _no_ui = ScopedNoKeychainUi::enter();
            unsafe { SecItemCopyMatching(query.as_ptr(), &mut result_raw) }
        };
        match status {
            ERR_SEC_SUCCESS => {
                let Some(data_guard) = CfGuard::from_owned(result_raw) else {
                    return SilentKeychainRead::NotFound;
                };
                let len = unsafe { CFDataGetLength(data_guard.as_ptr()) };
                if len <= 0 {
                    return SilentKeychainRead::Found(String::new());
                }
                let ptr = unsafe { CFDataGetBytePtr(data_guard.as_ptr()) };
                if ptr.is_null() {
                    return SilentKeychainRead::Denied(status);
                }
                let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
                SilentKeychainRead::Found(String::from_utf8_lossy(bytes).trim().to_string())
            }
            ERR_SEC_ITEM_NOT_FOUND => SilentKeychainRead::NotFound,
            ERR_SEC_INTERACTION_NOT_ALLOWED | ERR_SEC_AUTH_FAILED => {
                SilentKeychainRead::InteractionRequired(status)
            }
            ERR_SEC_USER_CANCELED => SilentKeychainRead::Denied(status),
            _ => SilentKeychainRead::Denied(status),
        }
    }

    fn is_default_keychain_unlocked_locked(require_write: bool) -> bool {
        let mut kc_raw: SecKeychainRef = std::ptr::null();
        if unsafe { SecKeychainCopyDefault(&mut kc_raw) } != ERR_SEC_SUCCESS || kc_raw.is_null() {
            return false;
        }
        let Some(kc) = CfGuard::from_owned(kc_raw) else {
            return false;
        };
        let mut kc_status: SecKeychainStatus = 0;
        if unsafe { SecKeychainGetStatus(kc.as_ptr(), &mut kc_status) } != ERR_SEC_SUCCESS {
            return false;
        }
        let required = K_SEC_UNLOCK_STATE_STATUS
            | if require_write {
                K_SEC_WRITE_PERM_STATUS
            } else {
                K_SEC_READ_PERM_STATUS
            };
        (kc_status & required) == required
    }

    pub(super) fn is_default_keychain_unlocked(require_write: bool) -> bool {
        let _lock = USER_INTERACTION_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _no_ui = ScopedNoKeychainUi::enter();
        is_default_keychain_unlocked_locked(require_write)
    }

    pub(super) fn can_read_via_security_cli_without_prompt(service: &str, account: &str) -> bool {
        let _lock = USER_INTERACTION_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _no_ui = ScopedNoKeychainUi::enter();

        if !is_default_keychain_unlocked_locked(false) {
            return false;
        }
        let (Ok(service_cf), Ok(account_cf)) = (make_cf_string(service), make_cf_string(account))
        else {
            return false;
        };
        let Ok(query) = (unsafe {
            make_cf_dict(
                &[
                    kSecClass,
                    kSecAttrService,
                    kSecAttrAccount,
                    kSecReturnRef,
                    kSecUseAuthenticationUI,
                ],
                &[
                    kSecClassGenericPassword,
                    service_cf.as_ptr(),
                    account_cf.as_ptr(),
                    kCFBooleanTrue,
                    kSecUseAuthenticationUIFail,
                ],
            )
        }) else {
            return false;
        };

        let mut item_raw: CFTypeRef = std::ptr::null();
        if unsafe { SecItemCopyMatching(query.as_ptr(), &mut item_raw) } != ERR_SEC_SUCCESS
            || item_raw.is_null()
        {
            return false;
        }
        let Some(item) = CfGuard::from_owned(item_raw) else {
            return false;
        };

        let mut access_raw: SecAccessRef = std::ptr::null();
        if unsafe { SecKeychainItemCopyAccess(item.as_ptr(), &mut access_raw) } != ERR_SEC_SUCCESS
            || access_raw.is_null()
        {
            return false;
        }
        let Some(access) = CfGuard::from_owned(access_raw) else {
            return false;
        };

        let mut has_partition_acl = false;
        let part_acls_raw = unsafe {
            SecAccessCopyMatchingACLList(
                access.as_ptr(),
                kSecACLAuthorizationPartitionID as CFTypeRef,
            )
        };
        if let Some(part_acls) = CfGuard::from_owned(part_acls_raw) {
            let count = unsafe { CFArrayGetCount(part_acls.as_ptr()) };
            if count > 0 {
                let mut all_apple_tool = true;
                for idx in 0..count {
                    let acl = unsafe { CFArrayGetValueAtIndex(part_acls.as_ptr(), idx) };
                    if acl.is_null() {
                        all_apple_tool = false;
                        break;
                    }
                    let mut app_list_raw: CFArrayRef = std::ptr::null();
                    let mut desc_raw: CFStringRef = std::ptr::null();
                    let mut prompt_selector: SecKeychainPromptSelector = 0;
                    if unsafe {
                        SecACLCopyContents(
                            acl,
                            &mut app_list_raw,
                            &mut desc_raw,
                            &mut prompt_selector,
                        )
                    } != ERR_SEC_SUCCESS
                    {
                        all_apple_tool = false;
                        break;
                    }
                    let _app_list = CfGuard::from_owned(app_list_raw);
                    let desc_guard = CfGuard::from_owned(desc_raw);
                    let Some(desc) = desc_guard.and_then(|d| cf_string_to_rust(d.as_ptr())) else {
                        all_apple_tool = false;
                        break;
                    };
                    let lower = desc.to_ascii_lowercase();
                    let matches_apple_tool =
                        lower.contains("6170706c652d746f6f6c3a") || lower.contains("apple-tool:");
                    let has_cdhash = lower.contains("6364686173683a") || lower.contains("cdhash:");
                    if !matches_apple_tool || has_cdhash {
                        all_apple_tool = false;
                        break;
                    }
                }
                if !all_apple_tool {
                    return false;
                }
                has_partition_acl = true;
            }
        }

        let decrypt_acls_raw = unsafe {
            SecAccessCopyMatchingACLList(access.as_ptr(), kSecACLAuthorizationDecrypt as CFTypeRef)
        };
        let Some(decrypt_acls) = CfGuard::from_owned(decrypt_acls_raw) else {
            return false;
        };
        let decrypt_count = unsafe { CFArrayGetCount(decrypt_acls.as_ptr()) };
        for idx in 0..decrypt_count {
            let acl = unsafe { CFArrayGetValueAtIndex(decrypt_acls.as_ptr(), idx) };
            if acl.is_null() {
                continue;
            }
            let mut app_list_raw: CFArrayRef = std::ptr::null();
            let mut desc_raw: CFStringRef = std::ptr::null();
            let mut prompt_selector: SecKeychainPromptSelector = 0;
            if unsafe {
                SecACLCopyContents(acl, &mut app_list_raw, &mut desc_raw, &mut prompt_selector)
            } != ERR_SEC_SUCCESS
            {
                continue;
            }
            let app_list_guard = CfGuard::from_owned(app_list_raw);
            let _desc_guard = CfGuard::from_owned(desc_raw);
            if (prompt_selector & K_SEC_KEYCHAIN_PROMPT_REQUIRE_PASSPHRASE) != 0 {
                continue;
            }
            match app_list_guard {
                None => return true,
                Some(app_list) => {
                    if has_partition_acl && trusted_app_list_allows_security_cli(app_list.as_ptr())
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub(super) fn delete_generic_password_silent(service: &str, account: &str) -> bool {
        let _lock = USER_INTERACTION_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _no_ui = ScopedNoKeychainUi::enter();
        let (Ok(service_cf), Ok(account_cf)) = (make_cf_string(service), make_cf_string(account))
        else {
            return false;
        };
        let Ok(query) = (unsafe {
            make_cf_dict(
                &[kSecClass, kSecAttrService, kSecAttrAccount],
                &[
                    kSecClassGenericPassword,
                    service_cf.as_ptr(),
                    account_cf.as_ptr(),
                ],
            )
        }) else {
            return false;
        };
        let status = unsafe { SecItemDelete(query.as_ptr()) };
        status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND
    }
}

#[cfg(not(windows))]
fn wait_child_with_timeout(
    child: std::process::Child,
    timeout: Duration,
    tool_label: &str,
) -> std::result::Result<std::process::Output, String> {
    let child_pid = child.id();
    let (tx, rx) =
        std::sync::mpsc::channel::<std::result::Result<std::process::Output, std::io::Error>>();
    let handle = std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });

    match rx.recv_timeout(timeout) {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(e)) => Err(format!("Failed to wait for {tool_label}: {e}")),
        Err(_) => {
            let kill_bin = if cfg!(target_os = "macos") {
                "/bin/kill"
            } else {
                "kill"
            };
            let _ = std::process::Command::new(kill_bin)
                .args(["-9", &child_pid.to_string()])
                .output();
            let _ = handle.join();
            Err(format!("{tool_label} timed out"))
        }
    }
}

#[cfg(target_os = "macos")]
const MACOS_SECURITY_CMD_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(target_os = "macos")]
fn is_safe_security_arg(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'\\'))
}

#[cfg(target_os = "macos")]
fn try_write_macos_keychain_via_security_stdin(service: &str, account: &str, secret: &str) -> bool {
    use std::fmt::Write as _;
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    const MAX_SECURITY_STDIN_LINE: usize = 3900;

    if !macos_keychain_ffi::is_default_keychain_unlocked(true) {
        return false;
    }
    if !is_safe_security_arg(service) || !is_safe_security_arg(account) {
        return false;
    }

    let cmd_line = Zeroizing::new(if is_safe_security_arg(secret) {
        format!("add-generic-password -s {service} -a {account} -w {secret} -A\n")
    } else if secret.len() <= 1900 {
        let mut hex_secret = String::with_capacity(secret.len() * 2);
        for b in secret.as_bytes() {
            let _ = write!(&mut hex_secret, "{b:02x}");
        }
        format!("add-generic-password -s {service} -a {account} -X {hex_secret} -A\n")
    } else {
        return false;
    });

    if cmd_line.len() > MAX_SECURITY_STDIN_LINE {
        return false;
    }

    let deleted_or_absent = macos_keychain_ffi::delete_generic_password_silent(service, account);
    if !deleted_or_absent
        && macos_keychain_ffi::can_read_via_security_cli_without_prompt(service, account)
        && let Ok(del_child) = Command::new("/usr/bin/security")
            .args(["delete-generic-password", "-s", service, "-a", account])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    {
        let _ = wait_child_with_timeout(del_child, MACOS_SECURITY_CMD_TIMEOUT, "security");
    }

    let Ok(mut child) = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return false;
    };

    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(cmd_line.as_bytes()).is_err() {
            let _ = wait_child_with_timeout(child, MACOS_SECURITY_CMD_TIMEOUT, "security");
            return false;
        }
    } else {
        let _ = wait_child_with_timeout(child, MACOS_SECURITY_CMD_TIMEOUT, "security");
        return false;
    }

    match wait_child_with_timeout(child, MACOS_SECURITY_CMD_TIMEOUT, "security") {
        Ok(output) => {
            output.status.success() && String::from_utf8_lossy(&output.stderr).trim().is_empty()
        }
        Err(_) => false,
    }
}

#[cfg(target_os = "macos")]
fn write_macos_keychain_generic_password(
    service: &str,
    account: &str,
    secret: &str,
) -> std::result::Result<(), String> {
    let res = if try_write_macos_keychain_via_security_stdin(service, account, secret) {
        Ok(())
    } else {
        macos_keychain_ffi::write_generic_password(service, account, secret)
    };
    invalidate_system_keychain_cache(service, account);
    res
}

#[cfg(target_os = "macos")]
fn read_macos_keychain_generic_password(
    service: &str,
    account: &str,
    bypass_cache: bool,
) -> KeychainLookupOutcome {
    system_keychain_coordinator().read_with(service, account, bypass_cache, || {
        let ffi_status = match macos_keychain_ffi::read_generic_password_silent(service, account) {
            macos_keychain_ffi::SilentKeychainRead::Found(secret) => {
                return KeychainLookupOutcome::Found(secret);
            }
            macos_keychain_ffi::SilentKeychainRead::NotFound => {
                return KeychainLookupOutcome::NotFound;
            }
            macos_keychain_ffi::SilentKeychainRead::Denied(status) => {
                return KeychainLookupOutcome::Denied(format!(
                    "macOS Keychain SecItemCopyMatching denied (OSStatus {status})"
                ));
            }
            macos_keychain_ffi::SilentKeychainRead::InteractionRequired(status) => Some(status),
            macos_keychain_ffi::SilentKeychainRead::NeedsSubprocessFallback => None,
        };

        if !macos_keychain_ffi::can_read_via_security_cli_without_prompt(service, account) {
            let reason = match ffi_status {
                Some(status) => format!(
                    "macOS Keychain item is locked or lacks apple-tool partition ACL (FFI OSStatus {status})"
                ),
                None => {
                    "macOS Keychain item is locked or lacks apple-tool partition ACL".to_string()
                }
            };
            return KeychainLookupOutcome::Denied(reason);
        }

        use std::process::{Command, Stdio};
        let Ok(child) = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", service, "-a", account, "-w"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return KeychainLookupOutcome::NotFound;
        };

        match wait_child_with_timeout(child, MACOS_SECURITY_CMD_TIMEOUT, "security") {
            Ok(output) if output.status.success() => KeychainLookupOutcome::Found(
                String::from_utf8_lossy(&output.stdout).trim().to_string(),
            ),
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                classify_macos_security_failure(output.status.code(), &stderr)
            }
            Err(err) => KeychainLookupOutcome::Denied(err),
        }
    })
}

#[cfg(target_os = "macos")]
pub fn read_windows_credential_raw_with_cache(
    target: &str,
    bypass_cache: bool,
) -> Result<Option<Vec<u8>>> {
    if target.contains('\0') {
        return Err(AccountError::Keyring(
            "Credential target name must not contain NUL bytes".into(),
        ));
    }
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some() {
        return Ok(None);
    }
    let (service, account) = resolve_go_keyring_service_account(target, KEYRING_USER);
    match read_macos_keychain_generic_password(service, account, bypass_cache) {
        KeychainLookupOutcome::Found(secret) if !secret.is_empty() => {
            return Ok(Some(secret.into_bytes()));
        }
        KeychainLookupOutcome::NotFound if service != target => {
            // Legacy compatibility: read silent non-prompting item if an older AgDeck wrote `service = "gemini:antigravity"`.
            if let macos_keychain_ffi::SilentKeychainRead::Found(legacy) =
                macos_keychain_ffi::read_generic_password_silent(target, account)
                && !legacy.is_empty()
            {
                return Ok(Some(legacy.into_bytes()));
            }
        }
        _ => {}
    }
    Ok(None)
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn has_linux_dbus_session() -> bool {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
        return true;
    }
    std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|dir| Path::new(&dir).join("bus").exists())
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn read_windows_credential_raw_with_cache(
    target: &str,
    bypass_cache: bool,
) -> Result<Option<Vec<u8>>> {
    use std::process::{Command, Stdio};

    if target.contains('\0') {
        return Err(AccountError::Keyring(
            "Credential target name must not contain NUL bytes".into(),
        ));
    }
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some() || !has_linux_dbus_session() {
        return Ok(None);
    }
    let (service, account) = resolve_go_keyring_service_account(target, KEYRING_USER);
    let outcome = system_keychain_coordinator().read_with(service, account, bypass_cache, || {
        let Ok(child) = Command::new("secret-tool")
            .args(["lookup", "service", service, "username", account])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return KeychainLookupOutcome::Denied("secret-tool not found".into());
        };
        match wait_child_with_timeout(child, Duration::from_secs(5), "secret-tool") {
            Ok(out) if out.status.success() => KeychainLookupOutcome::Found(
                String::from_utf8_lossy(&out.stdout).trim().to_string(),
            ),
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                classify_linux_secret_tool_failure(out.status.code(), &stderr)
            }
            Err(err) => KeychainLookupOutcome::Denied(err),
        }
    });

    match outcome {
        KeychainLookupOutcome::Found(s) if !s.is_empty() => Ok(Some(s.into_bytes())),
        _ => Ok(None),
    }
}

pub fn read_windows_credential_raw(target: &str) -> Result<Option<Vec<u8>>> {
    read_windows_credential_raw_with_cache(target, false)
}

/// Read the decoded credential string for `gemini:antigravity` from the OS credential store.
pub fn read_windows_credential(target: &str) -> Result<Option<String>> {
    let Some(bytes) = read_windows_credential_raw(target)? else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(bytes);
    Ok(Some(decode_credential_bytes(&bytes)))
}

/// Write raw bytes atomically into Windows Credential Manager (`CRED_TYPE_GENERIC`, `CRED_PERSIST_LOCAL_MACHINE`).
/// Never deletes the existing entry beforehand because `CredWriteW` replaces matching targets atomically.
#[cfg(windows)]
pub fn write_windows_credential_raw(target: &str, user_name: &str, bytes: &[u8]) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredWriteW,
    };

    if target.contains('\0') || user_name.contains('\0') {
        return Err(AccountError::Keyring(
            "Credential target/user name must not contain NUL bytes".into(),
        ));
    }
    if bytes.len() > CRED_MAX_BLOB_BYTES {
        return Err(AccountError::Keyring(format!(
            "Credential blob ({} bytes) exceeds Windows Credential Manager limit ({CRED_MAX_BLOB_BYTES} bytes)",
            bytes.len()
        )));
    }

    let mut wide_target: Vec<u16> = OsStr::new(target)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut wide_user: Vec<u16> = OsStr::new(user_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = Zeroizing::new(bytes.to_vec());

    unsafe {
        let mut cred: CREDENTIALW = std::mem::zeroed();
        cred.Type = CRED_TYPE_GENERIC;
        cred.TargetName = wide_target.as_mut_ptr();
        cred.UserName = wide_user.as_mut_ptr();
        cred.CredentialBlobSize = u32::try_from(buf.len())
            .map_err(|_| AccountError::Keyring("Credential blob too large".into()))?;
        cred.CredentialBlob = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr()
        };
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE;

        if CredWriteW(&cred, 0) == 0 {
            return Err(AccountError::Keyring(format!(
                "CredWriteW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn write_windows_credential_raw(target: &str, user_name: &str, bytes: &[u8]) -> Result<()> {
    if target.contains('\0') || user_name.contains('\0') {
        return Err(AccountError::Keyring(
            "Credential target/user name must not contain NUL bytes".into(),
        ));
    }
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some() {
        return Err(AccountError::Keyring(
            "macOS Keychain access disabled via AGDECK_DISABLE_OS_KEYRING".into(),
        ));
    }
    let (service, account) = resolve_go_keyring_service_account(target, user_name);
    let encoded_secret = Zeroizing::new(encode_macos_go_keyring_secret(bytes));
    write_macos_keychain_generic_password(service, account, &encoded_secret)
        .map_err(AccountError::Keyring)?;

    // Clean up any stale legacy item created under `"gemini:antigravity"` by older builds.
    if service != target {
        let _ = macos_keychain_ffi::delete_generic_password_silent(target, account);
        invalidate_system_keychain_cache(target, account);
    }
    Ok(())
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn write_windows_credential_raw(target: &str, user_name: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    if target.contains('\0') || user_name.contains('\0') {
        return Err(AccountError::Keyring(
            "Credential target/user name must not contain NUL bytes".into(),
        ));
    }
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some() || !has_linux_dbus_session() {
        return Err(AccountError::Keyring(
            "Linux Secret Service (D-Bus session) is unavailable".into(),
        ));
    }
    let (service, account) = resolve_go_keyring_service_account(target, user_name);

    let store_to_collection = |collection_opt: Option<&str>| -> std::result::Result<(), String> {
        let mut cmd = Command::new("secret-tool");
        cmd.arg("store");
        if let Some(col) = collection_opt {
            cmd.arg(format!("--collection={col}"));
            cmd.arg(format!("--label=Password for '{account}' on '{service}'"));
        } else {
            cmd.arg(format!("--label={service}"));
        }
        cmd.args(["service", service, "username", account])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "Linux Secret Service utility 'secret-tool' not found (install libsecret-tools / libsecret)".to_string()
            } else {
                format!("Failed to invoke secret-tool: {e}")
            }
        })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(bytes)
                .map_err(|e| format!("Failed to write to secret-tool stdin: {e}"))?;
        }
        let out = wait_child_with_timeout(child, Duration::from_secs(10), "secret-tool")?;
        if !out.status.success() {
            let err_msg = String::from_utf8_lossy(&out.stderr);
            return Err(format!("Linux secret-tool failed: {}", err_msg.trim()));
        }
        Ok(())
    };

    // Sync both GNOME `login` collection (required by `agy` CLI / go-keyring) and default collection.
    let login_res = store_to_collection(Some("/org/freedesktop/secrets/collection/login"));
    let default_res = store_to_collection(None);
    invalidate_system_keychain_cache(service, account);

    if login_res.is_err() && default_res.is_err() {
        return Err(AccountError::Keyring(
            login_res
                .err()
                .unwrap_or_else(|| "secret-tool failed".into()),
        ));
    }
    Ok(())
}

/// Write a UTF-8 credential blob atomically into the OS credential store.
pub fn write_windows_credential(target: &str, user_name: &str, blob_utf8: &str) -> Result<()> {
    write_windows_credential_raw(target, user_name, blob_utf8.as_bytes())
}

pub fn read_active_email() -> Option<String> {
    read_active_email_for_scope(CredentialTargetScope::All, None, None)
}

pub fn read_active_email_for_scope(
    scope: CredentialTargetScope,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> Option<String> {
    let check_keyring = |bypass_cache: bool| -> Option<String> {
        let bytes = read_windows_credential_raw_with_cache(KEYRING_TARGET, bypass_cache).ok()??;
        let bytes = Zeroizing::new(bytes);
        let decoded = Zeroizing::new(decode_credential_bytes(&bytes));
        summarize_credential(&decoded).email
    };

    if scope == CredentialTargetScope::Ide {
        for db in discover_existing_state_dbs_scoped(CredentialTargetScope::Ide, app_exe, ide_exe) {
            if let Ok(st) = extract_oauth_state_from_vscdb(&db)
                && let Some(em) = st.email
            {
                return Some(em);
            }
        }
        return check_keyring(false);
    }

    if scope.is_cli_only() {
        if let Some(em) = check_keyring(true) {
            return Some(em);
        }
        if let Ok(home) = app_core::paths::user_home_dir()
            && let Ok(raw) = std::fs::read_to_string(
                home.join(".gemini/antigravity-cli/antigravity-oauth-token"),
            )
        {
            let raw = Zeroizing::new(raw);
            if let Some(em) = summarize_credential(&raw).email {
                return Some(em);
            }
        }
        return None;
    }

    if let Some(em) = check_keyring(false) {
        return Some(em);
    }
    if let Ok(home) = app_core::paths::user_home_dir() {
        if let Ok(raw) = std::fs::read_to_string(home.join(".gemini/jetski-standalone-oauth-token"))
        {
            let raw = Zeroizing::new(raw);
            if let Some(em) = summarize_credential(&raw).email {
                return Some(em);
            }
        }
        if let Some(em) = read_google_accounts_active_email(&home) {
            return Some(em);
        }
    }
    for db in discover_existing_state_dbs_scoped(scope, app_exe, ide_exe) {
        if let Ok(st) = extract_oauth_state_from_vscdb(&db)
            && let Some(em) = st.email
        {
            return Some(em);
        }
    }
    None
}
