use crate::error::{AccountError, Result};
use app_core::{AccountRecord, OAuthClientKind};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const KEYRING_TARGET: &str = "gemini:antigravity";
pub const KEYRING_USER: &str = "antigravity";
/// Hard Windows Credential Manager limit (`CRED_MAX_CREDENTIAL_BLOB_SIZE = 5 * 512`).
pub const CRED_MAX_BLOB_BYTES: usize = 2560;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSummary {
    pub email: Option<String>,
    pub refresh_token_prefix: Option<String>,
    pub expiry: Option<String>,
    pub raw_length: usize,
    pub unparsed: bool,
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

/// Build the JSON payload written to Windows Credential Manager (`gemini:antigravity`)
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

/// Build a Keyring payload guaranteed to respect Windows Credential Manager's 2560-byte cap:
/// 1. Keep full payload if `<= 2560` bytes;
/// 2. Drop optional `id_token` (keeping `id_token_email`) if needed;
/// 3. If still `> 2560` bytes, also drop ephemeral `access_token` (Antigravity auto-refreshes via `refresh_token`).
///
/// Returns `(payload, trimmed_optional_fields)`.
pub fn build_keyring_payload_bounded(acc: &AccountRecord) -> (String, bool) {
    let full = build_keyring_payload_inner(acc, true, true);
    if full.len() <= CRED_MAX_BLOB_BYTES {
        return (full, false);
    }
    let no_id = build_keyring_payload_inner(acc, false, true);
    if no_id.len() <= CRED_MAX_BLOB_BYTES {
        let trimmed = no_id.len() < full.len();
        return (no_id, trimmed);
    }
    let minimal = build_keyring_payload_inner(acc, false, false);
    let trimmed = minimal.len() < full.len();
    (minimal, trimmed)
}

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
    raw.trim_end_matches('\0').to_string()
}

pub fn summarize_credential(raw: &str) -> CredentialSummary {
    let clean = raw.trim_start_matches('\u{FEFF}').trim_end_matches('\0');
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(clean) {
        let email = val
            .get("id_token_email")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                val.get("id_token")
                    .and_then(|v| v.as_str())
                    .and_then(decode_id_token_email)
            });
        let tok = val.get("token");
        let refresh_token_prefix = tok
            .and_then(|t| t.get("refresh_token"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| {
                let prefix: String = s.chars().take(12).collect();
                format!("{prefix}...")
            });
        let expiry = tok
            .and_then(|t| t.get("expiry"))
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

/// Parse a `gemini:antigravity` Keyring JSON (or `~/.gemini/oauth_creds.json`) blob into an
/// [`AccountRecord`], falling back to `fallback_email` (e.g. from `google_accounts.json`) when
/// `id_token_email` and `id_token` are both absent.
pub fn parse_keyring_account_with_fallback(
    raw: &str,
    fallback_email: Option<&str>,
) -> Option<AccountRecord> {
    let clean = raw.trim_start_matches('\u{FEFF}').trim_end_matches('\0');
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
        project_id: None,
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

fn read_google_accounts_active_email(home: &std::path::Path) -> Option<String> {
    let raw = std::fs::read_to_string(home.join(".gemini/google_accounts.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(raw.trim_start_matches('\u{FEFF}')).ok()?;
    val.get("active")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Capture the currently active signed-in Antigravity account from Windows Credential Manager
/// (or `~/.gemini/jetski-standalone-oauth-token` / `~/.gemini/oauth_creds.json` fallback) for vault import.
pub fn capture_active_account() -> Result<AccountRecord> {
    let fallback_email = app_core::paths::user_home_dir()
        .ok()
        .and_then(|h| read_google_accounts_active_email(&h));

    if let Ok(Some(raw)) = read_windows_credential(KEYRING_TARGET) {
        let raw = Zeroizing::new(raw);
        if let Some(rec) = parse_keyring_account_with_fallback(&raw, fallback_email.as_deref()) {
            return Ok(rec);
        }
    }
    if let Ok(home) = app_core::paths::user_home_dir() {
        for rel in [
            ".gemini/jetski-standalone-oauth-token",
            ".gemini/antigravity/antigravity-oauth-token",
            ".gemini/antigravity-cli/antigravity-oauth-token",
            ".gemini/oauth_creds.json",
        ] {
            let p = home.join(rel);
            if let Ok(raw) = std::fs::read_to_string(&p) {
                let raw = Zeroizing::new(raw);
                if let Some(rec) =
                    parse_keyring_account_with_fallback(&raw, fallback_email.as_deref())
                {
                    return Ok(rec);
                }
            }
        }
    }
    Err(AccountError::Account(
        "No active signed-in Antigravity credential found in Windows Credential Manager or ~/.gemini"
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
pub fn read_windows_credential_raw(target: &str) -> Result<Option<Vec<u8>>> {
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
fn decode_macos_security_secret(raw: &[u8]) -> Vec<u8> {
    let trimmed = std::str::from_utf8(raw)
        .map(|s| s.trim_end_matches(['\r', '\n']))
        .unwrap_or("");
    if !trimmed.is_empty()
        && trimmed.len().is_multiple_of(2)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let mut decoded = Vec::with_capacity(trimmed.len() / 2);
        let bytes = trimmed.as_bytes();
        let mut ok = true;
        for i in (0..bytes.len()).step_by(2) {
            if let (Some(hi), Some(lo)) = (
                (bytes[i] as char).to_digit(16),
                (bytes[i + 1] as char).to_digit(16),
            ) {
                decoded.push(((hi << 4) | lo) as u8);
            } else {
                ok = false;
                break;
            }
        }
        if ok && decoded.starts_with(b"{") {
            return decoded;
        }
    }
    let mut out = raw.to_vec();
    while matches!(out.last(), Some(b'\n' | b'\r')) {
        out.pop();
    }
    out
}

#[cfg(target_os = "macos")]
pub fn read_windows_credential_raw(target: &str) -> Result<Option<Vec<u8>>> {
    if target.contains('\0') {
        return Err(AccountError::Keyring(
            "Credential target name must not contain NUL bytes".into(),
        ));
    }
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some() {
        return Ok(None);
    }
    let Ok(out) = std::process::Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", target, "-w"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
    else {
        return Ok(None);
    };
    if !out.status.success() {
        return Ok(None);
    }
    if out.stdout.is_empty() {
        return Ok(None);
    }
    Ok(Some(decode_macos_security_secret(&out.stdout)))
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn read_windows_credential_raw(target: &str) -> Result<Option<Vec<u8>>> {
    if target.contains('\0') {
        return Err(AccountError::Keyring(
            "Credential target name must not contain NUL bytes".into(),
        ));
    }
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some()
        || std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
    {
        return Ok(None);
    }
    let Ok(out) = std::process::Command::new("secret-tool")
        .args(["lookup", "service", target])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
    else {
        return Ok(None);
    };
    if !out.status.success() || out.stdout.is_empty() {
        return Ok(None);
    }
    Ok(Some(out.stdout))
}

/// Read the decoded credential string for `gemini:antigravity` from Windows Credential Manager.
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
    use std::io::Write;
    const HEX: &[u8; 16] = b"0123456789abcdef";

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
    let mut hex = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for &b in bytes {
        hex.push(HEX[(b >> 4) as usize] as char);
        hex.push(HEX[(b & 0x0f) as usize] as char);
    }
    let esc_target = target.replace('\\', "\\\\").replace('"', "\\\"");
    let esc_user = user_name.replace('\\', "\\\\").replace('"', "\\\"");
    let script = Zeroizing::new(format!(
        "add-generic-password -U -s \"{esc_target}\" -a \"{esc_user}\" -X {}\n",
        hex.as_str()
    ));
    let mut child = std::process::Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AccountError::Keyring(format!("Failed to invoke macOS security tool: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| AccountError::Keyring(format!("Write to macOS security stdin: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AccountError::Keyring(format!("Wait for macOS security tool: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(AccountError::Keyring(format!(
            "macOS Keychain write failed ({}): {err}",
            out.status
        )));
    }
    Ok(())
}

#[cfg(all(not(windows), not(target_os = "macos")))]
pub fn write_windows_credential_raw(target: &str, user_name: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if target.contains('\0') || user_name.contains('\0') {
        return Err(AccountError::Keyring(
            "Credential target/user name must not contain NUL bytes".into(),
        ));
    }
    if std::env::var_os("AGDECK_DISABLE_OS_KEYRING").is_some()
        || std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none()
    {
        return Err(AccountError::Keyring(
            "Linux Secret Service (D-Bus session) is unavailable".into(),
        ));
    }
    let mut child = std::process::Command::new("secret-tool")
        .args([
            "store",
            "--label=Antigravity",
            "service",
            target,
            "account",
            user_name,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AccountError::Keyring(format!("Failed to invoke secret-tool: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(bytes)
            .map_err(|e| AccountError::Keyring(format!("Write to secret-tool stdin: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AccountError::Keyring(format!("Wait for secret-tool: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(AccountError::Keyring(format!(
            "Linux Secret Service write failed ({}): {err}",
            out.status
        )));
    }
    Ok(())
}

/// Write a UTF-8 credential blob atomically into Windows Credential Manager.
pub fn write_windows_credential(target: &str, user_name: &str, blob_utf8: &str) -> Result<()> {
    write_windows_credential_raw(target, user_name, blob_utf8.as_bytes())
}

pub fn read_active_email() -> Option<String> {
    if let Ok(Some(raw)) = read_windows_credential(KEYRING_TARGET) {
        let raw = Zeroizing::new(raw);
        if let Some(email) = summarize_credential(&raw).email {
            return Some(email);
        }
    }
    app_core::paths::user_home_dir()
        .ok()
        .and_then(|h| read_google_accounts_active_email(&h))
}
