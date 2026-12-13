use crate::error::{AccountError, Result};
use crate::gemini_files::OAUTH_SCOPES;
use app_core::{AccountRecord, OAuthClientKind, SecretStore};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};
use url::Url;
use zeroize::Zeroizing;

const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";
const CALLBACK_PORT: u16 = 53187;
const CALLBACK_PATH: &str = "/oauth-callback";
const MAX_OAUTH_TIMEOUT_SECS: u64 = 3600;
const MAX_HTTP_REQ_BYTES: u64 = 16 * 1024;
const TOKEN_REFRESH_SKEW_MS: i64 = 15 * 60 * 1000;
const OAUTH_USER_AGENT: &str = "vscode/1.X.X (Antigravity/4.3.0)";

// OAuth Installed-App client keys. No OAuth secrets are hardcoded in source.
// Precedence: runtime env vars (`AGDECK_OAUTH_*`) > DPAPI `secrets.dpapi` (`agdeck account oauth-set`)
// > optional compile-time `option_env!` (`AGDECK_BUILTIN_*`).
pub const BUILTIN_PERSONAL_CLIENT_KEY: &str = "antigravity_personal";
pub const BUILTIN_GCP_CLIENT_KEY: &str = "antigravity_gcp";

#[derive(Clone)]
pub struct OAuthClientCreds {
    pub key: String,
    pub kind: OAuthClientKind,
    pub client_id: String,
    pub client_secret: String,
    pub is_builtin: bool,
}

impl std::fmt::Debug for OAuthClientCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthClientCreds")
            .field("key", &self.key)
            .field("kind", &self.kind)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("is_builtin", &self.is_builtin)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct RefreshedToken {
    pub access_token: String,
    pub expires_in: i64,
    pub id_token: Option<String>,
    pub oauth_client_key: String,
    pub client_kind: OAuthClientKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshTokenError {
    InvalidGrant(String),
    ValidationBlocked(String),
    Network(String),
    Other(String),
}

impl std::fmt::Display for RefreshTokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidGrant(s) => write!(f, "Token revoked / invalid_grant: {s}"),
            Self::ValidationBlocked(s) => write!(f, "Account validation required: {s}"),
            Self::Network(s) => write!(f, "Network/proxy error: {s}"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for RefreshTokenError {}

pub fn oauth_id_secret_keys(kind: OAuthClientKind) -> (&'static str, &'static str) {
    match kind {
        OAuthClientKind::Personal => ("oauth:personal:client_id", "oauth:personal:client_secret"),
        OAuthClientKind::Gcp => ("oauth:gcp:client_id", "oauth:gcp:client_secret"),
    }
}

/// Optional compile-time OAuth credentials injected via `AGDECK_BUILTIN_*` env vars at build time.
pub fn builtin_oauth_client(kind: OAuthClientKind) -> Option<OAuthClientCreds> {
    let (key, raw_id, raw_secret) = match kind {
        OAuthClientKind::Personal => (
            BUILTIN_PERSONAL_CLIENT_KEY,
            option_env!("AGDECK_BUILTIN_PERSONAL_CLIENT_ID"),
            option_env!("AGDECK_BUILTIN_PERSONAL_CLIENT_SECRET"),
        ),
        OAuthClientKind::Gcp => (
            BUILTIN_GCP_CLIENT_KEY,
            option_env!("AGDECK_BUILTIN_GCP_CLIENT_ID"),
            option_env!("AGDECK_BUILTIN_GCP_CLIENT_SECRET"),
        ),
    };
    let client_id = raw_id.map(str::trim).filter(|s| !s.is_empty())?;
    let client_secret = raw_secret.map(str::trim).filter(|s| !s.is_empty())?;
    Some(OAuthClientCreds {
        key: key.to_string(),
        kind,
        client_id: client_id.to_string(),
        client_secret: client_secret.to_string(),
        is_builtin: true,
    })
}

fn oauth_runtime_env_names(kind: OAuthClientKind) -> (&'static str, &'static str) {
    match kind {
        OAuthClientKind::Personal => (
            "AGDECK_OAUTH_PERSONAL_CLIENT_ID",
            "AGDECK_OAUTH_PERSONAL_CLIENT_SECRET",
        ),
        OAuthClientKind::Gcp => (
            "AGDECK_OAUTH_GCP_CLIENT_ID",
            "AGDECK_OAUTH_GCP_CLIENT_SECRET",
        ),
    }
}

/// Resolve custom OAuth client credentials ONLY from runtime environment variables or DPAPI `secrets.dpapi`
/// (without falling back to optional compile-time defaults).
pub fn resolve_custom_oauth_client(
    kind: OAuthClientKind,
    secrets: &SecretStore,
) -> Option<OAuthClientCreds> {
    let (env_id, env_sec) = oauth_runtime_env_names(kind);
    let (k_id, k_sec) = oauth_id_secret_keys(kind);
    let client_id = env::var(env_id)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            secrets
                .get(k_id)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    let client_secret = env::var(env_sec)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            secrets
                .get(k_sec)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

    let key = match kind {
        OAuthClientKind::Personal => BUILTIN_PERSONAL_CLIENT_KEY,
        OAuthClientKind::Gcp => BUILTIN_GCP_CLIENT_KEY,
    };

    match (client_id, client_secret) {
        (Some(id), Some(secret)) => Some(OAuthClientCreds {
            key: key.to_string(),
            kind,
            client_id: id,
            client_secret: secret,
            is_builtin: false,
        }),
        _ => None,
    }
}

/// Resolve OAuth client credentials with precedence:
/// `runtime environment variables > DPAPI secrets.dpapi > optional compile-time option_env!`.
pub fn resolve_oauth_client(
    kind: OAuthClientKind,
    secrets: &SecretStore,
) -> Result<OAuthClientCreds> {
    if let Some(custom) = resolve_custom_oauth_client(kind, secrets) {
        return Ok(custom);
    }
    if let Some(builtin) = builtin_oauth_client(kind) {
        return Ok(builtin);
    }
    let (env_id, env_sec) = oauth_runtime_env_names(kind);
    Err(AccountError::OAuth(format!(
        "OAuth client credentials for '{}' are not configured (and could not be auto-discovered from a local Antigravity installation). Run `agdeck account oauth-set --client {}` (saved in the encrypted local vault), or set {env_id} & {env_sec}.",
        kind.as_str(),
        kind.as_str()
    )))
}

/// Build an ordered list of candidate OAuth clients for token refresh / import fallback.
pub fn resolve_candidate_oauth_clients(
    preferred_kind: OAuthClientKind,
    preferred_key: Option<&str>,
    secrets: &SecretStore,
) -> Vec<OAuthClientCreds> {
    let first_kind = match preferred_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some(k) if k == BUILTIN_GCP_CLIENT_KEY || k.contains("gcp") || k.contains("vertex") => {
            OAuthClientKind::Gcp
        }
        Some(k) if k == BUILTIN_PERSONAL_CLIENT_KEY || k == "antigravity_enterprise" => {
            OAuthClientKind::Personal
        }
        _ => preferred_kind,
    };
    let second_kind = match first_kind {
        OAuthClientKind::Personal => OAuthClientKind::Gcp,
        OAuthClientKind::Gcp => OAuthClientKind::Personal,
    };

    let mut out = Vec::new();
    let mut push_unique = |c: OAuthClientCreds| {
        if !out.iter().any(|x: &OAuthClientCreds| {
            x.client_id == c.client_id && x.client_secret == c.client_secret
        }) {
            out.push(c);
        }
    };

    for kind in [first_kind, second_kind] {
        if let Some(custom) = resolve_custom_oauth_client(kind, secrets) {
            push_unique(custom);
        }
        if let Some(builtin) = builtin_oauth_client(kind) {
            push_unique(builtin);
        }
    }
    out
}

/// Redact credentials from proxy URLs before including them in logs or error messages.
pub fn redact_proxy_url(proxy_url: &str) -> String {
    if let Ok(mut parsed) = Url::parse(proxy_url) {
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some("***"));
        }
        if !parsed.username().is_empty() {
            let _ = parsed.set_username("***");
        }
        return parsed.to_string();
    }
    "<proxy>".to_string()
}

/// Construct a `ureq::Agent` strictly bound to `proxy_url` (`http://...` or `socks5://...`).
pub fn build_proxy_agent(proxy_url: &str, timeout_secs: u64) -> Result<ureq::Agent> {
    let proxy = ureq::Proxy::new(proxy_url).map_err(|e| {
        AccountError::OAuth(format!(
            "Invalid proxy {}: {e}",
            redact_proxy_url(proxy_url)
        ))
    })?;
    Ok(ureq::Agent::config_builder()
        .proxy(Some(proxy))
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .http_status_as_error(false)
        .build()
        .into())
}

/// Open an HTTP/HTTPS URL in the default browser safely without shell interpolation or `cmd.exe`.
pub fn open_browser_safe(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let canonical = parsed.as_str();

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", canonical])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .is_ok()
        {
            return true;
        }
        Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Process -FilePath $env:AGDECK_OPEN_URL",
            ])
            .env("AGDECK_OPEN_URL", canonical)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(canonical)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(canonical)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }
}

fn generate_pkce_s256() -> (Zeroizing<String>, String) {
    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    raw[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let verifier = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw));
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    (verifier, challenge)
}

/// Prepared interactive OAuth session supporting BOTH automatic local browser callback AND
/// manual paste of a callback URL or bare authorization code.
pub struct PreparedOAuthSession {
    pub kind: OAuthClientKind,
    pub creds: OAuthClientCreds,
    pub auth_url: String,
    pub redirect_uri: String,
    pub state: String,
    code_verifier: Zeroizing<String>,
    listener: TcpListener,
}

impl PreparedOAuthSession {
    pub fn start(kind: OAuthClientKind, creds: OAuthClientCreds) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", CALLBACK_PORT))
            .or_else(|_| TcpListener::bind(("127.0.0.1", 0)))?;
        let actual_port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{actual_port}{CALLBACK_PATH}");
        let state = uuid::Uuid::new_v4().to_string();
        let (code_verifier, code_challenge) = generate_pkce_s256();

        let mut auth_url = Url::parse(AUTH_URL).map_err(|e| AccountError::OAuth(e.to_string()))?;
        auth_url
            .query_pairs_mut()
            .append_pair("client_id", &creds.client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", OAUTH_SCOPES)
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent")
            .append_pair("include_granted_scopes", "true")
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state);

        Ok(Self {
            kind,
            creds,
            auth_url: auth_url.to_string(),
            redirect_uri,
            state,
            code_verifier,
            listener,
        })
    }

    pub fn open_browser(&self) -> bool {
        open_browser_safe(&self.auth_url)
    }

    /// Wait for either an automatic loopback callback OR a manually pasted callback URL/code.
    pub fn wait_for_code(
        &self,
        timeout_secs: u64,
        manual_rx: Option<&Receiver<String>>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String> {
        let clamped_timeout = Duration::from_secs(timeout_secs.clamp(5, MAX_OAUTH_TIMEOUT_SECS));
        wait_for_oauth_callback_with_manual(
            &self.listener,
            &self.state,
            clamped_timeout,
            manual_rx,
            cancel,
        )
    }

    /// Exchange the captured authorization code for tokens strictly via `proxy_url`,
    /// retrying up to 3 times on transient transport / 5xx / 429 errors.
    pub fn exchange_code(&self, code: &str, proxy_url: &str) -> Result<AccountRecord> {
        let agent = build_proxy_agent(proxy_url, 30)?;
        let safe_proxy = redact_proxy_url(proxy_url);

        let mut last_err = String::new();
        let mut ok_body: Option<Zeroizing<String>> = None;

        for attempt in 1..=3usize {
            if attempt > 1 {
                std::thread::sleep(Duration::from_millis((attempt as u64 - 1) * 500));
            }
            let send_res = agent
                .post(TOKEN_URL)
                .header("User-Agent", OAUTH_USER_AGENT)
                .send_form([
                    ("client_id", self.creds.client_id.as_str()),
                    ("client_secret", self.creds.client_secret.as_str()),
                    ("code", code),
                    ("code_verifier", self.code_verifier.as_str()),
                    ("redirect_uri", self.redirect_uri.as_str()),
                    ("grant_type", "authorization_code"),
                ]);

            match send_res {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    let body = Zeroizing::new(
                        resp.body_mut()
                            .read_to_string()
                            .map_err(|e| AccountError::OAuth(e.to_string()))?,
                    );
                    if status == 200 {
                        ok_body = Some(body);
                        break;
                    }
                    last_err = format!("Token exchange HTTP {status}: {}", body.as_str());
                    if status == 429 || status >= 500 {
                        continue;
                    }
                    // 4xx business error: authorization code consumed or mismatched; do not retry.
                    return Err(AccountError::OAuth(last_err));
                }
                Err(e) => {
                    last_err = format!("Token exchange via {safe_proxy} failed: {e}");
                    continue;
                }
            }
        }

        let body_text = ok_body.ok_or(AccountError::OAuth(last_err))?;
        let tok: serde_json::Value = serde_json::from_str(&body_text)?;
        let access_token = tok
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AccountError::OAuth("Token response missing access_token".into()))?
            .to_string();
        let refresh_token = tok
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                AccountError::OAuth(
                    "No refresh token returned. Re-authorize the account before saving.".into(),
                )
            })?;
        let id_token = tok
            .get("id_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let expires_in = tok
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .unwrap_or(3599)
            .max(0);

        let email = fetch_userinfo_email(&agent, &access_token)?;
        let now_ms = chrono::Utc::now().timestamp_millis();
        let expires_at_ms = now_ms.saturating_add(expires_in.saturating_mul(1000));
        let is_gcp_tos =
            self.kind.is_gcp_tos() && !crate::protobuf::is_consumer_personal_email(&email);

        Ok(AccountRecord {
            index: 0,
            email,
            alias: None,
            bound_exit_id: None,
            refresh_token: Some(refresh_token.to_owned()),
            access_token,
            expires_at_ms,
            id_token,
            client_kind: self.kind,
            oauth_client_key: Some(self.creds.key.clone()),
            is_gcp_tos,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
            created_at: chrono::Utc::now().to_rfc3339(),
            last_used_at: None,
        })
    }
}

/// Extract authorization code from either a full callback URL or a bare code string.
pub fn extract_code_from_manual_input(raw_input: &str, expected_state: &str) -> Result<String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err(AccountError::OAuth(
            "Manual OAuth callback input is empty".into(),
        ));
    }

    if trimmed.contains("://") || trimmed.starts_with('/') || trimmed.contains("code=") {
        let candidate_url = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_string()
        } else if trimmed.starts_with('/') {
            format!("http://127.0.0.1{trimmed}")
        } else if trimmed.starts_with('?') {
            format!("http://127.0.0.1{CALLBACK_PATH}{trimmed}")
        } else {
            format!("http://127.0.0.1{CALLBACK_PATH}?{trimmed}")
        };
        let parsed = Url::parse(&candidate_url)
            .map_err(|e| AccountError::OAuth(format!("Invalid callback URL: {e}")))?;

        let mut code = None;
        let mut state = None;
        let mut err_param = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" => {
                    let s = v.trim();
                    if !s.is_empty() {
                        code = Some(s.to_string());
                    }
                }
                "state" => state = Some(v.into_owned()),
                "error" => err_param = Some(v.into_owned()),
                _ => {}
            }
        }
        if let Some(st) = state.as_deref()
            && !expected_state.is_empty()
            && st != expected_state
        {
            return Err(AccountError::OAuth(
                "OAuth callback state mismatch (stale link from an earlier session)".into(),
            ));
        }
        if let Some(err) = err_param {
            return Err(AccountError::OAuth(format!("Google returned error: {err}")));
        }
        return code.ok_or_else(|| {
            AccountError::OAuth("Callback URL is missing the `code` query parameter".into())
        });
    }

    // Bare authorization code pasted directly.
    if trimmed.chars().any(char::is_whitespace) {
        return Err(AccountError::OAuth(
            "Invalid authorization code (contains whitespace)".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn fetch_userinfo_email(agent: &ureq::Agent, access_token: &str) -> Result<String> {
    let mut response = agent
        .get(USERINFO_URL)
        .header("Authorization", &format!("Bearer {access_token}"))
        .call()
        .map_err(|error| AccountError::OAuth(format!("Userinfo request failed: {error}")))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|error| AccountError::OAuth(format!("Reading userinfo failed: {error}")))?;
    parse_userinfo_email(status, &body)
}

fn parse_userinfo_email(status: u16, body: &str) -> Result<String> {
    if !(200..300).contains(&status) {
        return Err(AccountError::OAuth(format!("Userinfo HTTP {status}")));
    }
    let user: serde_json::Value = serde_json::from_str(body)?;
    user.get("email")
        .and_then(|value| value.as_str())
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| AccountError::OAuth("Userinfo response missing email".into()))
}

fn is_client_mismatch_error(status: u16, body_lower: &str) -> bool {
    matches!(status, 400 | 401 | 403)
        || body_lower.contains("unauthorized_client")
        || body_lower.contains("invalid_client")
}

#[test]
fn login_requires_a_successful_userinfo_response_with_an_email() {
    let body = r#"{"email":"second@example.invalid"}"#;
    assert_eq!(
        parse_userinfo_email(200, body).unwrap(),
        "second@example.invalid"
    );
    assert!(parse_userinfo_email(403, body).is_err());
    for invalid in ["{}", r#"{"email":"  "}"#, r#"{"email":false}"#, "invalid"] {
        assert!(parse_userinfo_email(200, invalid).is_err());
    }
}

fn is_validation_text(lower: &str) -> bool {
    lower.contains("validation_required")
        || lower.contains("verify your account")
        || lower.contains("validation_url")
        || lower.contains("further action is required")
}

/// Refresh `access_token` using `refresh_token` strictly via `proxy_url`, with:
/// - 500ms confirmation retry on `invalid_grant` (guards against transient Google glitches)
/// - automatic fallback across configured & built-in Personal / GCP OAuth clients on client mismatch
pub fn refresh_access_token_via_proxy(
    refresh_token: &str,
    preferred_kind: OAuthClientKind,
    preferred_key: Option<&str>,
    secrets: &SecretStore,
    proxy_url: &str,
) -> std::result::Result<RefreshedToken, RefreshTokenError> {
    let trimmed_rt = refresh_token.trim();
    if trimmed_rt.is_empty() {
        return Err(RefreshTokenError::InvalidGrant(
            "Missing refresh_token".into(),
        ));
    }

    let agent =
        build_proxy_agent(proxy_url, 30).map_err(|e| RefreshTokenError::Network(e.to_string()))?;
    let safe_proxy = redact_proxy_url(proxy_url);
    let candidates = resolve_candidate_oauth_clients(preferred_kind, preferred_key, secrets);
    if candidates.is_empty() {
        let (env_id, env_sec) = oauth_runtime_env_names(preferred_kind);
        return Err(RefreshTokenError::Other(format!(
            "No OAuth client credentials configured for token refresh. Run `agdeck account oauth-set --client {}` or set {env_id} & {env_sec} (or compile-time AGDECK_BUILTIN_* env vars).",
            preferred_kind.as_str()
        )));
    }

    let mut errors = Vec::new();
    let mut saw_invalid_grant = false;
    let mut saw_validation: Option<String> = None;

    for client_cfg in &candidates {
        let mut last_status: Option<u16> = None;
        let mut last_body = String::new();

        for retry in 0..2 {
            if retry > 0 {
                std::thread::sleep(Duration::from_millis(500));
            }
            let send_res = agent
                .post(TOKEN_URL)
                .header("User-Agent", OAUTH_USER_AGENT)
                .send_form([
                    ("client_id", client_cfg.client_id.as_str()),
                    ("client_secret", client_cfg.client_secret.as_str()),
                    ("refresh_token", trimmed_rt),
                    ("grant_type", "refresh_token"),
                ]);

            match send_res {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    let body = Zeroizing::new(resp.body_mut().read_to_string().unwrap_or_default());
                    if status == 200 {
                        let tok: serde_json::Value = serde_json::from_str(&body).map_err(|e| {
                            RefreshTokenError::Other(format!("Token refresh JSON parse error: {e}"))
                        })?;
                        let access_token = tok
                            .get("access_token")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                RefreshTokenError::Other(
                                    "Token refresh response missing access_token".into(),
                                )
                            })?
                            .to_string();
                        let expires_in = tok
                            .get("expires_in")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(3599)
                            .max(60);
                        let id_token = tok
                            .get("id_token")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        return Ok(RefreshedToken {
                            access_token,
                            expires_in,
                            id_token,
                            oauth_client_key: client_cfg.key.clone(),
                            client_kind: client_cfg.kind,
                        });
                    }
                    last_status = Some(status);
                    last_body = body.to_string();
                    let lower = last_body.to_ascii_lowercase();
                    if lower.contains("invalid_grant") && retry == 0 {
                        continue;
                    }
                    break;
                }
                Err(e) => {
                    return Err(RefreshTokenError::Network(format!(
                        "Refresh request via {safe_proxy} failed: {e}"
                    )));
                }
            }
        }

        let lower = last_body.to_ascii_lowercase();
        if is_validation_text(&lower) {
            saw_validation = Some(last_body.clone());
        }
        if lower.contains("invalid_grant") {
            saw_invalid_grant = true;
        }
        errors.push(format!(
            "{} (HTTP {}): {}",
            client_cfg.key,
            last_status.map_or_else(|| "-".into(), |s| s.to_string()),
            last_body.chars().take(240).collect::<String>()
        ));

        if let Some(st) = last_status
            && is_client_mismatch_error(st, &lower)
        {
            continue;
        }
        if last_status.is_some_and(|st| st == 429 || st >= 500) {
            return Err(RefreshTokenError::Network(errors.join(" | ")));
        }
        break;
    }

    if let Some(val_body) = saw_validation {
        return Err(RefreshTokenError::ValidationBlocked(val_body));
    }
    if saw_invalid_grant {
        return Err(RefreshTokenError::InvalidGrant(errors.join(" | ")));
    }
    Err(RefreshTokenError::Other(errors.join(" | ")))
}

/// Ensure `acc.access_token` has at least 15 minutes remaining; refreshes strictly via `proxy_url`
/// if expired/expiring and updates `acc` in place. Returns `Ok(true)` if refreshed.
pub fn ensure_fresh_token_via_proxy(
    acc: &mut AccountRecord,
    secrets: &SecretStore,
    proxy_url: &str,
) -> std::result::Result<bool, RefreshTokenError> {
    let now_ms = chrono::Utc::now().timestamp_millis();
    if !acc.access_token.trim().is_empty() && acc.expires_at_ms > now_ms + TOKEN_REFRESH_SKEW_MS {
        return Ok(false);
    }

    let rt = acc
        .refresh_token
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            RefreshTokenError::InvalidGrant(format!("Account {} missing refresh_token", acc.email))
        })?;

    let refreshed = refresh_access_token_via_proxy(
        rt,
        acc.client_kind,
        acc.oauth_client_key.as_deref(),
        secrets,
        proxy_url,
    )?;

    let new_now_ms = chrono::Utc::now().timestamp_millis();
    acc.access_token = refreshed.access_token;
    acc.expires_at_ms = new_now_ms.saturating_add(refreshed.expires_in.saturating_mul(1000));
    if refreshed.id_token.is_some() {
        acc.id_token = refreshed.id_token;
    }
    acc.oauth_client_key = Some(refreshed.oauth_client_key);
    acc.client_kind = refreshed.client_kind;
    if crate::protobuf::is_consumer_personal_email(&acc.email) {
        acc.is_gcp_tos = false;
    }
    Ok(true)
}

/// Import an account directly from a raw `refresh_token` strictly via `proxy_url`.
pub fn import_account_from_refresh_token(
    refresh_token: &str,
    preferred_kind: OAuthClientKind,
    secrets: &SecretStore,
    proxy_url: &str,
) -> Result<AccountRecord> {
    let rt = refresh_token.trim();
    if rt.is_empty() {
        return Err(AccountError::OAuth("refresh_token cannot be empty".into()));
    }
    let refreshed = refresh_access_token_via_proxy(rt, preferred_kind, None, secrets, proxy_url)
        .map_err(|e| AccountError::OAuth(e.to_string()))?;

    let agent = build_proxy_agent(proxy_url, 20)?;
    let email = fetch_userinfo_email(&agent, &refreshed.access_token)?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    let expires_at_ms = now_ms.saturating_add(refreshed.expires_in.saturating_mul(1000));
    let is_gcp_tos =
        refreshed.client_kind.is_gcp_tos() && !crate::protobuf::is_consumer_personal_email(&email);

    Ok(AccountRecord {
        index: 0,
        email,
        alias: None,
        bound_exit_id: None,
        refresh_token: Some(rt.to_string()),
        access_token: refreshed.access_token,
        expires_at_ms,
        id_token: refreshed.id_token,
        client_kind: refreshed.client_kind,
        oauth_client_key: Some(refreshed.oauth_client_key),
        is_gcp_tos,
        project_id: None,
        device_profile: None,
        device_history: Vec::new(),
        created_at: chrono::Utc::now().to_rfc3339(),
        last_used_at: None,
    })
}

/// Run interactive browser OAuth login with RFC 8252 S256 PKCE and token exchange strictly routed
/// through `http://127.0.0.1:<mixed_port>`.
pub fn run_oauth_login_via_proxy(
    kind: OAuthClientKind,
    creds: &OAuthClientCreds,
    mixed_port: u16,
    timeout_secs: u64,
    on_auth_url: impl FnOnce(&str, &str),
) -> Result<AccountRecord> {
    let session = PreparedOAuthSession::start(kind, creds.clone())?;
    on_auth_url(&session.auth_url, &session.redirect_uri);
    let _ = session.open_browser();
    let code = session.wait_for_code(timeout_secs, None, None)?;
    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
    session.exchange_code(&code, &proxy_url)
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn finish_http_response(stream: &mut std::net::TcpStream, payload: &[u8]) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.write_all(payload);
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

fn parse_request_target(raw_target: &str) -> Option<Url> {
    if raw_target.starts_with("http://") || raw_target.starts_with("https://") {
        Url::parse(raw_target).ok()
    } else if raw_target.starts_with('/') {
        Url::parse(&format!("http://127.0.0.1{raw_target}")).ok()
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) fn wait_for_oauth_callback(
    listener: &TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<String> {
    wait_for_oauth_callback_with_manual(listener, expected_state, timeout, None, None)
}

pub(crate) fn wait_for_oauth_callback_with_manual(
    listener: &TcpListener,
    expected_state: &str,
    timeout: Duration,
    manual_rx: Option<&Receiver<String>>,
    cancel: Option<&AtomicBool>,
) -> Result<String> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(MAX_OAUTH_TIMEOUT_SECS));
    loop {
        if let Some(flag) = cancel
            && flag.load(Ordering::Acquire)
        {
            return Err(AccountError::OAuth("OAuth login cancelled by user".into()));
        }
        if let Some(rx) = manual_rx
            && let Ok(manual_input) = rx.try_recv()
        {
            return extract_code_from_manual_input(&manual_input, expected_state);
        }
        if Instant::now() >= deadline {
            return Err(AccountError::OAuth(
                "Timed out waiting for browser OAuth callback".into(),
            ));
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(350)));
                let request_line = {
                    let limited = (&stream).take(MAX_HTTP_REQ_BYTES);
                    let mut reader = BufReader::new(limited);
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                        continue;
                    }
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    for _ in 0..64 {
                        let mut hdr = String::new();
                        match reader.read_line(&mut hdr) {
                            Ok(0) | Err(_) => break,
                            Ok(_) if hdr == "\r\n" || hdr == "\n" => break,
                            Ok(_) => {}
                        }
                    }
                    line
                };
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("/");
                if method != "GET" {
                    finish_http_response(
                        &mut stream,
                        b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
                let Some(parsed) = parse_request_target(raw_target) else {
                    finish_http_response(
                        &mut stream,
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                };
                if parsed.path() != CALLBACK_PATH {
                    finish_http_response(
                        &mut stream,
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found",
                    );
                    continue;
                }
                let mut code = None;
                let mut recv_state = None;
                let mut err_param = None;
                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "code" => {
                            let val = v.trim();
                            if !val.is_empty() {
                                code = Some(val.to_string());
                            }
                        }
                        "state" => recv_state = Some(v.into_owned()),
                        "error" => err_param = Some(v.into_owned()),
                        _ => {}
                    }
                }
                let send_html = |s: &mut std::net::TcpStream,
                                 status: &str,
                                 title: &str,
                                 msg: &str| {
                    let safe_title = html_escape(title);
                    let safe_msg = html_escape(msg);
                    let html = format!(
                        "<!doctype html><meta charset=\"utf-8\"><title>{safe_title}</title>\
                         <body style=\"font-family:system-ui,sans-serif;text-align:center;padding:60px\">\
                         <h2>{safe_title}</h2><p>{safe_msg}</p>\
                         <script>setTimeout(()=>window.close(),1500)</script></body>"
                    );
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                        html.len()
                    );
                    finish_http_response(s, resp.as_bytes());
                };

                if recv_state.as_deref() != Some(expected_state) {
                    send_html(
                        &mut stream,
                        "400 Bad Request",
                        "Invalid OAuth State",
                        "Ignoring stale or unauthorized callback request.",
                    );
                    continue;
                }
                if let Some(err) = err_param {
                    send_html(&mut stream, "400 Bad Request", "Authorization Failed", &err);
                    return Err(AccountError::OAuth(format!("Google returned error: {err}")));
                }
                if let Some(c) = code {
                    send_html(
                        &mut stream,
                        "200 OK",
                        "Authorization Complete",
                        "You may close this tab and return to AgDeck.",
                    );
                    return Ok(c);
                }
                send_html(
                    &mut stream,
                    "400 Bad Request",
                    "Authorization Failed",
                    "Missing code parameter",
                );
                return Err(AccountError::OAuth(
                    "Callback missing code parameter".into(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(60));
            }
            Err(e) => return Err(AccountError::Io(e)),
        }
    }
}
