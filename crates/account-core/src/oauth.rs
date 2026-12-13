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

/// Prepared interactive OAuth session supporting BOTH automatic dual-stack local browser callback
/// (`[::1]` + `127.0.0.1` on the same ephemeral port, matching `Antigravity-Manager`) AND manual
/// paste of a callback URL, schemeless URL, query string, or bare (possibly URL-encoded) code.
pub struct PreparedOAuthSession {
    pub kind: OAuthClientKind,
    pub creds: OAuthClientCreds,
    pub auth_url: String,
    pub redirect_uri: String,
    pub state: String,
    code_verifier: Zeroizing<String>,
    listeners: Vec<TcpListener>,
}

fn bind_dual_stack_loopback() -> Result<(Vec<TcpListener>, String)> {
    let mut ipv4_listener: Option<TcpListener> = None;
    let mut ipv6_listener: Option<TcpListener> = None;

    let port: u16;
    match TcpListener::bind("[::1]:0") {
        Ok(l6) => {
            port = l6.local_addr()?.port();
            ipv6_listener = Some(l6);
            if let Ok(l4) = TcpListener::bind(("127.0.0.1", port)) {
                ipv4_listener = Some(l4);
            }
        }
        Err(_) => {
            let l4 = TcpListener::bind(("127.0.0.1", 0))?;
            port = l4.local_addr()?.port();
            ipv4_listener = Some(l4);
            if let Ok(l6) = TcpListener::bind(format!("[::1]:{port}")) {
                ipv6_listener = Some(l6);
            }
        }
    }

    let redirect_uri = match (ipv4_listener.is_some(), ipv6_listener.is_some()) {
        (true, true) => format!("http://localhost:{port}{CALLBACK_PATH}"),
        (true, false) => format!("http://127.0.0.1:{port}{CALLBACK_PATH}"),
        (false, true) => format!("http://[::1]:{port}{CALLBACK_PATH}"),
        (false, false) => {
            return Err(AccountError::OAuth(
                "Failed to bind local OAuth loopback callback listener".into(),
            ));
        }
    };

    let mut listeners = Vec::with_capacity(2);
    if let Some(l4) = ipv4_listener {
        listeners.push(l4);
    }
    if let Some(l6) = ipv6_listener {
        listeners.push(l6);
    }
    Ok((listeners, redirect_uri))
}

impl PreparedOAuthSession {
    pub fn start(kind: OAuthClientKind, creds: OAuthClientCreds) -> Result<Self> {
        let (listeners, redirect_uri) = bind_dual_stack_loopback()?;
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
            listeners,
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
            &self.listeners,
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

        let email = fetch_userinfo_email_with_fallback(&agent, &access_token, id_token.as_deref())?;
        let (project_id, _, _) =
            crate::quota::resolve_project_and_tier_via_proxy(&access_token, proxy_url, "");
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
            project_id,
            device_profile: None,
            device_history: Vec::new(),
            created_at: chrono::Utc::now().to_rfc3339(),
            last_used_at: None,
        })
    }
}

/// Extract authorization code from a full callback URL, schemeless loopback URL
/// (`localhost:<port>/...`, `127.0.0.1:<port>/...`, `[::1]:<port>/...`), query string,
/// or bare (possibly URL-encoded, e.g. `4%2F0A...`) authorization code.
pub fn extract_code_from_manual_input(raw_input: &str, expected_state: &str) -> Result<String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err(AccountError::OAuth(
            "Manual OAuth callback input is empty".into(),
        ));
    }

    let extract_from_url = |parsed: &Url| -> Result<Option<(String, Option<String>)>> {
        let mut code = None;
        let mut state = None;
        let mut err_param = None;
        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "code" if !v.trim().is_empty() => code = Some(v.trim().to_string()),
                "state" if !v.trim().is_empty() => state = Some(v.trim().to_string()),
                "error" if !v.trim().is_empty() => err_param = Some(v.trim().to_string()),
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
        Ok(code.map(|c| (c, state)))
    };

    // 1. Standard URL starting with http:// or https://
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let parsed = Url::parse(trimmed)
            .map_err(|e| AccountError::OAuth(format!("Invalid callback URL: {e}")))?;
        if let Some((code, _)) = extract_from_url(&parsed)? {
            return Ok(code);
        }
        return Err(AccountError::OAuth(
            "Callback URL is missing the `code` query parameter".into(),
        ));
    }

    // 2. Schemeless loopback URL or query fragment containing code=/error=
    if trimmed.starts_with("localhost:")
        || trimmed.starts_with("127.0.0.1:")
        || trimmed.starts_with("[::1]:")
        || trimmed.starts_with('/')
        || trimmed.starts_with('?')
        || trimmed.contains("://")
        || trimmed.contains("code=")
        || trimmed.contains("error=")
    {
        let candidate_url = if trimmed.starts_with('/') || trimmed.starts_with('?') {
            format!("http://localhost{trimmed}")
        } else if trimmed.contains("://") {
            trimmed.to_string()
        } else if trimmed.starts_with("localhost")
            || trimmed.starts_with("127.0.0.1")
            || trimmed.starts_with("[::1]")
        {
            format!("http://{trimmed}")
        } else {
            format!("http://localhost/?{}", trimmed.trim_start_matches('&'))
        };
        let parsed = Url::parse(&candidate_url)
            .map_err(|e| AccountError::OAuth(format!("Invalid callback URL: {e}")))?;
        if let Some((code, _)) = extract_from_url(&parsed)? {
            return Ok(code);
        }
        return Err(AccountError::OAuth(
            "Callback URL is missing the `code` query parameter".into(),
        ));
    }

    // 3. Bare authorization code (possibly URL-encoded like "4%2F0A...")
    if trimmed.chars().any(char::is_whitespace) {
        return Err(AccountError::OAuth(
            "Invalid authorization code (contains whitespace)".into(),
        ));
    }
    let dummy_url = Url::parse(&format!("http://localhost/?code={trimmed}"))
        .map_err(|_| AccountError::OAuth("Invalid authorization code format".into()))?;
    let decoded = dummy_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| AccountError::OAuth("Authorization code cannot be empty".into()))?;
    Ok(decoded)
}

fn fetch_userinfo_email_with_fallback(
    agent: &ureq::Agent,
    access_token: &str,
    id_token: Option<&str>,
) -> Result<String> {
    let mut last_err = None;
    for attempt in 1..=3usize {
        if attempt > 1 {
            std::thread::sleep(Duration::from_millis((attempt as u64 - 1) * 400));
        }
        match agent
            .get(USERINFO_URL)
            .header("User-Agent", OAUTH_USER_AGENT)
            .header("Authorization", &format!("Bearer {access_token}"))
            .call()
        {
            Ok(mut response) => {
                let status = response.status().as_u16();
                let body = response.body_mut().read_to_string().map_err(|error| {
                    AccountError::OAuth(format!("Reading userinfo failed: {error}"))
                })?;
                match parse_userinfo_email(status, &body) {
                    Ok(email) => return Ok(email),
                    Err(err) if status == 429 || status >= 500 => {
                        last_err = Some(err);
                        continue;
                    }
                    Err(err) => {
                        last_err = Some(err);
                        break;
                    }
                }
            }
            Err(error) => {
                last_err = Some(AccountError::OAuth(format!(
                    "Userinfo request failed: {error}"
                )));
                continue;
            }
        }
    }
    if let Some(jwt_email) = id_token.and_then(crate::keyring::decode_id_token_email) {
        return Ok(jwt_email);
    }
    Err(last_err.unwrap_or_else(|| AccountError::OAuth("Userinfo request failed".into())))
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
        let mut last_transport_err: Option<String> = None;

        for retry in 0..3usize {
            if retry > 0 {
                std::thread::sleep(Duration::from_millis(retry as u64 * 500));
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
                    last_transport_err = None;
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
                    // Confirmation retry on transient `invalid_grant`, plus 3x retry on 429 / 5xx.
                    if (lower.contains("invalid_grant") && retry == 0)
                        || ((status == 429 || status >= 500) && retry < 2)
                    {
                        continue;
                    }
                    break;
                }
                Err(e) => {
                    last_transport_err =
                        Some(format!("Refresh request via {safe_proxy} failed: {e}"));
                    if retry < 2 {
                        continue;
                    }
                }
            }
        }

        if let Some(net_err) = last_transport_err {
            return Err(RefreshTokenError::Network(net_err));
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

/// Extract one or more refresh tokens from flexible user input (`Antigravity-Manager` parity):
/// - JSON object / array (`[{"refresh_token":"1//..."}, ...]`, `{"token":{"refresh_token":"..."}}`, etc.)
/// - Arbitrary text containing one or more Google OAuth `1//[A-Za-z0-9_-]+` tokens
/// - Single or multi-line / comma-delimited bare refresh tokens
pub fn extract_refresh_tokens_from_input(raw_input: &str) -> Vec<String> {
    let trimmed = raw_input.trim().trim_start_matches('\u{FEFF}');
    if trimmed.is_empty() {
        return Vec::new();
    }

    fn push_unique(out: &mut Vec<String>, tok: &str) {
        let clean = tok.trim().trim_matches(['"', '\'', ',', ';']).trim();
        if !clean.is_empty() && !out.iter().any(|existing| existing == clean) {
            out.push(clean.to_string());
        }
    }

    fn collect_from_json(val: &serde_json::Value, out: &mut Vec<String>) {
        match val {
            serde_json::Value::Array(items) => {
                for item in items {
                    if let Some(s) = item.as_str() {
                        push_unique(out, s);
                    } else {
                        collect_from_json(item, out);
                    }
                }
            }
            serde_json::Value::Object(map) => {
                for key in ["refresh_token", "refreshToken"] {
                    if let Some(s) = map.get(key).and_then(|v| v.as_str()) {
                        push_unique(out, s);
                    }
                }
                for child in map.values() {
                    if child.is_object() || child.is_array() {
                        collect_from_json(child, out);
                    }
                }
            }
            _ => {}
        }
    }

    let mut out = Vec::new();
    if (trimmed.starts_with('[') || trimmed.starts_with('{'))
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        collect_from_json(&parsed, &mut out);
        if !out.is_empty() {
            return out;
        }
    }

    if let Ok(re) = regex::Regex::new(r"1//[A-Za-z0-9_\-]{10,}") {
        for m in re.find_iter(trimmed) {
            push_unique(&mut out, m.as_str());
        }
        if !out.is_empty() {
            return out;
        }
    }

    for part in trimmed.split(['\r', '\n', ',', ';']) {
        let token = part.trim();
        if !token.is_empty() && !token.chars().any(char::is_whitespace) {
            push_unique(&mut out, token);
        }
    }
    out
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
    let email = fetch_userinfo_email_with_fallback(
        &agent,
        &refreshed.access_token,
        refreshed.id_token.as_deref(),
    )?;
    let (project_id, _, _) =
        crate::quota::resolve_project_and_tier_via_proxy(&refreshed.access_token, proxy_url, "");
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
        project_id,
        device_profile: None,
        device_history: Vec::new(),
        created_at: chrono::Utc::now().to_rfc3339(),
        last_used_at: None,
    })
}

/// Hydrate an [`ImportedOAuthState`] (discovered from Keyring, `~/.gemini/*`, or `state.vscdb`)
/// into a verified [`AccountRecord`] strictly via `proxy_url`.
pub fn hydrate_imported_oauth_state_via_proxy(
    state: &crate::vscdb::ImportedOAuthState,
    secrets: &SecretStore,
    proxy_url: &str,
    hub_ua_override: &str,
) -> Result<AccountRecord> {
    let rt = state.refresh_token.trim();
    if rt.is_empty() {
        return Err(AccountError::OAuth(format!(
            "Discovered credential from {} has empty refresh_token",
            state.source
        )));
    }
    let preferred_kind = if state.is_gcp_tos {
        OAuthClientKind::Gcp
    } else {
        OAuthClientKind::Personal
    };
    let refreshed = refresh_access_token_via_proxy(rt, preferred_kind, None, secrets, proxy_url)
        .map_err(|e| AccountError::OAuth(format!("{} ({})", e, state.source)))?;

    let agent = build_proxy_agent(proxy_url, 20)?;
    let email = match fetch_userinfo_email_with_fallback(
        &agent,
        &refreshed.access_token,
        refreshed.id_token.as_deref(),
    ) {
        Ok(em) => em,
        Err(err) => state.email.clone().ok_or(err)?,
    };
    let project_id = state.project_id.clone().or_else(|| {
        crate::quota::resolve_project_and_tier_via_proxy(
            &refreshed.access_token,
            proxy_url,
            hub_ua_override,
        )
        .0
    });
    let now_ms = chrono::Utc::now().timestamp_millis();
    let expires_at_ms = now_ms.saturating_add(refreshed.expires_in.saturating_mul(1000));
    let is_gcp_tos = (state.is_gcp_tos || refreshed.client_kind.is_gcp_tos())
        && !crate::protobuf::is_consumer_personal_email(&email);

    Ok(AccountRecord {
        index: 0,
        email,
        alias: None,
        bound_exit_id: None,
        refresh_token: Some(rt.to_string()),
        access_token: refreshed.access_token,
        expires_at_ms,
        id_token: refreshed.id_token.or_else(|| state.id_token.clone()),
        client_kind: refreshed.client_kind,
        oauth_client_key: Some(refreshed.oauth_client_key),
        is_gcp_tos,
        project_id,
        device_profile: None,
        device_history: Vec::new(),
        created_at: chrono::Utc::now().to_rfc3339(),
        last_used_at: Some(chrono::Utc::now().to_rfc3339()),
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
    wait_for_oauth_callback_with_manual(
        std::slice::from_ref(listener),
        expected_state,
        timeout,
        None,
        None,
    )
}

fn handle_oauth_callback_stream(
    mut stream: std::net::TcpStream,
    expected_state: &str,
) -> Result<Option<String>> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(350)));
    let request_line = {
        let limited = (&stream).take(MAX_HTTP_REQ_BYTES);
        let mut reader = BufReader::new(limited);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            // Speculative browser TCP preconnect or empty probe; keep listening.
            return Ok(None);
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
        return Ok(None);
    }
    let Some(parsed) = parse_request_target(raw_target) else {
        finish_http_response(
            &mut stream,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return Ok(None);
    };
    if parsed.path() != CALLBACK_PATH {
        finish_http_response(
            &mut stream,
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        );
        return Ok(None);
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
    let send_html = |s: &mut std::net::TcpStream, status: &str, title: &str, msg: &str| {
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
        return Ok(None);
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
        return Ok(Some(c));
    }
    send_html(
        &mut stream,
        "400 Bad Request",
        "Authorization Failed",
        "Missing code parameter",
    );
    Ok(None)
}

pub(crate) fn wait_for_oauth_callback_with_manual(
    listeners: &[TcpListener],
    expected_state: &str,
    timeout: Duration,
    manual_rx: Option<&Receiver<String>>,
    cancel: Option<&AtomicBool>,
) -> Result<String> {
    for listener in listeners {
        listener.set_nonblocking(true)?;
    }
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
        let mut accepted_any = false;
        for listener in listeners {
            match listener.accept() {
                Ok((stream, _)) => {
                    accepted_any = true;
                    if let Some(code) = handle_oauth_callback_stream(stream, expected_state)? {
                        return Ok(code);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(AccountError::Io(e)),
            }
        }
        if !accepted_any {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(test)]
mod manual_input_tests {
    use super::*;

    #[test]
    fn manual_oauth_input_handles_urls_schemeless_queries_and_encoded_codes() {
        assert_eq!(
            extract_code_from_manual_input(
                "http://localhost:53187/oauth-callback?code=4%2F0Aabc123&state=st1",
                "st1"
            )
            .unwrap(),
            "4/0Aabc123"
        );
        assert_eq!(
            extract_code_from_manual_input(
                "localhost:53187/oauth-callback?code=4%2F0Axyz&state=st2",
                "st2"
            )
            .unwrap(),
            "4/0Axyz"
        );
        assert_eq!(
            extract_code_from_manual_input(
                "127.0.0.1:41234/oauth-callback?code=my_code&state=st3",
                "st3"
            )
            .unwrap(),
            "my_code"
        );
        assert_eq!(
            extract_code_from_manual_input("[::1]:41234/oauth-callback?code=v6_code", "st4")
                .unwrap(),
            "v6_code"
        );
        assert_eq!(
            extract_code_from_manual_input("?code=q_code&state=st5", "st5").unwrap(),
            "q_code"
        );
        assert_eq!(
            extract_code_from_manual_input("4%2F0Aencoded_bare_code", "unused").unwrap(),
            "4/0Aencoded_bare_code"
        );
        assert!(
            extract_code_from_manual_input(
                "http://localhost:53187/oauth-callback?code=abc&state=wrong",
                "expected"
            )
            .is_err()
        );
        assert!(
            extract_code_from_manual_input(
                "http://localhost:53187/oauth-callback?error=access_denied&state=st1",
                "st1"
            )
            .is_err()
        );
    }
}
