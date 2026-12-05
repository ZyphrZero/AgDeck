use crate::error::{AccountError, Result};
use crate::gemini_files::OAUTH_SCOPES;
use crate::keyring::decode_id_token_email;
use app_core::{AccountRecord, OAuthClientKind, SecretStore};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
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

#[derive(Clone)]
pub struct OAuthClientCreds {
    pub client_id: String,
    pub client_secret: String,
}

impl std::fmt::Debug for OAuthClientCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthClientCreds")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

pub fn oauth_id_secret_keys(kind: OAuthClientKind) -> (&'static str, &'static str) {
    match kind {
        OAuthClientKind::Personal => ("oauth:personal:client_id", "oauth:personal:client_secret"),
        OAuthClientKind::Gcp => ("oauth:gcp:client_id", "oauth:gcp:client_secret"),
    }
}

/// Resolve OAuth client credentials from environment variables or local DPAPI `secrets.dpapi`
/// (populated via `agdeck migrate --switch-js <path>` or `agdeck account oauth-set`), keeping
/// client secrets completely out of source code and Git history.
pub fn resolve_oauth_client(
    kind: OAuthClientKind,
    secrets: &SecretStore,
) -> Result<OAuthClientCreds> {
    let (env_id, env_sec) = match kind {
        OAuthClientKind::Personal => (
            "AGDECK_OAUTH_PERSONAL_CLIENT_ID",
            "AGDECK_OAUTH_PERSONAL_CLIENT_SECRET",
        ),
        OAuthClientKind::Gcp => (
            "AGDECK_OAUTH_GCP_CLIENT_ID",
            "AGDECK_OAUTH_GCP_CLIENT_SECRET",
        ),
    };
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

    match (client_id, client_secret) {
        (Some(id), Some(secret)) => Ok(OAuthClientCreds {
            client_id: id,
            client_secret: secret,
        }),
        _ => Err(AccountError::OAuth(format!(
            "OAuth client ({}) not configured in local vault. Run `agdeck migrate --switch-js <path-to-switch.js>` or `agdeck account oauth-set --client {} --client-id ...`.",
            kind.as_str(),
            kind.as_str()
        ))),
    }
}

/// Strip `//` and `/* ... */` JS comments while preserving single, double, and template literals.
fn strip_js_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => {
                quote = Some(c);
                out.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                chars.next();
                for nc in chars.by_ref() {
                    if nc == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                while let Some(nc) = chars.next() {
                    if nc == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        break;
                    }
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// Extract OAuth client definitions from a user's local `switch.js` script into `SecretStore`
/// (stored encrypted via DPAPI on the local machine). Strips comments first and uses char-safe
/// brace-scoped block parsing so UTF-8 comments/apostrophes never panic or bleed across clients.
pub fn import_oauth_clients_from_switch_js(
    switch_js_path: &Path,
    secrets: &mut SecretStore,
) -> Result<usize> {
    let raw = std::fs::read_to_string(switch_js_path)?;
    let stripped = strip_js_comments(&raw);
    let scope = if let Some(anchor) = stripped.find("OAUTH_CLIENTS") {
        extract_braced_block_from(&stripped, anchor).unwrap_or(stripped.as_str())
    } else {
        stripped.as_str()
    };
    let mut count = 0usize;
    for (needles, prop_key, kind) in [
        (
            &["antigravity_personal"][..],
            "personal",
            OAuthClientKind::Personal,
        ),
        (&["antigravity_gcp"][..], "gcp", OAuthClientKind::Gcp),
    ] {
        let mut found_creds: Option<(String, String)> = None;
        for needle in needles {
            if let Some(pair) = find_creds_by_needle(scope, needle) {
                found_creds = Some(pair);
                break;
            }
        }
        if found_creds.is_none()
            && let Some(block) = find_named_js_property_object(scope, prop_key)
            && let (Some(id), Some(sec)) = (
                extract_js_field(block, "clientId"),
                extract_js_field(block, "clientSecret"),
            )
        {
            found_creds = Some((id, sec));
        }
        if let Some((id, sec)) = found_creds {
            let (k_id, k_sec) = oauth_id_secret_keys(kind);
            secrets.set(k_id, id);
            secrets.set(k_sec, sec);
            count += 1;
        }
    }
    Ok(count)
}

fn find_creds_by_needle(scope: &str, needle: &str) -> Option<(String, String)> {
    let mut search_from = 0usize;
    while let Some(rel) = scope[search_from..].find(needle) {
        let pos = search_from + rel;
        search_from = pos + needle.len();
        if let Some(obj_block) = find_enclosing_js_object_at(scope, pos)
            && let (Some(id), Some(sec)) = (
                extract_js_field(obj_block, "clientId"),
                extract_js_field(obj_block, "clientSecret"),
            )
        {
            return Some((id, sec));
        }
    }
    None
}

fn find_named_js_property_object<'a>(scope: &'a str, prop: &str) -> Option<&'a str> {
    let mut search_from = 0usize;
    while let Some(rel) = scope[search_from..].find(prop) {
        let pos = search_from + rel;
        search_from = pos + prop.len();
        let prev_ok = scope[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '$');
        if !prev_ok {
            continue;
        }
        let after = scope[pos + prop.len()..].trim_start();
        let after = after
            .strip_prefix('\'')
            .or_else(|| after.strip_prefix('"'))
            .unwrap_or(after)
            .trim_start();
        if let Some(after_colon) = after.strip_prefix(':')
            && after_colon.trim_start().starts_with('{')
            && let Some(block) = extract_braced_block_from(scope, pos + prop.len())
        {
            return Some(block);
        }
    }
    None
}

fn extract_braced_block_from(text: &str, start_search: usize) -> Option<&str> {
    let rel_open = text[start_search..].find('{')?;
    let open = start_search + rel_open;
    let mut depth = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (rel, ch) in text[open..].char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' | '`' => in_quote = Some(ch),
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&text[open..open + rel + ch.len_utf8()]);
                }
            }
            _ => {}
        }
    }
    None
}

fn find_enclosing_js_object_at(scope: &str, pos: usize) -> Option<&str> {
    // Walk forward from 0..pos tracking strings and a stack of open `{` indices.
    let mut stack: Vec<usize> = Vec::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in scope[..pos].char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' | '`' => in_quote = Some(ch),
            '{' => stack.push(idx),
            '}' => {
                stack.pop();
            }
            _ => {}
        }
    }
    let open = stack.pop()?;
    extract_braced_block_from(scope, open)
}

fn extract_js_field(window: &str, field: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(rel) = window[search_from..].find(field) {
        let idx = search_from + rel;
        search_from = idx + field.len();
        let prev_ok = window[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '$');
        if !prev_ok {
            continue;
        }
        let rest = window[idx + field.len()..].trim_start();
        let rest = rest
            .strip_prefix('\'')
            .or_else(|| rest.strip_prefix('"'))
            .unwrap_or(rest)
            .trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            continue;
        };
        let after = after_colon.trim_start();
        let quote = after.chars().next()?;
        if !matches!(quote, '\'' | '"' | '`') {
            continue;
        }
        let mut val = String::new();
        let mut escaped = false;
        let mut closed = false;
        for ch in after[quote.len_utf8()..].chars() {
            if escaped {
                val.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == quote {
                closed = true;
                break;
            } else {
                val.push(ch);
            }
        }
        if closed {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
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
        // Static PowerShell script reading URL from env var — immune to quote/smart-quote injection.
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
        Command::new("open").arg(canonical).spawn().is_ok()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open").arg(canonical).spawn().is_ok()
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

/// Run interactive browser OAuth login with RFC 8252 S256 PKCE and token exchange STRICTLY routed
/// through `http://127.0.0.1:<mixed_port>` (fixing Node's proxy bypass in TUN-free mode).
pub fn run_oauth_login_via_proxy(
    kind: OAuthClientKind,
    creds: &OAuthClientCreds,
    mixed_port: u16,
    timeout_secs: u64,
    on_auth_url: impl FnOnce(&str, &str),
) -> Result<AccountRecord> {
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

    let auth_url_str = auth_url.as_str();
    on_auth_url(auth_url_str, &redirect_uri);
    let _ = open_browser_safe(auth_url_str);

    let clamped_timeout = Duration::from_secs(timeout_secs.clamp(5, MAX_OAUTH_TIMEOUT_SECS));
    let code = wait_for_oauth_callback(&listener, &state, clamped_timeout)?;

    // Strictly route token exchange & userinfo through local proxy mixed port.
    let proxy_url = format!("http://127.0.0.1:{mixed_port}");
    let proxy = ureq::Proxy::new(&proxy_url)
        .map_err(|e| AccountError::OAuth(format!("Invalid proxy {proxy_url}: {e}")))?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(Some(proxy))
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .build()
        .into();

    let mut resp = agent
        .post(TOKEN_URL)
        .header("User-Agent", "vscode/1.X.X (Antigravity/2.37.0)")
        .send_form([
            ("client_id", creds.client_id.as_str()),
            ("client_secret", creds.client_secret.as_str()),
            ("code", code.as_str()),
            ("code_verifier", code_verifier.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("grant_type", "authorization_code"),
        ])
        .map_err(|e| AccountError::OAuth(format!("Token exchange via {proxy_url} failed: {e}")))?;

    let status = resp.status().as_u16();
    let body_text = Zeroizing::new(
        resp.body_mut()
            .read_to_string()
            .map_err(|e| AccountError::OAuth(e.to_string()))?,
    );
    if status != 200 {
        return Err(AccountError::OAuth(format!(
            "Token exchange HTTP {status}: {}",
            body_text.as_str()
        )));
    }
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
        .filter(|s| !s.is_empty())
        .map(str::to_string);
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

    let mut email = id_token.as_deref().and_then(decode_id_token_email);
    if email.is_none()
        && let Ok(mut uresp) = agent
            .get(USERINFO_URL)
            .header("Authorization", &format!("Bearer {access_token}"))
            .call()
        && uresp.status().as_u16() == 200
        && let Ok(ubody) = uresp.body_mut().read_to_string()
        && let Ok(ujson) = serde_json::from_str::<serde_json::Value>(&ubody)
    {
        email = ujson
            .get("email")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }
    let email = email.ok_or_else(|| {
        AccountError::OAuth(
            "Unable to determine account email from Google id_token or userinfo response".into(),
        )
    })?;

    let now_ms = chrono::Utc::now().timestamp_millis();
    let expires_at_ms = now_ms.saturating_add(expires_in.saturating_mul(1000));
    Ok(AccountRecord {
        index: 0,
        email,
        alias: None,
        bound_exit_id: None,
        refresh_token,
        access_token,
        expires_at_ms,
        id_token,
        client_kind: kind,
        project_id: None,
        created_at: chrono::Utc::now().to_rfc3339(),
        last_used_at: None,
    })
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

pub(crate) fn wait_for_oauth_callback(
    listener: &TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> Result<String> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(MAX_OAUTH_TIMEOUT_SECS));
    loop {
        if Instant::now() >= deadline {
            return Err(AccountError::OAuth(
                "Timed out waiting for browser OAuth callback".into(),
            ));
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                // Short timeout avoids stalling 5s on Chrome/Edge idle speculative preconnect sockets.
                let _ = stream.set_read_timeout(Some(Duration::from_millis(350)));
                let request_line = {
                    let limited = (&stream).take(MAX_HTTP_REQ_BYTES);
                    let mut reader = BufReader::new(limited);
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                        continue;
                    }
                    // Drain remaining HTTP request headers so Windows Winsock closes with FIN, not TCP RST.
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

                // Validate CSRF state FIRST; ignore stray/stale-tab/unauthenticated requests instead of aborting login.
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
