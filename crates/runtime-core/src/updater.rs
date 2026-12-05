use crate::error::{Result, RuntimeError};
use app_core::paths::atomic_write_bytes;
use app_core::{AppConfig, AppPaths};
use proxy_core::{resolve_client_context, win_tcp};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const GITHUB_REPO: &str = "ZyphrZero/AgDeck";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELEASES_PAGE_URL: &str = "https://github.com/ZyphrZero/AgDeck/releases";
const LATEST_RELEASE_API_URL: &str =
    "https://api.github.com/repos/ZyphrZero/AgDeck/releases/latest";
const LATEST_RELEASE_WEB_URL: &str = "https://github.com/ZyphrZero/AgDeck/releases/latest";
/// Cache TTL for successful automatic checks (6 hours — avoids GitHub unauthenticated rate limits
/// and deduplicates checks across TUI & System Tray via `update-cache.json`).
pub const AUTO_CHECK_TTL_SECS: i64 = 6 * 3600;
/// Backoff TTL for transient network errors during automatic checks (30 minutes).
pub const ERROR_RETRY_TTL_SECS: i64 = 30 * 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub download_url: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckCache {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub latest_tag: Option<String>,
    pub release_name: Option<String>,
    pub release_url: String,
    pub published_at: Option<String>,
    pub body_excerpt: Option<String>,
    #[serde(default)]
    pub assets: Vec<ReleaseAssetInfo>,
    pub has_update: bool,
    /// `true` when GitHub returned HTTP 404 (no published stable Release exists yet).
    #[serde(default)]
    pub no_release_yet: bool,
    pub checked_at_ts: i64,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub via_proxy: Option<String>,
}

impl UpdateCheckCache {
    /// Load cached update metadata from `update-cache.json` and immediately recompute `has_update`
    /// against the running binary's `CURRENT_VERSION` (so upgrading the binary instantly clears
    /// stale update notices).
    pub fn load_cached(paths: &AppPaths) -> Option<Self> {
        let raw = std::fs::read_to_string(paths.update_cache_file()).ok()?;
        let mut cache: Self = serde_json::from_str(&raw).ok()?;
        cache.current_version = CURRENT_VERSION.to_string();
        cache.has_update = cache
            .latest_version
            .as_deref()
            .is_some_and(|latest| is_newer_version(CURRENT_VERSION, latest));
        if !is_safe_repo_release_url(&cache.release_url) {
            cache.release_url = RELEASES_PAGE_URL.to_string();
        }
        Some(cache)
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let json = serde_json::to_vec_pretty(self)?;
        atomic_write_bytes(&paths.update_cache_file(), &json, false)?;
        Ok(())
    }

    pub fn is_fresh(&self, now_ts: i64) -> bool {
        let age = now_ts.saturating_sub(self.checked_at_ts);
        if self.last_error.is_some() {
            age < ERROR_RETRY_TTL_SECS
        } else {
            age < AUTO_CHECK_TTL_SECS
        }
    }

    pub fn has_available_update(&self) -> bool {
        self.has_update && self.latest_version.is_some()
    }

    pub fn display_latest_label(&self) -> Option<String> {
        self.latest_tag
            .clone()
            .or_else(|| self.latest_version.as_ref().map(|v| format!("v{v}")))
    }
}

/// Parse a GitHub release tag or Cargo package version into `semver::Version`.
/// Accepts forms like `v0.2.0`, `V1.3.4`, `0.2.0-beta.1`, or two-part tags like `v1.2` (`1.2.0`).
pub fn parse_release_version(raw: &str) -> Option<Version> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']).trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = Version::parse(trimmed) {
        return Some(v);
    }
    // Support short two-part tags like `v1.2` -> `1.2.0`.
    let (core, suffix) = match trimmed.find(['-', '+']) {
        Some(idx) => (&trimmed[..idx], &trimmed[idx..]),
        None => (trimmed, ""),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() == 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    {
        return Version::parse(&format!("{}.{}.0{suffix}", parts[0], parts[1])).ok();
    }
    None
}

/// Returns `true` iff `latest_raw` parses as a strictly newer semver than `current_raw`.
pub fn is_newer_version(current_raw: &str, latest_raw: &str) -> bool {
    match (
        parse_release_version(current_raw),
        parse_release_version(latest_raw),
    ) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

fn is_safe_repo_release_url(raw: &str) -> bool {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if !host.eq_ignore_ascii_case("github.com") {
        return false;
    }
    let path_lower = parsed.path().to_ascii_lowercase();
    let repo_prefix = format!("/{}/releases", GITHUB_REPO.to_ascii_lowercase());
    path_lower == repo_prefix || path_lower.starts_with(&format!("{repo_prefix}/"))
}

fn is_safe_asset_url(raw: &str) -> bool {
    if is_safe_repo_release_url(raw) {
        return true;
    }
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.port().is_none()
        && parsed
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("objects.githubusercontent.com"))
}

fn truncate_release_body(raw: &str) -> Option<String> {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.trim().is_empty())
        .take(12)
        .collect();
    if lines.is_empty() {
        return None;
    }
    let joined = lines.join("\n");
    if joined.chars().count() <= 800 {
        Some(joined)
    } else {
        let mut clipped: String = joined.chars().take(799).collect();
        clipped.push('…');
        Some(clipped)
    }
}

#[derive(Debug, Deserialize)]
struct GithubAssetWire {
    name: Option<String>,
    browser_download_url: Option<String>,
    size: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseWire {
    tag_name: Option<String>,
    name: Option<String>,
    html_url: Option<String>,
    published_at: Option<String>,
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GithubAssetWire>,
}

/// Parse GitHub's `/releases/latest` JSON payload into a validated `UpdateCheckCache`.
pub fn parse_github_release_json(
    body: &str,
    current_version: &str,
    checked_at_ts: i64,
    via_proxy: Option<String>,
) -> Result<UpdateCheckCache> {
    let wire: GithubReleaseWire = serde_json::from_str(body)?;
    if wire.draft || wire.prerelease {
        return Ok(UpdateCheckCache {
            current_version: current_version.to_string(),
            latest_version: None,
            latest_tag: None,
            release_name: None,
            release_url: RELEASES_PAGE_URL.to_string(),
            published_at: None,
            body_excerpt: None,
            assets: Vec::new(),
            has_update: false,
            no_release_yet: true,
            checked_at_ts,
            last_error: None,
            via_proxy,
        });
    }
    let tag = wire
        .tag_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RuntimeError::Update("GitHub release response missing tag_name".into()))?;
    let parsed_ver = parse_release_version(tag).ok_or_else(|| {
        RuntimeError::Update(format!("Unparseable GitHub release version tag '{tag}'"))
    })?;
    let latest_ver_str = parsed_ver.to_string();
    let release_url = wire
        .html_url
        .as_deref()
        .map(str::trim)
        .filter(|u| is_safe_repo_release_url(u))
        .unwrap_or(RELEASES_PAGE_URL)
        .to_string();
    let assets = wire
        .assets
        .into_iter()
        .filter_map(|a| {
            let name = a.name?.trim().to_string();
            let url = a.browser_download_url?.trim().to_string();
            if name.is_empty() || !is_safe_asset_url(&url) {
                return None;
            }
            Some(ReleaseAssetInfo {
                name,
                download_url: url,
                size: a.size.unwrap_or(0),
            })
        })
        .collect();

    Ok(UpdateCheckCache {
        current_version: current_version.to_string(),
        latest_version: Some(latest_ver_str.clone()),
        latest_tag: Some(tag.to_string()),
        release_name: wire
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        release_url,
        published_at: wire
            .published_at
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        body_excerpt: wire.body.as_deref().and_then(truncate_release_body),
        assets,
        has_update: is_newer_version(current_version, &latest_ver_str),
        no_release_yet: false,
        checked_at_ts,
        last_error: None,
        via_proxy,
    })
}

/// Parse the `Location` header returned by `https://github.com/<owner>/<repo>/releases/latest`
/// (fallback when `api.github.com` unauthenticated 60/hr IP rate limit is exhausted on shared proxies).
pub fn parse_latest_release_redirect(
    location: &str,
    current_version: &str,
    checked_at_ts: i64,
    via_proxy: Option<String>,
) -> Result<UpdateCheckCache> {
    let trimmed = location.trim();
    if !is_safe_repo_release_url(trimmed) {
        return Err(RuntimeError::Update(format!(
            "Unexpected GitHub release redirect target: {trimmed}"
        )));
    }
    let clean = trimmed
        .split(['?', '#'])
        .next()
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    let Some((_, tag_raw)) = clean.split_once("/releases/tag/") else {
        return Ok(UpdateCheckCache {
            current_version: current_version.to_string(),
            latest_version: None,
            latest_tag: None,
            release_name: None,
            release_url: RELEASES_PAGE_URL.to_string(),
            published_at: None,
            body_excerpt: None,
            assets: Vec::new(),
            has_update: false,
            no_release_yet: true,
            checked_at_ts,
            last_error: None,
            via_proxy,
        });
    };
    let tag = tag_raw.trim().trim_matches('/');
    let parsed_ver = parse_release_version(tag).ok_or_else(|| {
        RuntimeError::Update(format!(
            "Unparseable GitHub release redirect version tag '{tag}'"
        ))
    })?;
    let latest_ver_str = parsed_ver.to_string();
    Ok(UpdateCheckCache {
        current_version: current_version.to_string(),
        latest_version: Some(latest_ver_str.clone()),
        latest_tag: Some(tag.to_string()),
        release_name: None,
        release_url: clean.to_string(),
        published_at: None,
        body_excerpt: None,
        assets: Vec::new(),
        has_update: is_newer_version(current_version, &latest_ver_str),
        no_release_yet: false,
        checked_at_ts,
        last_error: None,
        via_proxy,
    })
}

fn fetch_latest_release_via_web_redirect(
    proxy_url: Option<&str>,
    timeout_secs: u64,
    current_version: &str,
    now_ts: i64,
) -> std::result::Result<UpdateCheckCache, String> {
    let mut builder = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .http_status_as_error(false)
        .max_redirects(0);
    if let Some(p) = proxy_url {
        let proxy = ureq::Proxy::new(p).map_err(|e| format!("Invalid proxy URL {p}: {e}"))?;
        builder = builder.proxy(Some(proxy));
    }
    let agent: ureq::Agent = builder.build().into();
    let resp = agent
        .head(LATEST_RELEASE_WEB_URL)
        .header("User-Agent", &format!("AgDeck/{CURRENT_VERSION}"))
        .call()
        .map_err(|e| format!("{e}"))?;
    let status = resp.status().as_u16();
    let via = proxy_url
        .map(ToString::to_string)
        .or_else(|| Some("direct".into()));
    match status {
        404 => Ok(UpdateCheckCache {
            current_version: current_version.to_string(),
            latest_version: None,
            latest_tag: None,
            release_name: None,
            release_url: RELEASES_PAGE_URL.to_string(),
            published_at: None,
            body_excerpt: None,
            assets: Vec::new(),
            has_update: false,
            no_release_yet: true,
            checked_at_ts: now_ts,
            last_error: None,
            via_proxy: via,
        }),
        301 | 302 | 303 | 307 | 308 => {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    "GitHub releases/latest redirect missing Location header".to_string()
                })?;
            parse_latest_release_redirect(loc, current_version, now_ts, via)
                .map_err(|e| e.to_string())
        }
        other => Err(format!("GitHub releases/latest returned HTTP {other}")),
    }
}

fn fetch_latest_release_once(
    proxy_url: Option<&str>,
    timeout_secs: u64,
) -> std::result::Result<(u16, String, Option<String>), String> {
    let mut builder = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .http_status_as_error(false);
    if let Some(p) = proxy_url {
        let proxy = ureq::Proxy::new(p).map_err(|e| format!("Invalid proxy URL {p}: {e}"))?;
        builder = builder.proxy(Some(proxy));
    }
    let agent: ureq::Agent = builder.build().into();
    let mut req = agent
        .get(LATEST_RELEASE_API_URL)
        .header("User-Agent", &format!("AgDeck/{CURRENT_VERSION}"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Ok(tok) = std::env::var("GITHUB_TOKEN")
        && !tok.trim().is_empty()
    {
        req = req.header("Authorization", &format!("Bearer {}", tok.trim()));
    }
    let mut resp = req.call().map_err(|e| format!("{e}"))?;
    let status = resp.status().as_u16();
    let rate_remaining = resp
        .headers()
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| format!("Failed reading GitHub response body: {e}"))?;
    Ok((status, body, rate_remaining))
}

/// Check GitHub Releases (`ZyphrZero/AgDeck`) for a newer stable release.
///
/// - When `force == false`, returns the cached `update-cache.json` immediately if still fresh
///   (6h for normal results, 30m backoff after errors).
/// - Uses the local proxy (`http://127.0.0.1:<mixed_port>`) first when listening, automatically
///   falling back to direct HTTPS so update checks work both behind proxies and standalone.
pub fn check_github_release_update(
    paths: &AppPaths,
    config: &AppConfig,
    force: bool,
) -> Result<UpdateCheckCache> {
    let now_ts = chrono::Utc::now().timestamp();
    if !force
        && let Some(cached) = UpdateCheckCache::load_cached(paths)
        && cached.is_fresh(now_ts)
    {
        return Ok(cached);
    }

    let ctx = resolve_client_context(&config.proxy);
    let local_proxy = win_tcp::is_local_port_open(ctx.mixed_port, 200)
        .then(|| format!("http://127.0.0.1:{}", ctx.mixed_port));

    let attempts: Vec<(Option<String>, u64)> = match local_proxy {
        Some(p) => vec![(Some(p), 8), (None, 6)],
        None => vec![(None, 8)],
    };

    let mut last_err = String::new();
    for (proxy_opt, timeout_secs) in attempts {
        match fetch_latest_release_once(proxy_opt.as_deref(), timeout_secs) {
            Ok((200, body, _)) => {
                let via = proxy_opt.or_else(|| Some("direct".into()));
                let cache = parse_github_release_json(&body, CURRENT_VERSION, now_ts, via)?;
                let _ = cache.save(paths);
                return Ok(cache);
            }
            Ok((404, _, _)) => {
                let cache = UpdateCheckCache {
                    current_version: CURRENT_VERSION.to_string(),
                    latest_version: None,
                    latest_tag: None,
                    release_name: None,
                    release_url: RELEASES_PAGE_URL.to_string(),
                    published_at: None,
                    body_excerpt: None,
                    assets: Vec::new(),
                    has_update: false,
                    no_release_yet: true,
                    checked_at_ts: now_ts,
                    last_error: None,
                    via_proxy: proxy_opt.or_else(|| Some("direct".into())),
                };
                let _ = cache.save(paths);
                return Ok(cache);
            }
            Ok((403, _, rem)) if rem.as_deref() == Some("0") => {
                // Shared proxy/VPN exit IPs commonly exhaust GitHub's 60/hr unauthenticated API limit;
                // fall back to `github.com/<repo>/releases/latest` HEAD redirect which has no REST API quota.
                match fetch_latest_release_via_web_redirect(
                    proxy_opt.as_deref(),
                    timeout_secs,
                    CURRENT_VERSION,
                    now_ts,
                ) {
                    Ok(cache) => {
                        let _ = cache.save(paths);
                        return Ok(cache);
                    }
                    Err(web_err) => {
                        last_err = format!(
                            "GitHub API rate limit exceeded (60/hr unauthenticated); web fallback failed: {web_err}"
                        );
                    }
                }
            }
            Ok((429, _, _)) => {
                match fetch_latest_release_via_web_redirect(
                    proxy_opt.as_deref(),
                    timeout_secs,
                    CURRENT_VERSION,
                    now_ts,
                ) {
                    Ok(cache) => {
                        let _ = cache.save(paths);
                        return Ok(cache);
                    }
                    Err(web_err) => {
                        last_err =
                            format!("GitHub API returned HTTP 429; web fallback failed: {web_err}");
                    }
                }
            }
            Ok((status, _, _)) => {
                last_err = format!("GitHub Releases API returned HTTP {status}");
            }
            Err(e) => {
                last_err = e;
            }
        }
    }

    // Record failure backoff in cache while preserving any previously discovered release metadata.
    let mut failed_cache = UpdateCheckCache::load_cached(paths).unwrap_or(UpdateCheckCache {
        current_version: CURRENT_VERSION.to_string(),
        latest_version: None,
        latest_tag: None,
        release_name: None,
        release_url: RELEASES_PAGE_URL.to_string(),
        published_at: None,
        body_excerpt: None,
        assets: Vec::new(),
        has_update: false,
        no_release_yet: false,
        checked_at_ts: now_ts,
        last_error: None,
        via_proxy: None,
    });
    failed_cache.checked_at_ts = now_ts;
    failed_cache.last_error = Some(last_err.clone());
    let _ = failed_cache.save(paths);
    Err(RuntimeError::Update(last_err))
}

/// Open a validated GitHub Release URL in the system default browser (never passes untrusted schemes).
pub fn open_release_page(url: Option<&str>) -> Result<String> {
    let target = url
        .map(str::trim)
        .filter(|u| is_safe_repo_release_url(u))
        .unwrap_or(RELEASES_PAGE_URL)
        .to_string();

    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let wide = |s: &str| -> Vec<u16> {
            OsStr::new(s)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        };
        let op = wide("open");
        let file = wide(&target);
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if rc <= 32 {
            return Err(RuntimeError::Update(format!(
                "Failed to open browser for {target} (ShellExecuteW rc={rc})"
            )));
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};
        Command::new("open")
            .arg(&target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::process::{Command, Stdio};
        Command::new("xdg-open")
            .arg(&target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_comparison_handles_tags_and_prereleases() {
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.1.9", "v0.1.10"));
        assert!(is_newer_version("0.1.0", "V1.2"));
        assert!(!is_newer_version("0.2.0", "v0.1.9"));
        assert!(!is_newer_version("0.1.0", "v0.1.0"));
        assert!(!is_newer_version("0.1.0", "v0.1.0-beta.1"));
        assert!(is_newer_version("0.1.0-beta.1", "v0.1.0"));
        assert!(parse_release_version("not-a-version").is_none());
    }

    #[test]
    fn parses_github_release_json_and_rejects_untrusted_urls() {
        let json = r###"{
            "tag_name": "v0.3.0",
            "name": "AgDeck v0.3.0",
            "html_url": "https://github.com/ZyphrZero/AgDeck/releases/tag/v0.3.0",
            "published_at": "2026-12-05T08:00:00Z",
            "body": "## Highlights\r\n- Direct local proxy mode\r\n- Auto update checker",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": "AgDeck-win64.zip",
                    "browser_download_url": "https://github.com/ZyphrZero/AgDeck/releases/download/v0.3.0/AgDeck-win64.zip",
                    "size": 12345678
                },
                {
                    "name": "evil.exe",
                    "browser_download_url": "file:///C:/Windows/System32/calc.exe",
                    "size": 99
                }
            ]
        }"###;
        let parsed =
            parse_github_release_json(json, "0.1.0", 1_700_000_000, Some("direct".into())).unwrap();
        assert!(parsed.has_available_update());
        assert_eq!(parsed.latest_version.as_deref(), Some("0.3.0"));
        assert_eq!(parsed.latest_tag.as_deref(), Some("v0.3.0"));
        assert_eq!(parsed.assets.len(), 1);
        assert_eq!(parsed.assets[0].name, "AgDeck-win64.zip");
        assert!(
            parsed
                .body_excerpt
                .as_deref()
                .unwrap()
                .contains("Direct local proxy mode")
        );

        // Cache persistence recomputes `has_update` against CURRENT_VERSION on reload.
        let tmp = tempfile::TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path());
        parsed.save(&paths).unwrap();
        let loaded = UpdateCheckCache::load_cached(&paths).unwrap();
        assert_eq!(loaded.current_version, CURRENT_VERSION);
        assert_eq!(
            loaded.has_update,
            is_newer_version(CURRENT_VERSION, "0.3.0")
        );
        assert!(loaded.is_fresh(1_700_000_000 + 3600));
        assert!(!loaded.is_fresh(1_700_000_000 + AUTO_CHECK_TTL_SECS + 1));
    }

    #[test]
    fn parses_github_web_release_redirect_fallback() {
        let found = parse_latest_release_redirect(
            "https://github.com/ZyphrZero/AgDeck/releases/tag/v0.4.2?ref=latest",
            "0.1.0",
            1_700_000_000,
            Some("http://127.0.0.1:7890".into()),
        )
        .unwrap();
        assert!(found.has_available_update());
        assert_eq!(found.latest_tag.as_deref(), Some("v0.4.2"));
        assert_eq!(found.latest_version.as_deref(), Some("0.4.2"));
        assert_eq!(
            found.release_url,
            "https://github.com/ZyphrZero/AgDeck/releases/tag/v0.4.2"
        );

        let empty = parse_latest_release_redirect(
            "https://github.com/ZyphrZero/AgDeck/releases",
            "0.1.0",
            1_700_000_000,
            Some("direct".into()),
        )
        .unwrap();
        assert!(empty.no_release_yet);
        assert!(!empty.has_available_update());

        assert!(
            parse_latest_release_redirect(
                "https://evil.example.com/releases/tag/v9.9.9",
                "0.1.0",
                1_700_000_000,
                None,
            )
            .is_err()
        );
        // Reject cross-repo GitHub URLs, userinfo credentials, and control characters.
        assert!(
            parse_latest_release_redirect(
                "https://github.com/other-owner/other-repo/releases/tag/v9.9.9",
                "0.1.0",
                1_700_000_000,
                None,
            )
            .is_err()
        );
        assert!(!is_safe_repo_release_url(
            "https://user:pass@github.com/ZyphrZero/AgDeck/releases/tag/v0.4.2"
        ));
        assert!(!is_safe_repo_release_url(
            "https://github.com/ZyphrZero/AgDeck/releases/tag/v0.4.2\r\n"
        ));
    }
}
