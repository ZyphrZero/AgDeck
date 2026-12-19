use crate::error::{Result, RuntimeError};
use app_core::paths::atomic_write_bytes;
use app_core::{AppConfig, AppPaths};
use flate2::read::{DeflateDecoder, GzDecoder};
use proxy_core::{resolve_client_context, win_tcp};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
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
const MAX_RELEASE_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_SHA256SUMS_BYTES: u64 = 256 * 1024;
const MAX_SINGLE_MEMBER_BYTES: u64 = 96 * 1024 * 1024;
const MAX_TOTAL_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub download_url: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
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
        && parsed.host_str().is_some_and(|h| {
            h.eq_ignore_ascii_case("objects.githubusercontent.com")
                || h.eq_ignore_ascii_case("release-assets.githubusercontent.com")
                || h.eq_ignore_ascii_case("github-releases.githubusercontent.com")
        })
}

fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed)
        .trim();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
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
    #[serde(default)]
    digest: Option<String>,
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
                sha256: a.digest.as_deref().and_then(normalize_sha256_hex),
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

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct InstallLayout {
    pub install_root: PathBuf,
    pub cli_exe: PathBuf,
    pub tray_exe: PathBuf,
    pub patcher_exe: Option<PathBuf>,
    pub macos_app_bundle: Option<PathBuf>,
    pub macos_info_plist: Option<PathBuf>,
    pub is_cargo_target_dir: bool,
    pub running_as_tray: bool,
}

#[derive(Debug, Clone)]
pub struct UpdateApplyOptions {
    /// Re-download and replace binaries even when `CURRENT_VERSION >= latest_version`.
    pub force_reinstall: bool,
    /// Allow overwriting binaries inside a Cargo `target/{debug,release}` directory.
    pub allow_cargo_dir: bool,
    /// Automatically restart the system tray helper if it was running before the update
    /// (when invoked from CLI/TUI rather than the tray process itself).
    pub restart_tray: bool,
    /// Optional explicit `--data-dir` forwarded when restarting the tray helper.
    pub custom_data_dir: Option<PathBuf>,
    /// Optional override for `std::env::current_exe()` (used by unit tests).
    pub override_current_exe: Option<PathBuf>,
}

impl Default for UpdateApplyOptions {
    fn default() -> Self {
        Self {
            force_reinstall: false,
            allow_cargo_dir: false,
            restart_tray: true,
            custom_data_dir: None,
            override_current_exe: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UpdateApplyReport {
    pub updated: bool,
    pub previous_version: String,
    pub target_version: String,
    pub target_tag: String,
    pub release_url: String,
    pub asset_name: Option<String>,
    pub asset_size: u64,
    pub sha256: Option<String>,
    pub sha256_verified: bool,
    pub via_proxy: Option<String>,
    pub install_root: PathBuf,
    pub cli_exe: PathBuf,
    pub tray_exe: PathBuf,
    pub replaced_files: Vec<PathBuf>,
    pub tray_was_running: bool,
    pub tray_restarted: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Default)]
struct ExtractedReleasePayloads {
    cli_bin: Option<Vec<u8>>,
    tray_bin: Option<Vec<u8>>,
    patcher_bin: Option<Vec<u8>>,
    macos_info_plist: Option<Vec<u8>>,
    docs: Vec<(String, Vec<u8>)>,
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path
}

fn is_safe_release_tag(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 64
        && !trimmed.contains("..")
        && !trimmed.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '/' | '\\' | '?' | '#' | '%' | ':' | '@' | '"' | '\'')
        })
        && parse_release_version(trimmed).is_some()
}

fn expected_asset_names_for_target(
    target_os: &str,
    target_arch: &str,
) -> Option<&'static [&'static str]> {
    match (target_os, target_arch) {
        ("windows", "x86_64") => Some(&[
            "agdeck-windows-x64.zip",
            "agdeck-win64.zip",
            "agdeck-windows-amd64.zip",
        ]),
        ("windows", "aarch64") => Some(&["agdeck-windows-arm64.zip"]),
        ("linux", "x86_64") => Some(&["agdeck-linux-x64.tar.gz", "agdeck-linux-amd64.tar.gz"]),
        ("linux", "aarch64") => Some(&["agdeck-linux-arm64.tar.gz"]),
        ("macos", "aarch64") => {
            Some(&["agdeck-macos-arm64.tar.gz", "agdeck-macos-universal.tar.gz"])
        }
        ("macos", "x86_64") => Some(&["agdeck-macos-x64.tar.gz", "agdeck-macos-universal.tar.gz"]),
        _ => None,
    }
}

/// Select the matching Release archive asset for the current OS and CPU architecture.
pub fn select_platform_release_asset(info: &UpdateCheckCache) -> Result<ReleaseAssetInfo> {
    select_release_asset_for_target(
        &info.assets,
        info.latest_tag.as_deref(),
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
}

/// Select (or deterministically synthesize under API rate-limit redirect fallback) the Release
/// archive asset matching `(target_os, target_arch)`.
pub fn select_release_asset_for_target(
    assets: &[ReleaseAssetInfo],
    tag: Option<&str>,
    target_os: &str,
    target_arch: &str,
) -> Result<ReleaseAssetInfo> {
    let candidates = expected_asset_names_for_target(target_os, target_arch).ok_or_else(|| {
        RuntimeError::Update(format!(
            "Automatic binary update is not supported on platform '{target_os}/{target_arch}'"
        ))
    })?;

    if !assets.is_empty() {
        for cand in candidates {
            if let Some(found) = assets
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case(cand) && is_safe_asset_url(&a.download_url))
            {
                return Ok(found.clone());
            }
        }
        // Heuristic fallback for custom asset naming, strictly excluding standalone `ag-patcher-*` bundles.
        let ext = if target_os == "windows" {
            ".zip"
        } else {
            ".tar.gz"
        };
        let os_tokens: &[&str] = match target_os {
            "windows" => &["windows", "win64", "win-"],
            "linux" => &["linux"],
            "macos" => &["macos", "darwin"],
            _ => &[],
        };
        let arch_tokens: &[&str] = match (target_os, target_arch) {
            (_, "x86_64") => &["x64", "x86_64", "amd64", "win64", "universal"],
            ("macos", "aarch64") => &["arm64", "aarch64", "universal"],
            (_, "aarch64") => &["arm64", "aarch64"],
            _ => &[],
        };
        if let Some(found) = assets.iter().find(|a| {
            let lower = a.name.to_ascii_lowercase();
            lower.starts_with("agdeck")
                && !lower.contains("patcher")
                && lower.ends_with(ext)
                && os_tokens.iter().any(|t| lower.contains(t))
                && arch_tokens.iter().any(|t| lower.contains(t))
                && is_safe_asset_url(&a.download_url)
        }) {
            return Ok(found.clone());
        }
        let tag_label = tag.unwrap_or("latest");
        return Err(RuntimeError::Update(format!(
            "GitHub Release '{tag_label}' does not contain a binary archive for {target_os}/{target_arch}"
        )));
    }

    // `assets` is empty when `api.github.com` hit the 60/hr unauthenticated rate limit and fell
    // back to the `github.com/<repo>/releases/latest` 302 redirect. Synthesize the deterministic
    // release download URL directly from the validated tag.
    let raw_tag = tag
        .map(str::trim)
        .filter(|t| is_safe_release_tag(t))
        .ok_or_else(|| {
            RuntimeError::Update(
                "Cannot resolve Release download URL: missing or invalid release tag".into(),
            )
        })?;
    let primary_name = candidates[0];
    let url =
        format!("https://github.com/{GITHUB_REPO}/releases/download/{raw_tag}/{primary_name}");
    if !is_safe_asset_url(&url) {
        return Err(RuntimeError::Update(format!(
            "Constructed asset download URL failed safety check: {url}"
        )));
    }
    Ok(ReleaseAssetInfo {
        name: primary_name.to_string(),
        download_url: url,
        size: 0,
        sha256: None,
    })
}

/// Parse a `SHA256SUMS.txt` manifest and extract the lowercase 64-hex SHA-256 for `asset_name`.
pub fn parse_sha256sums_for_asset(sums_text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim();
    if target.is_empty() {
        return None;
    }
    for raw_line in sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // BSD style: `SHA256 (agdeck-windows-x64.zip) = <64hex>`
        if let Some(rest) = line.strip_prefix("SHA256 (")
            && let Some((fname, eq_hash)) = rest.split_once(") =")
        {
            let clean_name = fname.trim().trim_start_matches("./");
            let base_name = clean_name.rsplit('/').next().unwrap_or(clean_name);
            if base_name.eq_ignore_ascii_case(target)
                && let Some(hex) = normalize_sha256_hex(eq_hash)
            {
                return Some(hex);
            }
            continue;
        }
        // GNU coreutils / shasum style: `<64hex>  agdeck-windows-x64.zip` or `<64hex> *agdeck-windows-x64.zip`
        let mut parts = line.split_whitespace();
        let Some(hash_tok) = parts.next() else {
            continue;
        };
        let Some(hex) = normalize_sha256_hex(hash_tok) else {
            continue;
        };
        let rest_name = line[hash_tok.len()..].trim();
        let clean_name = rest_name
            .strip_prefix('*')
            .unwrap_or(rest_name)
            .trim()
            .trim_start_matches("./");
        let base_name = clean_name.rsplit(['/', '\\']).next().unwrap_or(clean_name);
        if base_name.eq_ignore_ascii_case(target) {
            return Some(hex);
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Detect the local installation layout around `current_exe` (supporting Windows/Linux single-entry
/// `bin/` bundles, flat sibling layouts, and macOS `AgDeck.app` bundles).
pub fn detect_install_layout(current_exe: &Path) -> Result<InstallLayout> {
    let resolved = strip_windows_verbatim_prefix(
        std::fs::canonicalize(current_exe).unwrap_or_else(|_| current_exe.to_path_buf()),
    );
    let file_name = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            RuntimeError::Update(format!(
                "Cannot determine executable filename from {}",
                resolved.display()
            ))
        })?;
    let exe_dir = resolved.parent().ok_or_else(|| {
        RuntimeError::Update(format!(
            "Executable has no parent directory: {}",
            resolved.display()
        ))
    })?;

    let is_windows_naming = file_name.to_ascii_lowercase().ends_with(".exe") || cfg!(windows);
    let stem_lower = file_name
        .strip_suffix(".exe")
        .or_else(|| file_name.strip_suffix(".EXE"))
        .unwrap_or(file_name)
        .to_ascii_lowercase();
    // Handle `.agdeck-old` suffix if `current_exe` was queried after an in-use Windows rename.
    let running_as_tray = stem_lower == "agdeck-tray" || stem_lower.starts_with("agdeck-tray.");

    let cli_filename = if is_windows_naming {
        "agdeck.exe"
    } else {
        "agdeck"
    };
    let tray_filename = if is_windows_naming {
        "agdeck-tray.exe"
    } else {
        "agdeck-tray"
    };
    let patcher_filename = if is_windows_naming {
        "ag-patcher.exe"
    } else {
        "ag-patcher"
    };

    let is_cargo_target_dir = exe_dir.join("deps").is_dir()
        && exe_dir.join("build").is_dir()
        && (exe_dir.join(".cargo-lock").exists() || exe_dir.join("incremental").is_dir());

    // 1. Check macOS `.app/Contents/MacOS/<exe>` bundle layout.
    if exe_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("MacOS"))
        && let Some(contents_dir) = exe_dir.parent()
        && contents_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("Contents"))
        && let Some(app_dir) = contents_dir.parent()
        && app_dir
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
        let cli_exe = exe_dir.join("agdeck");
        let tray_exe = exe_dir.join("agdeck-tray");
        let info_plist = contents_dir.join("Info.plist");
        if let Some(outer) = app_dir.parent()
            && (outer.join("bin").join("ag-patcher").exists()
                || outer.join("agdeck").symlink_metadata().is_ok())
        {
            return Ok(InstallLayout {
                install_root: outer.to_path_buf(),
                cli_exe,
                tray_exe,
                patcher_exe: Some(outer.join("bin").join("ag-patcher")),
                macos_app_bundle: Some(app_dir.to_path_buf()),
                macos_info_plist: Some(info_plist),
                is_cargo_target_dir,
                running_as_tray,
            });
        }
        return Ok(InstallLayout {
            install_root: app_dir.to_path_buf(),
            cli_exe,
            tray_exe,
            patcher_exe: None,
            macos_app_bundle: Some(app_dir.to_path_buf()),
            macos_info_plist: Some(info_plist),
            is_cargo_target_dir,
            running_as_tray,
        });
    }

    // Also detect `<root>/AgDeck.app/Contents/MacOS` when `current_exe` was passed without canonicalizing symlinks.
    let sibling_app_macos = exe_dir.join("AgDeck.app").join("Contents").join("MacOS");
    if !is_windows_naming && sibling_app_macos.is_dir() {
        let app_dir = exe_dir.join("AgDeck.app");
        return Ok(InstallLayout {
            install_root: exe_dir.to_path_buf(),
            cli_exe: sibling_app_macos.join("agdeck"),
            tray_exe: sibling_app_macos.join("agdeck-tray"),
            patcher_exe: Some(exe_dir.join("bin").join("ag-patcher")),
            macos_app_bundle: Some(app_dir.clone()),
            macos_info_plist: Some(app_dir.join("Contents").join("Info.plist")),
            is_cargo_target_dir,
            running_as_tray,
        });
    }

    // 2. Running from `<root>/bin/agdeck-tray(.exe)`.
    if running_as_tray {
        let in_bin_subdir = exe_dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("bin"));
        if in_bin_subdir
            && let Some(root) = exe_dir.parent()
            && (root.join(cli_filename).is_file() || !exe_dir.join(cli_filename).is_file())
        {
            return Ok(InstallLayout {
                install_root: root.to_path_buf(),
                cli_exe: root.join(cli_filename),
                tray_exe: exe_dir.join(tray_filename),
                patcher_exe: Some(exe_dir.join(patcher_filename)),
                macos_app_bundle: None,
                macos_info_plist: None,
                is_cargo_target_dir,
                running_as_tray: true,
            });
        }
        return Ok(InstallLayout {
            install_root: exe_dir.to_path_buf(),
            cli_exe: exe_dir.join(cli_filename),
            tray_exe: exe_dir.join(tray_filename),
            patcher_exe: Some(exe_dir.join(patcher_filename)),
            macos_app_bundle: None,
            macos_info_plist: None,
            is_cargo_target_dir,
            running_as_tray: true,
        });
    }

    // 3. Running from `agdeck(.exe)`: prefer standard `<root>/bin/` helper layout unless flat sibling exists.
    let bin_dir = exe_dir.join("bin");
    let flat_tray = exe_dir.join(tray_filename);
    let bin_tray = bin_dir.join(tray_filename);
    if !bin_tray.is_file() && flat_tray.is_file() {
        Ok(InstallLayout {
            install_root: exe_dir.to_path_buf(),
            cli_exe: exe_dir.join(cli_filename),
            tray_exe: flat_tray,
            patcher_exe: Some(exe_dir.join(patcher_filename)),
            macos_app_bundle: None,
            macos_info_plist: None,
            is_cargo_target_dir,
            running_as_tray: false,
        })
    } else {
        Ok(InstallLayout {
            install_root: exe_dir.to_path_buf(),
            cli_exe: exe_dir.join(cli_filename),
            tray_exe: bin_tray,
            patcher_exe: Some(bin_dir.join(patcher_filename)),
            macos_app_bundle: None,
            macos_info_plist: None,
            is_cargo_target_dir,
            running_as_tray: false,
        })
    }
}

fn is_stale_agdeck_backup_filename(name: &str) -> bool {
    if name.ends_with(".agdeck-old") {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    (lower.starts_with("agdeck.exe.")
        || lower.starts_with("agdeck-tray.exe.")
        || lower.starts_with("ag-patcher.exe."))
        && lower.ends_with(".old")
}

/// Best-effort cleanup of stale `.agdeck-old` / `agdeck*.exe.*.old` binaries left over from previous
/// Windows in-use self-updates. Never fails or deletes unrelated files.
pub fn cleanup_stale_old_binaries(current_exe: Option<&Path>) -> usize {
    let exe_buf = match current_exe {
        Some(p) => p.to_path_buf(),
        None => match std::env::current_exe() {
            Ok(p) => p,
            Err(_) => return 0,
        },
    };
    let Ok(layout) = detect_install_layout(&exe_buf) else {
        return 0;
    };
    let mut dirs = vec![layout.install_root.clone(), layout.install_root.join("bin")];
    if let Some(p) = layout.cli_exe.parent() {
        dirs.push(p.to_path_buf());
    }
    if let Some(p) = layout.tray_exe.parent() {
        dirs.push(p.to_path_buf());
    }
    dirs.sort();
    dirs.dedup();

    let mut removed = 0usize;
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(name_str) = fname.to_str() else {
                continue;
            };
            if is_stale_agdeck_backup_filename(name_str)
                && std::fs::remove_file(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

fn validate_safe_archive_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(RuntimeError::Update(
            "Archive contains NUL byte in entry path".into(),
        ));
    }
    let normalized = raw.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./");
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.starts_with('/') || trimmed.contains(':') {
        return Err(RuntimeError::Update(format!(
            "Archive contains unsafe absolute/drive path: {raw}"
        )));
    }
    for seg in trimmed.split('/') {
        if seg == ".." {
            return Err(RuntimeError::Update(format!(
                "Archive contains path traversal segment: {raw}"
            )));
        }
    }
    Ok(trimmed.to_string())
}

fn classify_payload_slot(clean_path: &str) -> Option<&'static str> {
    let base = clean_path.rsplit('/').next().unwrap_or(clean_path);
    match base {
        "agdeck" | "agdeck.exe" => Some("cli"),
        "agdeck-tray" | "agdeck-tray.exe" => Some("tray"),
        "ag-patcher" | "ag-patcher.exe" => Some("patcher"),
        "Info.plist" if clean_path.contains(".app/Contents/Info.plist") => Some("info_plist"),
        "LICENSE" => Some("doc:LICENSE"),
        "README.md" => Some("doc:README.md"),
        "README_EN.md" => Some("doc:README_EN.md"),
        _ => None,
    }
}

fn store_extracted_slot(
    out: &mut ExtractedReleasePayloads,
    slot: &str,
    bytes: Vec<u8>,
    total_extracted: &mut u64,
) -> Result<()> {
    *total_extracted = total_extracted.saturating_add(bytes.len() as u64);
    if *total_extracted > MAX_TOTAL_EXTRACTED_BYTES {
        return Err(RuntimeError::Update(
            "Release archive exceeded maximum extracted byte budget".into(),
        ));
    }
    match slot {
        "cli" => out.cli_bin = Some(bytes),
        "tray" => out.tray_bin = Some(bytes),
        "patcher" => out.patcher_bin = Some(bytes),
        "info_plist" => out.macos_info_plist = Some(bytes),
        _ if slot.starts_with("doc:") => {
            let doc_name = &slot[4..];
            if let Some(existing) = out.docs.iter_mut().find(|(n, _)| n == doc_name) {
                existing.1 = bytes;
            } else {
                out.docs.push((doc_name.to_string(), bytes));
            }
        }
        _ => {}
    }
    Ok(())
}

fn read_le_u16(data: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn read_le_u32(data: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

fn extract_zip_payloads(data: &[u8]) -> Result<ExtractedReleasePayloads> {
    if data.len() < 22 {
        return Err(RuntimeError::Update(
            "Invalid ZIP archive: file too small".into(),
        ));
    }
    let min_eocd = data.len().saturating_sub(65_535 + 22);
    let mut eocd_off = None;
    for pos in (min_eocd..=data.len() - 22).rev() {
        if data.get(pos..pos + 4) == Some(b"PK\x05\x06") {
            let comment_len = read_le_u16(data, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment_len == data.len() {
                eocd_off = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd_off.ok_or_else(|| {
        RuntimeError::Update("Invalid ZIP archive: End of Central Directory not found".into())
    })?;
    let total_entries = read_le_u16(data, eocd + 10)
        .ok_or_else(|| RuntimeError::Update("Corrupt ZIP EOCD entry count".into()))?
        as usize;
    let cd_size = read_le_u32(data, eocd + 12)
        .ok_or_else(|| RuntimeError::Update("Corrupt ZIP EOCD central directory size".into()))?
        as usize;
    let cd_offset = read_le_u32(data, eocd + 16)
        .ok_or_else(|| RuntimeError::Update("Corrupt ZIP EOCD central directory offset".into()))?
        as usize;

    if total_entries == usize::from(u16::MAX)
        || cd_size == u32::MAX as usize
        || cd_offset == u32::MAX as usize
    {
        return Err(RuntimeError::Update(
            "ZIP64 release archives are not expected for AgDeck bundles".into(),
        ));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd)
        .ok_or_else(|| RuntimeError::Update("Invalid ZIP central directory bounds".into()))?;

    let mut payloads = ExtractedReleasePayloads::default();
    let mut total_extracted = 0u64;
    let mut cursor = cd_offset;

    for _ in 0..total_entries {
        if cursor + 46 > cd_end || data.get(cursor..cursor + 4) != Some(b"PK\x01\x02") {
            return Err(RuntimeError::Update(
                "Invalid ZIP central directory file header".into(),
            ));
        }
        let flags = read_le_u16(data, cursor + 8).unwrap_or(0);
        if flags & 0x01 != 0 {
            return Err(RuntimeError::Update(
                "Encrypted ZIP entries are not supported".into(),
            ));
        }
        let method = read_le_u16(data, cursor + 10).unwrap_or(0);
        let expected_crc = read_le_u32(data, cursor + 16).unwrap_or(0);
        let comp_size = read_le_u32(data, cursor + 20).unwrap_or(0) as usize;
        let uncomp_size = read_le_u32(data, cursor + 24).unwrap_or(0) as usize;
        let name_len = read_le_u16(data, cursor + 28).unwrap_or(0) as usize;
        let extra_len = read_le_u16(data, cursor + 30).unwrap_or(0) as usize;
        let comment_len = read_le_u16(data, cursor + 32).unwrap_or(0) as usize;
        let ext_attr = read_le_u32(data, cursor + 38).unwrap_or(0);
        let local_off = read_le_u32(data, cursor + 42).unwrap_or(0) as usize;

        let name_end = cursor + 46 + name_len;
        let next_cursor = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&end| end <= cd_end)
            .ok_or_else(|| RuntimeError::Update("Truncated ZIP central directory entry".into()))?;
        let raw_name = std::str::from_utf8(&data[cursor + 46..name_end])
            .map_err(|_| RuntimeError::Update("ZIP entry filename is not valid UTF-8".into()))?;
        cursor = next_cursor;

        let clean_path = validate_safe_archive_path(raw_name)?;
        if clean_path.is_empty() || clean_path.ends_with('/') {
            continue;
        }
        // Skip Unix symlinks stored in ZIP (`S_IFLNK = 0o120000`).
        let unix_mode = (ext_attr >> 16) & 0o170000;
        if unix_mode == 0o120000 {
            continue;
        }
        let Some(slot) = classify_payload_slot(&clean_path) else {
            continue;
        };
        if uncomp_size as u64 > MAX_SINGLE_MEMBER_BYTES {
            return Err(RuntimeError::Update(format!(
                "ZIP member '{clean_path}' exceeds maximum allowed size ({uncomp_size} bytes)"
            )));
        }

        if local_off + 30 > cd_offset || data.get(local_off..local_off + 4) != Some(b"PK\x03\x04") {
            return Err(RuntimeError::Update(format!(
                "Invalid ZIP local file header for '{clean_path}'"
            )));
        }
        let local_name_len = read_le_u16(data, local_off + 26).unwrap_or(0) as usize;
        let local_extra_len = read_le_u16(data, local_off + 28).unwrap_or(0) as usize;
        let data_start = local_off
            .checked_add(30)
            .and_then(|v| v.checked_add(local_name_len))
            .and_then(|v| v.checked_add(local_extra_len))
            .ok_or_else(|| RuntimeError::Update("ZIP local header offset overflow".into()))?;
        let data_end = data_start
            .checked_add(comp_size)
            .filter(|&end| end <= cd_offset)
            .ok_or_else(|| {
                RuntimeError::Update(format!("Truncated ZIP payload for '{clean_path}'"))
            })?;
        let comp_slice = &data[data_start..data_end];

        let decoded = match method {
            0 => comp_slice.to_vec(),
            8 => {
                let mut decoder = DeflateDecoder::new(comp_slice).take(MAX_SINGLE_MEMBER_BYTES + 1);
                let mut buf = Vec::with_capacity(uncomp_size.min(16 * 1024 * 1024));
                decoder.read_to_end(&mut buf).map_err(|e| {
                    RuntimeError::Update(format!(
                        "Deflate decompression failed for '{clean_path}': {e}"
                    ))
                })?;
                buf
            }
            other => {
                return Err(RuntimeError::Update(format!(
                    "Unsupported ZIP compression method {other} for '{clean_path}'"
                )));
            }
        };

        if decoded.len() != uncomp_size {
            return Err(RuntimeError::Update(format!(
                "ZIP uncompressed size mismatch for '{clean_path}': expected {uncomp_size}, got {}",
                decoded.len()
            )));
        }
        let actual_crc = crc32fast::hash(&decoded);
        if actual_crc != expected_crc {
            return Err(RuntimeError::Update(format!(
                "ZIP CRC-32 mismatch for '{clean_path}': expected {expected_crc:#010x}, got {actual_crc:#010x}"
            )));
        }
        store_extracted_slot(&mut payloads, slot, decoded, &mut total_extracted)?;
    }

    Ok(payloads)
}

fn parse_tar_octal_or_binary(field: &[u8]) -> Result<u64> {
    if field.is_empty() {
        return Ok(0);
    }
    // GNU base-256 (binary) extension for large fields.
    if field[0] & 0x80 != 0 {
        let mut val = 0u64;
        for (idx, &b) in field.iter().enumerate() {
            let masked = if idx == 0 { b & 0x7f } else { b };
            val = val
                .checked_shl(8)
                .and_then(|v| v.checked_add(u64::from(masked)))
                .ok_or_else(|| RuntimeError::Update("TAR binary size field overflow".into()))?;
        }
        return Ok(val);
    }
    let trimmed = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    let s = std::str::from_utf8(&trimmed)
        .map_err(|_| RuntimeError::Update("Invalid TAR numeric header field".into()))?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8)
        .map_err(|_| RuntimeError::Update(format!("Invalid octal TAR field '{s}'")))
}

fn read_exact_or_eof<R: Read>(reader: &mut R, mut buf: &mut [u8]) -> Result<bool> {
    let total = buf.len();
    let mut read_so_far = 0usize;
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(false);
                }
                return Err(RuntimeError::Update(format!(
                    "Unexpected EOF inside TAR stream (read {read_so_far} of {total} bytes)"
                )));
            }
            Ok(n) => {
                read_so_far += n;
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(RuntimeError::Update(format!(
                    "Failed decompressing TAR.GZ stream: {e}"
                )));
            }
        }
    }
    Ok(true)
}

fn discard_exact<R: Read>(reader: &mut R, mut count: u64) -> Result<()> {
    let mut scratch = [0u8; 8192];
    while count > 0 {
        let chunk = (count as usize).min(scratch.len());
        if !read_exact_or_eof(reader, &mut scratch[..chunk])? {
            return Err(RuntimeError::Update(
                "Unexpected EOF while skipping TAR entry payload".into(),
            ));
        }
        count -= chunk as u64;
    }
    Ok(())
}

fn parse_pax_path_override(pax_bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(pax_bytes).ok()?;
    let mut rest = text;
    let mut found = None;
    while !rest.is_empty() {
        let space_idx = rest.find(' ')?;
        let rec_len: usize = rest[..space_idx].parse().ok()?;
        if rec_len == 0 || rec_len > rest.len() {
            break;
        }
        let record = &rest[space_idx + 1..rec_len];
        rest = &rest[rec_len..];
        let trimmed = record.strip_suffix('\n').unwrap_or(record);
        if let Some(val) = trimmed.strip_prefix("path=") {
            found = Some(val.to_string());
        }
    }
    found
}

fn extract_tar_gz_payloads(data: &[u8]) -> Result<ExtractedReleasePayloads> {
    let mut gz = GzDecoder::new(data);
    let mut payloads = ExtractedReleasePayloads::default();
    let mut total_extracted = 0u64;
    let mut next_long_name: Option<String> = None;
    let mut next_pax_path: Option<String> = None;
    let mut header = [0u8; 512];

    while read_exact_or_eof(&mut gz, &mut header)? {
        if header.iter().all(|&b| b == 0) {
            break;
        }

        // Verify TAR 512-byte header checksum (supports both unsigned and legacy signed tar sums).
        let stored_sum = parse_tar_octal_or_binary(&header[148..156])?;
        let mut unsigned_sum = 0u64;
        let mut signed_sum = 0i64;
        for (i, &b) in header.iter().enumerate() {
            let eff = if (148..156).contains(&i) { b' ' } else { b };
            unsigned_sum += u64::from(eff);
            signed_sum += i64::from(eff as i8);
        }
        if stored_sum != unsigned_sum && stored_sum != (signed_sum.max(0) as u64) {
            return Err(RuntimeError::Update(format!(
                "Corrupt TAR header checksum (expected {stored_sum}, computed {unsigned_sum})"
            )));
        }

        let size = parse_tar_octal_or_binary(&header[124..136])?;
        let padded = size.div_ceil(512).saturating_mul(512);
        let pad_tail = padded.saturating_sub(size);
        let typeflag = header[156];

        if typeflag == b'L' {
            if size > 16 * 1024 {
                return Err(RuntimeError::Update(
                    "TAR GNU LongLink path exceeds 16 KiB".into(),
                ));
            }
            let mut raw = vec![0u8; size as usize];
            read_exact_or_eof(&mut gz, &mut raw)?;
            discard_exact(&mut gz, pad_tail)?;
            let nul_trimmed = raw.into_iter().take_while(|&b| b != 0).collect::<Vec<u8>>();
            next_long_name = Some(String::from_utf8(nul_trimmed).map_err(|_| {
                RuntimeError::Update("TAR GNU LongLink filename is not UTF-8".into())
            })?);
            continue;
        }
        if typeflag == b'x' || typeflag == b'g' {
            if size > 64 * 1024 {
                return Err(RuntimeError::Update(
                    "TAR PAX extended header exceeds 64 KiB".into(),
                ));
            }
            let mut raw = vec![0u8; size as usize];
            read_exact_or_eof(&mut gz, &mut raw)?;
            discard_exact(&mut gz, pad_tail)?;
            if typeflag == b'x'
                && let Some(p) = parse_pax_path_override(&raw)
            {
                next_pax_path = Some(p);
            }
            continue;
        }
        if typeflag == b'K' {
            discard_exact(&mut gz, padded)?;
            continue;
        }

        let raw_path = if let Some(p) = next_pax_path.take() {
            next_long_name = None;
            p
        } else if let Some(p) = next_long_name.take() {
            p
        } else {
            let name_bytes = header[0..100]
                .iter()
                .copied()
                .take_while(|&b| b != 0)
                .collect::<Vec<u8>>();
            let name_str = std::str::from_utf8(&name_bytes).map_err(|_| {
                RuntimeError::Update("TAR entry filename is not valid UTF-8".into())
            })?;
            let is_ustar = header.get(257..262) == Some(b"ustar");
            if is_ustar {
                let prefix_bytes = header[345..500]
                    .iter()
                    .copied()
                    .take_while(|&b| b != 0)
                    .collect::<Vec<u8>>();
                let prefix_str = std::str::from_utf8(&prefix_bytes).map_err(|_| {
                    RuntimeError::Update("TAR entry USTAR prefix is not valid UTF-8".into())
                })?;
                if !prefix_str.is_empty() {
                    format!("{prefix_str}/{name_str}")
                } else {
                    name_str.to_string()
                }
            } else {
                name_str.to_string()
            }
        };

        let clean_path = validate_safe_archive_path(&raw_path)?;
        let is_regular_file = typeflag == b'0' || typeflag == 0;
        if !is_regular_file || clean_path.is_empty() || clean_path.ends_with('/') {
            discard_exact(&mut gz, padded)?;
            continue;
        }
        let Some(slot) = classify_payload_slot(&clean_path) else {
            discard_exact(&mut gz, padded)?;
            continue;
        };
        if size > MAX_SINGLE_MEMBER_BYTES {
            return Err(RuntimeError::Update(format!(
                "TAR member '{clean_path}' exceeds maximum allowed size ({size} bytes)"
            )));
        }

        let mut buf = vec![0u8; size as usize];
        read_exact_or_eof(&mut gz, &mut buf)?;
        discard_exact(&mut gz, pad_tail)?;
        store_extracted_slot(&mut payloads, slot, buf, &mut total_extracted)?;
    }

    Ok(payloads)
}

fn validate_executable_magic(bytes: &[u8], label: &str, target_os: &str) -> Result<()> {
    if bytes.len() < 64 {
        return Err(RuntimeError::Update(format!(
            "Extracted '{label}' binary is unexpectedly small ({} bytes)",
            bytes.len()
        )));
    }
    let valid = match target_os {
        "windows" => &bytes[..2] == b"MZ",
        "linux" => &bytes[..4] == b"\x7fELF",
        "macos" => matches!(
            bytes[..4],
            [0xCF, 0xFA, 0xED, 0xFE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
                | [0xCA, 0xFE, 0xBA, 0xBF]
                | [0xBF, 0xBA, 0xFE, 0xCA]
        ),
        _ => true,
    };
    if !valid {
        return Err(RuntimeError::Update(format!(
            "Extracted '{label}' binary failed {target_os} executable magic verification"
        )));
    }
    Ok(())
}

fn verify_directory_writable(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| {
        RuntimeError::Update(format!(
            "Cannot create or write installation directory '{}': {e}",
            dir.display()
        ))
    })?;
    let probe = dir.join(format!(".agupd-permcheck-{}", uuid::Uuid::new_v4()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(e) => Err(RuntimeError::Update(format!(
            "Installation directory '{}' is not writable ({e})",
            dir.display()
        ))),
    }
}

#[cfg(windows)]
fn move_file_windows_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    if let Ok(meta) = std::fs::metadata(dst)
        && meta.permissions().readonly()
    {
        let mut perms = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(dst, perms);
    }

    let src_w: Vec<u16> = src
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_w: Vec<u16> = dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut last_err = None;
    for attempt in 0..3 {
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        last_err = Some(err);
        if attempt < 2 {
            std::thread::sleep(Duration::from_millis(120));
        }
    }
    Err(last_err.unwrap_or_else(std::io::Error::last_os_error))
}

struct StagedTarget {
    dst: PathBuf,
    staged: PathBuf,
}

struct CommittedTarget {
    dst: PathBuf,
    backup: Option<PathBuf>,
}

fn rollback_committed_targets(committed: &[CommittedTarget]) {
    for item in committed.iter().rev() {
        match item.backup.as_ref() {
            Some(bak) if bak.exists() => {
                #[cfg(windows)]
                {
                    let _ = move_file_windows_atomic(bak, &item.dst);
                }
                #[cfg(not(windows))]
                {
                    let _ = std::fs::rename(bak, &item.dst);
                }
            }
            None => {
                let _ = std::fs::remove_file(&item.dst);
            }
            _ => {}
        }
    }
}

#[cfg(target_os = "macos")]
fn adhoc_codesign_macos(path: &Path, deep: bool) -> Option<String> {
    use std::process::{Command, Stdio};
    let _ = Command::new("/usr/bin/xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let mut cmd = Command::new("/usr/bin/codesign");
    cmd.arg("--force");
    if deep {
        cmd.arg("--deep");
    }
    let out = cmd
        .args(["--sign", "-"])
        .arg(path)
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if !o.status.success() => Some(format!(
            "macOS codesign warning for {}: {}",
            path.display(),
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Some(format!(
            "macOS codesign spawn warning for {}: {e}",
            path.display()
        )),
        _ => None,
    }
}

#[cfg(unix)]
fn atomic_refresh_unix_symlink(target_rel: &Path, link_path: &Path) -> std::io::Result<()> {
    if let Some(parent) = link_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_link = link_path.with_file_name(format!(
        ".{}.agupd-link-{}",
        link_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("link"),
        uuid::Uuid::new_v4()
    ));
    std::os::unix::fs::symlink(target_rel, &tmp_link)?;
    if let Err(e) = std::fs::rename(&tmp_link, link_path) {
        let _ = std::fs::remove_file(&tmp_link);
        return Err(e);
    }
    Ok(())
}

/// Extract, validate, and transactionally install an archive (`agdeck-*.zip` or `agdeck-*.tar.gz`)
/// into `layout`, automatically rolling back all files if any swap step fails.
pub fn apply_release_archive_bytes(
    archive_name: &str,
    archive_bytes: &[u8],
    layout: &InstallLayout,
    target_os: &str,
) -> Result<(Vec<PathBuf>, Vec<String>)> {
    let lower_name = archive_name.to_ascii_lowercase();
    let payloads = if lower_name.ends_with(".zip") {
        extract_zip_payloads(archive_bytes)?
    } else if lower_name.ends_with(".tar.gz") || lower_name.ends_with(".tgz") {
        extract_tar_gz_payloads(archive_bytes)?
    } else {
        return Err(RuntimeError::Update(format!(
            "Unsupported release archive format: '{archive_name}' (expected .zip or .tar.gz)"
        )));
    };

    let cli_bytes = payloads.cli_bin.as_ref().ok_or_else(|| {
        RuntimeError::Update(format!(
            "Release archive '{archive_name}' is missing required 'agdeck' executable"
        ))
    })?;
    let tray_bytes = payloads.tray_bin.as_ref().ok_or_else(|| {
        RuntimeError::Update(format!(
            "Release archive '{archive_name}' is missing required 'agdeck-tray' helper executable"
        ))
    })?;
    validate_executable_magic(cli_bytes, "agdeck", target_os)?;
    validate_executable_magic(tray_bytes, "agdeck-tray", target_os)?;
    if let Some(patcher_bytes) = payloads.patcher_bin.as_ref() {
        validate_executable_magic(patcher_bytes, "ag-patcher", target_os)?;
    }

    let mut plan: Vec<(PathBuf, &[u8], bool)> = vec![
        (layout.cli_exe.clone(), cli_bytes.as_slice(), true),
        (layout.tray_exe.clone(), tray_bytes.as_slice(), true),
    ];
    if let (Some(patcher_dst), Some(patcher_bytes)) =
        (layout.patcher_exe.as_ref(), payloads.patcher_bin.as_ref())
    {
        plan.push((patcher_dst.clone(), patcher_bytes.as_slice(), true));
    }
    if let (Some(plist_dst), Some(plist_bytes)) = (
        layout.macos_info_plist.as_ref(),
        payloads.macos_info_plist.as_ref(),
    ) {
        plan.push((plist_dst.clone(), plist_bytes.as_slice(), false));
    }
    for (doc_name, doc_bytes) in &payloads.docs {
        let doc_dst = layout.install_root.join(doc_name);
        if doc_dst.is_file() {
            plan.push((doc_dst, doc_bytes.as_slice(), false));
        }
    }

    // Pre-check directory writability before writing anything.
    let mut parent_dirs: Vec<PathBuf> = plan
        .iter()
        .filter_map(|(dst, _, _)| dst.parent().map(Path::to_path_buf))
        .collect();
    parent_dirs.sort();
    parent_dirs.dedup();
    for dir in &parent_dirs {
        verify_directory_writable(dir)?;
    }

    // Phase 1: Stage every payload into a sibling temp file on the target filesystem and fsync.
    let batch_id = uuid::Uuid::new_v4();
    let mut staged_list: Vec<StagedTarget> = Vec::with_capacity(plan.len());
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut warnings = Vec::new();

    let stage_result = (|| -> Result<()> {
        for (dst, bytes, is_exec) in &plan {
            let _ = is_exec;
            let parent = dst.parent().ok_or_else(|| {
                RuntimeError::Update(format!("Target path has no parent: {}", dst.display()))
            })?;
            let fname = dst
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("agdeck-bin");
            let staged_path = parent.join(format!(".{fname}.agupd-stage-{batch_id}"));

            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(if *is_exec { 0o755 } else { 0o644 });
            }
            let mut f = opts.open(&staged_path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if *is_exec { 0o755 } else { 0o644 };
                std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(mode))?;
            }
            #[cfg(target_os = "macos")]
            if *is_exec && let Some(w) = adhoc_codesign_macos(&staged_path, false) {
                warnings.push(w);
            }

            staged_list.push(StagedTarget {
                dst: dst.clone(),
                staged: staged_path,
            });
        }
        Ok(())
    })();

    if let Err(err) = stage_result {
        for item in &staged_list {
            let _ = std::fs::remove_file(&item.staged);
        }
        return Err(err);
    }

    // Phase 2: Atomic swap with rollback protection (supports replacing the currently running binary).
    let mut committed: Vec<CommittedTarget> = Vec::with_capacity(staged_list.len());
    for (idx, item) in staged_list.iter().enumerate() {
        let parent = item.dst.parent().unwrap_or_else(|| Path::new("."));
        let fname = item
            .dst
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("agdeck-bin");
        let dst_exists = std::fs::symlink_metadata(&item.dst).is_ok();

        let swap_res: std::io::Result<Option<PathBuf>> = (|| {
            #[cfg(windows)]
            {
                if dst_exists {
                    let bak = parent.join(format!(".{fname}.agupd-bak-{batch_id}.agdeck-old"));
                    move_file_windows_atomic(&item.dst, &bak)?;
                    if let Err(e) = move_file_windows_atomic(&item.staged, &item.dst) {
                        let _ = move_file_windows_atomic(&bak, &item.dst);
                        return Err(e);
                    }
                    Ok(Some(bak))
                } else {
                    move_file_windows_atomic(&item.staged, &item.dst)?;
                    Ok(None)
                }
            }
            #[cfg(not(windows))]
            {
                let bak = if dst_exists {
                    let b = parent.join(format!(".{fname}.agupd-bak-{batch_id}.agdeck-old"));
                    if std::fs::hard_link(&item.dst, &b).is_err() {
                        std::fs::copy(&item.dst, &b)?;
                    }
                    Some(b)
                } else {
                    None
                };
                if let Err(e) = std::fs::rename(&item.staged, &item.dst) {
                    if let Some(ref b) = bak {
                        let _ = std::fs::remove_file(b);
                    }
                    return Err(e);
                }
                Ok(bak)
            }
        })();

        match swap_res {
            Ok(backup) => {
                committed.push(CommittedTarget {
                    dst: item.dst.clone(),
                    backup,
                });
            }
            Err(io_err) => {
                rollback_committed_targets(&committed);
                for rem in &staged_list[idx..] {
                    let _ = std::fs::remove_file(&rem.staged);
                }
                return Err(RuntimeError::Update(format!(
                    "Failed replacing '{}': {io_err} (all changes rolled back)",
                    item.dst.display()
                )));
            }
        }
    }

    // Phase 3: Best-effort cleanup of backup files (running Windows `.exe` backups stay until next launch).
    for item in &committed {
        if let Some(ref bak) = item.backup {
            let _ = std::fs::remove_file(bak);
        }
    }

    // Phase 4: On macOS `.app` layouts, refresh bundle signature and convenience entry symlinks if present.
    #[cfg(target_os = "macos")]
    if let Some(ref app_dir) = layout.macos_app_bundle {
        if let Some(w) = adhoc_codesign_macos(app_dir, true) {
            warnings.push(w);
        }
        if layout.install_root != *app_dir {
            let cli_link = layout.install_root.join("agdeck");
            if cli_link.symlink_metadata().is_ok() {
                let _ = atomic_refresh_unix_symlink(
                    Path::new("AgDeck.app/Contents/MacOS/agdeck"),
                    &cli_link,
                );
            }
            let tray_link = layout.install_root.join("bin").join("agdeck-tray");
            if tray_link.symlink_metadata().is_ok() {
                let _ = atomic_refresh_unix_symlink(
                    Path::new("../AgDeck.app/Contents/MacOS/agdeck-tray"),
                    &tray_link,
                );
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = atomic_refresh_unix_symlink;

    let replaced_files = committed.into_iter().map(|c| c.dst).collect();
    Ok((replaced_files, warnings))
}

fn download_safe_url_once(
    initial_url: &str,
    proxy_url: Option<&str>,
    timeout_secs: u64,
    max_bytes: u64,
) -> std::result::Result<(u16, Vec<u8>), String> {
    if !is_safe_asset_url(initial_url) {
        return Err(format!("Blocked untrusted download URL: {initial_url}"));
    }
    let mut builder = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(timeout_secs)))
        .http_status_as_error(false)
        .max_redirects(0);
    if let Some(p) = proxy_url {
        let proxy = ureq::Proxy::new(p).map_err(|e| format!("Invalid proxy URL {p}: {e}"))?;
        builder = builder.proxy(Some(proxy));
    }
    let agent: ureq::Agent = builder.build().into();

    let mut current_url = initial_url.to_string();
    for _hop in 0..=5 {
        // Deliberately omit `Authorization` so cross-origin redirects to GitHub's presigned
        // CDN URLs (`objects.githubusercontent.com` / `release-assets.githubusercontent.com`)
        // never fail with HTTP 400 InvalidArgument or leak tokens.
        let mut resp = agent
            .get(&current_url)
            .header("User-Agent", &format!("AgDeck/{CURRENT_VERSION}"))
            .call()
            .map_err(|e| format!("{e}"))?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| "Redirect response missing Location header".to_string())?;
            let resolved = match url::Url::parse(loc) {
                Ok(u) => u.to_string(),
                Err(_) => url::Url::parse(&current_url)
                    .and_then(|base| base.join(loc))
                    .map(|u| u.to_string())
                    .map_err(|e| format!("Invalid redirect Location '{loc}': {e}"))?,
            };
            if !is_safe_asset_url(&resolved) {
                return Err(format!(
                    "Blocked unsafe redirect target during update download: {resolved}"
                ));
            }
            current_url = resolved;
            continue;
        }
        if status != 200 {
            return Ok((status, Vec::new()));
        }
        let mut buf = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(max_bytes + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed reading download body: {e}"))?;
        if buf.len() as u64 > max_bytes {
            return Err(format!(
                "Downloaded payload exceeded safety limit of {max_bytes} bytes"
            ));
        }
        return Ok((200, buf));
    }
    Err("Too many HTTP redirects while downloading Release asset".into())
}

fn download_with_proxy_fallback(
    url: &str,
    config: &AppConfig,
    timeout_proxy_secs: u64,
    timeout_direct_secs: u64,
    max_bytes: u64,
) -> Result<(u16, Vec<u8>, String)> {
    let ctx = resolve_client_context(&config.proxy);
    let local_proxy = win_tcp::is_local_port_open(ctx.mixed_port, 200)
        .then(|| format!("http://127.0.0.1:{}", ctx.mixed_port));

    let attempts: Vec<(Option<String>, u64)> = match local_proxy {
        Some(p) => vec![(Some(p), timeout_proxy_secs), (None, timeout_direct_secs)],
        None => vec![(None, timeout_proxy_secs)],
    };

    let mut last_err = String::new();
    for (proxy_opt, timeout_secs) in attempts {
        let via = proxy_opt.clone().unwrap_or_else(|| "direct".into());
        match download_safe_url_once(url, proxy_opt.as_deref(), timeout_secs, max_bytes) {
            Ok((200, bytes)) => return Ok((200, bytes, via)),
            Ok((404, _)) => return Ok((404, Vec::new(), via)),
            Ok((status, _)) => {
                last_err = format!("GitHub Release asset download returned HTTP {status} ({via})");
            }
            Err(e) => {
                last_err = format!("{e} ({via})");
            }
        }
    }
    Err(RuntimeError::Update(last_err))
}

fn resolve_expected_sha256(
    info: &UpdateCheckCache,
    asset: &ReleaseAssetInfo,
    config: &AppConfig,
) -> Result<Option<String>> {
    if let Some(ref digest_hex) = asset.sha256 {
        return Ok(Some(digest_hex.clone()));
    }

    let sums_url = if let Some(sums_asset) = info.assets.iter().find(|a| {
        (a.name.eq_ignore_ascii_case("SHA256SUMS.txt") || a.name.eq_ignore_ascii_case("SHA256SUMS"))
            && is_safe_asset_url(&a.download_url)
    }) {
        Some(sums_asset.download_url.clone())
    } else if info.assets.is_empty()
        && let Some(tag) = info
            .latest_tag
            .as_deref()
            .map(str::trim)
            .filter(|t| is_safe_release_tag(t))
    {
        let synthesized =
            format!("https://github.com/{GITHUB_REPO}/releases/download/{tag}/SHA256SUMS.txt");
        is_safe_asset_url(&synthesized).then_some(synthesized)
    } else {
        None
    };

    let Some(url) = sums_url else {
        return Ok(None);
    };

    let (status, bytes, _) =
        download_with_proxy_fallback(&url, config, 20, 15, MAX_SHA256SUMS_BYTES)?;
    if status == 404 {
        return Ok(None);
    }
    let sums_text = String::from_utf8(bytes)
        .map_err(|_| RuntimeError::Update("Release SHA256SUMS.txt is not valid UTF-8".into()))?;
    let hash = parse_sha256sums_for_asset(&sums_text, &asset.name).ok_or_else(|| {
        RuntimeError::Update(format!(
            "Release SHA256SUMS.txt does not contain an entry for '{}'",
            asset.name
        ))
    })?;
    Ok(Some(hash))
}

/// Automatically check GitHub Releases (`ZyphrZero/AgDeck`), download the matching platform
/// archive, verify its SHA-256 checksum & executable headers, and atomically replace the local
/// AgDeck binaries (`agdeck`, `agdeck-tray`, `ag-patcher`) with full rollback on failure.
pub fn apply_github_release_update(
    paths: &AppPaths,
    config: &AppConfig,
    opts: &UpdateApplyOptions,
) -> Result<UpdateApplyReport> {
    let current_exe = match opts.override_current_exe.as_ref() {
        Some(p) => p.clone(),
        None => std::env::current_exe().map_err(|e| {
            RuntimeError::Update(format!("Unable to resolve current executable path: {e}"))
        })?,
    };
    let _ = cleanup_stale_old_binaries(Some(&current_exe));

    let layout = detect_install_layout(&current_exe)?;
    if layout.is_cargo_target_dir && !opts.allow_cargo_dir {
        return Err(RuntimeError::Update(format!(
            "Current binary is running inside Cargo build directory '{}'. Run update from a packaged AgDeck folder (e.g. dist/AgDeck) or pass --force.",
            layout.install_root.display()
        )));
    }
    verify_directory_writable(&layout.install_root)?;
    if let Some(tray_parent) = layout.tray_exe.parent() {
        verify_directory_writable(tray_parent)?;
    }

    // Always query live GitHub Release metadata before applying an update.
    let info = check_github_release_update(paths, config, true)?;
    if info.no_release_yet {
        return Err(RuntimeError::Update(format!(
            "Repository {GITHUB_REPO} has no published stable Release yet"
        )));
    }
    let target_version = info.latest_version.clone().ok_or_else(|| {
        RuntimeError::Update("Latest GitHub Release metadata is missing version".into())
    })?;
    let target_tag = info
        .display_latest_label()
        .unwrap_or_else(|| format!("v{target_version}"));

    if !info.has_available_update() && !opts.force_reinstall {
        return Ok(UpdateApplyReport {
            updated: false,
            previous_version: CURRENT_VERSION.to_string(),
            target_version,
            target_tag,
            release_url: info.release_url,
            asset_name: None,
            asset_size: 0,
            sha256: None,
            sha256_verified: false,
            via_proxy: info.via_proxy,
            install_root: layout.install_root,
            cli_exe: layout.cli_exe,
            tray_exe: layout.tray_exe,
            replaced_files: Vec::new(),
            tray_was_running: crate::tray::is_tray_running(paths),
            tray_restarted: false,
            warnings: Vec::new(),
        });
    }

    let asset = select_platform_release_asset(&info)?;
    let expected_sha256 = resolve_expected_sha256(&info, &asset, config)?;

    let (status, archive_bytes, via_proxy) = download_with_proxy_fallback(
        &asset.download_url,
        config,
        120,
        90,
        MAX_RELEASE_ARCHIVE_BYTES,
    )?;
    if status != 200 {
        return Err(RuntimeError::Update(format!(
            "Release archive '{}' was not found at '{}'",
            asset.name, asset.download_url
        )));
    }
    if asset.size > 0 && archive_bytes.len() as u64 != asset.size {
        return Err(RuntimeError::Update(format!(
            "Downloaded size mismatch for '{}': expected {} bytes, received {} bytes",
            asset.name,
            asset.size,
            archive_bytes.len()
        )));
    }

    let actual_sha256 = sha256_hex(&archive_bytes);
    let mut pre_warnings = Vec::new();
    let sha256_verified = if let Some(ref expected) = expected_sha256 {
        if !actual_sha256.eq_ignore_ascii_case(expected) {
            return Err(RuntimeError::Update(format!(
                "SHA-256 verification failed for '{}': expected {expected}, got {actual_sha256}",
                asset.name
            )));
        }
        true
    } else {
        pre_warnings.push(format!(
            "Release '{target_tag}' did not publish SHA256SUMS.txt or asset digest; verified archive CRC-32 and binary headers only."
        ));
        false
    };

    // Serialize binary replacement across processes sharing the same data root.
    let _proc_lock = app_core::acquire_process_lock(paths)?;

    let tray_was_running = crate::tray::is_tray_running(paths);
    if !layout.running_as_tray
        && tray_was_running
        && let Err(e) = crate::tray::stop_tray_helper(paths)
    {
        pre_warnings.push(format!(
            "Could not stop running tray helper prior to swap: {e}"
        ));
    }

    let (replaced_files, mut swap_warnings) =
        apply_release_archive_bytes(&asset.name, &archive_bytes, &layout, std::env::consts::OS)?;
    pre_warnings.append(&mut swap_warnings);

    // Update cached metadata so immediate status reads see the newly installed version.
    let mut updated_cache = info.clone();
    updated_cache.current_version = target_version.clone();
    updated_cache.has_update = false;
    updated_cache.last_error = None;
    let _ = updated_cache.save(paths);

    let mut tray_restarted = false;
    if !layout.running_as_tray && opts.restart_tray && tray_was_running {
        match crate::tray::start_tray_from_exe(
            &layout.tray_exe,
            paths,
            opts.custom_data_dir.as_deref(),
            true,
        ) {
            Ok(()) => {
                tray_restarted = true;
            }
            Err(e) => {
                pre_warnings.push(format!(
                    "Binaries updated, but failed to auto-restart system tray helper: {e}"
                ));
            }
        }
    }

    app_core::append_runtime_log(
        paths,
        &format!(
            "INFO auto-updated AgDeck v{} -> {} (asset={}, sha256={}, verified={}, via={}, files={})",
            CURRENT_VERSION,
            target_tag,
            asset.name,
            actual_sha256,
            sha256_verified,
            via_proxy,
            replaced_files.len()
        ),
    );

    Ok(UpdateApplyReport {
        updated: true,
        previous_version: CURRENT_VERSION.to_string(),
        target_version,
        target_tag,
        release_url: info.release_url,
        asset_name: Some(asset.name),
        asset_size: archive_bytes.len() as u64,
        sha256: Some(actual_sha256),
        sha256_verified,
        via_proxy: Some(via_proxy),
        install_root: layout.install_root,
        cli_exe: layout.cli_exe,
        tray_exe: layout.tray_exe,
        replaced_files,
        tray_was_running,
        tray_restarted,
        warnings: pre_warnings,
    })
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

    fn build_test_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;

        let mut out = Vec::new();
        let mut cd = Vec::new();

        for (name, raw, deflate) in entries {
            let local_off = out.len() as u32;
            let crc = crc32fast::hash(raw);
            let (method, payload): (u16, Vec<u8>) = if *deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(raw).unwrap();
                (8, enc.finish().unwrap())
            } else {
                (0, raw.to_vec())
            };
            let name_bytes = name.as_bytes();

            // Local file header
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&payload);

            // Central directory header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_off = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // End of central directory
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn append_tar_entry(tar: &mut Vec<u8>, path: &str, typeflag: u8, payload: &[u8]) {
        let mut hdr = [0u8; 512];
        let name_bytes = path.as_bytes();
        assert!(name_bytes.len() <= 100);
        hdr[..name_bytes.len()].copy_from_slice(name_bytes);
        hdr[100..108].copy_from_slice(b"0000755\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_octal = format!("{:011o}\0", payload.len());
        hdr[124..136].copy_from_slice(size_octal.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let sum_str = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(sum_str.as_bytes());

        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(payload);
        let rem = payload.len() % 512;
        if rem != 0 {
            tar.resize(tar.len() + (512 - rem), 0);
        }
    }

    fn build_test_tar_gz(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let mut tar = Vec::new();
        for (path, tf, data) in entries {
            append_tar_entry(&mut tar, path, *tf, data);
        }
        tar.resize(tar.len() + 1024, 0);
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar).unwrap();
        gz.finish().unwrap()
    }

    fn fake_binary(magic: &[u8], tag: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(128);
        v.extend_from_slice(magic);
        v.extend_from_slice(tag);
        if v.len() < 96 {
            v.resize(96, 0x90);
        }
        v
    }

    #[test]
    fn selects_platform_assets_excludes_standalone_patcher_and_synthesizes_redirect_fallback() {
        let assets = vec![
            ReleaseAssetInfo {
                name: "ag-patcher-linux-x64.tar.gz".into(),
                download_url: "https://github.com/ZyphrZero/AgDeck/releases/download/v0.3.0/ag-patcher-linux-x64.tar.gz".into(),
                size: 100,
                sha256: None,
            },
            ReleaseAssetInfo {
                name: "agdeck-linux-x64.tar.gz".into(),
                download_url: "https://github.com/ZyphrZero/AgDeck/releases/download/v0.3.0/agdeck-linux-x64.tar.gz".into(),
                size: 200,
                sha256: None,
            },
            ReleaseAssetInfo {
                name: "agdeck-windows-x64.zip".into(),
                download_url: "https://github.com/ZyphrZero/AgDeck/releases/download/v0.3.0/agdeck-windows-x64.zip".into(),
                size: 300,
                sha256: Some("a".repeat(64)),
            },
            ReleaseAssetInfo {
                name: "agdeck-macos-universal.tar.gz".into(),
                download_url: "https://github.com/ZyphrZero/AgDeck/releases/download/v0.3.0/agdeck-macos-universal.tar.gz".into(),
                size: 400,
                sha256: None,
            },
        ];

        let linux =
            select_release_asset_for_target(&assets, Some("v0.3.0"), "linux", "x86_64").unwrap();
        assert_eq!(linux.name, "agdeck-linux-x64.tar.gz");

        let win =
            select_release_asset_for_target(&assets, Some("v0.3.0"), "windows", "x86_64").unwrap();
        assert_eq!(win.name, "agdeck-windows-x64.zip");
        assert_eq!(win.sha256.as_deref(), Some("a".repeat(64).as_str()));

        // macOS arm64 falls back to universal tarball when dedicated arm64 asset is absent.
        let mac =
            select_release_asset_for_target(&assets, Some("v0.3.0"), "macos", "aarch64").unwrap();
        assert_eq!(mac.name, "agdeck-macos-universal.tar.gz");

        // Rate-limited web redirect fallback (`assets` empty) synthesizes deterministic URL.
        let synth =
            select_release_asset_for_target(&[], Some("v0.3.1"), "windows", "x86_64").unwrap();
        assert_eq!(synth.name, "agdeck-windows-x64.zip");
        assert_eq!(
            synth.download_url,
            "https://github.com/ZyphrZero/AgDeck/releases/download/v0.3.1/agdeck-windows-x64.zip"
        );

        // Reject unsafe or unparseable tags in fallback synthesis.
        assert!(
            select_release_asset_for_target(&[], Some("../v0.3.1"), "windows", "x86_64").is_err()
        );
        assert!(
            select_release_asset_for_target(&[], Some("v0.3.1/evil"), "windows", "x86_64").is_err()
        );
    }

    #[test]
    fn parses_sha256sums_and_github_asset_digest() {
        let h1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let h2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let sums = format!(
            "# Generated by CI\n{h1}  agdeck-windows-x64.zip\n{h2} *./agdeck-linux-x64.tar.gz\nSHA256 (agdeck-macos-arm64.tar.gz) = {}\n",
            h1.to_ascii_uppercase()
        );
        assert_eq!(
            parse_sha256sums_for_asset(&sums, "agdeck-windows-x64.zip").as_deref(),
            Some(h1)
        );
        assert_eq!(
            parse_sha256sums_for_asset(&sums, "agdeck-linux-x64.tar.gz").as_deref(),
            Some(h2)
        );
        assert_eq!(
            parse_sha256sums_for_asset(&sums, "agdeck-macos-arm64.tar.gz").as_deref(),
            Some(h1)
        );
        assert!(parse_sha256sums_for_asset(&sums, "missing.zip").is_none());

        let json = format!(
            r#"{{"tag_name":"v0.5.0","draft":false,"prerelease":false,"assets":[{{"name":"agdeck-windows-x64.zip","browser_download_url":"https://release-assets.githubusercontent.com/agdeck-windows-x64.zip","size":999,"digest":"sha256:{}"}}]}}"#,
            h2.to_ascii_uppercase()
        );
        let cache = parse_github_release_json(&json, "0.2.0", 1_700_000_000, None).unwrap();
        assert_eq!(cache.assets.len(), 1);
        assert_eq!(cache.assets[0].sha256.as_deref(), Some(h2));
    }

    #[test]
    fn detects_single_entry_flat_macos_bundle_and_cargo_target_layouts() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = strip_windows_verbatim_prefix(std::fs::canonicalize(tmp.path()).unwrap());

        // 1. Standard single-entry layout (`<root>/agdeck.exe` + `<root>/bin/agdeck-tray.exe`)
        let single = base.join("single");
        std::fs::create_dir_all(single.join("bin")).unwrap();
        let cli_path = single.join("agdeck.exe");
        let tray_path = single.join("bin").join("agdeck-tray.exe");
        std::fs::write(&cli_path, b"cli").unwrap();
        std::fs::write(&tray_path, b"tray").unwrap();

        let from_cli = detect_install_layout(&cli_path).unwrap();
        let from_tray = detect_install_layout(&tray_path).unwrap();
        assert!(!from_cli.running_as_tray);
        assert!(from_tray.running_as_tray);
        assert_eq!(from_cli.install_root, from_tray.install_root);
        assert_eq!(from_cli.cli_exe, from_tray.cli_exe);
        assert_eq!(from_cli.tray_exe, from_tray.tray_exe);
        assert!(!from_cli.is_cargo_target_dir);

        // 2. Flat sibling layout (`<root>/agdeck.exe` + `<root>/agdeck-tray.exe`)
        let flat = base.join("flat");
        std::fs::create_dir_all(&flat).unwrap();
        std::fs::write(flat.join("agdeck.exe"), b"cli").unwrap();
        std::fs::write(flat.join("agdeck-tray.exe"), b"tray").unwrap();
        let flat_layout = detect_install_layout(&flat.join("agdeck.exe")).unwrap();
        assert_eq!(flat_layout.tray_exe, flat.join("agdeck-tray.exe"));

        // 3. macOS `.app` bundle layout
        let mac_root = base.join("mac");
        let macos_bin = mac_root.join("AgDeck.app").join("Contents").join("MacOS");
        std::fs::create_dir_all(&macos_bin).unwrap();
        std::fs::create_dir_all(mac_root.join("bin")).unwrap();
        std::fs::write(mac_root.join("bin").join("ag-patcher"), b"p").unwrap();
        let mac_tray = macos_bin.join("agdeck-tray");
        std::fs::write(&mac_tray, b"t").unwrap();
        let mac_layout = detect_install_layout(&mac_tray).unwrap();
        assert!(mac_layout.running_as_tray);
        assert_eq!(mac_layout.cli_exe, macos_bin.join("agdeck"));
        assert_eq!(mac_layout.tray_exe, mac_tray);
        assert_eq!(
            mac_layout.patcher_exe.as_deref(),
            Some(mac_root.join("bin").join("ag-patcher").as_path())
        );
        assert!(mac_layout.macos_app_bundle.is_some());

        // 4. Cargo build directory guard (`deps/` + `build/` + `.cargo-lock`)
        let cargo_dir = base.join("target_release");
        std::fs::create_dir_all(cargo_dir.join("deps")).unwrap();
        std::fs::create_dir_all(cargo_dir.join("build")).unwrap();
        std::fs::write(cargo_dir.join(".cargo-lock"), b"").unwrap();
        let cargo_exe = cargo_dir.join("agdeck.exe");
        std::fs::write(&cargo_exe, b"cli").unwrap();
        assert!(
            detect_install_layout(&cargo_exe)
                .unwrap()
                .is_cargo_target_dir
        );
    }

    #[test]
    fn zip_and_tar_gz_archives_extract_replace_and_reject_tampered_inputs() {
        let tmp = tempfile::TempDir::new().unwrap();

        // --- A. Windows ZIP transactional update ---
        let win_root = tmp.path().join("win_install");
        std::fs::create_dir_all(win_root.join("bin")).unwrap();
        let cli_dst = win_root.join("agdeck.exe");
        let tray_dst = win_root.join("bin").join("agdeck-tray.exe");
        let patcher_dst = win_root.join("bin").join("ag-patcher.exe");
        let readme_dst = win_root.join("README.md");
        std::fs::write(&cli_dst, fake_binary(b"MZ", b"old-cli")).unwrap();
        std::fs::write(&tray_dst, fake_binary(b"MZ", b"old-tray")).unwrap();
        std::fs::write(&patcher_dst, fake_binary(b"MZ", b"old-patcher")).unwrap();
        std::fs::write(&readme_dst, b"old readme").unwrap();

        let win_layout = detect_install_layout(&cli_dst).unwrap();
        let new_cli = fake_binary(b"MZ", b"new-cli-v0.3.0");
        let new_tray = fake_binary(b"MZ", b"new-tray-v0.3.0");
        let new_patcher = fake_binary(b"MZ", b"new-patcher-v0.3.0");

        let zip_bytes = build_test_zip(&[
            ("agdeck.exe", &new_cli, true),
            ("bin/agdeck-tray.exe", &new_tray, true),
            ("bin/ag-patcher.exe", &new_patcher, false),
            ("README.md", b"# AgDeck v0.3.0", true),
        ]);

        let (replaced, _) = apply_release_archive_bytes(
            "agdeck-windows-x64.zip",
            &zip_bytes,
            &win_layout,
            "windows",
        )
        .unwrap();
        assert_eq!(replaced.len(), 4);
        assert_eq!(std::fs::read(&cli_dst).unwrap(), new_cli);
        assert_eq!(std::fs::read(&tray_dst).unwrap(), new_tray);
        assert_eq!(std::fs::read(&patcher_dst).unwrap(), new_patcher);
        assert_eq!(std::fs::read(&readme_dst).unwrap(), b"# AgDeck v0.3.0");

        // Reject Zip Slip (`../`) without altering installed binaries.
        let evil_zip = build_test_zip(&[
            ("../agdeck.exe", &fake_binary(b"MZ", b"evil"), false),
            ("bin/agdeck-tray.exe", &new_tray, false),
        ]);
        assert!(
            apply_release_archive_bytes(
                "agdeck-windows-x64.zip",
                &evil_zip,
                &win_layout,
                "windows"
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&cli_dst).unwrap(), new_cli);

        // Reject invalid executable magic (e.g. HTML error page masquerading as .exe).
        let html_zip = build_test_zip(&[
            (
                "agdeck.exe",
                b"<html><body>502 Bad Gateway padding padding padding padding padding</body></html>",
                true,
            ),
            ("bin/agdeck-tray.exe", &new_tray, true),
        ]);
        assert!(
            apply_release_archive_bytes(
                "agdeck-windows-x64.zip",
                &html_zip,
                &win_layout,
                "windows"
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&cli_dst).unwrap(), new_cli);

        // --- B. macOS TAR.GZ update (must skip outer symlinks and pick real Mach-O binaries) ---
        let mac_root = tmp.path().join("mac_install");
        let macos_dir = mac_root.join("AgDeck.app").join("Contents").join("MacOS");
        std::fs::create_dir_all(&macos_dir).unwrap();
        std::fs::create_dir_all(mac_root.join("bin")).unwrap();
        std::fs::write(mac_root.join("bin").join("ag-patcher"), b"old").unwrap();
        let mac_cli = macos_dir.join("agdeck");
        let mac_tray = macos_dir.join("agdeck-tray");
        let mac_plist = mac_root
            .join("AgDeck.app")
            .join("Contents")
            .join("Info.plist");
        std::fs::write(&mac_cli, b"old").unwrap();
        std::fs::write(&mac_tray, b"old").unwrap();

        let mac_layout = InstallLayout {
            install_root: mac_root.clone(),
            cli_exe: mac_cli.clone(),
            tray_exe: mac_tray.clone(),
            patcher_exe: Some(mac_root.join("bin").join("ag-patcher")),
            macos_app_bundle: Some(mac_root.join("AgDeck.app")),
            macos_info_plist: Some(mac_plist.clone()),
            is_cargo_target_dir: false,
            running_as_tray: false,
        };
        let macho_cli = fake_binary(&[0xCF, 0xFA, 0xED, 0xFE], b"macho-cli");
        let macho_tray = fake_binary(&[0xCF, 0xFA, 0xED, 0xFE], b"macho-tray");
        let macho_patcher = fake_binary(&[0xCA, 0xFE, 0xBA, 0xBE], b"fat-patcher");
        let plist_xml = b"<plist><string>0.3.0</string></plist>";

        // Put symlink entries (`typeflag = b'2'`) both before and after real binaries to prove
        // symlinks never overwrite the real Mach-O payloads.
        let tgz = build_test_tar_gz(&[
            ("agdeck-macos-arm64/agdeck", b'2', b""),
            (
                "agdeck-macos-arm64/AgDeck.app/Contents/MacOS/agdeck",
                b'0',
                &macho_cli,
            ),
            (
                "agdeck-macos-arm64/AgDeck.app/Contents/MacOS/agdeck-tray",
                b'0',
                &macho_tray,
            ),
            ("agdeck-macos-arm64/bin/agdeck-tray", b'2', b""),
            (
                "agdeck-macos-arm64/AgDeck.app/Contents/Info.plist",
                b'0',
                plist_xml,
            ),
            ("agdeck-macos-arm64/bin/ag-patcher", b'0', &macho_patcher),
        ]);
        apply_release_archive_bytes("agdeck-macos-arm64.tar.gz", &tgz, &mac_layout, "macos")
            .unwrap();
        assert_eq!(std::fs::read(&mac_cli).unwrap(), macho_cli);
        assert_eq!(std::fs::read(&mac_tray).unwrap(), macho_tray);
        assert_eq!(std::fs::read(&mac_plist).unwrap(), plist_xml);
        assert_eq!(
            std::fs::read(mac_root.join("bin").join("ag-patcher")).unwrap(),
            macho_patcher
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_replaces_actively_running_exe_and_cleans_up_stale_old_binary_after_exit() {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let sys_ping =
            PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
                .join("System32")
                .join("ping.exe");
        if !sys_ping.is_file() {
            return;
        }

        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path().join("live_win");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let cli_dst = root.join("agdeck.exe");
        let tray_dst = root.join("bin").join("agdeck-tray.exe");
        std::fs::write(&cli_dst, fake_binary(b"MZ", b"old-cli")).unwrap();
        // Copy a real Windows PE executable to `bin\agdeck-tray.exe` and spawn it so the kernel
        // locks its image section (`SEC_IMAGE`), reproducing real self-update conditions.
        std::fs::copy(&sys_ping, &tray_dst).unwrap();

        let mut child = Command::new(&tray_dst)
            .args(["-n", "8", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();

        // Direct overwrite MUST fail while `child` is running (proving kernel `SEC_IMAGE` lock is active).
        assert!(std::fs::write(&tray_dst, b"cannot-overwrite-directly").is_err());

        let layout = detect_install_layout(&tray_dst).unwrap();
        assert!(layout.running_as_tray);

        let new_cli = fake_binary(b"MZ", b"updated-cli-while-running");
        let new_tray = fake_binary(b"MZ", b"updated-tray-while-running");
        let zip = build_test_zip(&[
            ("agdeck.exe", &new_cli, true),
            ("bin/agdeck-tray.exe", &new_tray, true),
        ]);

        // Self-update succeeds cleanly via atomic in-use rename!
        apply_release_archive_bytes("agdeck-windows-x64.zip", &zip, &layout, "windows").unwrap();
        assert_eq!(std::fs::read(&cli_dst).unwrap(), new_cli);
        assert_eq!(std::fs::read(&tray_dst).unwrap(), new_tray);

        // Terminate the old process and verify `cleanup_stale_old_binaries` purges the `.agdeck-old` file.
        let _ = child.kill();
        let _ = child.wait();
        let mut purged = 0;
        for _ in 0..10 {
            purged += cleanup_stale_old_binaries(Some(&cli_dst));
            if purged >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            purged, 1,
            "Expected stale .agdeck-old backup to be cleaned up"
        );
    }
}
