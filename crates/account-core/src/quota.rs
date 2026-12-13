use crate::error::{AccountError, Result};
use crate::oauth::{
    RefreshTokenError, build_proxy_agent, ensure_fresh_token_via_proxy, redact_proxy_url,
};
use app_core::{
    AccountQuotaSnapshot, AccountRecord, KeyModelQuotas, ModelQuotaEntry, QuotaAccountStatus,
    QuotaBucket, QuotaGroup, SecretStore, extract_gemini4_codename, is_known_tier,
    normalize_subscription_tier, resolve_subscription_tier, tier_priority,
};
use regex::Regex;
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Calibrated official Antigravity Hub egress User-Agent (aligned with Antigravity-Manager baseline).
#[cfg(all(windows, target_arch = "aarch64"))]
pub const DEFAULT_HUB_USER_AGENT: &str =
    "antigravity/hub/2.34.0 (aidev_client; os_type=windows; arch=arm64; cl=1026637980)";
#[cfg(all(windows, not(target_arch = "aarch64")))]
pub const DEFAULT_HUB_USER_AGENT: &str =
    "antigravity/hub/2.34.0 (aidev_client; os_type=windows; arch=amd64; cl=1026637980)";
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub const DEFAULT_HUB_USER_AGENT: &str =
    "antigravity/hub/2.34.0 (aidev_client; os_type=macos; arch=arm64; cl=1026637980)";
#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
pub const DEFAULT_HUB_USER_AGENT: &str =
    "antigravity/hub/2.34.0 (aidev_client; os_type=macos; arch=amd64; cl=1026637980)";
#[cfg(all(unix, not(target_os = "macos"), target_arch = "aarch64"))]
pub const DEFAULT_HUB_USER_AGENT: &str =
    "antigravity/hub/2.34.0 (aidev_client; os_type=linux; arch=arm64; cl=1026637980)";
#[cfg(all(unix, not(target_os = "macos"), not(target_arch = "aarch64")))]
pub const DEFAULT_HUB_USER_AGENT: &str =
    "antigravity/hub/2.34.0 (aidev_client; os_type=linux; arch=amd64; cl=1026637980)";

const LOAD_CODE_ASSIST_ENDPOINTS: [&str; 3] = [
    "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
    "https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:loadCodeAssist",
    "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
];

const AICODE_FETCH_LICENSES_URL: &str = "https://aicode.googleapis.com/v1alpha:fetchLicenses";
const BUSINESS_AICODE_FETCH_LICENSES_URL: &str =
    "https://businessaicode.googleapis.com/v1beta:fetchLicenses";

const FETCH_MODELS_ENDPOINTS: [&str; 2] = [
    "https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels",
    "https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:fetchAvailableModels",
];

const QUOTA_SUMMARY_ENDPOINTS: [&str; 2] = [
    "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary",
    "https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:retrieveUserQuotaSummary",
];

const BAN_PROBE_ENDPOINTS: [&str; 2] = [
    "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent",
    "https://cloudcode-pa.googleapis.com/v1internal:generateContent",
];

const BAN_PROBE_MODEL: &str = "gemini-3.8-flash-low";
const ENDPOINT_COOLDOWN_SECS: u64 = 60;

static ENDPOINT_FAILURES: OnceLock<Mutex<HashMap<&'static str, Instant>>> = OnceLock::new();

fn failure_map() -> &'static Mutex<HashMap<&'static str, Instant>> {
    ENDPOINT_FAILURES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn ordered_endpoints(endpoints: &[&'static str]) -> Vec<&'static str> {
    let now = Instant::now();
    let map = failure_map().lock().unwrap_or_else(|e| e.into_inner());
    let mut healthy = Vec::new();
    let mut cooling = Vec::new();
    for &ep in endpoints {
        let is_cool = map
            .get(ep)
            .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(ENDPOINT_COOLDOWN_SECS));
        if is_cool {
            cooling.push(ep);
        } else {
            healthy.push(ep);
        }
    }
    healthy.extend(cooling);
    healthy
}

fn mark_endpoint_success(ep: &'static str) {
    if let Ok(mut map) = failure_map().lock() {
        map.remove(ep);
    }
}

fn mark_endpoint_failure(ep: &'static str) {
    if let Ok(mut map) = failure_map().lock() {
        map.insert(ep, Instant::now());
    }
}

pub fn resolve_hub_user_agent(override_str: &str) -> String {
    let trimmed = override_str.trim();
    if !trimmed.is_empty() && trimmed.to_ascii_lowercase().contains("antigravity") {
        return trimmed.to_string();
    }
    DEFAULT_HUB_USER_AGENT.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BanProbeOutcome {
    Banned {
        code: String,
        message: String,
        appeal_url: Option<String>,
    },
    NotBanned,
    Unknown(String),
}

#[derive(Debug, Deserialize)]
struct LoadProjectResponse {
    #[serde(rename = "cloudaicompanionProject")]
    project_id: Option<String>,
    #[serde(rename = "currentTier")]
    current_tier: Option<TierInfo>,
    #[serde(rename = "paidTier")]
    paid_tier: Option<TierInfo>,
    #[serde(rename = "allowedTiers")]
    allowed_tiers: Option<Vec<TierInfo>>,
}

#[derive(Debug, Deserialize)]
struct TierInfo {
    is_default: Option<bool>,
    id: Option<String>,
    name: Option<String>,
}

impl LoadProjectResponse {
    fn subscription(&self) -> (String, String) {
        let default_tier =
            self.allowed_tiers.iter().flatten().find(|tier| {
                tier.id.as_deref() == Some("free-tier") || tier.is_default == Some(true)
            });
        let raw = self
            .paid_tier
            .iter()
            .chain(&self.current_tier)
            .chain(default_tier)
            .find_map(|tier| tier.id.as_deref().or(tier.name.as_deref()))
            .unwrap_or("free-tier");
        (resolve_subscription_tier(Some(raw)), raw.to_owned())
    }

    fn explicit_paid_subscription(&self) -> Option<(String, String)> {
        let raw = self
            .paid_tier
            .as_ref()
            .and_then(|tier| tier.id.as_deref().or(tier.name.as_deref()))
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let norm = normalize_subscription_tier(raw);
        (is_known_tier(&norm) && norm != "FREE").then(|| (norm, raw.to_owned()))
    }

    fn explicit_subscription(&self) -> Option<(String, String)> {
        let raw = self
            .paid_tier
            .iter()
            .chain(&self.current_tier)
            .find_map(|tier| tier.id.as_deref().or(tier.name.as_deref()))
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        Some((resolve_subscription_tier(Some(raw)), raw.to_owned()))
    }
}

#[derive(Debug, Deserialize)]
struct FetchLicensesResponse {
    #[serde(default)]
    licenses: Vec<AicodeLicense>,
}

#[derive(Debug, Deserialize)]
struct AicodeLicense {
    #[serde(rename = "userTier", alias = "tierId", alias = "subscriptionTier")]
    user_tier: Option<String>,
    #[serde(rename = "tierDisplayName")]
    tier_display_name: Option<String>,
    #[serde(rename = "projectId")]
    project_id: Option<String>,
}

fn parse_fetch_licenses_tier(body: &str) -> Option<(String, String, Option<String>)> {
    let parsed = serde_json::from_str::<FetchLicensesResponse>(body).ok()?;
    let mut best: Option<(String, String, Option<String>)> = None;

    for lic in parsed.licenses {
        let ut = lic
            .user_tier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let dn = lic
            .tier_display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (norm, raw) = if let Some(u) = ut
            && is_known_tier(&normalize_subscription_tier(u))
        {
            (normalize_subscription_tier(u), u.to_string())
        } else if let Some(d) = dn
            && is_known_tier(&normalize_subscription_tier(d))
        {
            (normalize_subscription_tier(d), ut.unwrap_or(d).to_string())
        } else if let Some(fallback_raw) = ut.or(dn) {
            (
                resolve_subscription_tier(Some(fallback_raw)),
                fallback_raw.to_string(),
            )
        } else {
            continue;
        };

        let pid = lic
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let replace = match &best {
            None => true,
            Some((cur_norm, _, cur_pid)) => {
                let new_prio = tier_priority(Some(&norm));
                let cur_prio = tier_priority(Some(cur_norm));
                new_prio < cur_prio || (new_prio == cur_prio && cur_pid.is_none() && pid.is_some())
            }
        };
        if replace {
            best = Some((norm, raw, pid));
        }
    }
    best
}

fn combine_project_and_tier(
    lca: Option<&LoadProjectResponse>,
    license: Option<(String, String, Option<String>)>,
) -> (Option<String>, Option<String>, Option<String>) {
    let lca_pid = lca
        .and_then(|d| d.project_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let lic_pid = license.as_ref().and_then(|(_, _, p)| p.clone());
    let project_id = lca_pid.or(lic_pid);

    match (lca, license) {
        (Some(lca_data), Some((lic_tier, lic_raw, _))) => {
            if let Some((lca_tier, lca_raw)) = lca_data.explicit_subscription()
                && tier_priority(Some(&lca_tier)) <= tier_priority(Some(&lic_tier))
            {
                (project_id, Some(lca_tier), Some(lca_raw))
            } else {
                (project_id, Some(lic_tier), Some(lic_raw))
            }
        }
        (Some(lca_data), None) => {
            let (tier, raw) = lca_data.subscription();
            (project_id, Some(tier), Some(raw))
        }
        (None, Some((lic_tier, lic_raw, _))) => (project_id, Some(lic_tier), Some(lic_raw)),
        (None, None) => (None, None, None),
    }
}

#[derive(Debug, Deserialize)]
struct FetchModelsResponse {
    #[serde(default)]
    models: HashMap<String, UpstreamModelInfo>,
    #[serde(rename = "agentModelSorts", default)]
    agent_model_sorts: Vec<AgentModelSort>,
    #[serde(rename = "imageGenerationModelIds", default)]
    image_generation_model_ids: Vec<String>,
    #[serde(rename = "tieredModelIds", default)]
    tiered_model_ids: Option<HashMap<String, Vec<String>>>,
}

#[derive(Debug, Deserialize)]
struct UpstreamModelInfo {
    #[serde(rename = "displayName")]
    display_name: Option<String>,
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(rename = "quotaInfo")]
    quota_info: Option<UpstreamQuotaInfo>,
}

#[derive(Debug, Deserialize)]
struct UpstreamQuotaInfo {
    #[serde(rename = "remainingFraction")]
    remaining_fraction: Option<f64>,
    #[serde(rename = "resetTime")]
    reset_time: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AgentModelSort {
    #[serde(default)]
    groups: Vec<AgentModelSortGroup>,
}

#[derive(Debug, Deserialize)]
struct AgentModelSortGroup {
    #[serde(rename = "modelIds", default)]
    model_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct QuotaSummaryResponse {
    #[serde(default)]
    groups: Vec<QuotaSummaryGroup>,
}

#[derive(Debug, Deserialize)]
struct QuotaSummaryGroup {
    #[serde(rename = "displayName")]
    display_name: Option<String>,
    description: Option<String>,
    #[serde(default)]
    buckets: Vec<QuotaSummaryBucket>,
}

#[derive(Debug, Deserialize)]
struct QuotaSummaryBucket {
    #[serde(rename = "bucketId")]
    bucket_id: Option<String>,
    window: Option<String>,
    #[serde(rename = "remainingFraction")]
    remaining_fraction: Option<f64>,
    #[serde(rename = "resetTime")]
    reset_time: Option<String>,
    #[serde(rename = "displayName")]
    display_name: Option<String>,
    description: Option<String>,
}

pub fn is_location_unsupported_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("user location is not supported")
        || lower.contains("location not supported")
        || lower.contains("location is not supported")
        || lower.contains("location not allowed")
        || lower.contains("unsupported_location")
}

pub fn is_validation_challenge_body(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("validation_required")
        || lower.contains("validation_url")
        || lower.contains("verify your account")
        || lower.contains("further action is required")
}

fn is_account_ineligible_body(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("not eligible for antigravity")
        || lower.contains("not eligible for gemini code assist")
}

/// Extract an appeal or validation URL from a JSON or plain-text upstream error body.
pub fn extract_action_url(body: &str) -> Option<String> {
    fn normalize(raw: &str) -> String {
        raw.replace("\\u0026", "&")
            .replace("\\u003d", "=")
            .replace("\\/", "/")
            .replace("&amp;", "&")
            .trim()
            .trim_end_matches([',', '"', '\\', '}', ']', ')', '.'])
            .to_string()
    }

    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) {
        let err = parsed.get("error").unwrap_or(&parsed);
        if let Some(details) = err.get("details").and_then(|v| v.as_array()) {
            for d in details {
                if let Some(url) = d
                    .get("metadata")
                    .and_then(|m| m.get("appeal_url").or_else(|| m.get("validation_url")))
                    .and_then(|v| v.as_str())
                {
                    let n = normalize(url);
                    if n.starts_with("http://") || n.starts_with("https://") {
                        return Some(n);
                    }
                }
                if let Some(links) = d.get("links").and_then(|v| v.as_array()) {
                    for l in links {
                        if let Some(url) = l.get("url").and_then(|v| v.as_str()) {
                            let n = normalize(url);
                            if n.starts_with("http://") || n.starts_with("https://") {
                                return Some(n);
                            }
                        }
                    }
                }
            }
        }
        if let Some(url) = err
            .get("appeal_url")
            .or_else(|| err.get("validation_url"))
            .and_then(|v| v.as_str())
        {
            let n = normalize(url);
            if n.starts_with("http://") || n.starts_with("https://") {
                return Some(n);
            }
        }
    }

    let source = body
        .find("appeal_url")
        .map(|i| &body[i..])
        .or_else(|| body.find("validation_url").map(|i| &body[i..]))
        .unwrap_or(body);
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let re = URL_RE.get_or_init(|| Regex::new(r#"https?:\\?/\\?/[^\s"']+"#).expect("url regex"));
    let matched = re.find(source)?.as_str();
    let n = normalize(matched);
    (n.starts_with("http://") || n.starts_with("https://")).then_some(n)
}

/// High-confidence TOS/account ban classification (403 only; excludes validation & region errors).
pub fn classify_tos_ban_403(status: u16, body: &str) -> Option<(String, String, Option<String>)> {
    if status != 403 || is_location_unsupported_error(body) || is_validation_challenge_body(body) {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    const BAN_CODES: [&str; 8] = [
        "tos_violation",
        "terms_of_service_violation",
        "policy_violation",
        "abuse_detected",
        "account_suspended",
        "account_banned",
        "user_disabled",
        "account_disabled",
    ];
    const BAN_PHRASES: [&str; 6] = [
        "violation of terms of service",
        "violation of the terms of service",
        "service has been disabled in this account",
        "account has been suspended",
        "account is suspended",
        "account has been disabled",
    ];
    let matched_code = BAN_CODES
        .iter()
        .find(|c| lower.contains(**c))
        .map(|s| s.to_ascii_uppercase());
    let has_phrase = BAN_PHRASES.iter().any(|p| lower.contains(*p));
    if matched_code.is_none() && !has_phrase {
        return None;
    }

    let msg = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.get("message"))
                .or_else(|| v.get("message"))
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| body.trim().chars().take(400).collect());
    let appeal_url = extract_action_url(body);
    Some((
        matched_code.unwrap_or_else(|| "TOS_VIOLATION".to_string()),
        msg,
        appeal_url,
    ))
}

/// Classify a 403 body from `fetchAvailableModels` or `retrieveUserQuotaSummary`.
pub fn classify_control_plane_403(body: &str, now_ts: i64) -> Option<QuotaAccountStatus> {
    if is_location_unsupported_error(body) {
        return None;
    }
    if let Some((code, message, appeal_url)) = classify_tos_ban_403(403, body) {
        return Some(QuotaAccountStatus::Banned {
            code,
            message,
            appeal_url,
        });
    }
    if is_validation_challenge_body(body) {
        return Some(QuotaAccountStatus::ValidationBlocked {
            reason: body.trim().chars().take(360).collect(),
            url: extract_action_url(body),
            until_ts: now_ts + 600,
        });
    }
    if is_account_ineligible_body(body) {
        return Some(QuotaAccountStatus::Forbidden {
            reason: body.trim().chars().take(360).collect(),
        });
    }
    None
}

/// Proto3 JSON omits zero-valued floats: recover `0%` when `resetTime` is present without `remainingFraction`.
fn parse_model_quota_pct(qi: Option<&UpstreamQuotaInfo>) -> Option<i32> {
    let qi = qi?;
    match qi.remaining_fraction {
        Some(f) => Some((f.clamp(0.0, 1.0) * 100.0).round() as i32),
        None if qi
            .reset_time
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()) =>
        {
            Some(0)
        }
        None => None,
    }
}

/// Proto3 JSON omits zero-valued floats on exhausted buckets (`resetTime` or `bucketId + window` present).
fn parse_summary_bucket(b: QuotaSummaryBucket, observed_at_ms: i64) -> Option<QuotaBucket> {
    let reset_time = b.reset_time.unwrap_or_default();
    let bucket_id = b.bucket_id.unwrap_or_default();
    let window = b.window.unwrap_or_default();
    let remaining_fraction = match b.remaining_fraction {
        Some(f) => f.clamp(0.0, 1.0),
        None if !reset_time.trim().is_empty()
            || (!bucket_id.trim().is_empty() && !window.trim().is_empty()) =>
        {
            0.0
        }
        None => return None,
    };
    Some(QuotaBucket {
        bucket_id,
        window,
        remaining_fraction,
        reset_time,
        observed_at_ms: Some(observed_at_ms),
        display_name: b.display_name,
        description: b.description,
    })
}

fn fetch_single_license_endpoint(
    agent: &ureq::Agent,
    ep: &'static str,
    access_token: &str,
    hub_ua: &str,
) -> Option<(String, String, Option<String>)> {
    let now = Instant::now();
    let is_cooling = failure_map()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(ep)
        .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(ENDPOINT_COOLDOWN_SECS));
    if is_cooling {
        return None;
    }

    match agent
        .get(ep)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("User-Agent", hub_ua)
        .call()
    {
        Ok(mut resp) => {
            let status = resp.status().as_u16();
            if (200..300).contains(&status) {
                mark_endpoint_success(ep);
                let body = resp.body_mut().read_to_string().ok()?;
                parse_fetch_licenses_tier(&body)
            } else {
                if status == 429 || status >= 500 {
                    mark_endpoint_failure(ep);
                }
                None
            }
        }
        Err(_) => {
            mark_endpoint_failure(ep);
            None
        }
    }
}

fn fetch_aicode_license_tier(
    agent: &ureq::Agent,
    access_token: &str,
    hub_ua: &str,
) -> Option<(String, String, Option<String>)> {
    let consumer =
        fetch_single_license_endpoint(agent, AICODE_FETCH_LICENSES_URL, access_token, hub_ua);
    if let Some((ref tier, _, _)) = consumer
        && tier != "FREE"
    {
        return consumer;
    }
    let business = fetch_single_license_endpoint(
        agent,
        BUSINESS_AICODE_FETCH_LICENSES_URL,
        access_token,
        hub_ua,
    );
    match (consumer, business) {
        (Some(c), Some(b)) => {
            if tier_priority(Some(&b.0)) < tier_priority(Some(&c.0))
                || (tier_priority(Some(&b.0)) == tier_priority(Some(&c.0))
                    && c.2.is_none()
                    && b.2.is_some())
            {
                Some(b)
            } else {
                Some(c)
            }
        }
        (Some(c), None) => Some(c),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn resolve_project_and_tier_with_agent(
    agent: &ureq::Agent,
    access_token: &str,
    hub_ua: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let payload = json!({"metadata": {"ideType": "ANTIGRAVITY"}});
    let mut lca_data: Option<LoadProjectResponse> = None;

    for ep in ordered_endpoints(&LOAD_CODE_ASSIST_ENDPOINTS) {
        let res = agent
            .post(ep)
            .header("Authorization", &format!("Bearer {access_token}"))
            .header("User-Agent", hub_ua)
            .send_json(&payload);

        match res {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                if (200..300).contains(&status) {
                    if let Ok(body) = resp.body_mut().read_to_string()
                        && let Ok(data) = serde_json::from_str::<LoadProjectResponse>(&body)
                    {
                        mark_endpoint_success(ep);
                        if let Some((tier, raw)) = data.explicit_paid_subscription() {
                            let pid = data
                                .project_id
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                            return (pid, Some(tier), Some(raw));
                        }
                        lca_data = Some(data);
                        break;
                    }
                } else if status == 429 || status >= 500 {
                    mark_endpoint_failure(ep);
                }
            }
            Err(_) => {
                mark_endpoint_failure(ep);
            }
        }
    }

    let license_tier = fetch_aicode_license_tier(agent, access_token, hub_ua);
    combine_project_and_tier(lca_data.as_ref(), license_tier)
}

/// Authoritatively resolve `(project_id, normalized_tier, raw_tier)` via `v1internal:loadCodeAssist`
/// and Antigravity 2.x `aicode` / `businessaicode` `fetchLicenses`.
pub fn resolve_project_and_tier_via_proxy(
    access_token: &str,
    proxy_url: &str,
    hub_ua_override: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(agent) = build_proxy_agent(proxy_url, 15) else {
        return (None, None, None);
    };
    let hub_ua = resolve_hub_user_agent(hub_ua_override);
    resolve_project_and_tier_with_agent(&agent, access_token, &hub_ua)
}

enum SummaryFetchOutcome {
    Groups(Vec<QuotaGroup>),
    Blocked(QuotaAccountStatus),
    Unavailable,
}

fn fetch_quota_summary(
    agent: &ureq::Agent,
    access_token: &str,
    project_id: Option<&str>,
    hub_ua: &str,
    now_ts: i64,
    now_ms: i64,
) -> SummaryFetchOutcome {
    let payload = match project_id {
        Some(pid) if !pid.trim().is_empty() => json!({ "project": pid }),
        _ => json!({}),
    };

    for ep in ordered_endpoints(&QUOTA_SUMMARY_ENDPOINTS) {
        let res = agent
            .post(ep)
            .header("Authorization", &format!("Bearer {access_token}"))
            .header("User-Agent", hub_ua)
            .send_json(&payload);

        match res {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let body = resp.body_mut().read_to_string().unwrap_or_default();
                if (200..300).contains(&status) {
                    mark_endpoint_success(ep);
                    if let Ok(parsed) = serde_json::from_str::<QuotaSummaryResponse>(&body) {
                        let groups = parsed
                            .groups
                            .into_iter()
                            .map(|g| QuotaGroup {
                                display_name: g.display_name.unwrap_or_default(),
                                description: g.description,
                                buckets: g
                                    .buckets
                                    .into_iter()
                                    .filter_map(|b| parse_summary_bucket(b, now_ms))
                                    .collect(),
                            })
                            .collect();
                        return SummaryFetchOutcome::Groups(groups);
                    }
                    return SummaryFetchOutcome::Unavailable;
                }
                if status == 403
                    && let Some(blocked) = classify_control_plane_403(&body, now_ts)
                {
                    return SummaryFetchOutcome::Blocked(blocked);
                }
                if status == 429 || status >= 500 {
                    mark_endpoint_failure(ep);
                }
            }
            Err(_) => {
                mark_endpoint_failure(ep);
            }
        }
    }
    SummaryFetchOutcome::Unavailable
}

fn extract_key_model_quotas(models: &[ModelQuotaEntry]) -> KeyModelQuotas {
    let mut out = KeyModelQuotas::default();

    // 1. Flagship exact models first
    for m in models {
        let n = m.name.trim().to_ascii_lowercase();
        if n.contains("-disabled") || n.ends_with("_disabled") {
            continue;
        }
        if out.claude.is_none()
            && matches!(
                n.as_str(),
                "claude-opus-5-5-high"
                    | "claude-sonnet-5-5-high"
                    | "claude-opus-5-5"
                    | "claude-sonnet-5-5"
                    | "claude-sonnet-4-6"
                    | "claude-opus-4-6-thinking"
                    | "claude-sonnet-4-5"
            )
        {
            out.claude = Some(m.percentage);
        }
        if out.gemini_pro.is_none()
            && (matches!(
                n.as_str(),
                "gemini-4-neon-high"
                    | "gemini-4-neon"
                    | "gemini-4-carbon-high"
                    | "gemini-4-carbon"
                    | "gemini-4-hydrogen-high"
                    | "gemini-4-hydrogen"
                    | "gemini-pro-agent"
                    | "gemini-3.1-pro-high"
                    | "gemini-3-pro-high"
                    | "gemini-3.1-pro"
            ) || n.starts_with("gemini-pro-orchestrator"))
        {
            out.gemini_pro = Some(m.percentage);
        }
        if out.gemini_flash.is_none()
            && matches!(
                n.as_str(),
                "gemini-3.8-flash-high"
                    | "gemini-3.8-flash"
                    | "gemini-3-flash-agent"
                    | "gemini-3-flash"
                    | "gemini-3.5-flash"
            )
        {
            out.gemini_flash = Some(m.percentage);
        }
        if out.gemini_image.is_none()
            && matches!(n.as_str(), "gemini-3.1-flash-image" | "gemini-3-pro-image")
        {
            out.gemini_image = Some(m.percentage);
        }
    }

    // 2. Wildcard family fallback for future releases
    for m in models {
        let n = m.name.trim().to_ascii_lowercase();
        if n.contains("-disabled") || n.ends_with("_disabled") {
            continue;
        }
        let is_gemini = n.starts_with("gemini-");
        let is_image =
            (is_gemini && n.contains("image")) || n.starts_with("image") || n.starts_with("imagen");
        if out.gemini_image.is_none() && is_image {
            out.gemini_image = Some(m.percentage);
        } else if is_gemini && n.contains("flash") {
            if out.gemini_flash.is_none() {
                out.gemini_flash = Some(m.percentage);
            }
        } else if is_gemini
            && (n.contains("pro")
                || n.starts_with("gemini-4")
                || extract_gemini4_codename(&n).is_some())
        {
            if out.gemini_pro.is_none() {
                out.gemini_pro = Some(m.percentage);
            }
        } else if out.claude.is_none()
            && (n.contains("claude")
                || n.contains("sonnet")
                || n.contains("opus")
                || n.contains("haiku"))
        {
            out.claude = Some(m.percentage);
        }
    }
    out
}

fn preserve_snapshot_with_status(
    email: &str,
    existing: Option<&AccountQuotaSnapshot>,
    status: QuotaAccountStatus,
    now_ms: i64,
) -> AccountQuotaSnapshot {
    if let Some(prev) = existing {
        let mut cloned = prev.clone();
        // Never overwrite an active Banned lock with a transient error.
        if !prev.is_hard_banned() || matches!(status, QuotaAccountStatus::Banned { .. }) {
            cloned.status = status;
        }
        cloned.last_attempt_ms = now_ms;
        return cloned;
    }
    AccountQuotaSnapshot {
        email: email.to_string(),
        subscription_tier: None,
        raw_tier: None,
        project_id: None,
        groups: Vec::new(),
        key_models: KeyModelQuotas::default(),
        models: Vec::new(),
        status,
        last_success_ms: None,
        last_attempt_ms: now_ms,
    }
}

/// Fetch read-only control-plane quota (`loadCodeAssist` + `fetchAvailableModels` +
/// `retrieveUserQuotaSummary`) strictly via `proxy_url`. Updates `acc` token/project_id in place.
/// Returns `(snapshot, account_mutated)`.
pub fn fetch_account_quota_via_proxy(
    acc: &mut AccountRecord,
    secrets: &SecretStore,
    proxy_url: &str,
    hub_ua_override: &str,
    existing: Option<&AccountQuotaSnapshot>,
) -> (AccountQuotaSnapshot, bool) {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let now_ts = now_ms / 1000;
    let mut mutated = false;
    let existing = existing.filter(|snapshot| snapshot.email.eq_ignore_ascii_case(&acc.email));

    // 1. Ensure fresh access_token strictly via proxy
    match ensure_fresh_token_via_proxy(acc, secrets, proxy_url) {
        Ok(refreshed) => {
            if refreshed {
                mutated = true;
            }
        }
        Err(RefreshTokenError::InvalidGrant(msg)) => {
            return (
                preserve_snapshot_with_status(
                    &acc.email,
                    existing,
                    QuotaAccountStatus::TokenInvalid { reason: msg },
                    now_ms,
                ),
                false,
            );
        }
        Err(RefreshTokenError::ValidationBlocked(msg)) => {
            let url = extract_action_url(&msg);
            return (
                preserve_snapshot_with_status(
                    &acc.email,
                    existing,
                    QuotaAccountStatus::ValidationBlocked {
                        reason: msg.chars().take(360).collect(),
                        url,
                        until_ts: now_ts + 600,
                    },
                    now_ms,
                ),
                false,
            );
        }
        Err(err) => {
            return (
                preserve_snapshot_with_status(
                    &acc.email,
                    existing,
                    QuotaAccountStatus::TransientError {
                        message: err.to_string(),
                    },
                    now_ms,
                ),
                false,
            );
        }
    }

    let agent = match build_proxy_agent(proxy_url, 15) {
        Ok(a) => a,
        Err(e) => {
            return (
                preserve_snapshot_with_status(
                    &acc.email,
                    existing,
                    QuotaAccountStatus::TransientError {
                        message: e.to_string(),
                    },
                    now_ms,
                ),
                mutated,
            );
        }
    };
    let hub_ua = resolve_hub_user_agent(hub_ua_override);

    // 2. Authoritative loadCodeAssist + aicode:fetchLicenses for project_id & subscription tier
    let (fresh_pid, fresh_tier, fresh_raw_tier) =
        resolve_project_and_tier_with_agent(&agent, &acc.access_token, &hub_ua);
    if let Some(ref pid) = fresh_pid
        && acc.project_id.as_deref() != Some(pid.as_str())
    {
        acc.project_id = Some(pid.clone());
        mutated = true;
    }
    let project_id = fresh_pid.or_else(|| acc.project_id.clone());
    let subscription_tier =
        fresh_tier.or_else(|| existing.and_then(|snapshot| snapshot.subscription_tier.clone()));
    let raw_tier =
        fresh_raw_tier.or_else(|| existing.and_then(|snapshot| snapshot.raw_tier.clone()));

    // 3. fetchAvailableModels (Daily -> Sandbox)
    let payload = match project_id.as_deref() {
        Some(pid) if !pid.trim().is_empty() => json!({ "project": pid }),
        _ => json!({}),
    };

    let mut fetched_models: Option<FetchModelsResponse> = None;
    let mut last_err = String::new();

    for ep in ordered_endpoints(&FETCH_MODELS_ENDPOINTS) {
        let res = agent
            .post(ep)
            .header("Authorization", &format!("Bearer {}", acc.access_token))
            .header("User-Agent", &hub_ua)
            .send_json(&payload);

        match res {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let body = resp.body_mut().read_to_string().unwrap_or_default();
                if (200..300).contains(&status) {
                    mark_endpoint_success(ep);
                    match serde_json::from_str::<FetchModelsResponse>(&body) {
                        Ok(parsed) => {
                            fetched_models = Some(parsed);
                            break;
                        }
                        Err(e) => {
                            last_err = format!("fetchAvailableModels JSON error: {e}");
                            break;
                        }
                    }
                }
                if status == 403 {
                    let blocked = classify_control_plane_403(&body, now_ts).unwrap_or_else(|| {
                        if is_location_unsupported_error(&body) {
                            QuotaAccountStatus::TransientError {
                                message: format!(
                                    "Location not supported on proxy {}: HTTP 403",
                                    redact_proxy_url(proxy_url)
                                ),
                            }
                        } else {
                            QuotaAccountStatus::Forbidden {
                                reason: body.trim().chars().take(360).collect(),
                            }
                        }
                    });
                    let mut snap =
                        preserve_snapshot_with_status(&acc.email, existing, blocked, now_ms);
                    snap.subscription_tier = subscription_tier;
                    snap.raw_tier = raw_tier;
                    snap.project_id = project_id;
                    return (snap, mutated);
                }
                if status == 429 || status >= 500 {
                    mark_endpoint_failure(ep);
                    last_err = format!(
                        "HTTP {status}: {}",
                        body.chars().take(180).collect::<String>()
                    );
                    continue;
                }
                last_err = format!(
                    "HTTP {status}: {}",
                    body.chars().take(180).collect::<String>()
                );
                break;
            }
            Err(e) => {
                mark_endpoint_failure(ep);
                last_err = format!("Request failed via {}: {e}", redact_proxy_url(proxy_url));
            }
        }
    }

    let Some(models_resp) = fetched_models else {
        let mut snap = preserve_snapshot_with_status(
            &acc.email,
            existing,
            QuotaAccountStatus::TransientError {
                message: if last_err.is_empty() {
                    "Quota API failed across all endpoints".into()
                } else {
                    last_err
                },
            },
            now_ms,
        );
        snap.subscription_tier = subscription_tier;
        snap.raw_tier = raw_tier;
        snap.project_id = project_id;
        return (snap, mutated);
    };

    // 4. retrieveUserQuotaSummary (dual-window 5h + weekly groups)
    let mut groups = match fetch_quota_summary(
        &agent,
        &acc.access_token,
        project_id.as_deref(),
        &hub_ua,
        now_ts,
        now_ms,
    ) {
        SummaryFetchOutcome::Groups(g) => g,
        SummaryFetchOutcome::Blocked(blocked) => {
            let mut snap = preserve_snapshot_with_status(&acc.email, existing, blocked, now_ms);
            snap.subscription_tier = subscription_tier;
            snap.raw_tier = raw_tier;
            snap.project_id = project_id;
            return (snap, mutated);
        }
        SummaryFetchOutcome::Unavailable => Vec::new(),
    };

    // Build official supported ID set
    let mut supported_ids: HashSet<String> = HashSet::new();
    for sort in &models_resp.agent_model_sorts {
        for g in &sort.groups {
            for id in &g.model_ids {
                supported_ids.insert(id.trim().to_ascii_lowercase());
            }
        }
    }
    for id in &models_resp.image_generation_model_ids {
        supported_ids.insert(id.trim().to_ascii_lowercase());
    }
    if let Some(ref tiered) = models_resp.tiered_model_ids {
        for ids in tiered.values() {
            for id in ids {
                supported_ids.insert(id.trim().to_ascii_lowercase());
            }
        }
    }

    let mut known_g4_codenames: Vec<String> = Vec::new();
    for (name, info) in &models_resp.models {
        let nl = name.trim().to_ascii_lowercase();
        if info.disabled == Some(true) || nl.contains("-disabled") || nl.ends_with("_disabled") {
            continue;
        }
        if let Some(code) = extract_gemini4_codename(&nl)
            && !known_g4_codenames.iter().any(|c| c == &code)
        {
            known_g4_codenames.push(code);
        }
    }

    let mut model_entries = Vec::new();
    let model_buckets: HashMap<_, _> = groups
        .iter()
        .filter(|group| group.is_model_breakdown())
        .flat_map(|group| &group.buckets)
        .filter(|bucket| !bucket.is_expired(now_ts))
        .map(|bucket| (bucket.bucket_id.trim().to_ascii_lowercase(), bucket))
        .collect();
    for (name, info) in models_resp.models {
        let nl = name.trim().to_ascii_lowercase();
        if info.disabled == Some(true)
            || nl.contains("-disabled")
            || nl.ends_with("_disabled")
            || nl == "gemini-flash-worker-agy"
        {
            continue;
        }
        if !supported_ids.is_empty() && !supported_ids.contains(&nl) {
            continue;
        }
        let bucket = model_buckets.get(&nl);
        let model_pct = parse_model_quota_pct(info.quota_info.as_ref())
            .or_else(|| bucket.map(|entry| entry.percentage()));
        let model_reset = info
            .quota_info
            .as_ref()
            .and_then(|q| q.reset_time.clone())
            .or_else(|| bucket.map(|entry| entry.reset_time.clone()))
            .filter(|s| !s.trim().is_empty());

        // Match group percentage
        let matched_group = match_group_for_model(&groups, &nl, &known_g4_codenames);
        let group_pct = matched_group.and_then(|g| g.effective_percentage(now_ts));
        let group_reset = matched_group.and_then(|g| {
            g.active_5h_bucket(now_ts)
                .or_else(|| g.active_weekly_bucket(now_ts))
                .map(|b| b.reset_time.clone())
                .filter(|s| !s.trim().is_empty())
        });

        let (pct, reset_time) = match (model_pct, group_pct) {
            (Some(m), Some(g)) => {
                if m <= 0 {
                    (0, model_reset.or(group_reset).unwrap_or_default())
                } else {
                    let p = m.min(g);
                    let r = if p == g {
                        group_reset.or(model_reset)
                    } else {
                        model_reset.or(group_reset)
                    };
                    (p, r.unwrap_or_default())
                }
            }
            (Some(m), None) => (m, model_reset.unwrap_or_default()),
            (None, Some(g)) => (g, group_reset.unwrap_or_default()),
            (None, None) => continue,
        };

        model_entries.push(ModelQuotaEntry {
            name,
            display_name: info.display_name,
            percentage: pct,
            reset_time,
        });
    }
    model_entries.sort_by(|a, b| a.name.cmp(&b.name));

    // 3P isolation: drop spurious 3P groups when account has no Claude/GPT models in catalog.
    let has_3p = model_entries.iter().any(|m| {
        let nl = m.name.to_ascii_lowercase();
        nl.starts_with("claude") || nl.starts_with("gpt")
    });
    if !has_3p {
        groups.retain(|g| !g.is_third_party());
    }

    let mut key_models = extract_key_model_quotas(&model_entries);
    // Align key_models headline with authoritative dual-window groups.
    for g in &groups {
        if g.is_model_breakdown() || g.dedicated_g4_codename(&known_g4_codenames).is_some() {
            continue;
        }
        if let Some(pct) = g.effective_percentage(now_ts) {
            if g.is_third_party() {
                if has_3p {
                    key_models.claude = Some(pct);
                }
            } else {
                key_models.gemini_pro = Some(pct);
            }
        }
    }

    // CRITICAL: Control-plane 200 NEVER clears an existing confirmed data-plane TOS ban!
    let status = if let Some(prev) = existing
        && prev.is_hard_banned()
    {
        prev.status.clone()
    } else {
        QuotaAccountStatus::Healthy
    };

    (
        AccountQuotaSnapshot {
            email: acc.email.clone(),
            subscription_tier,
            raw_tier,
            project_id,
            groups,
            key_models,
            models: model_entries,
            status,
            last_success_ms: Some(now_ms),
            last_attempt_ms: now_ms,
        },
        mutated,
    )
}

fn match_group_for_model<'a>(
    groups: &'a [QuotaGroup],
    name_lower: &str,
    known_codenames: &[String],
) -> Option<&'a QuotaGroup> {
    let mut pools = groups.iter().filter(|group| !group.is_model_breakdown());
    let g4 = extract_gemini4_codename(name_lower);
    if g4.is_none() && (name_lower.starts_with("claude") || name_lower.starts_with("gpt")) {
        return pools
            .find(|g| g.dedicated_g4_codename(known_codenames).is_none() && g.is_third_party());
    }
    if let Some(ref code) = g4
        && let Some(specific) = pools
            .clone()
            .find(|g| g.dedicated_g4_codename(known_codenames).as_deref() == Some(code.as_str()))
    {
        return Some(specific);
    }
    pools.find(|g| !g.is_third_party() && g.dedicated_g4_codename(known_codenames).is_none())
}

/// Pure classifier for data-plane `generateContent` ban probe responses.
pub fn classify_ban_probe_response(status: u16, body: &str) -> BanProbeOutcome {
    if (200..300).contains(&status) {
        if body.contains("\"candidates\"") {
            return BanProbeOutcome::NotBanned;
        }
        return BanProbeOutcome::Unknown(format!("HTTP {status} without candidates field"));
    }
    if let Some((code, message, appeal_url)) = classify_tos_ban_403(status, body) {
        return BanProbeOutcome::Banned {
            code,
            message,
            appeal_url,
        };
    }
    BanProbeOutcome::Unknown(format!(
        "HTTP {status}: {}",
        body.trim().chars().take(240).collect::<String>()
    ))
}

/// Manual on-demand data-plane TOS ban probe (`v1internal:generateContent` with `gemini-3.8-flash-low`).
/// NEVER called during periodic background polling.
pub fn probe_account_ban_via_proxy(
    acc: &mut AccountRecord,
    secrets: &SecretStore,
    proxy_url: &str,
    hub_ua_override: &str,
) -> Result<(BanProbeOutcome, bool)> {
    let mut mutated = ensure_fresh_token_via_proxy(acc, secrets, proxy_url)
        .map_err(|e| AccountError::Quota(e.to_string()))?;

    if acc
        .project_id
        .as_deref()
        .is_none_or(|s| s.trim().is_empty())
    {
        let (pid, _, _) =
            resolve_project_and_tier_via_proxy(&acc.access_token, proxy_url, hub_ua_override);
        if let Some(p) = pid {
            acc.project_id = Some(p);
            mutated = true;
        }
    }

    let agent = build_proxy_agent(proxy_url, 15)?;
    let hub_ua = resolve_hub_user_agent(hub_ua_override);
    let session_id = format!(
        "ban_probe_{}_{}",
        chrono::Utc::now().timestamp_millis(),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let request_id = format!("agent-{}", uuid::Uuid::new_v4());

    let payload = json!({
        "project": acc.project_id.as_deref().unwrap_or(""),
        "requestId": request_id,
        "model": BAN_PROBE_MODEL,
        "userAgent": "antigravity",
        "requestType": "agent",
        "request": {
            "contents": [{ "role": "user", "parts": [{ "text": "hi" }] }],
            "systemInstruction": {
                "role": "user",
                "parts": [{ "text": "You are Antigravity, a helpful assistant." }]
            },
            "generationConfig": {
                "maxOutputTokens": 32000,
                "thinkingConfig": {
                    "includeThoughts": true,
                    "thinkingLevel": "LOW"
                }
            },
            "sessionId": session_id
        }
    });

    let mut last_outcome = BanProbeOutcome::Unknown("No endpoints reachable".into());
    for ep in BAN_PROBE_ENDPOINTS {
        let res = agent
            .post(ep)
            .header("Authorization", &format!("Bearer {}", acc.access_token))
            .header("User-Agent", &hub_ua)
            .header("Connection", "close")
            .send_json(&payload);

        match res {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let body = resp.body_mut().read_to_string().unwrap_or_default();
                let outcome = classify_ban_probe_response(status, &body);
                match outcome {
                    BanProbeOutcome::Banned { .. } | BanProbeOutcome::NotBanned => {
                        return Ok((outcome, mutated));
                    }
                    BanProbeOutcome::Unknown(_) => {
                        last_outcome = outcome;
                    }
                }
            }
            Err(e) => {
                last_outcome = BanProbeOutcome::Unknown(format!(
                    "Probe failed via {}: {e}",
                    redact_proxy_url(proxy_url)
                ));
            }
        }
    }

    Ok((last_outcome, mutated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_offer_is_not_a_paid_subscription() {
        let response: LoadProjectResponse = serde_json::from_value(json!({
            "allowedTiers": [{"id": "standard-tier", "isDefault": true}],
            "ineligibleTiers": [{"reasonCode": "GOOGLE_TOS_NOT_SUPPORTED_BY_CLIENT"}]
        }))
        .unwrap();
        assert_eq!(response.subscription(), ("FREE".into(), "free-tier".into()));
    }

    #[test]
    fn load_project_distinguishes_paid_ultra_from_an_offered_tier() {
        let ultra: LoadProjectResponse = serde_json::from_value(json!({
            "paidTier": {"id": "g1-ultra-tier"},
            "currentTier": {"id": "standard-tier"},
            "ineligibleTiers": [{"reasonCode": "OTHER_TIER"}]
        }))
        .unwrap();
        assert_eq!(
            ultra.subscription(),
            ("ULTRA".into(), "g1-ultra-tier".into())
        );
        assert_eq!(
            ultra.explicit_paid_subscription(),
            Some(("ULTRA".into(), "g1-ultra-tier".into()))
        );
    }

    #[test]
    fn unified_login_resolves_ultra_from_aicode_fetch_licenses_when_load_code_assist_omits_paid_tier()
     {
        // Exact upstream payload shape when Antigravity 2.x Unified Google Login is used:
        // `loadCodeAssist` omits `paidTier` and `currentTier` with `GOOGLE_TOS_NOT_SUPPORTED_BY_CLIENT`,
        // while `aicode.googleapis.com/v1alpha:fetchLicenses` returns `g1-ultra-tier`.
        let unified_lca: LoadProjectResponse = serde_json::from_value(json!({
            "allowedTiers": [{"id": "standard-tier", "isDefault": true, "usesGcpTos": true}],
            "ineligibleTiers": [{
                "reasonCode": "GOOGLE_TOS_NOT_SUPPORTED_BY_CLIENT",
                "tierId": "free-tier"
            }]
        }))
        .unwrap();
        assert_eq!(unified_lca.explicit_paid_subscription(), None);
        assert_eq!(unified_lca.explicit_subscription(), None);

        let fetch_licenses_body = r#"{
            "licenses": [
                {
                    "userTier": "g1-ultra-tier",
                    "tierDisplayName": "Google AI Ultra",
                    "upgradeSubscription": {
                        "text": "You are subscribed to the best Google AI plan."
                    }
                }
            ]
        }"#;
        let parsed_lic = parse_fetch_licenses_tier(fetch_licenses_body);
        assert_eq!(
            parsed_lic,
            Some(("ULTRA".into(), "g1-ultra-tier".into(), None))
        );

        let combined = combine_project_and_tier(Some(&unified_lca), parsed_lic);
        assert_eq!(
            combined,
            (None, Some("ULTRA".into()), Some("g1-ultra-tier".into()))
        );

        // Business / Enterprise license with projectId populates missing project_id and ENTERPRISE tier.
        let biz_lic = parse_fetch_licenses_tier(
            r#"{"licenses":[{"userTier":"enterprise-tier","tierDisplayName":"Gemini Code Assist Enterprise","projectId":"corp-ai-prod"}]}"#,
        );
        assert_eq!(
            combine_project_and_tier(Some(&unified_lca), biz_lic),
            (
                Some("corp-ai-prod".into()),
                Some("ENTERPRISE".into()),
                Some("enterprise-tier".into())
            )
        );

        // Legacy GCP account with explicit `currentTier: standard-tier` is not downgraded by a consumer `free-tier` license.
        let gcp_lca: LoadProjectResponse = serde_json::from_value(json!({
            "cloudaicompanionProject": "gcp-work-123",
            "currentTier": {"id": "standard-tier"}
        }))
        .unwrap();
        let free_lic = parse_fetch_licenses_tier(r#"{"licenses":[{"userTier":"free-tier"}]}"#);
        assert_eq!(
            combine_project_and_tier(Some(&gcp_lca), free_lic),
            (
                Some("gcp-work-123".into()),
                Some("ENTERPRISE".into()),
                Some("standard-tier".into())
            )
        );

        // Empty `licenses` falls back cleanly to `LoadProjectResponse::subscription()`.
        assert_eq!(parse_fetch_licenses_tier(r#"{"licenses":[]}"#), None);
        assert_eq!(
            combine_project_and_tier(Some(&unified_lca), None),
            (None, Some("FREE".into()), Some("free-tier".into()))
        );
    }

    #[test]
    fn proto3_omitted_remaining_fraction_recovers_zero_percent() {
        let exhausted = UpstreamQuotaInfo {
            remaining_fraction: None,
            reset_time: Some("2026-12-06T00:00:00Z".into()),
        };
        assert_eq!(parse_model_quota_pct(Some(&exhausted)), Some(0));

        let unknown = UpstreamQuotaInfo {
            remaining_fraction: None,
            reset_time: None,
        };
        assert_eq!(parse_model_quota_pct(Some(&unknown)), None);

        let b = parse_summary_bucket(
            QuotaSummaryBucket {
                bucket_id: Some("3p-weekly".into()),
                window: Some("weekly".into()),
                remaining_fraction: None,
                reset_time: Some("2026-12-10T00:00:00Z".into()),
                display_name: None,
                description: None,
            },
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(b.remaining_fraction, 0.0);
    }

    #[test]
    fn control_plane_403_distinguishes_location_validation_and_tos_ban() {
        let loc_body =
            r#"{"error":{"code":403,"message":"User location is not supported for the API use."}}"#;
        assert!(classify_control_plane_403(loc_body, 1000).is_none());

        let val_body = r#"{"error":{"code":403,"message":"Verify your account","details":[{"metadata":{"validation_url":"https:\/\/accounts.google.com\/v3\/signin\/continue?a=1\u0026b=2"}}]}}"#;
        match classify_control_plane_403(val_body, 1000).unwrap() {
            QuotaAccountStatus::ValidationBlocked { url, until_ts, .. } => {
                assert_eq!(
                    url.as_deref(),
                    Some("https://accounts.google.com/v3/signin/continue?a=1&b=2")
                );
                assert_eq!(until_ts, 1600);
            }
            other => panic!("expected ValidationBlocked, got {other:?}"),
        }

        let ban_body = r#"{"error":{"code":403,"message":"Violation of Terms of Service","details":[{"reason":"TOS_VIOLATION","metadata":{"appeal_url":"https://support.google.com/appeal?id=42"}}]}}"#;
        match classify_control_plane_403(ban_body, 1000).unwrap() {
            QuotaAccountStatus::Banned {
                code, appeal_url, ..
            } => {
                assert_eq!(code, "TOS_VIOLATION");
                assert_eq!(
                    appeal_url.as_deref(),
                    Some("https://support.google.com/appeal?id=42")
                );
            }
            other => panic!("expected Banned, got {other:?}"),
        }
    }

    #[test]
    fn weekly_circuit_breaker_and_ban_probe_classifier() {
        let group = QuotaGroup {
            display_name: "Gemini Models".into(),
            description: None,
            buckets: vec![
                QuotaBucket {
                    bucket_id: "gemini-5h".into(),
                    window: "5h".into(),
                    remaining_fraction: 0.85,
                    reset_time: "2099-01-01T05:00:00Z".into(),
                    observed_at_ms: None,
                    display_name: None,
                    description: None,
                },
                QuotaBucket {
                    bucket_id: "gemini-weekly".into(),
                    window: "weekly".into(),
                    remaining_fraction: 0.01,
                    reset_time: "2099-01-07T00:00:00Z".into(),
                    observed_at_ms: None,
                    display_name: None,
                    description: None,
                },
            ],
        };
        assert_eq!(group.effective_percentage(1_700_000_000), Some(0));

        assert_eq!(
            classify_ban_probe_response(200, r#"{"candidates":[{"content":{}}]}"#),
            BanProbeOutcome::NotBanned
        );
        assert!(matches!(
            classify_ban_probe_response(200, "<html>proxy captive portal</html>"),
            BanProbeOutcome::Unknown(_)
        ));
    }
}
