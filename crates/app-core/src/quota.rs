use crate::error::Result;
use crate::paths::{AppPaths, atomic_write_bytes};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;

pub const QUOTA_CACHE_VERSION: u32 = 1;

/// Single quota window bucket from `v1internal:retrieveUserQuotaSummary` (e.g. `gemini-5h`, `gemini-weekly`, `3p-5h`, `3p-weekly`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaBucket {
    pub bucket_id: String,
    pub window: String,
    /// Remaining fraction in `[0.0, 1.0]`.
    pub remaining_fraction: f64,
    /// RFC3339 reset timestamp, or empty when omitted.
    #[serde(default)]
    pub reset_time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl QuotaBucket {
    fn is_third_party(&self) -> bool {
        let id = self.bucket_id.to_ascii_lowercase();
        let name = self
            .display_name
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        ["3p", "claude", "gpt"]
            .iter()
            .any(|term| id.contains(term) || name.contains(term))
    }

    pub fn is_expired(&self, now_ts: i64) -> bool {
        let trimmed = self.reset_time.trim();
        if trimmed.is_empty() {
            return false;
        }
        chrono::DateTime::parse_from_rfc3339(trimmed)
            .map(|dt| dt.timestamp() <= now_ts)
            .unwrap_or(false)
    }

    pub fn is_weekly(&self) -> bool {
        let w = format!("{} {}", self.window, self.bucket_id).to_ascii_lowercase();
        w.contains("week") || w.contains("7d")
    }

    pub fn is_5h(&self) -> bool {
        let w = format!("{} {}", self.window, self.bucket_id).to_ascii_lowercase();
        w.contains("5h") || w.contains("hour")
    }

    pub fn percentage(&self) -> i32 {
        (self.remaining_fraction.clamp(0.0, 1.0) * 100.0).round() as i32
    }
}

/// Model-group quota summary containing dual windows (5h + weekly).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaGroup {
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub buckets: Vec<QuotaBucket>,
}

impl QuotaGroup {
    pub fn is_model_breakdown(&self) -> bool {
        self.display_name.trim().eq_ignore_ascii_case("All Models")
            && self
                .buckets
                .iter()
                .all(|bucket| !bucket.is_5h() && !bucket.is_weekly())
    }

    fn model_percentages(&self, now_ts: i64) -> (Option<i32>, Option<i32>) {
        let mut gemini: Option<i32> = None;
        let mut claude: Option<i32> = None;
        for bucket in &self.buckets {
            if bucket.is_expired(now_ts) {
                continue;
            }
            let family = if bucket.is_third_party() {
                &mut claude
            } else if bucket.bucket_id.to_ascii_lowercase().starts_with("gemini")
                || bucket
                    .display_name
                    .as_deref()
                    .is_some_and(|name| name.to_ascii_lowercase().starts_with("gemini"))
            {
                &mut gemini
            } else {
                continue;
            };
            let pct = bucket.percentage();
            *family = Some(family.map_or(pct, |current| current.min(pct)));
        }
        (gemini, claude)
    }

    pub fn is_third_party(&self) -> bool {
        let gname = self.display_name.to_ascii_lowercase();
        if gname.contains("claude") || gname.contains("gpt") || gname.contains("3p") {
            return true;
        }
        !self.is_model_breakdown() && self.buckets.iter().any(QuotaBucket::is_third_party)
    }

    pub fn dedicated_g4_codename(&self, known_codenames: &[String]) -> Option<String> {
        let gname = self.display_name.to_ascii_lowercase();
        if let Some(code) = match_known_codename(&gname, known_codenames) {
            return Some(code);
        }
        for b in &self.buckets {
            let bid = b.bucket_id.to_ascii_lowercase();
            let bname = b.display_name.as_deref().unwrap_or("").to_ascii_lowercase();
            if let Some(code) = match_known_codename(&bid, known_codenames)
                .or_else(|| match_known_codename(&bname, known_codenames))
            {
                return Some(code);
            }
        }
        None
    }

    /// Effective remaining percentage (0..=100) using weekly circuit-breaker + min(5h, weekly).
    pub fn effective_percentage(&self, now_ts: i64) -> Option<i32> {
        let mut min_5h: Option<f64> = None;
        let mut min_weekly: Option<f64> = None;
        let mut min_other: Option<f64> = None;

        for b in &self.buckets {
            if b.is_expired(now_ts) {
                continue;
            }
            let frac = b.remaining_fraction.clamp(0.0, 1.0);
            if b.is_weekly() {
                min_weekly = Some(min_weekly.map_or(frac, |cur| cur.min(frac)));
            } else if b.is_5h() {
                min_5h = Some(min_5h.map_or(frac, |cur| cur.min(frac)));
            } else {
                min_other = Some(min_other.map_or(frac, |cur| cur.min(frac)));
            }
        }

        if let Some(w) = min_weekly
            && w <= 0.015
        {
            return Some(0);
        }

        match (min_5h, min_weekly) {
            (Some(h), Some(w)) => Some((h.min(w) * 100.0).round() as i32),
            (Some(h), None) => Some((h * 100.0).round() as i32),
            (None, Some(w)) => Some((w * 100.0).round() as i32),
            (None, None) => min_other.map(|v| (v * 100.0).round() as i32),
        }
    }

    pub fn active_5h_bucket(&self, now_ts: i64) -> Option<&QuotaBucket> {
        self.buckets
            .iter()
            .find(|b| b.is_5h() && !b.is_expired(now_ts))
            .or_else(|| self.buckets.iter().find(|b| b.is_5h()))
    }

    pub fn active_weekly_bucket(&self, now_ts: i64) -> Option<&QuotaBucket> {
        self.buckets
            .iter()
            .find(|b| b.is_weekly() && !b.is_expired(now_ts))
            .or_else(|| self.buckets.iter().find(|b| b.is_weekly()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelQuotaEntry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub percentage: i32,
    #[serde(default)]
    pub reset_time: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyModelQuotas {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_pro: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_flash: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_image: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuotaAccountStatus {
    #[default]
    Healthy,
    ValidationBlocked {
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        until_ts: i64,
    },
    Forbidden {
        reason: String,
    },
    Banned {
        code: String,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        appeal_url: Option<String>,
    },
    TokenInvalid {
        reason: String,
    },
    SkippedInactiveExit {
        exit_id: String,
        exit_name: String,
    },
    TransientError {
        message: String,
    },
}

/// Normalized per-pool dual-window quota summary (Gemini, Claude/ChatGPT, or dedicated Gemini 4 codename).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolWindowSummary {
    pub pool_name: String,
    pub pct_5h: Option<i32>,
    pub reset_5h: Option<String>,
    pub pct_weekly: Option<i32>,
    pub reset_weekly: Option<String>,
    pub weekly_tripped: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountQuotaSnapshot {
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default)]
    pub groups: Vec<QuotaGroup>,
    #[serde(default)]
    pub key_models: KeyModelQuotas,
    #[serde(default)]
    pub models: Vec<ModelQuotaEntry>,
    #[serde(default)]
    pub status: QuotaAccountStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_success_ms: Option<i64>,
    pub last_attempt_ms: i64,
}

impl AccountQuotaSnapshot {
    pub fn tier_badge(&self) -> Option<&'static str> {
        match self
            .subscription_tier
            .as_deref()
            .map(normalize_subscription_tier)
            .as_deref()
        {
            Some("ULTRA") => Some("ULTRA"),
            Some("PRO") => Some("PRO"),
            Some("PLUS") => Some("PLUS"),
            Some("FREE") => Some("FREE"),
            Some("ENTERPRISE") => Some("ENT"),
            _ => None,
        }
    }

    pub fn tier_rank(&self) -> u8 {
        match self.subscription_tier.as_deref() {
            Some(t) if !t.trim().is_empty() => tier_priority(Some(t)),
            _ => 4,
        }
    }

    pub fn is_hard_banned(&self) -> bool {
        matches!(self.status, QuotaAccountStatus::Banned { .. })
    }

    pub fn is_abnormal(&self) -> bool {
        matches!(
            self.status,
            QuotaAccountStatus::Banned { .. }
                | QuotaAccountStatus::Forbidden { .. }
                | QuotaAccountStatus::ValidationBlocked { .. }
                | QuotaAccountStatus::TokenInvalid { .. }
        )
    }

    pub fn is_skipped_exit(&self) -> bool {
        matches!(self.status, QuotaAccountStatus::SkippedInactiveExit { .. })
    }

    pub fn action_url(&self) -> Option<&str> {
        match &self.status {
            QuotaAccountStatus::Banned { appeal_url, .. } => appeal_url.as_deref(),
            QuotaAccountStatus::ValidationBlocked { url, .. } => url.as_deref(),
            _ => None,
        }
    }

    pub fn known_g4_codenames(&self) -> Vec<String> {
        let mut out = Vec::new();
        for m in &self.models {
            if let Some(code) = extract_gemini4_codename(&m.name)
                && !out.iter().any(|c| c == &code)
            {
                out.push(code);
            }
        }
        out
    }

    /// Headline `(gemini_pct, claude_pct)` combining dual-window groups (with weekly circuit breaker) and key models fallback.
    pub fn effective_headline(&self, now_ts: i64) -> (Option<i32>, Option<i32>) {
        let codenames = self.known_g4_codenames();
        let has_3p_models = self.models.is_empty()
            || self.models.iter().any(|m| {
                let n = m.name.to_ascii_lowercase();
                n.starts_with("claude") || n.starts_with("gpt")
            });

        let mut group_gemini: Option<i32> = None;
        let mut group_claude: Option<i32> = None;
        let mut per_model = (None, None);

        for g in &self.groups {
            if g.is_model_breakdown() {
                per_model = g.model_percentages(now_ts);
                continue;
            }
            if g.dedicated_g4_codename(&codenames).is_some() {
                continue;
            }
            if g.is_third_party() {
                if has_3p_models && group_claude.is_none() {
                    group_claude = g.effective_percentage(now_ts);
                }
            } else if group_gemini.is_none() {
                group_gemini = g.effective_percentage(now_ts);
            }
        }

        let gemini = group_gemini
            .or(per_model.0)
            .or(self.key_models.gemini_pro)
            .or(self.key_models.gemini_flash);
        let claude = group_claude.or(per_model.1).or(self.key_models.claude);
        (gemini, claude)
    }

    /// Minimum effective remaining percentage across primary pools (used for sorting and low-quota alerting).
    pub fn min_effective_pct(&self, now_ts: i64) -> Option<i32> {
        let (g, c) = self.effective_headline(now_ts);
        match (g, c) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Structured dual-window summaries grouped cleanly into `Gemini`, `Claude/ChatGPT`, and any
    /// dedicated Gemini 4 codename pool without truncation or cryptic abbreviations.
    pub fn pool_window_summaries(&self, now_ts: i64, is_zh: bool) -> Vec<PoolWindowSummary> {
        let codenames = self.known_g4_codenames();
        let mut out = Vec::new();
        for g in &self.groups {
            if g.is_model_breakdown() {
                continue;
            }
            let pool_name = if g.is_third_party() {
                "Claude/ChatGPT".to_string()
            } else if let Some(code) = g.dedicated_g4_codename(&codenames) {
                let mut chs = code.chars();
                match chs.next() {
                    Some(first) => {
                        format!("Gemini 4 ({}{})", first.to_ascii_uppercase(), chs.as_str())
                    }
                    None => g.display_name.clone(),
                }
            } else {
                "Gemini".to_string()
            };
            let b5 = g.active_5h_bucket(now_ts);
            let bw = g.active_weekly_bucket(now_ts);
            if b5.is_none() && bw.is_none() {
                continue;
            }
            out.push(PoolWindowSummary {
                pool_name,
                pct_5h: b5.map(QuotaBucket::percentage),
                reset_5h: b5.and_then(|b| format_reset_countdown(&b.reset_time, now_ts, is_zh)),
                pct_weekly: bw.map(QuotaBucket::percentage),
                reset_weekly: bw.and_then(|b| format_reset_countdown(&b.reset_time, now_ts, is_zh)),
                weekly_tripped: bw.is_some_and(|b| b.remaining_fraction <= 0.015),
            });
        }

        out
    }

    /// Full-name single-line summary without `G:`/`C:` abbreviations
    /// (e.g. `[ULTRA] Gemini 81% | Claude/ChatGPT 94%`, `🚫封禁`, `⚠需验证`, `⏸`).
    pub fn compact_summary(&self, is_zh: bool, now_ts: i64) -> String {
        let tier = self.summary_prefix();

        match &self.status {
            QuotaAccountStatus::Banned { .. } => {
                return format!("{tier}{}", if is_zh { "🚫封禁" } else { "🚫BANNED" });
            }
            QuotaAccountStatus::ValidationBlocked { .. } => {
                return format!("{tier}{}", if is_zh { "⚠需验证" } else { "⚠VERIFY" });
            }
            QuotaAccountStatus::Forbidden { .. } => {
                return format!("{tier}🚫403");
            }
            QuotaAccountStatus::TokenInvalid { .. } => {
                return format!("{tier}{}", if is_zh { "✖失效" } else { "✖REVOKED" });
            }
            _ => {}
        }

        let (g, c) = self.effective_headline(now_ts);
        let mut parts = Vec::new();
        if let Some(gv) = g {
            parts.push(format!("Gemini {gv}%"));
        }
        if let Some(cv) = c {
            parts.push(format!("Claude/ChatGPT {cv}%"));
        }

        let core = if parts.is_empty() {
            match &self.status {
                QuotaAccountStatus::SkippedInactiveExit { .. } => {
                    if is_zh {
                        "⏸出口未连".to_string()
                    } else {
                        "⏸Exit Off".to_string()
                    }
                }
                QuotaAccountStatus::TransientError { .. } => {
                    if is_zh {
                        "!刷新失败".to_string()
                    } else {
                        "!Error".to_string()
                    }
                }
                _ => "--".to_string(),
            }
        } else {
            let joined = parts.join(" | ");
            match &self.status {
                QuotaAccountStatus::SkippedInactiveExit { .. } => format!("{joined} ⏸"),
                QuotaAccountStatus::TransientError { .. } => format!("{joined} !"),
                _ => joined,
            }
        };

        format!("{tier}{core}")
    }

    fn summary_prefix(&self) -> String {
        self.tier_badge()
            .map(|label| format!("[{label}] "))
            .unwrap_or_default()
    }

    /// Dual-window single-line summary spelling out both 5-hour and weekly remaining quotas for
    /// `Gemini` and `Claude/ChatGPT` without abbreviations.
    pub fn dual_window_summary(&self, is_zh: bool, now_ts: i64) -> String {
        if self.is_abnormal() {
            return self.compact_summary(is_zh, now_ts);
        }
        let tier = self.summary_prefix();
        let pools = self.pool_window_summaries(now_ts, is_zh);
        if pools.is_empty() {
            return self.compact_summary(is_zh, now_ts);
        }
        let mut parts = Vec::new();
        for p in pools {
            let win = match (p.pct_5h, p.pct_weekly) {
                (Some(h), Some(w)) => {
                    if is_zh {
                        format!("5小时 {h}% / 周 {w}%")
                    } else {
                        format!("5-Hour {h}% / Weekly {w}%")
                    }
                }
                (Some(h), None) => {
                    if is_zh {
                        format!("5小时 {h}%")
                    } else {
                        format!("5-Hour {h}%")
                    }
                }
                (None, Some(w)) => {
                    if is_zh {
                        format!("周 {w}%")
                    } else {
                        format!("Weekly {w}%")
                    }
                }
                (None, None) => continue,
            };
            parts.push(format!("{} {win}", p.pool_name));
        }
        let joined = parts.join(" | ");
        let suffix = match &self.status {
            QuotaAccountStatus::SkippedInactiveExit { .. } => " ⏸",
            QuotaAccountStatus::TransientError { .. } => " !",
            _ => "",
        };
        format!("{tier}{joined}{suffix}")
    }

    /// Multi-line human-readable dual-window breakdown for dialogs/notifications (e.g. tray switch popup).
    pub fn detailed_text_summary(&self, is_zh: bool, now_ts: i64) -> String {
        if self.is_abnormal() {
            return self.compact_summary(is_zh, now_ts);
        }
        let pools = self.pool_window_summaries(now_ts, is_zh);
        if pools.is_empty() {
            return self.compact_summary(is_zh, now_ts);
        }
        let mut lines = Vec::new();
        if let Some(tier) = self.tier_badge() {
            lines.push(if is_zh {
                format!("订阅等级：[{tier}]")
            } else {
                format!("Tier: [{tier}]")
            });
        }
        for p in pools {
            let mut segs = Vec::new();
            if let Some(h) = p.pct_5h {
                let rst = p
                    .reset_5h
                    .as_deref()
                    .map(|r| {
                        if is_zh {
                            format!("（{r}后重置）")
                        } else {
                            format!(" (resets in {r})")
                        }
                    })
                    .unwrap_or_default();
                segs.push(if is_zh {
                    format!("5小时剩余额度 {h}%{rst}")
                } else {
                    format!("5-Hour Remaining {h}%{rst}")
                });
            }
            if let Some(w) = p.pct_weekly {
                let rst = p
                    .reset_weekly
                    .as_deref()
                    .map(|r| {
                        if is_zh {
                            format!("（{r}后重置）")
                        } else {
                            format!(" (resets in {r})")
                        }
                    })
                    .unwrap_or_default();
                let cap = if p.weekly_tripped {
                    if is_zh {
                        " [周熔断]"
                    } else {
                        " [WEEKLY CAP]"
                    }
                } else {
                    ""
                };
                segs.push(if is_zh {
                    format!("周剩余额度 {w}%{rst}{cap}")
                } else {
                    format!("Weekly Remaining {w}%{rst}{cap}")
                });
            }
            if !segs.is_empty() {
                let sep = if is_zh { "：" } else { ": " };
                lines.push(format!("{}{sep}{}", p.pool_name, segs.join("  |  ")));
            }
        }
        lines.join("\n")
    }
}

/// Cross-process non-secret quota cache persisted at `%LOCALAPPDATA%\AgDeck\quota-cache.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaCacheFile {
    #[serde(default = "default_quota_cache_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_batch_refresh_ms: Option<i64>,
    #[serde(default)]
    pub entries: BTreeMap<String, AccountQuotaSnapshot>,
}

fn default_quota_cache_version() -> u32 {
    QUOTA_CACHE_VERSION
}

impl Default for QuotaCacheFile {
    fn default() -> Self {
        Self {
            version: QUOTA_CACHE_VERSION,
            last_batch_refresh_ms: None,
            entries: BTreeMap::new(),
        }
    }
}

impl QuotaCacheFile {
    pub fn load_or_default(paths: &AppPaths) -> Self {
        let file = paths.quota_cache_file();
        if !file.is_file() {
            return Self::default();
        }
        fs::read_to_string(&file)
            .ok()
            .and_then(|raw| serde_json::from_str::<Self>(raw.trim_start_matches('\u{FEFF}')).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let text = serde_json::to_string_pretty(self)?;
        atomic_write_bytes(&paths.quota_cache_file(), text.as_bytes(), false)
    }

    pub fn get(&self, email: &str) -> Option<&AccountQuotaSnapshot> {
        self.entries.get(&email.trim().to_ascii_lowercase())
    }

    pub fn upsert(&mut self, snap: AccountQuotaSnapshot) {
        let key = snap.email.trim().to_ascii_lowercase();
        self.entries.insert(key, snap);
    }

    pub fn remove(&mut self, email: &str) -> bool {
        self.entries
            .remove(&email.trim().to_ascii_lowercase())
            .is_some()
    }

    /// True if a batch refresh occurred recently enough that another process (TUI/Tray) should skip polling.
    pub fn is_batch_fresh(&self, interval_mins: u32, now_ms: i64) -> bool {
        if interval_mins == 0 {
            return true;
        }
        let Some(last) = self.last_batch_refresh_ms else {
            return false;
        };
        let window_ms = (i64::from(interval_mins) * 60_000)
            .saturating_sub(30_000)
            .max(15_000);
        now_ms.saturating_sub(last) < window_ms
    }
}

pub fn is_known_tier(tier: &str) -> bool {
    matches!(tier, "ULTRA" | "PRO" | "PLUS" | "FREE" | "ENTERPRISE")
}

/// Normalize upstream `UserTier.id` / `name` into `"ULTRA" | "PRO" | "PLUS" | "FREE" | "ENTERPRISE"`.
pub fn normalize_subscription_tier(tier: &str) -> String {
    let lower = tier.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return String::new();
    }
    if lower.contains("ultra") || lower.contains("helium") {
        return "ULTRA".to_string();
    }
    if lower.contains("free") || lower.contains("starter") {
        return "FREE".to_string();
    }
    if lower.contains("pro") || lower.contains("premium") || lower.contains("advanced") {
        return "PRO".to_string();
    }
    if lower.contains("plus") {
        return "PLUS".to_string();
    }
    if lower.contains("enterprise")
        || lower.contains("standard")
        || lower.contains("business")
        || lower.starts_with("gcp_")
        || lower.contains("vertex")
    {
        return "ENTERPRISE".to_string();
    }
    tier.trim().to_string()
}

/// Authoritative tier resolution: never guesses PRO from static model catalogs.
pub fn resolve_subscription_tier(raw_tier: Option<&str>) -> String {
    if let Some(t) = raw_tier {
        let normalized = normalize_subscription_tier(t);
        if is_known_tier(&normalized) {
            return normalized;
        }
    }
    "FREE".to_string()
}

pub fn tier_priority(tier: Option<&str>) -> u8 {
    match normalize_subscription_tier(tier.unwrap_or("")).as_str() {
        "ULTRA" => 0,
        "PRO" | "ENTERPRISE" => 1,
        "PLUS" => 2,
        _ => 3,
    }
}

/// Extract dedicated Gemini 4+ codename (e.g. `"argon"`, `"neon"`, `"carbon"`, `"hydrogen"`).
pub fn extract_gemini4_codename(model_name: &str) -> Option<String> {
    let lower = model_name.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("gemini-4-")?;
    let token = rest.split(['-', '_', ' ', '/']).next()?.trim();
    if token.is_empty()
        || matches!(
            token,
            "pro" | "flash" | "lite" | "high" | "medium" | "low" | "xhigh" | "tiered" | "image"
        )
    {
        return None;
    }
    Some(token.to_string())
}

fn match_known_codename(text: &str, known_codenames: &[String]) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    for code in known_codenames {
        let c = code.trim().to_ascii_lowercase();
        if !c.is_empty() && lower.contains(&c) {
            return Some(c);
        }
    }
    for builtin in ["argon", "carbon", "neon", "hydrogen"] {
        if lower.contains(builtin) {
            return Some(builtin.to_string());
        }
    }
    None
}

/// Format an RFC3339 reset timestamp into a readable relative countdown
/// (Chinese: `2小时15分` / `3天04小时` / `15分钟`; English: `2h15m` / `3d04h` / `15m`).
pub fn format_reset_countdown(reset_rfc3339: &str, now_ts: i64, is_zh: bool) -> Option<String> {
    let trimmed = reset_rfc3339.trim();
    if trimmed.is_empty() {
        return None;
    }
    let target = chrono::DateTime::parse_from_rfc3339(trimmed)
        .ok()?
        .timestamp();
    let diff = target - now_ts;
    if diff <= 0 {
        return Some(if is_zh { "即将重置" } else { "resetting" }.to_string());
    }
    let days = diff / 86_400;
    let hours = (diff % 86_400) / 3_600;
    let mins = (diff % 3_600) / 60;
    if is_zh {
        if days > 0 {
            Some(format!("{days}天{hours:02}小时"))
        } else if hours > 0 {
            Some(format!("{hours}小时{mins:02}分"))
        } else {
            Some(format!("{}分钟", mins.max(1)))
        }
    } else if days > 0 {
        Some(format!("{days}d{hours:02}h"))
    } else if hours > 0 {
        Some(format!("{hours}h{mins:02}m"))
    } else {
        Some(format!("{}m", mins.max(1)))
    }
}

/// Format a past epoch-millisecond timestamp into relative age (e.g. `3m前` / `3m ago`).
pub fn format_relative_age(ts_ms: i64, now_ms: i64, is_zh: bool) -> String {
    let diff_secs = (now_ms.saturating_sub(ts_ms) / 1000).max(0);
    if diff_secs < 45 {
        return if is_zh { "刚刚" } else { "just now" }.to_string();
    }
    let mins = diff_secs / 60;
    if mins < 60 {
        return if is_zh {
            format!("{mins}分钟前")
        } else {
            format!("{mins}m ago")
        };
    }
    let hours = mins / 60;
    if hours < 24 {
        return if is_zh {
            format!("{hours}小时前")
        } else {
            format!("{hours}h ago")
        };
    }
    let days = hours / 24;
    if is_zh {
        format!("{days}天前")
    } else {
        format!("{days}d ago")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_models_keeps_gemini_and_claude_separate_without_inventing_windows() {
        let snapshot: AccountQuotaSnapshot = serde_json::from_value(serde_json::json!({
            "email": "mixed@example.com",
            "subscription_tier": "ULTRA",
            "groups": [{"display_name": "All Models", "buckets": [
                {"bucket_id": "gemini-4-carbon-high", "window": "", "remaining_fraction": 0.88},
                {"bucket_id": "gemini-3.1-pro-high", "window": "", "remaining_fraction": 0.72},
                {"bucket_id": "claude-opus-5-5-high", "window": "", "remaining_fraction": 0.26}
            ]}],
            "models": [
                {"name": "gemini-4-carbon-high", "percentage": 88},
                {"name": "claude-opus-5-5-high", "percentage": 26}
            ],
            "last_attempt_ms": 1
        }))
        .unwrap();
        assert_eq!(
            snapshot.dual_window_summary(false, 0),
            "[ULTRA] Gemini 72% | Claude/ChatGPT 26%"
        );
        assert_eq!(snapshot.effective_headline(0), (Some(72), Some(26)));
        assert!(!snapshot.detailed_text_summary(true, 0).contains("5小时"));
    }

    #[test]
    fn quota_cache_dedup_tier_normalizer_and_countdown_helpers() {
        assert_eq!(normalize_subscription_tier("g1-ultra-tier"), "ULTRA");
        assert_eq!(normalize_subscription_tier("g1-pro-tier"), "PRO");
        assert_eq!(normalize_subscription_tier("g1-plus-tier"), "PLUS");
        assert_eq!(normalize_subscription_tier("free-tier"), "FREE");
        assert_eq!(tier_priority(Some("ULTRA")), 0);
        assert_eq!(tier_priority(Some("PRO")), 1);
        assert_eq!(tier_priority(Some("FREE")), 3);
        assert_eq!(
            extract_gemini4_codename("gemini-4-argon-high"),
            Some("argon".into())
        );
        assert_eq!(extract_gemini4_codename("gemini-4-pro"), None);

        let now_ms = 1_700_000_000_000i64;
        let mut cache = QuotaCacheFile {
            last_batch_refresh_ms: Some(now_ms - 120_000),
            ..Default::default()
        };
        assert!(cache.is_batch_fresh(10, now_ms));
        assert!(!cache.is_batch_fresh(1, now_ms));
        // 0 disables background periodic refresh
        assert!(cache.is_batch_fresh(0, now_ms + 999_999_999));

        cache.last_batch_refresh_ms = None;
        assert!(!cache.is_batch_fresh(10, now_ms));

        let now_ts = 1_700_000_000i64;
        let in_2h15m = chrono::DateTime::from_timestamp(now_ts + 2 * 3600 + 15 * 60, 0)
            .unwrap()
            .to_rfc3339();
        assert_eq!(
            format_reset_countdown(&in_2h15m, now_ts, true).as_deref(),
            Some("2小时15分")
        );
        assert_eq!(
            format_reset_countdown(&in_2h15m, now_ts, false).as_deref(),
            Some("2h15m")
        );
        let past = chrono::DateTime::from_timestamp(now_ts - 10, 0)
            .unwrap()
            .to_rfc3339();
        assert_eq!(
            format_reset_countdown(&past, now_ts, true).as_deref(),
            Some("即将重置")
        );
        assert_eq!(format_relative_age(now_ms - 20_000, now_ms, true), "刚刚");
        assert_eq!(
            format_relative_age(now_ms - 180_000, now_ms, false),
            "3m ago"
        );
    }
}
