use crate::error::{AppError, Result};
use crate::paths::{AppPaths, atomic_write_bytes};
use serde::{Deserialize, Serialize};
use std::fs;

pub const CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ClientType {
    #[default]
    Auto,
    Flclash,
    ClashVerge,
}

impl ClientType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Flclash => "flclash",
            Self::ClashVerge => "clash-verge",
        }
    }

    pub fn parse(raw: &str) -> Self {
        Self::parse_strict(raw).unwrap_or(Self::Auto)
    }

    pub fn parse_strict(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "flclash" | "fl-clash" => Ok(Self::Flclash),
            "clash-verge" | "clash_verge" | "clashverge" | "clash-verge-rev" | "verge" => {
                Ok(Self::ClashVerge)
            }
            other => Err(AppError::Validation(format!(
                "Invalid client_type '{other}' (expected auto | flclash | clash-verge)"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ExitMode {
    #[default]
    Ssh,
    Socks5,
}

impl ExitMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Socks5 => "socks5",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "socks5" | "socks" => Self::Socks5,
            _ => Self::Ssh,
        }
    }
}

/// Non-secret metadata for a single exclusive exit profile (SSH tunnel or SOCKS5).
/// Any associated SOCKS5 password is stored separately in `secrets.dpapi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitProfile {
    pub id: String,
    pub name: String,
    pub mode: ExitMode,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default = "default_local_port")]
    pub local_port: u16,
    #[serde(default)]
    pub has_secret: bool,
}

impl ExitProfile {
    pub fn default_ssh(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            mode: ExitMode::Ssh,
            host: String::new(),
            port: 22,
            user: "root".into(),
            local_port: default_local_port(),
            has_secret: false,
        }
    }

    pub fn default_socks5(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            mode: ExitMode::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            user: String::new(),
            local_port: default_local_port(),
            has_secret: false,
        }
    }

    pub fn normalized_host(&self) -> String {
        self.host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string()
    }

    pub fn display_endpoint(&self) -> String {
        let host = self.normalized_host();
        if host.is_empty() {
            return "(unconfigured)".into();
        }
        let hp = if host.contains(':') {
            format!("[{host}]:{}", self.port)
        } else {
            format!("{host}:{}", self.port)
        };
        match self.mode {
            ExitMode::Ssh => format!("ssh://{hp} (127.0.0.1:{})", self.local_port),
            ExitMode::Socks5 => format!("socks5://{hp}"),
        }
    }

    pub fn is_configured(&self) -> bool {
        !self.normalized_host().is_empty()
            && self.port > 0
            && (self.mode != ExitMode::Ssh || self.local_port > 0)
    }
}

fn default_local_port() -> u16 {
    17891
}

fn default_true() -> bool {
    true
}

fn default_theme() -> String {
    "obsidian".into()
}

fn default_style() -> String {
    "auto".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiConfig {
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_style")]
    pub style: String,
    #[serde(default)]
    pub transparent_bg: bool,
    #[serde(default)]
    pub reduced_motion: bool,
    #[serde(default)]
    pub sidebar_collapsed: bool,
    #[serde(default = "default_true")]
    pub auto_start_tray: bool,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            language: None,
            theme: default_theme(),
            style: default_style(),
            transparent_bg: false,
            reduced_motion: false,
            sidebar_collapsed: false,
            auto_start_tray: true,
            auto_check_updates: true,
        }
    }
}

/// Overall proxy/routing architecture for AgDeck:
/// - `FailClosed`: exclusive SSH VPS / SOCKS5 exit + FlClash / Clash Verge Rev Fail-Closed routing script.
/// - `DirectLocal`: TUN-free direct local proxy mode (like `agy-powertools`), routing Antigravity,
///   OAuth, quota checks, and switching directly through a local proxy port (e.g. `127.0.0.1:7890`)
///   without requiring SSH VPS or Clash script injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyMode {
    #[default]
    FailClosed,
    DirectLocal,
}

impl ProxyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FailClosed => "fail-closed",
            Self::DirectLocal => "direct-local",
        }
    }

    pub fn parse_strict(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fail-closed" | "fail_closed" | "failclosed" | "exclusive" | "ssh" | "lock" => {
                Ok(Self::FailClosed)
            }
            "direct-local" | "direct_local" | "direct" | "local" | "tun-free" | "tunfree"
            | "simple" => Ok(Self::DirectLocal),
            other => Err(AppError::Validation(format!(
                "Invalid proxy_mode '{other}' (expected fail-closed | direct-local)"
            ))),
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::FailClosed => Self::DirectLocal,
            Self::DirectLocal => Self::FailClosed,
        }
    }

    pub fn is_direct_local(self) -> bool {
        matches!(self, Self::DirectLocal)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    #[serde(default)]
    pub mode: ProxyMode,
    #[serde(default)]
    pub client_type: ClientType,
    #[serde(default)]
    pub active_exit_id: Option<String>,
    #[serde(default)]
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub flclash_exe: String,
    #[serde(default)]
    pub clash_verge_exe: String,
    #[serde(default)]
    pub clash_verge_home: String,
    #[serde(default = "default_true")]
    pub pin_google: bool,
    #[serde(default = "default_true")]
    pub pin_claude: bool,
    #[serde(default = "default_true")]
    pub pin_chatgpt: bool,
    #[serde(default)]
    pub pin_shared_saas: bool,
    /// Route unavoidable Antigravity Clearcut telemetry (`play.googleapis.com`) via `DIRECT` /
    /// `NO_PROXY` so context & log uploads never consume proxy or exclusive tunnel traffic.
    #[serde(default = "default_true")]
    pub bypass_telemetry: bool,
    /// Automatically reconnect an armed exclusive exit in the background when an unexpected
    /// tunnel drop is detected (disarmed when explicitly disconnected or restored).
    #[serde(default = "default_true")]
    pub auto_reconnect_exit: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            mode: ProxyMode::FailClosed,
            client_type: ClientType::Auto,
            active_exit_id: None,
            mixed_port: None,
            flclash_exe: String::new(),
            clash_verge_exe: String::new(),
            clash_verge_home: String::new(),
            pin_google: true,
            pin_claude: true,
            pin_chatgpt: true,
            pin_shared_saas: false,
            bypass_telemetry: true,
            auto_reconnect_exit: true,
        }
    }
}

impl ProxyConfig {
    pub fn guard_badge(&self) -> String {
        let mut s = String::new();
        if self.pin_google {
            s.push('G');
        }
        if self.pin_claude {
            s.push('C');
        }
        if self.pin_chatgpt {
            s.push('P');
        }
        if s.is_empty() { "-".into() } else { s }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetsConfig {
    #[serde(default)]
    pub antigravity_app_exe: String,
    #[serde(default)]
    pub antigravity_ide_exe: String,
    #[serde(default)]
    pub agy_exe: String,
    #[serde(default)]
    pub vscode_extension_js: String,
    #[serde(default)]
    pub antigravity_args: String,
    #[serde(default)]
    pub force_http1: bool,
    #[serde(default = "default_true")]
    pub hot_switch_kill_ls_only: bool,
    /// Disable Antigravity client/CLI telemetry locally where supported (`settings.json`,
    /// OpenTelemetry env vars, and `agy acp --disable-telemetry`).
    #[serde(default = "default_true")]
    pub disable_telemetry: bool,
    /// Official Turbo auto-confirmation preset (`true` by default):
    /// - `true`: sets `agy` CLI (`~/.gemini/antigravity-cli/settings.json`) to
    ///   `"agentMode": ""` + `"toolPermission": "always-proceed"` and Antigravity APP/IDE
    ///   (`~/.gemini/config/config.json`) to `AGENT_PERMISSION_PRESET_TURBO` +
    ///   `CASCADE_COMMANDS_AUTO_EXECUTION_EAGER` (auto-confirming tools while exiting `Auto`
    ///   mode's `auto_run_safety_gate`).
    /// - `false`: reverts clients to manual confirmation while staying out of `Auto` mode
    ///   (`"agentMode": ""` + `"toolPermission": "request-review"` and
    ///   `AGENT_PERMISSION_PRESET_REQUEST_REVIEW` + `CASCADE_COMMANDS_AUTO_EXECUTION_OFF`).
    #[serde(default = "default_true")]
    pub turbo_auto_confirm: bool,
}

impl Default for TargetsConfig {
    fn default() -> Self {
        Self {
            antigravity_app_exe: String::new(),
            antigravity_ide_exe: String::new(),
            agy_exe: String::new(),
            vscode_extension_js: String::new(),
            antigravity_args: String::new(),
            force_http1: false,
            hot_switch_kill_ls_only: true,
            disable_telemetry: true,
            turbo_auto_confirm: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum AccountSortMode {
    #[default]
    Index,
    Quota,
    Tier,
}

impl AccountSortMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::Quota => "quota",
            Self::Tier => "tier",
        }
    }

    pub fn parse_strict(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "index" | "id" | "default" => Ok(Self::Index),
            "quota" | "quota-desc" | "remaining" => Ok(Self::Quota),
            "tier" | "subscription" => Ok(Self::Tier),
            other => Err(AppError::Validation(format!(
                "Invalid account_sort '{other}' (expected index | quota | tier)"
            ))),
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Index => Self::Quota,
            Self::Quota => Self::Tier,
            Self::Tier => Self::Index,
        }
    }
}

fn default_quota_refresh_mins() -> u32 {
    10
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaConfig {
    /// Background auto-refresh interval in minutes (0 disables periodic refresh).
    #[serde(default = "default_quota_refresh_mins")]
    pub auto_refresh_interval_mins: u32,
    #[serde(default)]
    pub account_sort: AccountSortMode,
    /// Optional custom Antigravity Hub egress User-Agent override.
    #[serde(default)]
    pub hub_user_agent_override: String,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            auto_refresh_interval_mins: default_quota_refresh_mins(),
            account_sort: AccountSortMode::Index,
            hub_user_agent_override: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_config_version")]
    pub version: u32,
    #[serde(default)]
    pub ui: UiConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub targets: TargetsConfig,
    #[serde(default)]
    pub quota: QuotaConfig,
    #[serde(default)]
    pub exits: Vec<ExitProfile>,
}

fn default_config_version() -> u32 {
    CONFIG_VERSION
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            ui: UiConfig::default(),
            proxy: ProxyConfig::default(),
            targets: TargetsConfig::default(),
            quota: QuotaConfig::default(),
            exits: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn load_or_default(paths: &AppPaths) -> Result<Self> {
        let file = paths.config_file();
        if !file.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&file)?;
        let cfg: Self = toml::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn save(&self, paths: &AppPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let text = toml::to_string_pretty(self)?;
        atomic_write_bytes(&paths.config_file(), text.as_bytes(), false)
    }

    pub fn active_exit(&self) -> Option<&ExitProfile> {
        if let Some(id) = self.proxy.active_exit_id.as_deref()
            && let Some(hit) = self.exits.iter().find(|e| e.id.eq_ignore_ascii_case(id))
        {
            return Some(hit);
        }
        self.exits.first()
    }

    pub fn find_exit(&self, query: &str) -> Option<&ExitProfile> {
        let q = query.trim();
        if q.is_empty() {
            return None;
        }
        self.exits
            .iter()
            .find(|e| e.id.eq_ignore_ascii_case(q) || e.name.eq_ignore_ascii_case(q))
    }

    pub fn upsert_exit(&mut self, profile: ExitProfile) {
        if let Some(existing) = self
            .exits
            .iter_mut()
            .find(|e| e.id.eq_ignore_ascii_case(&profile.id))
        {
            *existing = profile;
        } else {
            let id = profile.id.clone();
            self.exits.push(profile);
            if self.proxy.active_exit_id.is_none() {
                self.proxy.active_exit_id = Some(id);
            }
        }
    }

    pub fn set_active_exit(&mut self, id_or_name: &str) -> Result<ExitProfile> {
        let hit = self
            .find_exit(id_or_name)
            .cloned()
            .ok_or_else(|| AppError::Config(format!("Exit profile not found: {id_or_name}")))?;
        self.proxy.active_exit_id = Some(hit.id.clone());
        Ok(hit)
    }

    pub fn remove_exit(&mut self, id: &str) -> bool {
        let before = self.exits.len();
        self.exits.retain(|e| !e.id.eq_ignore_ascii_case(id));
        if self
            .proxy
            .active_exit_id
            .as_deref()
            .is_some_and(|cur| cur.eq_ignore_ascii_case(id))
        {
            self.proxy.active_exit_id = self.exits.first().map(|e| e.id.clone());
        }
        self.exits.len() < before
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_config_defaults_auto_check_updates_to_true() {
        let legacy_toml = r#"
version = 1

[ui]
theme = "obsidian"
style = "bento"
"#;
        let cfg: AppConfig = toml::from_str(legacy_toml).unwrap();
        assert!(cfg.ui.auto_check_updates);
        assert!(cfg.ui.auto_start_tray);
        assert!(!cfg.proxy.pin_shared_saas);
        assert!(cfg.proxy.bypass_telemetry);
        assert!(cfg.proxy.auto_reconnect_exit);
        assert!(cfg.targets.disable_telemetry);
        assert!(cfg.targets.turbo_auto_confirm);
    }
}
