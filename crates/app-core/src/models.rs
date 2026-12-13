use crate::config::AppConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OAuthClientKind {
    #[default]
    Personal,
    Gcp,
}

impl OAuthClientKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Gcp => "gcp",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gcp" | "vertex" | "enterprise" | "antigravity_gcp" => Self::Gcp,
            _ => Self::Personal,
        }
    }

    pub fn parse_strict(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "personal" | "antigravity_personal" | "default" => Ok(Self::Personal),
            "gcp" | "vertex" | "enterprise" | "antigravity_gcp" => Ok(Self::Gcp),
            other => Err(format!(
                "Invalid OAuth client '{other}' (expected 'personal' or 'gcp')"
            )),
        }
    }

    pub fn is_gcp_tos(self) -> bool {
        matches!(self, Self::Gcp)
    }
}

/// Per-account isolated device fingerprint written to `storage.json` and `state.vscdb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub machine_id: String,
    pub mac_machine_id: String,
    pub dev_device_id: String,
    pub sqm_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfileVersion {
    pub id: String,
    pub created_at: i64,
    pub label: String,
    pub profile: DeviceProfile,
    #[serde(default)]
    pub is_current: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    pub index: u32,
    pub email: String,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub bound_exit_id: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub access_token: String,
    /// Epoch milliseconds when `access_token` expires.
    pub expires_at_ms: i64,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub client_kind: OAuthClientKind,
    #[serde(default)]
    pub oauth_client_key: Option<String>,
    #[serde(default)]
    pub is_gcp_tos: bool,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub device_profile: Option<DeviceProfile>,
    #[serde(default)]
    pub device_history: Vec<DeviceProfileVersion>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub last_used_at: Option<String>,
}

impl std::fmt::Debug for AccountRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountRecord")
            .field("index", &self.index)
            .field("email", &self.email)
            .field("alias", &self.alias)
            .field("bound_exit_id", &self.bound_exit_id)
            .field(
                "refresh_token",
                &self
                    .refresh_token
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|_| "<redacted>"),
            )
            .field(
                "access_token",
                &(!self.access_token.trim().is_empty()).then_some("<redacted>"),
            )
            .field("expires_at_ms", &self.expires_at_ms)
            .field(
                "id_token",
                &self
                    .id_token
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|_| "<redacted>"),
            )
            .field("client_kind", &self.client_kind)
            .field("oauth_client_key", &self.oauth_client_key)
            .field("is_gcp_tos", &self.is_gcp_tos)
            .field("project_id", &self.project_id)
            .field("has_device_profile", &self.device_profile.is_some())
            .field("device_history_len", &self.device_history.len())
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountStore {
    #[serde(default = "default_store_version")]
    pub version: u32,
    #[serde(default = "default_next_index")]
    pub next_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_account_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_app_account_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_ide_account_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_cli_account_id: Option<u32>,
    #[serde(default)]
    pub accounts: Vec<AccountRecord>,
}

fn default_store_version() -> u32 {
    1
}

fn default_next_index() -> u32 {
    1
}

impl Default for AccountStore {
    fn default() -> Self {
        Self {
            version: 1,
            next_index: 1,
            current_account_id: None,
            current_target: None,
            current_app_account_id: None,
            current_ide_account_id: None,
            current_cli_account_id: None,
            accounts: Vec::new(),
        }
    }
}

impl AccountStore {
    pub fn current_account(&self) -> Option<&AccountRecord> {
        let index = self.current_account_id?;
        self.accounts.iter().find(|account| account.index == index)
    }

    pub fn current_account_for_target(&self, target: &str) -> Option<&AccountRecord> {
        let id_opt = match target.trim().to_ascii_lowercase().as_str() {
            "app" | "desktop" | "classic" | "antigravity" => {
                self.current_app_account_id.or(self.current_account_id)
            }
            "ide" | "antigravity-ide" => self.current_ide_account_id.or(self.current_account_id),
            "cli" | "agy" => self.current_cli_account_id.or(self.current_account_id),
            _ => self.current_account_id,
        };
        let index = id_opt?;
        self.accounts.iter().find(|account| account.index == index)
    }

    pub fn set_current_account_id(&mut self, index: u32) -> Result<(), String> {
        if !self.accounts.iter().any(|account| account.index == index) {
            return Err(format!("Account not found: #{index}"));
        }
        self.current_account_id = Some(index);
        Ok(())
    }

    pub fn set_current_account_for_target(
        &mut self,
        index: u32,
        target: &str,
    ) -> Result<(), String> {
        if !self.accounts.iter().any(|account| account.index == index) {
            return Err(format!("Account not found: #{index}"));
        }
        self.current_account_id = Some(index);
        let norm = match target.trim().to_ascii_lowercase().as_str() {
            "ide" | "antigravity-ide" => {
                self.current_ide_account_id = Some(index);
                "ide"
            }
            "cli" | "agy" => {
                self.current_cli_account_id = Some(index);
                "cli"
            }
            _ => {
                self.current_app_account_id = Some(index);
                "app"
            }
        };
        self.current_target = Some(norm.to_string());
        Ok(())
    }

    pub fn remove_account(&mut self, index: u32) {
        self.accounts.retain(|account| account.index != index);
        let fallback = self.accounts.first().map(|account| account.index);
        if self.current_account_id == Some(index) {
            self.current_account_id = fallback;
        }
        if self.current_app_account_id == Some(index) {
            self.current_app_account_id = None;
        }
        if self.current_ide_account_id == Some(index) {
            self.current_ide_account_id = None;
        }
        if self.current_cli_account_id == Some(index) {
            self.current_cli_account_id = None;
        }
    }

    pub fn find(&self, query: &str) -> Result<Option<&AccountRecord>, String> {
        let q = query.trim();
        if q.is_empty() {
            return Ok(None);
        }
        let lower = q.to_ascii_lowercase();

        // 1. Numeric index (1-based)
        if q.bytes().all(|b| b.is_ascii_digit())
            && let Ok(idx) = q.parse::<u32>()
            && let Some(hit) = self.accounts.iter().find(|a| a.index == idx)
        {
            return Ok(Some(hit));
        }

        // 2. Exact email
        if let Some(hit) = self
            .accounts
            .iter()
            .find(|a| a.email.to_ascii_lowercase() == lower)
        {
            return Ok(Some(hit));
        }

        // 3. Exact alias
        if let Some(hit) = self.accounts.iter().find(|a| {
            a.alias
                .as_deref()
                .is_some_and(|al| al.to_ascii_lowercase() == lower)
        }) {
            return Ok(Some(hit));
        }

        // 4. Unique fuzzy substring match
        let fuzzy: Vec<&AccountRecord> = self
            .accounts
            .iter()
            .filter(|a| {
                a.email.to_ascii_lowercase().contains(&lower)
                    || a.alias
                        .as_deref()
                        .is_some_and(|al| al.to_ascii_lowercase().contains(&lower))
            })
            .collect();
        match fuzzy.len() {
            0 => Ok(None),
            1 => Ok(Some(fuzzy[0])),
            _ => {
                let list = fuzzy
                    .iter()
                    .map(|a| format!("#{} {}", a.index, a.email))
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(format!("Ambiguous account query \"{q}\": {list}"))
            }
        }
    }

    pub fn upsert(&mut self, mut rec: AccountRecord) -> u32 {
        // Normalize optional secret fields so whitespace-only values are treated as absent.
        rec.refresh_token = rec
            .refresh_token
            .and_then(|s| (!s.trim().is_empty()).then(|| s.trim().to_string()));
        rec.id_token = rec
            .id_token
            .and_then(|s| (!s.trim().is_empty()).then(|| s.trim().to_string()));
        rec.alias = rec
            .alias
            .and_then(|s| (!s.trim().is_empty()).then(|| s.trim().to_string()));
        rec.project_id = rec
            .project_id
            .and_then(|s| (!s.trim().is_empty()).then(|| s.trim().to_string()));
        rec.oauth_client_key = rec
            .oauth_client_key
            .and_then(|s| (!s.trim().is_empty()).then(|| s.trim().to_string()));

        if let Some(existing) = self
            .accounts
            .iter_mut()
            .find(|a| a.email.eq_ignore_ascii_case(&rec.email))
        {
            rec.index = existing.index;
            if rec.alias.is_none() {
                rec.alias = existing.alias.clone();
            }
            if rec.bound_exit_id.is_none() {
                rec.bound_exit_id = existing.bound_exit_id.clone();
            }
            if rec.refresh_token.is_none() {
                rec.refresh_token = existing.refresh_token.clone();
            }
            if rec.access_token.trim().is_empty() && !existing.access_token.trim().is_empty() {
                rec.access_token = existing.access_token.clone();
                if rec.expires_at_ms == 0 {
                    rec.expires_at_ms = existing.expires_at_ms;
                }
            }
            if rec.id_token.is_none() {
                rec.id_token = existing.id_token.clone();
            }
            if rec.oauth_client_key.is_none() {
                rec.oauth_client_key = existing.oauth_client_key.clone();
            }
            if !rec.is_gcp_tos && existing.is_gcp_tos && rec.client_kind == OAuthClientKind::Gcp {
                rec.is_gcp_tos = true;
            }
            if rec.project_id.is_none() {
                rec.project_id = existing.project_id.clone();
            }
            if rec.device_profile.is_none() {
                rec.device_profile = existing.device_profile.clone();
            }
            if rec.device_history.is_empty() {
                rec.device_history = existing.device_history.clone();
            }
            if !existing.created_at.is_empty() {
                rec.created_at = existing.created_at.clone();
            }
            if rec.last_used_at.is_none() {
                rec.last_used_at = existing.last_used_at.clone();
            }
            *existing = rec;
            existing.index
        } else {
            let max_existing = self.accounts.iter().map(|a| a.index).max().unwrap_or(0);
            let idx = if rec.index > 0 && !self.accounts.iter().any(|a| a.index == rec.index) {
                rec.index
            } else {
                self.next_index.max(max_existing.saturating_add(1)).max(1)
            };
            rec.index = idx;
            self.next_index = self.next_index.max(idx.saturating_add(1));
            if self.accounts.is_empty() {
                self.current_account_id = Some(idx);
            }
            self.accounts.push(rec);
            idx
        }
    }

    pub fn upsert_and_get(&mut self, rec: AccountRecord) -> &AccountRecord {
        let idx = self.upsert(rec);
        self.accounts
            .iter()
            .find(|a| a.index == idx)
            .expect("upserted account must exist")
    }
}

/// Redacted view of an [`AccountRecord`] safe for `--json` CLI output and logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountPublicView {
    pub index: u32,
    pub email: String,
    pub alias: Option<String>,
    pub bound_exit_id: Option<String>,
    pub has_refresh_token: bool,
    pub expires_at_ms: i64,
    pub token_status: String,
    pub client_kind: OAuthClientKind,
    pub oauth_client_key: Option<String>,
    pub is_gcp_tos: bool,
    pub project_id: Option<String>,
    pub has_device_profile: bool,
    pub dev_device_id_prefix: Option<String>,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

impl AccountPublicView {
    pub fn from_record(rec: &AccountRecord) -> Self {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let has_refresh = rec
            .refresh_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty());
        let token_status = if !has_refresh {
            "missing_refresh_token".to_string()
        } else if rec.expires_at_ms > now_ms {
            let mins = ((rec.expires_at_ms - now_ms) / 60_000).max(1);
            format!("valid_{mins}m")
        } else {
            "expired_auto_refresh".to_string()
        };
        let dev_device_id_prefix = rec.device_profile.as_ref().map(|d| {
            let p: String = d.dev_device_id.chars().take(8).collect();
            format!("{p}...")
        });
        Self {
            index: rec.index,
            email: rec.email.clone(),
            alias: rec.alias.clone(),
            bound_exit_id: rec.bound_exit_id.clone(),
            has_refresh_token: has_refresh,
            expires_at_ms: rec.expires_at_ms,
            token_status,
            client_kind: rec.client_kind,
            oauth_client_key: rec.oauth_client_key.clone(),
            is_gcp_tos: rec.is_gcp_tos,
            project_id: rec.project_id.clone(),
            has_device_profile: rec.device_profile.is_some(),
            dev_device_id_prefix,
            created_at: rec.created_at.clone(),
            last_used_at: rec.last_used_at.clone(),
        }
    }
}

/// Redacted view of [`AccountStore`] safe for `--json` output (never exposes raw tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountStorePublicView {
    pub version: u32,
    pub next_index: u32,
    pub current_account_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_app_account_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_ide_account_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_cli_account_id: Option<u32>,
    pub accounts: Vec<AccountPublicView>,
}

impl AccountStorePublicView {
    pub fn from_store(store: &AccountStore) -> Self {
        Self {
            version: store.version,
            next_index: store.next_index,
            current_account_id: store.current_account_id,
            current_target: store.current_target.clone(),
            current_app_account_id: store.current_app_account_id,
            current_ide_account_id: store.current_ide_account_id,
            current_cli_account_id: store.current_cli_account_id,
            accounts: store
                .accounts
                .iter()
                .map(AccountPublicView::from_record)
                .collect(),
        }
    }
}

/// Encrypted cross-PC export bundle payload (serialized as JSON inside AES-256-GCM).
#[derive(Clone, Serialize, Deserialize)]
pub struct ExportBundle {
    pub format_version: u32,
    pub exported_at: String,
    pub config: AppConfig,
    pub secrets: BTreeMap<String, String>,
    pub accounts: AccountStore,
}

impl std::fmt::Debug for ExportBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportBundle")
            .field("format_version", &self.format_version)
            .field("exported_at", &self.exported_at)
            .field("config", &self.config)
            .field("secret_count", &self.secrets.len())
            .field("accounts", &self.accounts)
            .finish()
    }
}
