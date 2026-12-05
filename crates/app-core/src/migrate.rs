use crate::config::{AppConfig, ClientType, ExitMode, ExitProfile};
use crate::crypto::{SecretStore, exit_socks_pass_key};
use crate::error::Result;
use crate::models::{AccountRecord, AccountStore, OAuthClientKind};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default)]
pub struct MigrationReport {
    pub exits_imported: usize,
    pub accounts_imported: usize,
    pub accounts_updated: usize,
    pub warnings: Vec<String>,
}

fn parse_port_warn(
    map: &BTreeMap<String, String>,
    key: &str,
    default: u16,
    warnings: &mut Vec<String>,
) -> u16 {
    let Some(raw) = map.get(key) else {
        return default;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return default;
    }
    match trimmed.parse::<u16>() {
        Ok(p) if p > 0 => p,
        _ => {
            warnings.push(format!(
                "Invalid {key}='{trimmed}' in settings.ini; using default {default}"
            ));
            default
        }
    }
}

/// Import a legacy `FlClash-VPS-Switch/settings.ini` into `AppConfig` and `SecretStore`.
pub fn import_legacy_settings_ini(
    ini_path: &Path,
    config: &mut AppConfig,
    secrets: &mut SecretStore,
) -> Result<MigrationReport> {
    let raw = fs::read_to_string(ini_path)?;
    let map = parse_ini_map(&raw);
    let mut report = MigrationReport::default();

    if let Some(ct) = map.get("CLIENT_TYPE")
        && !ct.trim().is_empty()
    {
        match ClientType::parse_strict(ct) {
            Ok(parsed) => config.proxy.client_type = parsed,
            Err(_) => {
                report.warnings.push(format!(
                    "Unrecognized CLIENT_TYPE='{ct}' in settings.ini; defaulting to auto"
                ));
                config.proxy.client_type = ClientType::Auto;
            }
        }
    }
    if let Some(mp) = map.get("MIXED_PORT")
        && !mp.trim().is_empty()
    {
        match mp.trim().parse::<u16>() {
            Ok(port) if port > 0 => config.proxy.mixed_port = Some(port),
            _ => report.warnings.push(format!(
                "Invalid MIXED_PORT='{mp}' in settings.ini; ignored"
            )),
        }
    }
    if let Some(v) = map.get("FLCLASH_EXE")
        && !v.is_empty()
    {
        config.proxy.flclash_exe = v.clone();
    }
    if let Some(v) = map.get("CLASH_VERGE_EXE")
        && !v.is_empty()
    {
        config.proxy.clash_verge_exe = v.clone();
    }
    if let Some(v) = map.get("CLASH_VERGE_HOME")
        && !v.is_empty()
    {
        config.proxy.clash_verge_home = v.clone();
    }
    if let Some(v) = map.get("ANTIGRAVITY_EXE")
        && !v.is_empty()
    {
        config.targets.antigravity_app_exe = v.clone();
    }
    if let Some(v) = map.get("ANTIGRAVITY_ARGS")
        && !v.is_empty()
    {
        config.targets.antigravity_args = v.clone();
    }
    if let Some(v) = map.get("ANTIGRAVITY_FORCE_HTTP1") {
        config.targets.force_http1 = parse_bool(v, false);
    }
    if let Some(v) = map.get("PIN_GOOGLE") {
        config.proxy.pin_google = parse_bool(v, true);
    }
    if let Some(v) = map.get("PIN_CLAUDE") {
        config.proxy.pin_claude = parse_bool(v, true);
    }
    if let Some(v) = map.get("PIN_CHATGPT") {
        config.proxy.pin_chatgpt = parse_bool(v, true);
    }
    if let Some(v) = map.get("PIN_SHARED_SAAS") {
        config.proxy.pin_shared_saas = parse_bool(v, true);
    }

    let mode = map
        .get("EXIT_MODE")
        .or_else(|| map.get("MODE"))
        .map(|s| ExitMode::parse(s))
        .unwrap_or(ExitMode::Ssh);
    let local_port = parse_port_warn(&map, "LOCAL_PORT", 17891, &mut report.warnings);

    let vps_host = map.get("VPS_HOST").cloned().unwrap_or_default();
    if !vps_host.trim().is_empty() {
        let vps_port = parse_port_warn(&map, "VPS_PORT", 22, &mut report.warnings);
        let ssh_profile = ExitProfile {
            id: "legacy-ssh".into(),
            name: "Imported SSH VPS".into(),
            mode: ExitMode::Ssh,
            host: vps_host,
            port: vps_port,
            user: map
                .get("VPS_USER")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "root".into()),
            local_port,
            has_secret: false,
        };
        config.upsert_exit(ssh_profile);
        report.exits_imported += 1;
    }

    let socks_host = map.get("SOCKS_HOST").cloned().unwrap_or_default();
    let socks_port = parse_port_warn(&map, "SOCKS_PORT", 1080, &mut report.warnings);
    let socks_user = map.get("SOCKS_USER").cloned().unwrap_or_default();
    let socks_pass_present = map.contains_key("SOCKS_PASS");
    let socks_pass = map.get("SOCKS_PASS").cloned().unwrap_or_default();
    let has_custom_socks = !socks_host.trim().is_empty()
        && (mode == ExitMode::Socks5
            || socks_host != "127.0.0.1"
            || socks_port != 1080
            || !socks_user.is_empty()
            || !socks_pass.is_empty());

    if has_custom_socks {
        let id = "legacy-socks5".to_string();
        let has_secret = !socks_pass.is_empty();
        if has_secret {
            secrets.set(exit_socks_pass_key(&id), socks_pass);
        } else {
            secrets.remove(&exit_socks_pass_key(&id));
        }
        let socks_profile = ExitProfile {
            id,
            name: "Imported SOCKS5".into(),
            mode: ExitMode::Socks5,
            host: socks_host,
            port: socks_port,
            user: socks_user,
            local_port,
            has_secret,
        };
        config.upsert_exit(socks_profile);
        report.exits_imported += 1;
    } else {
        if socks_pass_present && socks_pass.is_empty() {
            secrets.remove(&exit_socks_pass_key("legacy-socks5"));
            if let Some(existing) = config
                .exits
                .iter_mut()
                .find(|e| e.id.eq_ignore_ascii_case("legacy-socks5"))
            {
                existing.has_secret = false;
            }
        }
        if mode == ExitMode::Socks5 && socks_host.trim().is_empty() {
            report.warnings.push(
                "EXIT_MODE=socks5 in settings.ini has an empty SOCKS_HOST; skipped SOCKS5 exit import"
                    .into(),
            );
        }
    }

    let preferred = match mode {
        ExitMode::Ssh => "legacy-ssh",
        ExitMode::Socks5 => "legacy-socks5",
    };
    if config.find_exit(preferred).is_some() {
        config.proxy.active_exit_id = Some(preferred.into());
    }

    Ok(report)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyAccountsFile {
    #[serde(default, alias = "next_index")]
    next_index: Option<u32>,
    #[serde(default)]
    accounts: Option<Vec<LegacyAccountEntry>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyAccountEntry {
    #[serde(default)]
    index: Option<u32>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, alias = "alias")]
    name: Option<String>,
    #[serde(default, alias = "refresh_token")]
    refresh_token: Option<String>,
    #[serde(default, alias = "access_token")]
    access_token: Option<String>,
    #[serde(default, alias = "expires_at", alias = "expires_at_ms")]
    expires_at: Option<serde_json::Value>,
    #[serde(default, alias = "id_token")]
    id_token: Option<String>,
    #[serde(
        default,
        alias = "client_key",
        alias = "clientType",
        alias = "client_type"
    )]
    client_key: Option<String>,
    #[serde(default, alias = "is_gcp_tos")]
    is_gcp_tos: Option<bool>,
    #[serde(default, alias = "project_id")]
    project_id: Option<String>,
    #[serde(default, alias = "created_at")]
    created_at: Option<String>,
    #[serde(default, alias = "last_used_at")]
    last_used_at: Option<String>,
}

fn parse_expires_at(val: Option<serde_json::Value>) -> i64 {
    match val {
        Some(serde_json::Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Some(serde_json::Value::String(s)) => {
            let t = s.trim();
            t.parse::<i64>()
                .ok()
                .or_else(|| t.parse::<f64>().ok().map(|f| f as i64))
                .or_else(|| {
                    chrono::DateTime::parse_from_rfc3339(t)
                        .ok()
                        .map(|dt| dt.timestamp_millis())
                })
                .unwrap_or(0)
        }
        _ => 0,
    }
}

fn opt_trimmed(v: Option<String>) -> Option<String> {
    v.and_then(|s| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_string())
    })
}

/// Import a legacy `switch.js` `data/accounts.json` into `AccountStore`.
pub fn import_legacy_switch_accounts(
    json_path: &Path,
    store: &mut AccountStore,
) -> Result<MigrationReport> {
    let raw = fs::read_to_string(json_path)?;
    let trimmed = raw.trim_start_matches('\u{FEFF}');
    let parsed: LegacyAccountsFile = serde_json::from_str(trimmed)?;
    let mut report = MigrationReport::default();

    for entry in parsed.accounts.unwrap_or_default() {
        let email = entry.email.unwrap_or_default().trim().to_string();
        if email.is_empty() {
            report
                .warnings
                .push("Skipped account with empty email".into());
            continue;
        }
        let existed = store
            .accounts
            .iter()
            .any(|a| a.email.eq_ignore_ascii_case(&email));
        let refresh_token = opt_trimmed(entry.refresh_token);
        if refresh_token.is_none() {
            report.warnings.push(format!(
                "Account {email} has no refreshToken; offline switching requires re-login"
            ));
        }
        let expires_at_ms = parse_expires_at(entry.expires_at);
        let client_kind = if entry.is_gcp_tos == Some(true) {
            OAuthClientKind::Gcp
        } else {
            entry
                .client_key
                .as_deref()
                .map(OAuthClientKind::parse)
                .unwrap_or_default()
        };
        let rec = AccountRecord {
            index: entry.index.unwrap_or(0),
            email,
            alias: opt_trimmed(entry.name),
            bound_exit_id: None,
            refresh_token,
            access_token: entry.access_token.unwrap_or_default().trim().to_string(),
            expires_at_ms,
            id_token: opt_trimmed(entry.id_token),
            client_kind,
            project_id: opt_trimmed(entry.project_id),
            created_at: opt_trimmed(entry.created_at)
                .unwrap_or_else(|| chrono::Utc::now().to_rfc3339()),
            last_used_at: opt_trimmed(entry.last_used_at),
        };
        store.upsert(rec);
        if existed {
            report.accounts_updated += 1;
        } else {
            report.accounts_imported += 1;
        }
    }

    if let Some(next) = parsed.next_index {
        store.next_index = store.next_index.max(next);
    }

    Ok(report)
}

fn unquote_ini_value(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_ini_map(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let s = line.trim_start_matches('\u{FEFF}').trim();
        if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = s.split_once('=') {
            let key = k.trim().to_ascii_uppercase();
            if !key.is_empty() {
                map.insert(key, unquote_ini_value(v));
            }
        }
    }
    map
}

fn parse_bool(raw: &str, default: bool) -> bool {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default,
    }
}
