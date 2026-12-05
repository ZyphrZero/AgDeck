use crate::error::Result;
use app_core::paths::{atomic_write_bytes, user_home_dir};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PowertoolsStatus {
    pub installed: bool,
    pub settings_path: PathBuf,
    pub enabled: bool,
    pub url: String,
    pub bypass: String,
    pub force_http1: bool,
    pub exact_match: bool,
    pub spec_key: String,
}

fn powertools_paths() -> Option<(PathBuf, PathBuf)> {
    let home = user_home_dir().ok()?;
    let plugin_dir = home
        .join(".gemini")
        .join("config")
        .join("plugins")
        .join("agy-powertools");
    let settings = home
        .join(".gemini")
        .join("antigravity")
        .join("plugin_data")
        .join("agy-powertools")
        .join("settings.json");
    Some((plugin_dir, settings))
}

pub fn is_powertools_installed() -> bool {
    let Some((dir, _)) = powertools_paths() else {
        return false;
    };
    dir.join("plugin.json").is_file() || dir.join("package.json").is_file()
}

fn normalize_proxy_url(s: &str) -> String {
    s.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn normalize_bypass_csv(s: &str) -> String {
    s.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join(",")
}

pub fn inspect_powertools_proxy(
    want_url: &str,
    want_bypass: &str,
    want_force_http1: bool,
) -> PowertoolsStatus {
    let (installed, settings_path) = match powertools_paths() {
        Some((dir, sp)) => (
            dir.join("plugin.json").is_file() || dir.join("package.json").is_file(),
            sp,
        ),
        None => (false, PathBuf::new()),
    };

    let mut enabled = false;
    let mut url = String::new();
    let mut bypass = "localhost,127.0.0.1,::1".to_string();
    let mut force_http1 = false;

    if settings_path.is_file()
        && let Ok(raw) = fs::read_to_string(&settings_path)
        && let Ok(val) =
            serde_json::from_str::<serde_json::Value>(raw.trim_start_matches('\u{FEFF}'))
    {
        enabled = val
            .get("proxyEnabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        url = val
            .get("proxyUrl")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if let Some(b) = val.get("proxyBypass").and_then(|v| v.as_str()) {
            // Respect explicit empty string so `"proxyBypass": ""` is NOT falsely treated as synced.
            bypass = b.trim().to_string();
        }
        force_http1 = val
            .get("proxyForceHttp1")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    }

    let h1_tag = |b: bool| if b { "h1" } else { "auto" };
    let want_spec = format!("{want_url}|{want_bypass}|{}", h1_tag(want_force_http1));
    let exact_match = enabled
        && !url.is_empty()
        && normalize_proxy_url(&url) == normalize_proxy_url(want_url)
        && normalize_bypass_csv(&bypass) == normalize_bypass_csv(want_bypass)
        && force_http1 == want_force_http1;

    PowertoolsStatus {
        installed,
        settings_path,
        enabled,
        url,
        bypass,
        force_http1,
        exact_match,
        spec_key: want_spec,
    }
}

/// Atomically write aligned proxy settings into `agy-powertools/settings.json` while preserving
/// all unrelated plugin settings and rejecting symlinks.
pub fn sync_powertools_proxy(
    proxy_url: &str,
    bypass_csv: &str,
    force_http1: bool,
) -> Result<PathBuf> {
    let (_, settings_path) = powertools_paths().ok_or_else(|| {
        crate::error::RuntimeError::NotFound("Unable to resolve ~/.gemini directory".into())
    })?;
    if fs::symlink_metadata(&settings_path).is_ok() {
        patcher_core::atomic::reject_symlink(&settings_path)?;
    }
    let mut obj = if settings_path.is_file() {
        let raw = fs::read_to_string(&settings_path)?;
        let trimmed = raw.trim_start_matches('\u{FEFF}').trim();
        if trimmed.is_empty() {
            serde_json::Map::new()
        } else {
            let parsed: serde_json::Value = serde_json::from_str(trimmed)?;
            parsed.as_object().cloned().ok_or_else(|| {
                crate::error::RuntimeError::Powertools(format!(
                    "Refusing to overwrite non-object agy-powertools settings.json at {}",
                    settings_path.display()
                ))
            })?
        }
    } else {
        serde_json::Map::new()
    };

    obj.insert("proxyEnabled".into(), serde_json::Value::Bool(true));
    obj.insert(
        "proxyUrl".into(),
        serde_json::Value::String(proxy_url.to_string()),
    );
    obj.insert(
        "proxyBypass".into(),
        serde_json::Value::String(bypass_csv.to_string()),
    );
    obj.insert(
        "proxyForceHttp1".into(),
        serde_json::Value::Bool(force_http1),
    );

    let mut json = serde_json::to_string_pretty(&serde_json::Value::Object(obj))?;
    json.push('\n');
    atomic_write_bytes(&settings_path, json.as_bytes(), false)?;
    Ok(settings_path)
}
