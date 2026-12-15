use crate::error::{AccountError, Result};
use crate::vscdb::{CredentialTargetScope, discover_client_data_roots_scoped};
use app_core::paths::{atomic_write_bytes, user_home_dir};
use serde_json::{Map, Value};
use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct TelemetryOptOutReport {
    pub updated_files: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

const VSCODE_TELEMETRY_DESIRED: &[(&str, &str)] = &[
    ("telemetry.telemetryLevel", "\"off\""),
    ("telemetry.enableTelemetry", "false"),
    ("telemetry.enableCrashReporter", "false"),
];

fn ensure_not_symlink(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(AccountError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "Refusing to modify symlink settings file: {}",
                path.display()
            ),
        )));
    }
    Ok(())
}

/// Detect whether `src` contains `//` or `/*` comments outside JSON string literals.
fn has_jsonc_comments(src: &str) -> bool {
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*') {
            return true;
        }
        i += 1;
    }
    false
}

/// Strip `//` and `/* ... */` comments as well as trailing commas before `}` or `]` outside strings.
fn strip_jsonc(src: &str) -> String {
    let mut no_comments = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut in_str = false;
    let mut escaped = false;

    while let Some(c) = chars.next() {
        if in_str {
            no_comments.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                no_comments.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                chars.next();
                for nc in chars.by_ref() {
                    if nc == '\n' {
                        no_comments.push('\n');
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
            _ => no_comments.push(c),
        }
    }

    let bytes = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let ch = no_comments[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if in_str {
            out.push(ch);
            if ch == '\\' && i + ch_len < bytes.len() {
                let next_ch = no_comments[i + ch_len..].chars().next().unwrap();
                out.push(next_ch);
                i += ch_len + next_ch.len_utf8();
                continue;
            }
            if ch == '"' {
                in_str = false;
            }
            i += ch_len;
            continue;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            i += ch_len;
            continue;
        }
        if ch == ',' {
            let rest = no_comments[i + ch_len..].trim_start();
            if rest.starts_with('}') || rest.starts_with(']') {
                i += ch_len;
                continue;
            }
        }
        out.push(ch);
        i += ch_len;
    }
    out
}

fn vscode_telemetry_satisfied(map: &Map<String, Value>) -> bool {
    map.get("telemetry.telemetryLevel").and_then(Value::as_str) == Some("off")
        && map
            .get("telemetry.enableTelemetry")
            .and_then(Value::as_bool)
            == Some(false)
        && map
            .get("telemetry.enableCrashReporter")
            .and_then(Value::as_bool)
            == Some(false)
}

fn apply_vscode_telemetry_to_map(map: &mut Map<String, Value>) {
    map.insert(
        "telemetry.telemetryLevel".into(),
        Value::String("off".into()),
    );
    map.insert("telemetry.enableTelemetry".into(), Value::Bool(false));
    map.insert("telemetry.enableCrashReporter".into(), Value::Bool(false));
}

/// Skip whitespace and JSONC comments starting at `pos`, returning the next token byte index.
fn skip_ws_and_comments(src: &str, mut pos: usize) -> usize {
    let bytes = src.as_bytes();
    while pos < bytes.len() {
        let b = bytes[pos];
        if b.is_ascii_whitespace() {
            pos += 1;
            continue;
        }
        if b == b'/' && pos + 1 < bytes.len() {
            if bytes[pos + 1] == b'/' {
                pos += 2;
                while pos < bytes.len() && bytes[pos] != b'\n' {
                    pos += 1;
                }
                continue;
            }
            if bytes[pos + 1] == b'*' {
                pos += 2;
                while pos + 1 < bytes.len() {
                    if bytes[pos] == b'*' && bytes[pos + 1] == b'/' {
                        pos += 2;
                        break;
                    }
                    pos += 1;
                }
                continue;
            }
        }
        break;
    }
    pos
}

/// Parse a JSON string token starting at `pos` (where `src.as_bytes()[pos] == b'"'`),
/// returning `(decoded_value, end_pos_exclusive)`.
fn scan_json_string(src: &str, pos: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    if bytes.get(pos) != Some(&b'"') {
        return None;
    }
    let mut i = pos + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => {
                let raw = &src[pos..=i];
                let decoded: String = serde_json::from_str(raw).ok()?;
                return Some((decoded, i + 1));
            }
            _ => i += 1,
        }
    }
    None
}

/// Scan any single JSON value starting at `pos`, returning `end_pos_exclusive`.
fn scan_jsonc_value_end(src: &str, pos: usize) -> Option<usize> {
    let start = skip_ws_and_comments(src, pos);
    let bytes = src.as_bytes();
    let first = *bytes.get(start)?;
    match first {
        b'"' => scan_json_string(src, start).map(|(_, end)| end),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut i = start;
            while i < bytes.len() {
                i = skip_ws_and_comments(src, i);
                if i >= bytes.len() {
                    break;
                }
                match bytes[i] {
                    b'"' => {
                        let (_, end) = scan_json_string(src, i)?;
                        i = end;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        i += 1;
                        if depth == 0 {
                            return Some(i);
                        }
                    }
                    _ => i += 1,
                }
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len() {
                let b = bytes[i];
                if b.is_ascii_whitespace() || matches!(b, b',' | b'}' | b']' | b'/') {
                    break;
                }
                i += 1;
            }
            (i > start).then_some(i)
        }
    }
}

/// Locate a top-level key's value byte range inside a JSONC root object, plus the root closing `}`
/// and whether the last top-level entry before `}` already ends with a trailing comma.
fn inspect_jsonc_top_level(
    src: &str,
    target_key: &str,
) -> Option<(Option<Range<usize>>, usize, bool, bool)> {
    let bytes = src.as_bytes();
    let open = skip_ws_and_comments(src, 0);
    if bytes.get(open) != Some(&b'{') {
        return None;
    }
    let mut i = open + 1;
    let mut found_span = None;
    let mut has_entries = false;
    let mut trailing_comma = false;

    loop {
        i = skip_ws_and_comments(src, i);
        let b = *bytes.get(i)?;
        if b == b'}' {
            return Some((found_span, i, has_entries, trailing_comma));
        }
        let (key, after_key) = scan_json_string(src, i)?;
        has_entries = true;
        trailing_comma = false;
        let colon = skip_ws_and_comments(src, after_key);
        if bytes.get(colon) != Some(&b':') {
            return None;
        }
        let val_start = skip_ws_and_comments(src, colon + 1);
        let val_end = scan_jsonc_value_end(src, val_start)?;
        if key == target_key {
            found_span = Some(val_start..val_end);
        }
        i = skip_ws_and_comments(src, val_end);
        if bytes.get(i) == Some(&b',') {
            trailing_comma = true;
            i += 1;
        }
    }
}

/// Non-destructively patch top-level telemetry keys in a JSONC object while preserving comments.
fn patch_vscode_telemetry_jsonc(raw: &str) -> Result<String> {
    let mut out = raw.to_string();
    let newline = if out.contains("\r\n") { "\r\n" } else { "\n" };

    for &(key, desired_raw) in VSCODE_TELEMETRY_DESIRED {
        let (span, close_idx, has_entries, trailing_comma) = inspect_jsonc_top_level(&out, key)
            .ok_or_else(|| {
                AccountError::Account("Failed to locate top-level JSONC object structure".into())
            })?;
        if let Some(range) = span {
            if out[range.clone()].trim() != desired_raw {
                out.replace_range(range, desired_raw);
            }
        } else {
            let entry = format!("  \"{key}\": {desired_raw}");
            if !has_entries {
                let insert = format!("{newline}{entry}{newline}");
                out.insert_str(close_idx, &insert);
            } else {
                // Insert comma right after the last non-whitespace/non-comment token if needed,
                // or place the new entry before `}` while preserving any comments above it.
                let prefix = &out[..close_idx];
                if trailing_comma {
                    let sep = if prefix.ends_with('\n') { "" } else { newline };
                    let insert = format!("{sep}{entry}{newline}");
                    out.insert_str(close_idx, &insert);
                } else {
                    // Find last value end before `close_idx` by re-scanning top-level entries.
                    let last_val_end = find_last_top_level_value_end(&out).ok_or_else(|| {
                        AccountError::Account("Failed to locate last JSONC property".into())
                    })?;
                    out.insert(last_val_end, ',');
                    let new_close = close_idx + 1;
                    let sep = if out[..new_close].ends_with('\n') {
                        ""
                    } else {
                        newline
                    };
                    let insert = format!("{sep}{entry}{newline}");
                    out.insert_str(new_close, &insert);
                }
            }
        }
    }

    let verified: Value = serde_json::from_str(&strip_jsonc(&out)).map_err(|e| {
        AccountError::Account(format!("Patched JSONC settings failed verification: {e}"))
    })?;
    let map = verified.as_object().ok_or_else(|| {
        AccountError::Account("Patched JSONC settings root is not an object".into())
    })?;
    if !vscode_telemetry_satisfied(map) {
        return Err(AccountError::Account(
            "Patched JSONC settings did not satisfy telemetry opt-out keys".into(),
        ));
    }
    Ok(out)
}

fn find_last_top_level_value_end(src: &str) -> Option<usize> {
    let bytes = src.as_bytes();
    let open = skip_ws_and_comments(src, 0);
    if bytes.get(open) != Some(&b'{') {
        return None;
    }
    let mut i = open + 1;
    let mut last_end = None;
    loop {
        i = skip_ws_and_comments(src, i);
        if *bytes.get(i)? == b'}' {
            return last_end;
        }
        let (_, after_key) = scan_json_string(src, i)?;
        let colon = skip_ws_and_comments(src, after_key);
        if bytes.get(colon) != Some(&b':') {
            return None;
        }
        let val_start = skip_ws_and_comments(src, colon + 1);
        let val_end = scan_jsonc_value_end(src, val_start)?;
        last_end = Some(val_end);
        i = skip_ws_and_comments(src, val_end);
        if bytes.get(i) == Some(&b',') {
            i += 1;
        }
    }
}

/// Ensure `<ClientRoot>/User/settings.json` disables VS Code / Antigravity IDE telemetry & crash reporting.
/// Returns `Ok(true)` if the file was created or updated, `Ok(false)` if already up-to-date.
pub fn ensure_vscode_user_settings_telemetry_off(settings_path: &Path) -> Result<bool> {
    ensure_not_symlink(settings_path)?;
    if let Some(parent) = settings_path.parent() {
        ensure_not_symlink(parent)?;
    }

    if !settings_path.is_file() {
        let mut map = Map::new();
        apply_vscode_telemetry_to_map(&mut map);
        let mut json = serde_json::to_string_pretty(&Value::Object(map))?;
        json.push('\n');
        atomic_write_bytes(settings_path, json.as_bytes(), false)?;
        return Ok(true);
    }

    let raw = fs::read_to_string(settings_path)?;
    let trimmed = raw.trim_start_matches('\u{FEFF}');
    if trimmed.trim().is_empty() {
        let mut map = Map::new();
        apply_vscode_telemetry_to_map(&mut map);
        let mut json = serde_json::to_string_pretty(&Value::Object(map))?;
        json.push('\n');
        atomic_write_bytes(settings_path, json.as_bytes(), false)?;
        return Ok(true);
    }

    if has_jsonc_comments(trimmed) {
        let stripped = strip_jsonc(trimmed);
        let parsed: Value = serde_json::from_str(&stripped).map_err(|e| {
            AccountError::Account(format!(
                "Skipping malformed JSONC {}: {e}",
                settings_path.display()
            ))
        })?;
        let map = parsed.as_object().ok_or_else(|| {
            AccountError::Account(format!(
                "Refusing to overwrite non-object settings file {}",
                settings_path.display()
            ))
        })?;
        if vscode_telemetry_satisfied(map) {
            return Ok(false);
        }
        let patched = patch_vscode_telemetry_jsonc(trimmed)?;
        atomic_write_bytes(settings_path, patched.as_bytes(), false)?;
        return Ok(true);
    }

    let parsed: Value = serde_json::from_str(trimmed)
        .or_else(|_| serde_json::from_str(&strip_jsonc(trimmed)))
        .map_err(|e| {
            AccountError::Account(format!(
                "Skipping malformed JSON {}: {e}",
                settings_path.display()
            ))
        })?;
    let mut map = parsed.as_object().cloned().ok_or_else(|| {
        AccountError::Account(format!(
            "Refusing to overwrite non-object settings file {}",
            settings_path.display()
        ))
    })?;
    if vscode_telemetry_satisfied(&map) {
        return Ok(false);
    }
    apply_vscode_telemetry_to_map(&mut map);
    let mut json = serde_json::to_string_pretty(&Value::Object(map))?;
    json.push('\n');
    atomic_write_bytes(settings_path, json.as_bytes(), false)?;
    Ok(true)
}

/// Ensure `~/.gemini/settings.json` sets `privacy.usageStatisticsEnabled = false` when `~/.gemini` exists.
pub fn ensure_gemini_settings_telemetry_off(
    home_override: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let home = match home_override {
        Some(p) => p.to_path_buf(),
        None => user_home_dir()?,
    };
    let gemini_dir = home.join(".gemini");
    if !gemini_dir.is_dir() {
        return Ok(None);
    }
    ensure_not_symlink(&gemini_dir)?;
    let settings_path = gemini_dir.join("settings.json");
    ensure_not_symlink(&settings_path)?;

    let mut root_map = if settings_path.is_file() {
        let raw = fs::read_to_string(&settings_path)?;
        let trimmed = raw.trim_start_matches('\u{FEFF}').trim();
        if trimmed.is_empty() {
            Map::new()
        } else {
            let parsed: Value = serde_json::from_str(trimmed)
                .or_else(|_| serde_json::from_str(&strip_jsonc(trimmed)))
                .map_err(|e| {
                    AccountError::Account(format!(
                        "Skipping malformed ~/.gemini/settings.json ({}): {e}",
                        settings_path.display()
                    ))
                })?;
            parsed.as_object().cloned().ok_or_else(|| {
                AccountError::Account(format!(
                    "Refusing to overwrite non-object {}",
                    settings_path.display()
                ))
            })?
        }
    } else {
        Map::new()
    };

    let already_disabled = root_map
        .get("privacy")
        .and_then(Value::as_object)
        .and_then(|p| p.get("usageStatisticsEnabled"))
        .and_then(Value::as_bool)
        == Some(false);
    if already_disabled {
        return Ok(None);
    }

    match root_map.get_mut("privacy") {
        Some(Value::Object(priv_map)) => {
            priv_map.insert("usageStatisticsEnabled".into(), Value::Bool(false));
        }
        None => {
            let mut priv_map = Map::new();
            priv_map.insert("usageStatisticsEnabled".into(), Value::Bool(false));
            root_map.insert("privacy".into(), Value::Object(priv_map));
        }
        Some(_) => {
            return Err(AccountError::Account(format!(
                "Refusing to overwrite non-object `privacy` field in {}",
                settings_path.display()
            )));
        }
    }

    let mut json = serde_json::to_string_pretty(&Value::Object(root_map))?;
    json.push('\n');
    atomic_write_bytes(&settings_path, json.as_bytes(), false)?;
    Ok(Some(settings_path))
}

/// Synchronize local telemetry opt-out files across `~/.gemini/settings.json` and discovered
/// Antigravity APP / IDE `User/settings.json` profiles within `scope`.
pub fn sync_client_telemetry_opt_out(
    scope: CredentialTargetScope,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
    home_override: Option<&Path>,
) -> TelemetryOptOutReport {
    let mut rep = TelemetryOptOutReport::default();

    match ensure_gemini_settings_telemetry_off(home_override) {
        Ok(Some(p)) => rep.updated_files.push(p),
        Ok(None) => {}
        Err(e) => rep
            .warnings
            .push(format!("gemini settings telemetry opt-out skipped: {e}")),
    }

    if !scope.is_cli_only() {
        for root in discover_client_data_roots_scoped(scope, app_exe, ide_exe) {
            let settings_path = root.join("User").join("settings.json");
            match ensure_vscode_user_settings_telemetry_off(&settings_path) {
                Ok(true) => rep.updated_files.push(settings_path),
                Ok(false) => {}
                Err(e) => rep.warnings.push(format!(
                    "client settings.json telemetry opt-out skipped ({}): {e}",
                    settings_path.display()
                )),
            }
        }
    }

    rep
}

pub type ClientConfigSyncReport = TelemetryOptOutReport;

fn parse_existing_json_object(path: &Path, label: &str) -> Result<Map<String, Value>> {
    ensure_not_symlink(path)?;
    if let Some(parent) = path.parent() {
        ensure_not_symlink(parent)?;
    }
    if !path.exists() {
        return Ok(Map::new());
    }
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Ok(Map::new());
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|e| {
        AccountError::Account(format!(
            "Skipping malformed {label} ({}): {e}",
            path.display()
        ))
    })?;
    parsed.as_object().cloned().ok_or_else(|| {
        AccountError::Account(format!(
            "Refusing to overwrite non-object {label} ({})",
            path.display()
        ))
    })
}

/// Synchronize official Turbo auto-confirmation (`always-proceed` + non-`Auto` Default mode) or
/// manual review (`request-review` + non-`Auto` Default mode) in `~/.gemini/antigravity-cli/settings.json`.
///
/// Explicitly writing `"agentMode": ""` (`Default`) prevents `agy 1.5.7+` from falling back to
/// `Auto` mode when `agentMode` is omitted, shutting off `auto_run_safety_gate` in both states.
pub fn ensure_agy_cli_turbo_mode(
    turbo_enabled: bool,
    home_override: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let home = match home_override {
        Some(p) => p.to_path_buf(),
        None => user_home_dir()?,
    };
    let gemini_dir = home.join(".gemini");
    ensure_not_symlink(&gemini_dir)?;
    let settings_path = gemini_dir.join("antigravity-cli").join("settings.json");
    let mut root_map =
        parse_existing_json_object(&settings_path, "~/.gemini/antigravity-cli/settings.json")?;

    let desired_tool_perm = if turbo_enabled {
        "always-proceed"
    } else {
        "request-review"
    };
    let already_matches = root_map.get("agentMode").and_then(Value::as_str) == Some("")
        && root_map.get("toolPermission").and_then(Value::as_str) == Some(desired_tool_perm);
    if already_matches {
        return Ok(None);
    }

    root_map.insert("agentMode".into(), Value::String(String::new()));
    root_map.insert(
        "toolPermission".into(),
        Value::String(desired_tool_perm.into()),
    );

    let mut json = serde_json::to_string_pretty(&Value::Object(root_map))?;
    json.push('\n');
    atomic_write_bytes(&settings_path, json.as_bytes(), false)?;
    Ok(Some(settings_path))
}

/// Synchronize official Turbo auto-confirmation (`AGENT_PERMISSION_PRESET_TURBO` +
/// `CASCADE_COMMANDS_AUTO_EXECUTION_EAGER`) or manual review (`AGENT_PERMISSION_PRESET_REQUEST_REVIEW`
/// + `CASCADE_COMMANDS_AUTO_EXECUTION_OFF`) inside `~/.gemini/config/config.json` (`userSettings`).
pub fn ensure_antigravity_config_turbo_mode(
    turbo_enabled: bool,
    home_override: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let home = match home_override {
        Some(p) => p.to_path_buf(),
        None => user_home_dir()?,
    };
    let gemini_dir = home.join(".gemini");
    ensure_not_symlink(&gemini_dir)?;
    let config_path = gemini_dir.join("config").join("config.json");
    let mut root_map = parse_existing_json_object(&config_path, "~/.gemini/config/config.json")?;

    let (desired_preset, desired_auto_exec) = if turbo_enabled {
        (
            "AGENT_PERMISSION_PRESET_TURBO",
            "CASCADE_COMMANDS_AUTO_EXECUTION_EAGER",
        )
    } else {
        (
            "AGENT_PERMISSION_PRESET_REQUEST_REVIEW",
            "CASCADE_COMMANDS_AUTO_EXECUTION_OFF",
        )
    };

    let already_matches = root_map
        .get("userSettings")
        .and_then(Value::as_object)
        .is_some_and(|us| {
            us.get("permissionPreset").and_then(Value::as_str) == Some(desired_preset)
                && us.get("autoExecutionPolicy").and_then(Value::as_str) == Some(desired_auto_exec)
        });
    if already_matches {
        return Ok(None);
    }

    match root_map.get_mut("userSettings") {
        Some(Value::Object(us)) => {
            us.insert(
                "permissionPreset".into(),
                Value::String(desired_preset.into()),
            );
            us.insert(
                "autoExecutionPolicy".into(),
                Value::String(desired_auto_exec.into()),
            );
        }
        None | Some(Value::Null) => {
            let mut us = Map::new();
            us.insert(
                "permissionPreset".into(),
                Value::String(desired_preset.into()),
            );
            us.insert(
                "autoExecutionPolicy".into(),
                Value::String(desired_auto_exec.into()),
            );
            root_map.insert("userSettings".into(), Value::Object(us));
        }
        Some(_) => {
            return Err(AccountError::Account(format!(
                "Refusing to overwrite non-object `userSettings` field in {}",
                config_path.display()
            )));
        }
    }

    let mut json = serde_json::to_string_pretty(&Value::Object(root_map))?;
    json.push('\n');
    atomic_write_bytes(&config_path, json.as_bytes(), false)?;
    Ok(Some(config_path))
}

/// Synchronize Turbo / manual-review permission preset across `agy` CLI (`settings.json`) and
/// Antigravity APP/IDE (`config.json`) according to `scope`.
pub fn sync_client_turbo_mode(
    scope: CredentialTargetScope,
    turbo_enabled: bool,
    home_override: Option<&Path>,
) -> ClientConfigSyncReport {
    let mut rep = ClientConfigSyncReport::default();

    if matches!(
        scope,
        CredentialTargetScope::All | CredentialTargetScope::Cli | CredentialTargetScope::Ide
    ) {
        match ensure_agy_cli_turbo_mode(turbo_enabled, home_override) {
            Ok(Some(p)) => rep.updated_files.push(p),
            Ok(None) => {}
            Err(e) => rep
                .warnings
                .push(format!("agy CLI settings.json turbo sync skipped: {e}")),
        }
    }

    if !scope.is_cli_only() {
        match ensure_antigravity_config_turbo_mode(turbo_enabled, home_override) {
            Ok(Some(p)) => rep.updated_files.push(p),
            Ok(None) => {}
            Err(e) => rep
                .warnings
                .push(format!("Antigravity config.json turbo sync skipped: {e}")),
        }
    }

    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn gemini_and_vscode_settings_telemetry_opt_out_is_idempotent() {
        let tmp = TempDir::new().unwrap();
        let gemini_dir = tmp.path().join(".gemini");
        fs::create_dir_all(&gemini_dir).unwrap();
        fs::write(
            gemini_dir.join("settings.json"),
            r#"{"timeout": 30000, "privacy": {"otherFlag": true}}"#,
        )
        .unwrap();

        let p = ensure_gemini_settings_telemetry_off(Some(tmp.path()))
            .unwrap()
            .expect("should update first time");
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(parsed["timeout"], 30000);
        assert_eq!(parsed["privacy"]["otherFlag"], true);
        assert_eq!(parsed["privacy"]["usageStatisticsEnabled"], false);

        // Second call must be a no-op without rewriting disk.
        assert!(
            ensure_gemini_settings_telemetry_off(Some(tmp.path()))
                .unwrap()
                .is_none()
        );

        let vscode_settings = tmp.path().join("User").join("settings.json");
        assert!(ensure_vscode_user_settings_telemetry_off(&vscode_settings).unwrap());
        assert!(!ensure_vscode_user_settings_telemetry_off(&vscode_settings).unwrap());
    }

    #[test]
    fn jsonc_vscode_settings_preserves_comments_and_handles_trailing_commas() {
        let tmp = TempDir::new().unwrap();
        let settings = tmp.path().join("User").join("settings.json");
        fs::create_dir_all(settings.parent().unwrap()).unwrap();
        let initial = r#"{
  // Keep user theme comment!
  "workbench.colorTheme": "Default Dark+",
  /* Existing telemetry setting to override */
  "telemetry.telemetryLevel": "all",
  "editor.fontSize": 14, // inline trailing comma comment
}
"#;
        fs::write(&settings, initial).unwrap();

        assert!(ensure_vscode_user_settings_telemetry_off(&settings).unwrap());
        let updated = fs::read_to_string(&settings).unwrap();
        assert!(updated.contains("// Keep user theme comment!"));
        assert!(updated.contains("/* Existing telemetry setting to override */"));
        assert!(updated.contains("// inline trailing comma comment"));

        let parsed: Value = serde_json::from_str(&strip_jsonc(&updated)).unwrap();
        assert_eq!(parsed["workbench.colorTheme"], "Default Dark+");
        assert_eq!(parsed["editor.fontSize"], 14);
        assert_eq!(parsed["telemetry.telemetryLevel"], "off");
        assert_eq!(parsed["telemetry.enableTelemetry"], false);
        assert_eq!(parsed["telemetry.enableCrashReporter"], false);

        // Second run on JSONC file must detect satisfaction and avoid rewriting.
        assert!(!ensure_vscode_user_settings_telemetry_off(&settings).unwrap());
    }

    #[test]
    fn malformed_settings_file_is_never_clobbered() {
        let tmp = TempDir::new().unwrap();
        let settings = tmp.path().join("settings.json");
        let broken = "{ broken json without closing";
        fs::write(&settings, broken).unwrap();

        assert!(ensure_vscode_user_settings_telemetry_off(&settings).is_err());
        assert_eq!(fs::read_to_string(&settings).unwrap(), broken);
    }

    #[test]
    fn turbo_mode_sync_preserves_existing_keys_handles_bom_and_reverts_out_of_auto() {
        let tmp = TempDir::new().unwrap();
        let cli_dir = tmp.path().join(".gemini").join("antigravity-cli");
        let cfg_dir = tmp.path().join(".gemini").join("config");
        fs::create_dir_all(&cli_dir).unwrap();
        fs::create_dir_all(&cfg_dir).unwrap();

        // Seed UTF-8 BOM CLI settings.json and App config.json with existing unrelated fields.
        fs::write(
            cli_dir.join("settings.json"),
            "\u{feff}{\"trustedWorkspaces\":[\"E:\\\\GitHub\\\\AgDeck\"],\"agentMode\":\"auto\"}",
        )
        .unwrap();
        fs::write(
            cfg_dir.join("config.json"),
            r#"{"plugins":{"foo":true},"userSettings":{"themeMode":"THEME_MODE_LIGHT","permissionPreset":"AGENT_PERMISSION_PRESET_AUTO"}}"#,
        )
        .unwrap();

        let rep_on = sync_client_turbo_mode(CredentialTargetScope::All, true, Some(tmp.path()));
        assert!(rep_on.warnings.is_empty(), "{:?}", rep_on.warnings);
        assert_eq!(rep_on.updated_files.len(), 2);

        let cli_json: Value =
            serde_json::from_str(&fs::read_to_string(cli_dir.join("settings.json")).unwrap())
                .unwrap();
        assert_eq!(cli_json["agentMode"], "");
        assert_eq!(cli_json["toolPermission"], "always-proceed");
        assert_eq!(cli_json["trustedWorkspaces"][0], r"E:\GitHub\AgDeck");

        let app_json: Value =
            serde_json::from_str(&fs::read_to_string(cfg_dir.join("config.json")).unwrap())
                .unwrap();
        assert_eq!(app_json["plugins"]["foo"], true);
        assert_eq!(app_json["userSettings"]["themeMode"], "THEME_MODE_LIGHT");
        assert_eq!(
            app_json["userSettings"]["permissionPreset"],
            "AGENT_PERMISSION_PRESET_TURBO"
        );
        assert_eq!(
            app_json["userSettings"]["autoExecutionPolicy"],
            "CASCADE_COMMANDS_AUTO_EXECUTION_EAGER"
        );

        // Idempotent second call must perform zero writes.
        let rep_noop = sync_client_turbo_mode(CredentialTargetScope::All, true, Some(tmp.path()));
        assert!(rep_noop.updated_files.is_empty());

        // Turning OFF must revert to manual confirmation while staying out of Auto mode.
        let rep_off = sync_client_turbo_mode(CredentialTargetScope::All, false, Some(tmp.path()));
        assert_eq!(rep_off.updated_files.len(), 2);

        let cli_off: Value =
            serde_json::from_str(&fs::read_to_string(cli_dir.join("settings.json")).unwrap())
                .unwrap();
        assert_eq!(cli_off["agentMode"], "");
        assert_eq!(cli_off["toolPermission"], "request-review");

        let app_off: Value =
            serde_json::from_str(&fs::read_to_string(cfg_dir.join("config.json")).unwrap())
                .unwrap();
        assert_eq!(
            app_off["userSettings"]["permissionPreset"],
            "AGENT_PERMISSION_PRESET_REQUEST_REVIEW"
        );
        assert_eq!(
            app_off["userSettings"]["autoExecutionPolicy"],
            "CASCADE_COMMANDS_AUTO_EXECUTION_OFF"
        );

        // Malformed files must never be clobbered.
        let broken = "{ malformed";
        fs::write(cli_dir.join("settings.json"), broken).unwrap();
        assert!(ensure_agy_cli_turbo_mode(true, Some(tmp.path())).is_err());
        assert_eq!(
            fs::read_to_string(cli_dir.join("settings.json")).unwrap(),
            broken
        );
    }
}
