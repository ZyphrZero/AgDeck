use crate::error::{AppError, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub locale: String,
    pub name: String,
    pub messages: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct I18n {
    selected: String,
    catalogs: Arc<BTreeMap<String, Catalog>>,
}

static BUILTIN_CATALOGS: OnceLock<Arc<BTreeMap<String, Catalog>>> = OnceLock::new();

fn builtin_catalogs() -> Result<Arc<BTreeMap<String, Catalog>>> {
    if let Some(cached) = BUILTIN_CATALOGS.get() {
        return Ok(Arc::clone(cached));
    }
    let english: Catalog = toml::from_str(include_str!("../../../locales/en-US.toml"))?;
    let chinese: Catalog = toml::from_str(include_str!("../../../locales/zh-CN.toml"))?;
    validate(&english, &english)?;
    validate(&english, &chinese)?;
    let built = Arc::new(BTreeMap::from([
        (english.locale.clone(), english),
        (chinese.locale.clone(), chinese),
    ]));
    let _ = BUILTIN_CATALOGS.set(Arc::clone(&built));
    Ok(built)
}

pub fn placeholders(value: &str) -> Result<BTreeSet<String>> {
    let mut found = BTreeSet::new();
    let mut rest = value;
    while let Some(start) = rest.find('{') {
        if rest[..start].contains('}') {
            return Err(AppError::Locale(format!("Unmatched '}}' in: {value}")));
        }
        let end = rest[start + 1..]
            .find('}')
            .ok_or_else(|| AppError::Locale(format!("Unclosed '{{' in: {value}")))?
            + start
            + 1;
        let key = &rest[start + 1..end];
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(AppError::Locale(format!(
                "Invalid placeholder '{key}' in: {value}"
            )));
        }
        found.insert(key.to_owned());
        rest = &rest[end + 1..];
    }
    if rest.contains('}') {
        return Err(AppError::Locale(format!("Unmatched '}}' in: {value}")));
    }
    Ok(found)
}

pub fn validate(reference: &Catalog, candidate: &Catalog) -> Result<()> {
    if reference.messages.keys().ne(candidate.messages.keys()) {
        let missing: Vec<_> = reference
            .messages
            .keys()
            .filter(|k| !candidate.messages.contains_key(*k))
            .collect();
        let extra: Vec<_> = candidate
            .messages
            .keys()
            .filter(|k| !reference.messages.contains_key(*k))
            .collect();
        return Err(AppError::Locale(format!(
            "{}: missing={missing:?}; extra={extra:?}",
            candidate.locale
        )));
    }
    for (key, text) in &candidate.messages {
        if text.trim().is_empty() || placeholders(text)? != placeholders(&reference.messages[key])?
        {
            return Err(AppError::Locale(format!(
                "{}: placeholder mismatch or empty value for key '{key}'",
                candidate.locale
            )));
        }
    }
    Ok(())
}

pub fn normalize(locale: &str) -> String {
    let value = locale
        .split('.')
        .next()
        .unwrap_or(locale)
        .split('@')
        .next()
        .unwrap_or(locale)
        .replace('_', "-");
    let lower = value.to_ascii_lowercase();
    if lower == "zh" || lower.starts_with("zh-") {
        "zh-CN".into()
    } else if lower == "en" || lower.starts_with("en-") || lower == "c" || lower == "posix" {
        "en-US".into()
    } else {
        value
    }
}

fn detect_system_locale() -> String {
    for key in ["AGDECK_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            return normalize(&val);
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
        let mut buf = [0u16; 85];
        let len = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
        if len > 1 {
            let raw = String::from_utf16_lossy(&buf[..(len as usize - 1)]);
            let norm = normalize(&raw);
            if norm == "zh-CN" || norm == "en-US" {
                return norm;
            }
        }
        unsafe extern "system" {
            fn GetACP() -> u32;
        }
        if unsafe { GetACP() } == 936 {
            return "zh-CN".into();
        }
    }
    "en-US".into()
}

impl I18n {
    pub fn load(explicit: Option<&str>) -> Result<Self> {
        let catalogs = builtin_catalogs()?;
        let selected = if let Some(req) = explicit {
            let norm = normalize(req);
            if !catalogs.contains_key(&norm) {
                return Err(AppError::Locale(format!("Unsupported locale: {req}")));
            }
            norm
        } else {
            let detected = detect_system_locale();
            if catalogs.contains_key(&detected) {
                detected
            } else {
                "en-US".into()
            }
        };
        Ok(Self { selected, catalogs })
    }

    pub fn locale(&self) -> &str {
        &self.selected
    }

    pub fn is_zh(&self) -> bool {
        self.selected == "zh-CN"
    }

    pub fn language_name(&self) -> &str {
        &self.catalogs[&self.selected].name
    }

    pub fn toggle(&mut self) {
        self.selected = if self.selected == "zh-CN" {
            "en-US".into()
        } else {
            "zh-CN".into()
        };
    }

    pub fn select(&mut self, locale: &str) -> Result<()> {
        let norm = normalize(locale);
        if !self.catalogs.contains_key(&norm) {
            return Err(AppError::Locale(format!("Unsupported locale: {locale}")));
        }
        self.selected = norm;
        Ok(())
    }

    pub fn text<'a>(&'a self, key: &'a str) -> &'a str {
        self.catalogs[&self.selected]
            .messages
            .get(key)
            .map(String::as_str)
            .unwrap_or(key)
    }

    pub fn format(&self, key: &str, values: &[(&str, &str)]) -> String {
        let template = self.text(key);
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(start) = rest.find('{') {
            let Some(rel_end) = rest[start..].find('}') else {
                break;
            };
            let end = start + rel_end;
            out.push_str(&rest[..start]);
            let name = &rest[start + 1..end];
            if let Some((_, val)) = values.iter().find(|(k, _)| *k == name) {
                out.push_str(val);
            } else {
                out.push_str(&rest[start..=end]);
            }
            rest = &rest[end + 1..];
        }
        out.push_str(rest);
        out
    }
}
