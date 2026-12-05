use crate::atomic::{atomic_replace, backup_path_for};
use crate::discovery::{TargetKind, find_gemini_backend_binary};
use crate::targets::{
    BAK_EXT_AGY, BAK_EXT_IDE, BAK_EXT_VSCODE, TargetInspection, bundled_ide_loader,
    discover_target, inspect_target_at,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

const CACHE_SCHEMA_VERSION: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FileFingerprint {
    size: u64,
    mtime_nanos: u128,
    /// File identity that changes across `atomic_replace` even within the same mtime tick
    /// (Unix `ino` + `ctime_nsec`; Windows `created()` nanos).
    #[serde(default)]
    identity_tag: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedEntry {
    main: FileFingerprint,
    #[serde(default)]
    backup: Option<(String, FileFingerprint)>,
    #[serde(default)]
    loader: Option<(String, FileFingerprint)>,
    #[serde(default)]
    backend: Option<(String, FileFingerprint)>,
    inspection: TargetInspection,
}

/// Fast read-only inspection cache keyed by `(path, size, mtime_ns)`.
/// Tracks main file, backup file, IDE bundled loader, and `~/.gemini/bin/agy` backend so newly downloaded
/// backends or auto-updates immediately invalidate stale entries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchCache {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    entries: BTreeMap<String, CachedEntry>,
}

impl Default for PatchCache {
    fn default() -> Self {
        Self {
            schema_version: CACHE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

fn fingerprint(path: &Path) -> Option<FileFingerprint> {
    let meta = fs::metadata(path).ok()?;
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    #[cfg(unix)]
    let identity_tag = {
        use std::os::unix::fs::MetadataExt;
        ((meta.ino() as u128) << 64) ^ ((meta.ctime() as u128) << 32) ^ (meta.ctime_nsec() as u128)
    };
    #[cfg(not(unix))]
    let identity_tag = meta
        .created()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some(FileFingerprint {
        size: meta.len(),
        mtime_nanos,
        identity_tag,
    })
}

fn primary_backup_suffix(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::App | TargetKind::Cli => BAK_EXT_AGY,
        TargetKind::Ide => BAK_EXT_IDE,
        TargetKind::VsCode => BAK_EXT_VSCODE,
    }
}

fn optional_fp(path: Option<&Path>) -> Option<(String, FileFingerprint)> {
    let p = path?;
    let fp = fingerprint(p)?;
    Some((p.to_string_lossy().into_owned(), fp))
}

impl PatchCache {
    pub fn load_or_default(cache_file: &Path) -> Self {
        fs::read_to_string(cache_file)
            .ok()
            .and_then(|raw| serde_json::from_str::<Self>(&raw).ok())
            .filter(|c| c.schema_version == CACHE_SCHEMA_VERSION)
            .unwrap_or_default()
    }

    pub fn save(&self, cache_file: &Path) {
        if let Some(parent) = cache_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = atomic_replace(cache_file, json.as_bytes());
        }
    }

    pub fn inspect(
        &mut self,
        kind: TargetKind,
        override_path: Option<&str>,
        bypass_cache: bool,
    ) -> TargetInspection {
        let Some(path) = discover_target(kind, override_path) else {
            return TargetInspection::missing(kind);
        };
        let key = format!("{}:{}", kind.as_str(), path.display());
        let Some(fp) = fingerprint(&path) else {
            return TargetInspection::missing(kind);
        };

        let bak_path = backup_path_for(&path, primary_backup_suffix(kind));
        let cur_backup = optional_fp(bak_path.is_file().then_some(bak_path.as_path()));
        let cur_loader_path = if kind == TargetKind::Ide {
            bundled_ide_loader(&path)
        } else {
            None
        };
        let cur_loader = optional_fp(cur_loader_path.as_deref());
        let cur_backend_path = if matches!(kind, TargetKind::Ide | TargetKind::VsCode) {
            find_gemini_backend_binary()
        } else {
            None
        };
        let cur_backend = optional_fp(cur_backend_path.as_deref());

        if !bypass_cache
            && let Some(cached) = self.entries.get(&key)
            && cached.main == fp
            && cached.backup == cur_backup
            && cached.loader == cur_loader
            && cached.backend == cur_backend
        {
            return cached.inspection.clone();
        }

        let inspection = inspect_target_at(kind, &path);
        self.entries.insert(
            key,
            CachedEntry {
                main: fp,
                backup: cur_backup,
                loader: cur_loader,
                backend: cur_backend,
                inspection: inspection.clone(),
            },
        );
        inspection
    }

    pub fn inspect_all(
        &mut self,
        overrides: &[(TargetKind, Option<&str>)],
        bypass_cache: bool,
    ) -> Vec<TargetInspection> {
        TargetKind::ALL
            .into_iter()
            .map(|kind| {
                let ov = overrides
                    .iter()
                    .find(|(k, _)| *k == kind)
                    .and_then(|(_, p)| *p);
                self.inspect(kind, ov, bypass_cache)
            })
            .collect()
    }

    pub fn invalidate_all(&mut self) {
        self.entries.clear();
    }
}
