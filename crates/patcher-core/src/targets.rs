use crate::arch::{
    BinaryArch, has_pe_authenticode, overlaps_protected, protected_ranges,
    verify_protected_ranges_intact,
};
use crate::atomic::{
    atomic_replace, backup_path_for, ensure_backup, files_equal_streaming, is_file_locked,
    map_io_err, reject_symlink, resign_macos_if_needed, resign_macos_with_policy,
};
use crate::discovery::{
    TargetKind, find_agy_binary, find_gemini_backend_binary, find_ide_main_js, find_manager_binary,
    find_vscode_extension_js, get_app_version, get_ide_version, user_home_dir,
};
use crate::error::{PatchError, Result};
use crate::gates::{MANAGER_CLIENT_GATE_DESC, MANAGER_CLIENT_GATE_NEW, MANAGER_CLIENT_GATE_OLD};
use crate::scan::{
    BinaryScanContext, GateMatch, GateState, resolve_cli_embedded_auth_gates,
    resolve_cli_orchestrator_gates, resolve_cli_required_gates, resolve_manager_auth_gate,
};
use crate::zip_patch::{RENDERER_ROLE_DESC, apply_renderer_role_patch, renderer_role_state};
use memchr::memmem;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const BAK_EXT_AGY: &str = ".agybak";
pub const BAK_EXT_IDE: &str = ".bak";
pub const BAK_EXT_VSCODE: &str = ".vscodebak";

pub const IDE_DONE: &str = "resetIsTierGCPTos(),true";
pub const MODERN_LOADER_MARKER: &str = "/* Open AG Patcher: keep patched backend */";

const LEGACY_PART1_ANCHOR: &str =
    "outputChannel.appendLine('[INSTALL] Checking Antigravity releases...');";
const LEGACY_PART1_INJECT: &str = concat!(
    "{const __primary=options.targetPathOverride||getInstalledTargetPath();",
    "const __candidates=[__primary,",
    "(0,path_1.join)((0,path_1.dirname)(__primary),'antigravity'+((0,path_1.extname)(__primary)||''))];",
    "for(const __p of __candidates){if(__p&&await pathExists(__p)){",
    "outputChannel.appendLine('[INSTALL] Existing binary found at '+__p+'. ",
    "Skipping version check and re-download.');return __p;}}}"
);
const LEGACY_PART2_REPLACEMENT: &str = "const isChannelChanged = false;";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetInspection {
    pub kind: TargetKind,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    pub eligibility_state: GateState,
    pub orchestrator_state: GateState,
    pub backup_exists: bool,
    pub backup_stale: bool,
    pub had_authenticode: bool,
    pub bundled_backend_path: Option<PathBuf>,
    pub bundled_backend_state: Option<GateState>,
    pub bundled_loader_state: Option<GateState>,
    pub notes: Vec<String>,
}

impl TargetInspection {
    pub fn missing(kind: TargetKind) -> Self {
        Self {
            kind,
            path: None,
            version: None,
            eligibility_state: GateState::NotApplicable,
            orchestrator_state: GateState::NotApplicable,
            backup_exists: false,
            backup_stale: false,
            had_authenticode: false,
            bundled_backend_path: None,
            bundled_backend_state: None,
            bundled_loader_state: None,
            notes: Vec::new(),
        }
    }

    pub fn is_installed(&self) -> bool {
        self.path.is_some()
    }

    pub fn needs_eligibility_patch(&self) -> bool {
        self.is_installed()
            && (self.eligibility_state.needs_attention()
                || self
                    .bundled_backend_state
                    .is_some_and(GateState::needs_attention)
                || self
                    .bundled_loader_state
                    .is_some_and(GateState::needs_attention))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchReport {
    pub kind: TargetKind,
    pub operation: String,
    pub path: PathBuf,
    pub changed: bool,
    pub applied_items: Vec<String>,
    pub warnings: Vec<String>,
}

fn ide_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(resetIsTierGCPTos\(\),)this\.[A-Za-z_$0-9]+\.isGoogleInternal")
            .expect("valid ide regex")
    })
}

fn modern_loader_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"let\s+(?P<target>[A-Za-z_$][\w$]*)=(?P<override>[A-Za-z_$][\w$]*)!=null\?(?P<override2>[A-Za-z_$][\w$]*):[A-Za-z_$][\w$]*\(\),[A-Za-z_$][\w$]*=\(0,[A-Za-z_$][\w$]*\.dirname\)\((?P<target2>[A-Za-z_$][\w$]*)\);",
        )
        .expect("valid modern loader regex")
    })
}

fn legacy_part1_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(outputChannel\s*\.\s*appendLine\s*\(\s*['"]\[INSTALL\]\s*Checking Antigravity releases[^'"]*['"]\s*\)\s*;?)"#,
        )
        .expect("valid legacy part1 regex")
    })
}

fn legacy_part2_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"const\s+isChannelChanged\s*=\s*manifestFetched\s*&&\s*lastInstalledUrl\s*!==\s*releaseBaseUrl\s*;",
        )
        .expect("valid legacy part2 regex")
    })
}

fn legacy_part2_done_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"const\s+isChannelChanged\s*=\s*false\s*;").expect("valid"))
}

// ---------------------------------------------------------------------------
// Low-level pure transforms (used by both inspection/patching and unit tests)
// ---------------------------------------------------------------------------

pub(crate) fn count_sub_outside(data: &[u8], needle: &[u8], protected: &[(usize, usize)]) -> usize {
    let finder = memmem::Finder::new(needle);
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = finder.find(&data[pos..]) {
        let idx = pos + rel;
        if !overlaps_protected(idx, needle.len(), protected) {
            count += 1;
        }
        pos = idx + needle.len();
    }
    count
}

pub fn client_gate_state(data: &[u8], protected: &[(usize, usize)]) -> GateState {
    let old = count_sub_outside(data, MANAGER_CLIENT_GATE_OLD, protected);
    let new = count_sub_outside(data, MANAGER_CLIENT_GATE_NEW, protected);
    if old == 0 && new == 0 {
        GateState::NotApplicable
    } else if old == 0 {
        GateState::Patched
    } else if new == 0 {
        GateState::Unpatched
    } else {
        GateState::Partial
    }
}

pub fn apply_client_gate(buf: &mut [u8], protected: &[(usize, usize)]) -> usize {
    let nlen = MANAGER_CLIENT_GATE_OLD.len();
    let finder = memmem::Finder::new(MANAGER_CLIENT_GATE_OLD);
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = finder.find(&buf[pos..]) {
        let idx = pos + rel;
        if !overlaps_protected(idx, nlen, protected) {
            buf[idx..idx + nlen].copy_from_slice(MANAGER_CLIENT_GATE_NEW);
            count += 1;
        }
        pos = idx + nlen;
    }
    count
}

fn combine_manager_state(auth: GateState, client: GateState) -> GateState {
    if auth == GateState::Patched && matches!(client, GateState::Patched | GateState::NotApplicable)
    {
        GateState::Patched
    } else if auth == GateState::Unpatched
        && matches!(client, GateState::Unpatched | GateState::NotApplicable)
    {
        GateState::Unpatched
    } else {
        GateState::Partial
    }
}

pub fn inspect_manager_bytes(data: &[u8]) -> (GateState, GateState, Option<&'static str>) {
    let ctx = BinaryScanContext::new(data);
    let orch = renderer_role_state(data).unwrap_or(GateState::Unknown);
    let auth = match resolve_manager_auth_gate(&ctx) {
        Ok(m) => m,
        Err(_) => return (GateState::Unknown, orch, None),
    };
    let prot = protected_ranges(data);
    let cstate = client_gate_state(data, &prot);
    (
        combine_manager_state(auth.state, cstate),
        orch,
        Some(auth.desc),
    )
}

pub fn transform_manager_eligibility(
    data: &[u8],
    force: bool,
) -> Result<(Vec<u8>, GateState, Vec<String>)> {
    let ctx = BinaryScanContext::new(data);
    let auth = resolve_manager_auth_gate(&ctx)?;
    let prot = protected_ranges(data);
    let cstate = client_gate_state(data, &prot);
    let prev = combine_manager_state(auth.state, cstate);
    if prev == GateState::Patched && !force {
        return Ok((data.to_vec(), prev, Vec::new()));
    }

    let mut out = data.to_vec();
    let mut allowed = Vec::new();
    let mut applied = Vec::new();

    if auth.state == GateState::Unpatched || force {
        for w in &auth.writes {
            let end = w.offset.saturating_add(w.bytes.len());
            if end > out.len() {
                return Err(PatchError::IntegrityViolation(format!(
                    "{} write @ 0x{:x}..0x{:x} exceeds binary size",
                    auth.desc, w.offset, end
                )));
            }
            out[w.offset..end].copy_from_slice(&w.bytes);
            allowed.push((w.offset, end));
            applied.push(format!("{} @ 0x{:x}", auth.desc, w.offset));
        }
    }

    let replaced = apply_client_gate(&mut out, &prot);
    if count_sub_outside(&out, MANAGER_CLIENT_GATE_OLD, &prot) > 0 {
        return Err(PatchError::IntegrityViolation(
            "client gate literal remains in non-executable section after patch".into(),
        ));
    }
    if replaced > 0 {
        applied.push(format!("{MANAGER_CLIENT_GATE_DESC} ({replaced}x)"));
    }

    verify_protected_ranges_intact(data, &out, &prot, &allowed)?;
    Ok((out, prev, applied))
}

pub fn inspect_agy_bytes(data: &[u8]) -> (GateState, GateState) {
    let ctx = BinaryScanContext::new(data);
    let elig = agy_eligibility_state_in_ctx(&ctx);
    let orch = agy_orchestrator_state_in_ctx(&ctx);
    (elig, orch)
}

pub(crate) fn agy_eligibility_state_in_ctx(ctx: &BinaryScanContext<'_>) -> GateState {
    let mut states = Vec::new();
    match resolve_cli_required_gates(ctx, None) {
        Ok(matches) => states.extend(matches.into_iter().map(|m| m.state)),
        Err(_) => return GateState::Unknown,
    }
    match resolve_cli_embedded_auth_gates(ctx) {
        Ok(matches) => states.extend(matches.into_iter().map(|m| m.state)),
        Err(PatchError::GateNotFound(_)) => {}
        Err(_) => return GateState::Unknown,
    }
    if states.iter().all(|s| *s == GateState::Patched) {
        GateState::Patched
    } else if states.iter().all(|s| *s == GateState::Unpatched) {
        GateState::Unpatched
    } else {
        GateState::Partial
    }
}

pub fn agy_eligibility_state(data: &[u8]) -> GateState {
    let ctx = BinaryScanContext::new(data);
    agy_eligibility_state_in_ctx(&ctx)
}

pub(crate) fn agy_orchestrator_state_in_ctx(ctx: &BinaryScanContext<'_>) -> GateState {
    let mut states = Vec::new();
    match resolve_cli_orchestrator_gates(ctx) {
        Ok(matches) => states.extend(matches.into_iter().map(|m| m.state)),
        Err((PatchError::GateNotFound(_), None)) => {}
        Err(_) => return GateState::Unknown,
    }
    match renderer_role_state(ctx.data) {
        Ok(GateState::NotApplicable) => {}
        Ok(st) => states.push(st),
        Err(_) => return GateState::Unknown,
    }
    if states.is_empty() {
        GateState::NotApplicable
    } else if states.iter().all(|s| *s == GateState::Patched) {
        GateState::Patched
    } else if states.iter().all(|s| *s == GateState::Unpatched) {
        GateState::Unpatched
    } else {
        GateState::Partial
    }
}

pub fn agy_orchestrator_state(data: &[u8]) -> GateState {
    let ctx = BinaryScanContext::new(data);
    agy_orchestrator_state_in_ctx(&ctx)
}

fn transform_agy_eligibility_in_ctx(
    ctx: &BinaryScanContext<'_>,
    force: bool,
) -> Result<(Vec<u8>, GateState, Vec<String>)> {
    let mut matches = resolve_cli_required_gates(ctx, None)?;
    match resolve_cli_embedded_auth_gates(ctx) {
        Ok(mut opt) => matches.append(&mut opt),
        Err(PatchError::GateNotFound(_)) => {}
        Err(e) => return Err(e),
    }
    apply_gate_matches(ctx.data, &matches, force)
}

pub fn transform_agy_eligibility(
    data: &[u8],
    force: bool,
) -> Result<(Vec<u8>, GateState, Vec<String>)> {
    let ctx = BinaryScanContext::new(data);
    transform_agy_eligibility_in_ctx(&ctx, force)
}

pub(crate) fn inspect_bundled_backend_state_in_ctx(ctx: &BinaryScanContext<'_>) -> GateState {
    match resolve_manager_auth_gate(ctx) {
        Ok(auth) => {
            let arch = if auth.desc.contains("x64") {
                BinaryArch::X64
            } else {
                BinaryArch::Arm64
            };
            let Ok(cli_matches) = resolve_cli_required_gates(ctx, Some(arch)) else {
                return GateState::Unknown;
            };
            let mut states = vec![auth.state];
            states.extend(cli_matches.into_iter().map(|m| m.state));
            if states.iter().all(|s| *s == GateState::Patched) {
                GateState::Patched
            } else if states.iter().all(|s| *s == GateState::Unpatched) {
                GateState::Unpatched
            } else {
                GateState::Partial
            }
        }
        Err(PatchError::GateNotFound(_)) => agy_eligibility_state_in_ctx(ctx),
        Err(_) => GateState::Unknown,
    }
}

/// Read-only inspection of `~/.gemini/bin/{agy,antigravity}` (never clones 250 MB into RAM).
/// Falls back to standalone CLI eligibility inspection for legacy `antigravity` binaries lacking `MANAGER_GATE`.
pub fn inspect_bundled_backend_state(data: &[u8]) -> GateState {
    let ctx = BinaryScanContext::new(data);
    inspect_bundled_backend_state_in_ctx(&ctx)
}

/// Bundled `~/.gemini/bin/agy` backend requires BOTH `MANAGER_GATE` and matching-arch `CLI_GATE`,
/// falling back to legacy CLI eligibility gates for older `~/.gemini/bin/antigravity` binaries.
pub fn transform_bundled_backend_eligibility(
    data: &[u8],
    force: bool,
) -> Result<(Vec<u8>, GateState, Vec<String>)> {
    let ctx = BinaryScanContext::new(data);
    let auth = match resolve_manager_auth_gate(&ctx) {
        Ok(auth) => auth,
        Err(PatchError::GateNotFound(_)) => return transform_agy_eligibility_in_ctx(&ctx, force),
        Err(e) => return Err(e),
    };
    let arch = if auth.desc.contains("x64") {
        BinaryArch::X64
    } else {
        BinaryArch::Arm64
    };
    let mut matches = vec![auth];
    let mut cli_matches = resolve_cli_required_gates(&ctx, Some(arch))?;
    matches.append(&mut cli_matches);
    apply_gate_matches(data, &matches, force)
}

fn apply_gate_matches(
    data: &[u8],
    matches: &[GateMatch],
    force: bool,
) -> Result<(Vec<u8>, GateState, Vec<String>)> {
    let all_patched = matches.iter().all(|m| m.state == GateState::Patched);
    let all_unpatched = matches.iter().all(|m| m.state == GateState::Unpatched);
    let prev = if all_patched {
        GateState::Patched
    } else if all_unpatched {
        GateState::Unpatched
    } else {
        GateState::Partial
    };
    if prev == GateState::Patched && !force {
        return Ok((data.to_vec(), prev, Vec::new()));
    }
    let mut out = data.to_vec();
    let prot = protected_ranges(data);
    let mut allowed = Vec::new();
    let mut applied = Vec::new();
    for m in matches {
        if matches!(m.state, GateState::Unpatched | GateState::Partial) || force {
            for w in &m.writes {
                let end = w.offset.saturating_add(w.bytes.len());
                if end > out.len() {
                    return Err(PatchError::IntegrityViolation(format!(
                        "{} write @ 0x{:x}..0x{:x} exceeds binary size",
                        m.desc, w.offset, end
                    )));
                }
                out[w.offset..end].copy_from_slice(&w.bytes);
                allowed.push((w.offset, end));
                applied.push(format!("{} @ 0x{:x}", m.desc, w.offset));
            }
        }
    }
    verify_protected_ranges_intact(data, &out, &prot, &allowed)?;
    Ok((out, prev, applied))
}

pub fn transform_agy_orchestrator(data: &[u8]) -> Result<(Vec<u8>, GateState, Vec<String>)> {
    let ctx = BinaryScanContext::new(data);
    let mut matches = Vec::new();
    match resolve_cli_orchestrator_gates(&ctx) {
        Ok(m) => matches = m,
        Err((PatchError::GateNotFound(_), None)) => {}
        Err((PatchError::GateNotFound(_), Some(note))) => {
            return Err(PatchError::UnsupportedFormat(note));
        }
        Err((e, _)) => return Err(e),
    }
    let ui_state = renderer_role_state(data)?;
    let mut states: Vec<GateState> = matches.iter().map(|m| m.state).collect();
    if ui_state != GateState::NotApplicable {
        states.push(ui_state);
    }
    if states.is_empty() {
        return Ok((data.to_vec(), GateState::NotApplicable, Vec::new()));
    }
    if states.iter().all(|s| *s == GateState::Patched) {
        return Ok((data.to_vec(), GateState::Patched, Vec::new()));
    }
    let prev = if states.iter().all(|s| *s == GateState::Unpatched) {
        GateState::Unpatched
    } else {
        GateState::Partial
    };

    let mut out = data.to_vec();
    let prot = protected_ranges(data);
    let mut allowed = Vec::new();
    let mut applied = Vec::new();
    for m in &matches {
        if matches!(m.state, GateState::Unpatched | GateState::Partial) {
            for w in &m.writes {
                let end = w.offset.saturating_add(w.bytes.len());
                if end > out.len() {
                    return Err(PatchError::IntegrityViolation(format!(
                        "{} write @ 0x{:x}..0x{:x} exceeds binary size",
                        m.desc, w.offset, end
                    )));
                }
                out[w.offset..end].copy_from_slice(&w.bytes);
                allowed.push((w.offset, end));
                applied.push(format!("{} @ 0x{:x}", m.desc, w.offset));
            }
        }
    }
    if matches!(ui_state, GateState::Unpatched | GateState::Partial) {
        let (ui_applied, spans) = apply_renderer_role_patch(&mut out)?;
        if ui_applied {
            let off = spans.get(1).map(|(s, _)| *s).unwrap_or(0);
            allowed.extend(spans);
            applied.push(format!("{RENDERER_ROLE_DESC} @ 0x{off:x}"));
        }
    }
    verify_protected_ranges_intact(data, &out, &prot, &allowed)?;
    Ok((out, prev, applied))
}

// ---------------------------------------------------------------------------
// JS text transforms (IDE main.js & VS Code / IDE bundled extension.js)
// ---------------------------------------------------------------------------

pub fn ide_main_js_state(content: &str) -> GateState {
    let has_done = content.contains(IDE_DONE);
    let has_orig = ide_re().is_match(content);
    match (has_done, has_orig) {
        (true, false) => GateState::Patched,
        (false, true) => GateState::Unpatched,
        (true, true) => GateState::Partial,
        (false, false) => GateState::Unknown,
    }
}

pub fn transform_ide_main_js(content: &str) -> Result<(String, usize)> {
    let count = ide_re().find_iter(content).count();
    if count == 0 {
        if content.contains(IDE_DONE) {
            return Ok((content.to_string(), 0));
        }
        return Err(PatchError::GateNotFound(
            "isGoogleInternal pattern not found in IDE main.js".into(),
        ));
    }
    let replaced = ide_re().replace_all(content, "${1}true").into_owned();
    Ok((replaced, count))
}

pub fn extension_js_state(content: &str) -> GateState {
    if content.contains(MODERN_LOADER_MARKER) {
        return GateState::Patched;
    }
    let p1_done = content.contains(LEGACY_PART1_INJECT);
    let p2_avail = legacy_part2_re().is_match(content);
    let p2_done = legacy_part2_done_re().is_match(content) && !p2_avail;
    if p1_done && (p2_done || !p2_avail) {
        return GateState::Patched;
    }
    if find_modern_loader_match(content).is_some() {
        return GateState::Unpatched;
    }
    let p1_avail = legacy_part1_re().is_match(content) || content.contains(LEGACY_PART1_ANCHOR);
    if p1_done || p2_done {
        GateState::Partial
    } else if p1_avail || p2_avail {
        GateState::Unpatched
    } else {
        GateState::Unknown
    }
}

fn find_modern_loader_match(content: &str) -> Option<(usize, String)> {
    if !content.contains("targetPathOverride:")
        || !content.contains("[INSTALL] Initializing update check.")
    {
        return None;
    }
    let mut valid = Vec::new();
    for caps in modern_loader_re().captures_iter(content) {
        if caps["target"] == caps["target2"] && caps["override"] == caps["override2"] {
            let m = caps.get(0).expect("group 0");
            valid.push((m.end(), caps["target"].to_string()));
        }
    }
    if valid.len() == 1 {
        valid.into_iter().next()
    } else {
        None
    }
}

pub fn transform_extension_js(content: &str) -> Result<(String, Vec<String>)> {
    if content.contains(MODERN_LOADER_MARKER) {
        return Ok((content.to_string(), Vec::new()));
    }
    if let Some((end, target)) = find_modern_loader_match(content) {
        let guard = format!(
            r#"{MODERN_LOADER_MARKER}if(require("fs").existsSync({target})&&require("fs").existsSync({target}+".agybak"))return {target};"#
        );
        let mut out = String::with_capacity(content.len() + guard.len());
        out.push_str(&content[..end]);
        out.push_str(&guard);
        out.push_str(&content[end..]);
        return Ok((out, vec!["modern 1.12+ loader .agybak guard".into()]));
    }

    let mut out = content.to_string();
    let mut applied = Vec::new();

    if !out.contains(LEGACY_PART1_INJECT) {
        if let Some(m) = legacy_part1_re().find(&out) {
            let idx = m.end();
            out.insert_str(idx, LEGACY_PART1_INJECT);
            applied.push("legacy skip-download guard".into());
        } else if let Some(idx) = out.find(LEGACY_PART1_ANCHOR) {
            out.insert_str(idx + LEGACY_PART1_ANCHOR.len(), LEGACY_PART1_INJECT);
            applied.push("legacy skip-download guard (exact)".into());
        }
    }
    if legacy_part2_re().is_match(&out) {
        out = legacy_part2_re()
            .replace_all(&out, LEGACY_PART2_REPLACEMENT)
            .into_owned();
        applied.push("isChannelChanged -> false".into());
    }

    if applied.is_empty() && extension_js_state(content) != GateState::Patched {
        return Err(PatchError::GateNotFound(
            "Unsupported extension.js version (loader pattern not found)".into(),
        ));
    }
    Ok((out, applied))
}

pub fn bundled_ide_loader(main_js: &Path) -> Option<PathBuf> {
    let loader = main_js
        .parent()?
        .parent()?
        .join("extensions")
        .join("agy")
        .join("vscode")
        .join("extension.js");
    loader.is_file().then_some(loader)
}

fn ide_cache_dirs() -> Vec<PathBuf> {
    if cfg!(test) {
        // Never delete live host IDE caches during unit tests.
        return Vec::new();
    }
    let mut bases = Vec::new();
    #[cfg(windows)]
    {
        if let Some(home) = user_home_dir() {
            bases.push(
                home.join("scoop")
                    .join("persist")
                    .join("antigravity-ide")
                    .join("data")
                    .join("user-data"),
            );
        }
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            bases.push(PathBuf::from(appdata).join("Antigravity IDE"));
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = user_home_dir() {
        bases.push(home.join("Library/Application Support/Antigravity IDE"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    if let Some(home) = user_home_dir() {
        let cfg = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        bases.push(cfg.join("Antigravity IDE"));
    }

    let mut dirs = Vec::new();
    for base in bases {
        dirs.push(base.join("CachedData"));
        dirs.push(base.join("Code Cache").join("js"));
    }
    dirs
}

// ---------------------------------------------------------------------------
// High-level target operations
// ---------------------------------------------------------------------------

pub fn discover_target(kind: TargetKind, override_path: Option<&str>) -> Option<PathBuf> {
    match kind {
        TargetKind::App => find_manager_binary(override_path),
        TargetKind::Ide => find_ide_main_js(override_path),
        TargetKind::Cli => find_agy_binary(override_path),
        TargetKind::VsCode => find_vscode_extension_js(override_path),
    }
}

pub fn inspect_target(kind: TargetKind, override_path: Option<&str>) -> TargetInspection {
    let Some(path) = discover_target(kind, override_path) else {
        return TargetInspection::missing(kind);
    };
    inspect_target_at(kind, &path)
}

pub fn inspect_target_at(kind: TargetKind, path: &Path) -> TargetInspection {
    if !path.is_file() {
        return TargetInspection::missing(kind);
    }
    match kind {
        TargetKind::App => inspect_app(path),
        TargetKind::Ide => inspect_ide(path),
        TargetKind::Cli => inspect_cli(path),
        TargetKind::VsCode => inspect_vscode(path),
    }
}

fn inspect_app(path: &Path) -> TargetInspection {
    let mut out = TargetInspection::missing(TargetKind::App);
    out.path = Some(path.to_path_buf());
    out.version = get_app_version(path);
    let bak = backup_path_for(path, BAK_EXT_AGY);
    out.backup_exists = bak.is_file();

    let Ok(data) = fs::read(path) else {
        out.eligibility_state = GateState::Unknown;
        out.orchestrator_state = GateState::Unknown;
        return out;
    };
    out.had_authenticode = has_pe_authenticode(&data);
    let (elig, orch, desc) = inspect_manager_bytes(&data);
    out.eligibility_state = elig;
    out.orchestrator_state = orch;
    if let Some(d) = desc {
        out.notes.push(d.to_string());
    }
    if elig == GateState::Unpatched
        && matches!(orch, GateState::Unpatched | GateState::NotApplicable)
        && bak.is_file()
        && !files_equal_streaming(path, &bak).unwrap_or(false)
    {
        out.backup_stale = true;
    }
    out
}

fn inspect_cli(path: &Path) -> TargetInspection {
    let mut out = TargetInspection::missing(TargetKind::Cli);
    out.path = Some(path.to_path_buf());
    let bak = backup_path_for(path, BAK_EXT_AGY);
    out.backup_exists = bak.is_file();
    let Ok(data) = fs::read(path) else {
        out.eligibility_state = GateState::Unknown;
        out.orchestrator_state = GateState::Unknown;
        return out;
    };
    out.had_authenticode = has_pe_authenticode(&data);
    let (elig, orch) = inspect_agy_bytes(&data);
    out.eligibility_state = elig;
    out.orchestrator_state = orch;
    if elig == GateState::Unpatched
        && matches!(orch, GateState::Unpatched | GateState::NotApplicable)
        && bak.is_file()
        && !files_equal_streaming(path, &bak).unwrap_or(false)
    {
        out.backup_stale = true;
    }
    out
}

fn inspect_ide(path: &Path) -> TargetInspection {
    let mut out = TargetInspection::missing(TargetKind::Ide);
    out.path = Some(path.to_path_buf());
    out.version = get_ide_version(path);
    out.backup_exists = backup_path_for(path, BAK_EXT_IDE).is_file();
    if let Ok(content) = fs::read_to_string(path) {
        out.eligibility_state = ide_main_js_state(&content);
    } else {
        out.eligibility_state = GateState::Unknown;
    }

    if let Some(loader) = bundled_ide_loader(path) {
        if let Ok(ltxt) = fs::read_to_string(&loader) {
            out.bundled_loader_state = Some(extension_js_state(&ltxt));
        } else {
            out.bundled_loader_state = Some(GateState::Unknown);
        }
        if let Some(bin) = find_gemini_backend_binary() {
            out.bundled_backend_path = Some(bin.clone());
            if let Ok(bdata) = fs::read(&bin) {
                out.bundled_backend_state = Some(inspect_bundled_backend_state(&bdata));
                out.orchestrator_state = agy_orchestrator_state(&bdata);
            } else {
                out.bundled_backend_state = Some(GateState::Unknown);
                out.orchestrator_state = GateState::Unknown;
            }
        } else {
            out.bundled_backend_state = Some(GateState::Unknown);
            out.notes
                .push("Bundled ~/.gemini/bin/agy not yet downloaded".into());
        }
    }
    out
}

fn inspect_vscode(path: &Path) -> TargetInspection {
    let mut out = TargetInspection::missing(TargetKind::VsCode);
    out.path = Some(path.to_path_buf());
    out.backup_exists = backup_path_for(path, BAK_EXT_VSCODE).is_file();
    if let Ok(content) = fs::read_to_string(path) {
        out.eligibility_state = extension_js_state(&content);
    } else {
        out.eligibility_state = GateState::Unknown;
    }
    if let Some(bin) = find_gemini_backend_binary() {
        out.bundled_backend_path = Some(bin.clone());
        if let Ok(bdata) = fs::read(&bin) {
            out.bundled_backend_state = Some(inspect_bundled_backend_state(&bdata));
            out.orchestrator_state = agy_orchestrator_state(&bdata);
        } else {
            out.bundled_backend_state = Some(GateState::Unknown);
            out.orchestrator_state = GateState::Unknown;
        }
    } else {
        out.notes
            .push("Bundled ~/.gemini/bin/agy not yet downloaded".into());
    }
    out
}

pub fn apply_eligibility_patch(kind: TargetKind, path: &Path, force: bool) -> Result<PatchReport> {
    if !path.is_file() {
        return Err(PatchError::TargetNotFound(path.display().to_string()));
    }
    match kind {
        TargetKind::App => patch_app(path, force),
        TargetKind::Cli => patch_cli(path, force),
        TargetKind::Ide => patch_ide(path, force),
        TargetKind::VsCode => patch_vscode(path, force),
    }
}

fn patch_app(path: &Path, force: bool) -> Result<PatchReport> {
    if is_file_locked(path) {
        return Err(PatchError::FileLocked(path.to_path_buf()));
    }
    let data = fs::read(path).map_err(|e| map_io_err(path, e))?;
    let had_sig = has_pe_authenticode(&data);
    let orch = renderer_role_state(&data).unwrap_or(GateState::Unknown);
    let (source_bytes, rebuilt_from_bak) = if force
        && inspect_manager_bytes(&data).0 == GateState::Patched
        && matches!(orch, GateState::Unpatched | GateState::NotApplicable)
    {
        let bak = backup_path_for(path, BAK_EXT_AGY);
        if bak.is_file()
            && let Ok(bak_data) = fs::read(&bak)
            && bak_data.len() == data.len()
            && inspect_manager_bytes(&bak_data).0 == GateState::Unpatched
        {
            (bak_data, true)
        } else {
            (data.clone(), false)
        }
    } else {
        (data.clone(), false)
    };

    let (updated, prev, applied) = transform_manager_eligibility(&source_bytes, force)?;
    if applied.is_empty() || (!rebuilt_from_bak && updated == data) {
        return Ok(PatchReport {
            kind: TargetKind::App,
            operation: "patch".into(),
            path: path.to_path_buf(),
            changed: false,
            applied_items: Vec::new(),
            warnings: vec!["Already patched".into()],
        });
    }
    let refresh_bak = !rebuilt_from_bak
        && prev == GateState::Unpatched
        && matches!(orch, GateState::Unpatched | GateState::NotApplicable);
    ensure_backup(path, BAK_EXT_AGY, refresh_bak, false)?;
    atomic_replace(path, &updated)?;
    let mut warnings = Vec::new();
    if let Some(w) = resign_macos_if_needed(path, true) {
        warnings.push(w);
    }
    if had_sig {
        warnings.push("Original Windows Authenticode signature invalidated; keep .agybak to restore if Smart App Control is enforced.".into());
    }
    Ok(PatchReport {
        kind: TargetKind::App,
        operation: "patch".into(),
        path: path.to_path_buf(),
        changed: updated != data || rebuilt_from_bak,
        applied_items: applied,
        warnings,
    })
}

fn patch_cli(path: &Path, force: bool) -> Result<PatchReport> {
    if is_file_locked(path) {
        return Err(PatchError::FileLocked(path.to_path_buf()));
    }
    let data = fs::read(path).map_err(|e| map_io_err(path, e))?;
    let had_sig = has_pe_authenticode(&data);
    let orch = agy_orchestrator_state(&data);
    let (source_bytes, rebuilt_from_bak) = if force
        && agy_eligibility_state(&data) == GateState::Patched
        && matches!(orch, GateState::Unpatched | GateState::NotApplicable)
    {
        let bak = backup_path_for(path, BAK_EXT_AGY);
        if bak.is_file()
            && let Ok(bak_data) = fs::read(&bak)
            && bak_data.len() == data.len()
            && agy_eligibility_state(&bak_data) == GateState::Unpatched
        {
            (bak_data, true)
        } else {
            (data.clone(), false)
        }
    } else {
        (data.clone(), false)
    };

    let (updated, prev, applied) = transform_agy_eligibility(&source_bytes, force)?;
    if applied.is_empty() || (!rebuilt_from_bak && updated == data) {
        return Ok(PatchReport {
            kind: TargetKind::Cli,
            operation: "patch".into(),
            path: path.to_path_buf(),
            changed: false,
            applied_items: Vec::new(),
            warnings: vec!["Already patched".into()],
        });
    }
    let refresh_bak = !rebuilt_from_bak
        && prev == GateState::Unpatched
        && matches!(orch, GateState::Unpatched | GateState::NotApplicable);
    ensure_backup(path, BAK_EXT_AGY, refresh_bak, false)?;
    atomic_replace(path, &updated)?;
    let mut warnings = Vec::new();
    if let Some(w) = resign_macos_if_needed(path, true) {
        warnings.push(w);
    }
    if had_sig {
        warnings.push("Original Windows Authenticode signature invalidated; keep .agybak to restore if Smart App Control is enforced.".into());
    }
    Ok(PatchReport {
        kind: TargetKind::Cli,
        operation: "patch".into(),
        path: path.to_path_buf(),
        changed: updated != data || rebuilt_from_bak,
        applied_items: applied,
        warnings,
    })
}

struct PreparedBackendPatch {
    bin: PathBuf,
    updated: Vec<u8>,
    refresh_bak: bool,
    applied: Vec<String>,
    had_sig: bool,
}

fn prepare_bundled_backend_patch(bin: &Path, force: bool) -> Result<Option<PreparedBackendPatch>> {
    if is_file_locked(bin) {
        return Err(PatchError::FileLocked(bin.to_path_buf()));
    }
    let data = fs::read(bin).map_err(|e| map_io_err(bin, e))?;
    let had_sig = has_pe_authenticode(&data);
    let orch = agy_orchestrator_state(&data);
    let (source_bytes, rebuilt_from_bak) = if force
        && inspect_bundled_backend_state(&data) == GateState::Patched
        && matches!(orch, GateState::Unpatched | GateState::NotApplicable)
    {
        let bak = backup_path_for(bin, BAK_EXT_AGY);
        if bak.is_file()
            && let Ok(bak_data) = fs::read(&bak)
            && bak_data.len() == data.len()
            && inspect_bundled_backend_state(&bak_data) == GateState::Unpatched
        {
            (bak_data, true)
        } else {
            (data.clone(), false)
        }
    } else {
        (data.clone(), false)
    };
    let (updated, prev, applied) = transform_bundled_backend_eligibility(&source_bytes, force)?;
    if applied.is_empty() || (!rebuilt_from_bak && updated == data) {
        if prev == GateState::Patched && !backup_path_for(bin, BAK_EXT_AGY).is_file() {
            return Err(PatchError::BackupError(format!(
                "Bundled backend {} is already patched but {} is missing (required by 1.12+ loader guard)",
                bin.display(),
                backup_path_for(bin, BAK_EXT_AGY).display()
            )));
        }
        return Ok(None);
    }
    let refresh_bak = !rebuilt_from_bak
        && prev == GateState::Unpatched
        && matches!(orch, GateState::Unpatched | GateState::NotApplicable);
    Ok(Some(PreparedBackendPatch {
        bin: bin.to_path_buf(),
        updated,
        refresh_bak,
        applied,
        had_sig,
    }))
}

fn commit_bundled_backend_patch(
    prep: PreparedBackendPatch,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>> {
    ensure_backup(&prep.bin, BAK_EXT_AGY, prep.refresh_bak, true)?;
    atomic_replace(&prep.bin, &prep.updated)?;
    if let Some(w) = resign_macos_if_needed(&prep.bin, true) {
        warnings.push(w);
    }
    if prep.had_sig {
        warnings.push(format!(
            "Original Authenticode signature invalidated for {}; keep .agybak if Smart App Control is enforced.",
            prep.bin.display()
        ));
    }
    Ok(prep.applied)
}

fn patch_ide(main_js: &Path, force: bool) -> Result<PatchReport> {
    if is_file_locked(main_js) {
        return Err(PatchError::FileLocked(main_js.to_path_buf()));
    }
    let content = fs::read_to_string(main_js).map_err(|e| map_io_err(main_js, e))?;
    let state = ide_main_js_state(&content);
    let mut warnings = Vec::new();

    // Stage 1: pre-validate ALL transforms before writing any file to disk.
    let main_plan = if state != GateState::Patched || force {
        let (new_content, count) = transform_ide_main_js(&content)?;
        if count > 0 {
            Some((new_content, count))
        } else {
            None
        }
    } else {
        None
    };

    let loader_path = bundled_ide_loader(main_js);
    let loader_plan = if let Some(ref loader) = loader_path {
        if is_file_locked(loader) {
            return Err(PatchError::FileLocked(loader.clone()));
        }
        let ltxt = fs::read_to_string(loader).map_err(|e| map_io_err(loader, e))?;
        let lstate = extension_js_state(&ltxt);
        let (new_loader, l_items) = transform_extension_js(&ltxt)?;
        if !l_items.is_empty() {
            Some((loader.clone(), new_loader, lstate, l_items))
        } else {
            None
        }
    } else {
        None
    };

    let backend_plan = if loader_path.is_some() {
        if let Some(bin) = find_gemini_backend_binary() {
            prepare_bundled_backend_patch(&bin, force)?
        } else {
            warnings.push(
                "Bundled ~/.gemini/bin/agy not yet downloaded; start IDE once then re-run patch."
                    .into(),
            );
            None
        }
    } else {
        None
    };

    // Stage 2: commit failure-prone bundled backend binary first so a locked/full-disk error
    // never leaves IDE main.js / extension.js half-mutated.
    let mut applied = Vec::new();
    let mut changed = false;

    if let Some(prep) = backend_plan {
        let b_items = commit_bundled_backend_patch(prep, &mut warnings)?;
        if !b_items.is_empty() {
            applied.extend(b_items.into_iter().map(|s| format!("backend: {s}")));
            changed = true;
        }
    }

    if let Some((new_content, count)) = main_plan {
        ensure_backup(main_js, BAK_EXT_IDE, state == GateState::Unpatched, true)?;
        atomic_replace(main_js, new_content.as_bytes())?;
        applied.push(format!("main.js: isGoogleInternal -> true ({count}x)"));
        changed = true;
        for dir in ide_cache_dirs() {
            if dir.is_dir() {
                let _ = fs::remove_dir_all(&dir);
            }
        }
    }

    if let Some((loader, new_loader, lstate, l_items)) = loader_plan {
        ensure_backup(
            &loader,
            BAK_EXT_VSCODE,
            lstate == GateState::Unpatched,
            false,
        )?;
        atomic_replace(&loader, new_loader.as_bytes())?;
        applied.extend(l_items.into_iter().map(|s| format!("loader: {s}")));
        changed = true;
    }

    if changed && let Some(w) = resign_macos_if_needed(main_js, false) {
        warnings.push(w);
    }

    Ok(PatchReport {
        kind: TargetKind::Ide,
        operation: "patch".into(),
        path: main_js.to_path_buf(),
        changed,
        applied_items: applied,
        warnings,
    })
}

fn patch_vscode(ext_js: &Path, force: bool) -> Result<PatchReport> {
    if is_file_locked(ext_js) {
        return Err(PatchError::FileLocked(ext_js.to_path_buf()));
    }
    let content = fs::read_to_string(ext_js).map_err(|e| map_io_err(ext_js, e))?;
    let state = extension_js_state(&content);
    let mut warnings = Vec::new();

    // Stage 1: validate both extension.js and ~/.gemini/bin/agy before modifying disk.
    let (new_content, ext_items) = transform_extension_js(&content)?;
    let backend_plan = if let Some(bin) = find_gemini_backend_binary() {
        prepare_bundled_backend_patch(&bin, force)?
    } else {
        warnings.push(
            "Bundled ~/.gemini/bin/agy not yet downloaded; launch the VS Code extension once then re-run patch."
                .into(),
        );
        None
    };

    // Stage 2: commit bundled backend first so a locked backend never leaves extension.js half-mutated.
    let mut applied = Vec::new();
    let mut changed = false;

    if let Some(prep) = backend_plan {
        let b_items = commit_bundled_backend_patch(prep, &mut warnings)?;
        if !b_items.is_empty() {
            applied.extend(b_items.into_iter().map(|s| format!("backend: {s}")));
            changed = true;
        }
    }

    if !ext_items.is_empty() {
        ensure_backup(ext_js, BAK_EXT_VSCODE, state == GateState::Unpatched, false)?;
        atomic_replace(ext_js, new_content.as_bytes())?;
        applied.extend(ext_items);
        changed = true;
    }

    Ok(PatchReport {
        kind: TargetKind::VsCode,
        operation: "patch".into(),
        path: ext_js.to_path_buf(),
        changed,
        applied_items: applied,
        warnings,
    })
}

/// Independently apply Orchestrator role unlock without touching eligibility gates.
pub fn apply_orchestrator_unlock(kind: TargetKind, path: &Path) -> Result<PatchReport> {
    match kind {
        TargetKind::App => {
            if is_file_locked(path) {
                return Err(PatchError::FileLocked(path.to_path_buf()));
            }
            let data = fs::read(path).map_err(|e| map_io_err(path, e))?;
            let had_sig = has_pe_authenticode(&data);
            let (elig, orch, _) = inspect_manager_bytes(&data);
            if matches!(orch, GateState::Patched | GateState::NotApplicable) {
                return Ok(PatchReport {
                    kind,
                    operation: "orchestrator".into(),
                    path: path.to_path_buf(),
                    changed: false,
                    applied_items: Vec::new(),
                    warnings: vec![format!("Orchestrator state: {}", orch.as_str())],
                });
            }
            let mut out = data.clone();
            let prot = protected_ranges(&data);
            let (applied, spans) = apply_renderer_role_patch(&mut out)?;
            if !applied {
                return Ok(PatchReport {
                    kind,
                    operation: "orchestrator".into(),
                    path: path.to_path_buf(),
                    changed: false,
                    applied_items: Vec::new(),
                    warnings: Vec::new(),
                });
            }
            if out.len() != data.len() {
                return Err(PatchError::IntegrityViolation(
                    "Orchestrator patch altered binary length".into(),
                ));
            }
            verify_protected_ranges_intact(&data, &out, &prot, &spans)?;
            let refresh_bak = elig == GateState::Unpatched && orch == GateState::Unpatched;
            ensure_backup(path, BAK_EXT_AGY, refresh_bak, false)?;
            atomic_replace(path, &out)?;
            let mut warnings = Vec::new();
            if let Some(w) = resign_macos_if_needed(path, true) {
                warnings.push(w);
            }
            if had_sig {
                warnings.push("Original Windows Authenticode signature invalidated; keep .agybak to restore if Smart App Control is enforced.".into());
            }
            Ok(PatchReport {
                kind,
                operation: "orchestrator".into(),
                path: path.to_path_buf(),
                changed: true,
                applied_items: vec![RENDERER_ROLE_DESC.into()],
                warnings,
            })
        }
        TargetKind::Cli => patch_agy_orchestrator_file(kind, path),
        TargetKind::Ide | TargetKind::VsCode => {
            // If caller directly passed a non-JS backend binary via --path, honor it.
            let is_js = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("js"));
            let bin = if !is_js && path.is_file() {
                path.to_path_buf()
            } else {
                find_gemini_backend_binary().ok_or_else(|| {
                    PatchError::TargetNotFound("~/.gemini/bin/agy backend not found".into())
                })?
            };
            let mut report = patch_agy_orchestrator_file(kind, &bin)?;
            let loader_check = match kind {
                TargetKind::Ide if is_js => bundled_ide_loader(path),
                TargetKind::VsCode if is_js => Some(path.to_path_buf()),
                _ => None,
            };
            if let Some(loader) = loader_check
                && let Ok(ltxt) = fs::read_to_string(&loader)
                && extension_js_state(&ltxt) != GateState::Patched
            {
                report.warnings.push(format!(
                    "Loader {} is not patched; auto-updater may overwrite ~/.gemini/bin/agy on next launch. Run eligibility patch first.",
                    loader.display()
                ));
            }
            Ok(report)
        }
    }
}

fn patch_agy_orchestrator_file(kind: TargetKind, bin: &Path) -> Result<PatchReport> {
    if is_file_locked(bin) {
        return Err(PatchError::FileLocked(bin.to_path_buf()));
    }
    let data = fs::read(bin).map_err(|e| map_io_err(bin, e))?;
    let had_sig = has_pe_authenticode(&data);
    let elig = agy_eligibility_state(&data);
    let (updated, prev, applied) = transform_agy_orchestrator(&data)?;
    if applied.is_empty() {
        return Ok(PatchReport {
            kind,
            operation: "orchestrator".into(),
            path: bin.to_path_buf(),
            changed: false,
            applied_items: Vec::new(),
            warnings: vec![format!("Orchestrator state: {}", prev.as_str())],
        });
    }
    if updated.len() != data.len() {
        return Err(PatchError::IntegrityViolation(
            "Orchestrator patch altered binary length".into(),
        ));
    }
    let refresh_bak = elig == GateState::Unpatched && prev == GateState::Unpatched;
    ensure_backup(bin, BAK_EXT_AGY, refresh_bak, false)?;
    atomic_replace(bin, &updated)?;
    let mut warnings = Vec::new();
    if let Some(w) = resign_macos_if_needed(bin, true) {
        warnings.push(w);
    }
    if had_sig {
        warnings.push("Original Windows Authenticode signature invalidated; keep .agybak to restore if Smart App Control is enforced.".into());
    }
    Ok(PatchReport {
        kind,
        operation: "orchestrator".into(),
        path: bin.to_path_buf(),
        changed: true,
        applied_items: applied,
        warnings,
    })
}

pub fn restore_target(kind: TargetKind, path: &Path) -> Result<PatchReport> {
    restore_target_with_force(kind, path, false)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RestoreFileRole {
    AppBinary,
    CliBinary,
    BundledBackend,
    IdeMainJs,
    ExtensionJs,
}

impl RestoreFileRole {
    fn is_binary(self) -> bool {
        matches!(
            self,
            Self::AppBinary | Self::CliBinary | Self::BundledBackend
        )
    }
}

struct ValidatedRestoreItem {
    target: PathBuf,
    role: RestoreFileRole,
    data: Vec<u8>,
}

fn validate_restore_item(
    path: &Path,
    suffix: &str,
    role: RestoreFileRole,
    force: bool,
    warnings: &mut Vec<String>,
) -> Result<Option<ValidatedRestoreItem>> {
    let bak = backup_path_for(path, suffix);
    if fs::symlink_metadata(&bak).is_err() {
        return Err(PatchError::BackupError(format!(
            "Backup file not found: {}",
            bak.display()
        )));
    }
    reject_symlink(&bak)?;
    if fs::symlink_metadata(path).is_ok() {
        reject_symlink(path)?;
        if is_file_locked(path) {
            return Err(PatchError::FileLocked(path.to_path_buf()));
        }
    }
    let bak_data = fs::read(&bak).map_err(|e| map_io_err(&bak, e))?;
    if bak_data.is_empty() {
        return Err(PatchError::BackupError(format!(
            "Backup file is empty/corrupt: {}",
            bak.display()
        )));
    }

    if path.is_file() {
        if files_equal_streaming(path, &bak)? {
            warnings.push(format!(
                "Skipped {} (already matches backup)",
                path.display()
            ));
            return Ok(None);
        }
        let cur_len = fs::metadata(path).map_err(|e| map_io_err(path, e))?.len();
        if !force && role.is_binary() && cur_len != bak_data.len() as u64 {
            return Err(PatchError::BackupError(format!(
                "Backup size ({} B) differs from current {} ({} B) — target was likely auto-updated. Pass --force only if you intentionally want to downgrade.",
                bak_data.len(),
                path.display(),
                cur_len
            )));
        }
    }

    if !force {
        let is_bad_bak = |s: GateState| matches!(s, GateState::Patched | GateState::Partial);
        match role {
            RestoreFileRole::AppBinary => {
                let (elig, orch, _) = inspect_manager_bytes(&bak_data);
                if elig != GateState::Unpatched || is_bad_bak(orch) {
                    return Err(PatchError::BackupError(format!(
                        "Backup {} is not a recognized clean unpatched binary (elig={}, orch={}); refusing restore without --force",
                        bak.display(),
                        elig.as_str(),
                        orch.as_str()
                    )));
                }
            }
            RestoreFileRole::CliBinary => {
                let (elig, orch) = inspect_agy_bytes(&bak_data);
                if is_bad_bak(elig)
                    || is_bad_bak(orch)
                    || (elig != GateState::Unpatched && orch != GateState::Unpatched)
                {
                    return Err(PatchError::BackupError(format!(
                        "Backup {} is not a recognized clean unpatched binary (elig={}, orch={}); refusing restore without --force",
                        bak.display(),
                        elig.as_str(),
                        orch.as_str()
                    )));
                }
            }
            RestoreFileRole::BundledBackend => {
                let elig = inspect_bundled_backend_state(&bak_data);
                let orch = agy_orchestrator_state(&bak_data);
                if is_bad_bak(elig)
                    || is_bad_bak(orch)
                    || (elig != GateState::Unpatched && orch != GateState::Unpatched)
                {
                    return Err(PatchError::BackupError(format!(
                        "Backup {} is not a recognized clean unpatched backend (elig={}, orch={}); refusing restore without --force",
                        bak.display(),
                        elig.as_str(),
                        orch.as_str()
                    )));
                }
            }
            RestoreFileRole::IdeMainJs => {
                let txt = String::from_utf8_lossy(&bak_data);
                let st = ide_main_js_state(&txt);
                if st != GateState::Unpatched {
                    return Err(PatchError::BackupError(format!(
                        "Backup {} is not a recognized clean unpatched main.js (state={}); refusing restore without --force",
                        bak.display(),
                        st.as_str()
                    )));
                }
            }
            RestoreFileRole::ExtensionJs => {
                let txt = String::from_utf8_lossy(&bak_data);
                let st = extension_js_state(&txt);
                if st != GateState::Unpatched {
                    return Err(PatchError::BackupError(format!(
                        "Backup {} is not a recognized clean unpatched extension.js (state={}); refusing restore without --force",
                        bak.display(),
                        st.as_str()
                    )));
                }
            }
        }
    }

    Ok(Some(ValidatedRestoreItem {
        target: path.to_path_buf(),
        role,
        data: bak_data,
    }))
}

pub fn restore_target_with_force(
    kind: TargetKind,
    path: &Path,
    force: bool,
) -> Result<PatchReport> {
    let mut warnings = Vec::new();
    let mut plan: Vec<ValidatedRestoreItem> = Vec::new();

    // Stage 1: validate ALL backup files and lock states before modifying any file.
    match kind {
        TargetKind::App => {
            if let Some(item) = validate_restore_item(
                path,
                BAK_EXT_AGY,
                RestoreFileRole::AppBinary,
                force,
                &mut warnings,
            )? {
                plan.push(item);
            }
        }
        TargetKind::Cli => {
            if let Some(item) = validate_restore_item(
                path,
                BAK_EXT_AGY,
                RestoreFileRole::CliBinary,
                force,
                &mut warnings,
            )? {
                plan.push(item);
            }
        }
        TargetKind::Ide => {
            let main_bak_exists = backup_path_for(path, BAK_EXT_IDE).is_file();
            let has_bundled_loader = bundled_ide_loader(path);
            let loader_opt = has_bundled_loader
                .as_ref()
                .filter(|l| backup_path_for(l, BAK_EXT_VSCODE).is_file())
                .cloned();
            let backend_opt = if has_bundled_loader.is_some() {
                find_gemini_backend_binary().filter(|b| backup_path_for(b, BAK_EXT_AGY).is_file())
            } else {
                None
            };

            if !main_bak_exists && loader_opt.is_none() && backend_opt.is_none() {
                return Err(PatchError::BackupError(format!(
                    "No IDE or bundled backend backups found (expected {})",
                    backup_path_for(path, BAK_EXT_IDE).display()
                )));
            }
            if main_bak_exists
                && let Some(item) = validate_restore_item(
                    path,
                    BAK_EXT_IDE,
                    RestoreFileRole::IdeMainJs,
                    force,
                    &mut warnings,
                )?
            {
                plan.push(item);
            }
            if let Some(loader) = loader_opt
                && let Some(item) = validate_restore_item(
                    &loader,
                    BAK_EXT_VSCODE,
                    RestoreFileRole::ExtensionJs,
                    force,
                    &mut warnings,
                )?
            {
                plan.push(item);
            }
            if let Some(bin) = backend_opt
                && let Some(item) = validate_restore_item(
                    &bin,
                    BAK_EXT_AGY,
                    RestoreFileRole::BundledBackend,
                    force,
                    &mut warnings,
                )?
            {
                plan.push(item);
            }
        }
        TargetKind::VsCode => {
            let ext_bak_exists = backup_path_for(path, BAK_EXT_VSCODE).is_file();
            let backend_opt =
                find_gemini_backend_binary().filter(|b| backup_path_for(b, BAK_EXT_AGY).is_file());

            if !ext_bak_exists && backend_opt.is_none() {
                return Err(PatchError::BackupError(format!(
                    "No VS Code or bundled backend backups found (expected {})",
                    backup_path_for(path, BAK_EXT_VSCODE).display()
                )));
            }
            if ext_bak_exists
                && let Some(item) = validate_restore_item(
                    path,
                    BAK_EXT_VSCODE,
                    RestoreFileRole::ExtensionJs,
                    force,
                    &mut warnings,
                )?
            {
                plan.push(item);
            }
            if let Some(bin) = backend_opt
                && let Some(item) = validate_restore_item(
                    &bin,
                    BAK_EXT_AGY,
                    RestoreFileRole::BundledBackend,
                    force,
                    &mut warnings,
                )?
            {
                plan.push(item);
            }
        }
    }

    // Stage 2: commit all validated restores (preserving valid macOS Developer ID signatures).
    let mut restored = Vec::new();
    for item in plan {
        atomic_replace(&item.target, &item.data)?;
        if item.role == RestoreFileRole::IdeMainJs {
            for dir in ide_cache_dirs() {
                if dir.is_dir() {
                    let _ = fs::remove_dir_all(&dir);
                }
            }
        }
        if let Some(w) = resign_macos_with_policy(&item.target, item.role.is_binary(), true) {
            warnings.push(w);
        }
        restored.push(item.target.display().to_string());
    }

    Ok(PatchReport {
        kind,
        operation: "restore".into(),
        path: path.to_path_buf(),
        changed: !restored.is_empty(),
        applied_items: restored,
        warnings,
    })
}
