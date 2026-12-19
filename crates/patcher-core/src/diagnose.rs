//! Structured read-only diagnostic engine for Antigravity binaries, Go `pclntab` symbol tables,
//! scoped machine-code gates, embedded UI ZIP entries, and IDE/VS Code JS loaders.

use crate::arch::{BinaryArch, has_pe_authenticode, protected_ranges};
use crate::atomic::{backup_path_for, files_equal_streaming};
use crate::discovery::{TargetKind, find_gemini_backend_binary, get_app_version, get_ide_version};
use crate::error::PatchError;
use crate::gates::{
    MANAGER_CLIENT_GATE_DESC, MANAGER_CLIENT_GATE_NEW, MANAGER_CLIENT_GATE_OLD, cli_orch_nodes,
    cli_required_nodes, cli_required_nodes_for_arch, manager_auth_gates,
};
use crate::scan::{
    BinaryGate, BinaryScanContext, GateMatch, GateNode, GateState, resolve_cli_embedded_auth_gates,
    resolve_cli_orchestrator_gates, resolve_cli_required_gates, resolve_manager_auth_gate,
};
use crate::targets::{
    BAK_EXT_AGY, BAK_EXT_IDE, BAK_EXT_VSCODE, agy_eligibility_state_in_ctx,
    agy_orchestrator_state_in_ctx, bundled_ide_loader, client_gate_state, count_sub_outside,
    discover_target, extension_js_state, ide_main_js_state, inspect_bundled_backend_state_in_ctx,
};
use crate::zip_patch::{RENDERER_ROLE_DESC, find_embedded_renderer, renderer_role_state};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionDiagnostic {
    pub name: String,
    pub vaddr: u64,
    pub file_off: usize,
    pub file_size: usize,
    pub is_exec: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolDiagnostic {
    pub role: String,
    pub symbol: String,
    pub va_start: u64,
    pub va_end: u64,
    pub file_start: usize,
    pub file_end: usize,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PclntabDiagnostic {
    pub version: String,
    pub header_file_off: usize,
    pub min_lc: u8,
    pub ptr_size: u8,
    pub nfunc: usize,
    pub nfiles: usize,
    pub text_start_va: u64,
    pub text_start_source: String,
    pub sentinel_end: u32,
    pub tracked_symbols: Vec<SymbolDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageDiagnostic {
    pub role: String,
    pub binary_path: PathBuf,
    pub format: String,
    pub arch: BinaryArch,
    pub slice_offset: usize,
    pub slice_size: usize,
    pub total_sections: usize,
    pub exec_sections: Vec<SectionDiagnostic>,
    pub pclntab: Option<PclntabDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateSiteDiagnostic {
    pub file_offset: usize,
    pub va: Option<u64>,
    pub patch_len: usize,
    pub containing_func: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateDiagnostic {
    pub category: String,
    pub desc: String,
    pub state: GateState,
    pub resolution: String,
    pub sites: Vec<GateSiteDiagnostic>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetDiagnosis {
    pub kind: TargetKind,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    pub file_size: Option<u64>,
    pub eligibility_state: GateState,
    pub orchestrator_state: GateState,
    pub backup_exists: bool,
    pub backup_stale: bool,
    pub had_authenticode: bool,
    pub bundled_backend_path: Option<PathBuf>,
    pub bundled_backend_state: Option<GateState>,
    pub bundled_loader_state: Option<GateState>,
    pub elapsed_ms: u64,
    pub images: Vec<ImageDiagnostic>,
    pub gates: Vec<GateDiagnostic>,
    pub notes: Vec<String>,
}

impl TargetDiagnosis {
    pub fn missing(kind: TargetKind) -> Self {
        Self {
            kind,
            path: None,
            version: None,
            file_size: None,
            eligibility_state: GateState::NotApplicable,
            orchestrator_state: GateState::NotApplicable,
            backup_exists: false,
            backup_stale: false,
            had_authenticode: false,
            bundled_backend_path: None,
            bundled_backend_state: None,
            bundled_loader_state: None,
            elapsed_ms: 0,
            images: Vec::new(),
            gates: Vec::new(),
            notes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryRole {
    AppManager,
    StandaloneCli,
    BundledBackend,
}

impl BinaryRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppManager => "primary",
            Self::StandaloneCli => "primary",
            Self::BundledBackend => "bundled_backend",
        }
    }
}

fn summarize_context(
    ctx: &BinaryScanContext<'_>,
    role: BinaryRole,
    binary_path: &Path,
) -> Vec<ImageDiagnostic> {
    ctx.slices
        .iter()
        .map(|slice| {
            let exec_sections = slice
                .image
                .sections
                .iter()
                .filter(|s| s.is_exec)
                .map(|s| SectionDiagnostic {
                    name: s.name.clone(),
                    vaddr: s.vaddr,
                    file_off: s.file_off,
                    file_size: s.file_size,
                    is_exec: s.is_exec,
                })
                .collect();

            let pclntab = slice.pclntab.as_ref().map(|p| {
                let tracked_symbols = slice
                    .tracked
                    .all_labeled()
                    .into_iter()
                    .map(|(sym_role, f)| SymbolDiagnostic {
                        role: sym_role.into(),
                        symbol: f.name.to_string(),
                        va_start: f.va_start,
                        va_end: f.va_end,
                        file_start: f.file_start,
                        file_end: f.file_end,
                        size: f.size(),
                    })
                    .collect();
                PclntabDiagnostic {
                    version: p.version.as_str().into(),
                    header_file_off: p.header_file_off,
                    min_lc: p.min_lc,
                    ptr_size: p.ptr_size,
                    nfunc: p.nfunc,
                    nfiles: p.nfiles,
                    text_start_va: p.text_start_va,
                    text_start_source: p.text_start_source.as_str().into(),
                    sentinel_end: p.sentinel_end,
                    tracked_symbols,
                }
            });

            ImageDiagnostic {
                role: role.as_str().into(),
                binary_path: binary_path.to_path_buf(),
                format: slice.image.format.as_str().into(),
                arch: slice.image.arch,
                slice_offset: slice.image.slice_offset,
                slice_size: slice.image.slice_size,
                total_sections: slice.image.sections.len(),
                exec_sections,
                pclntab,
            }
        })
        .collect()
}

fn gate_match_to_diagnostic(
    category: &str,
    gm: &GateMatch,
    ctx: &BinaryScanContext<'_>,
    detail: Option<String>,
) -> GateDiagnostic {
    let sites = gm
        .writes
        .iter()
        .map(|w| {
            let (va, located_sym) = ctx.locate_site(w.offset);
            GateSiteDiagnostic {
                file_offset: w.offset,
                va,
                patch_len: w.bytes.len(),
                containing_func: located_sym.or_else(|| gm.matched_symbol.clone()),
            }
        })
        .collect();
    GateDiagnostic {
        category: category.into(),
        desc: gm.desc.into(),
        state: gm.state,
        resolution: gm.resolution.as_str().into(),
        sites,
        detail,
    }
}

fn unmatched_gate_diagnostic(category: &str, desc: &str, err: &PatchError) -> GateDiagnostic {
    GateDiagnostic {
        category: category.into(),
        desc: desc.into(),
        state: GateState::Unknown,
        resolution: "unmatched".into(),
        sites: Vec::new(),
        detail: Some(err.to_string()),
    }
}

fn diagnose_embedded_zip(data: &[u8], ctx: &BinaryScanContext<'_>) -> GateDiagnostic {
    match find_embedded_renderer(data) {
        Ok(None) => GateDiagnostic {
            category: "embedded_ui_zip".into(),
            desc: RENDERER_ROLE_DESC.into(),
            state: GateState::NotApplicable,
            resolution: "embedded_zip".into(),
            sites: Vec::new(),
            detail: Some("no embedded main.js ZIP entry".into()),
        },
        Ok(Some(loc)) => match renderer_role_state(data) {
            Ok(st) => {
                let (va, _) = ctx.locate_site(loc.data_start);
                GateDiagnostic {
                    category: "embedded_ui_zip".into(),
                    desc: RENDERER_ROLE_DESC.into(),
                    state: st,
                    resolution: "embedded_zip".into(),
                    sites: vec![GateSiteDiagnostic {
                        file_offset: loc.data_start,
                        va,
                        patch_len: loc.compressed_size,
                        containing_func: None,
                    }],
                    detail: Some(format!(
                        "local_hdr=0x{:x}, central_hdr=0x{:x}, compressed={} B, raw={} B",
                        loc.local_off, loc.central_off, loc.compressed_size, loc.raw_size
                    )),
                }
            }
            Err(e) => GateDiagnostic {
                category: "embedded_ui_zip".into(),
                desc: RENDERER_ROLE_DESC.into(),
                state: GateState::Unknown,
                resolution: "embedded_zip".into(),
                sites: vec![GateSiteDiagnostic {
                    file_offset: loc.data_start,
                    va: ctx.locate_site(loc.data_start).0,
                    patch_len: loc.compressed_size,
                    containing_func: None,
                }],
                detail: Some(e.to_string()),
            },
        },
        Err(e) => unmatched_gate_diagnostic("embedded_ui_zip", RENDERER_ROLE_DESC, &e),
    }
}

fn probe_failed_single_gates(
    category: &str,
    gates: &[&BinaryGate],
    ctx: &BinaryScanContext<'_>,
    out: &mut Vec<GateDiagnostic>,
) {
    for g in gates {
        if let (Some(det), Some(req)) = (ctx.detected_arch, g.arch)
            && det != req
        {
            continue;
        }
        match g.resolve_in_ctx(ctx, true) {
            Ok(gm) => out.push(gate_match_to_diagnostic(category, &gm, ctx, None)),
            Err(e) => out.push(unmatched_gate_diagnostic(category, g.desc, &e)),
        }
    }
}

fn diagnose_orchestrator_nodes(ctx: &BinaryScanContext<'_>, out: &mut Vec<GateDiagnostic>) {
    match resolve_cli_orchestrator_gates(ctx) {
        Ok(matches) => {
            for gm in &matches {
                out.push(gate_match_to_diagnostic("orchestrator", gm, ctx, None));
            }
        }
        Err((_err, semantic_note)) => {
            let nodes = cli_orch_nodes();
            let mut any_partial = false;
            for node in &nodes {
                if let (Some(det), Some(req)) = (ctx.detected_arch, node.arch())
                    && det != req
                {
                    continue;
                }
                if let GateNode::AtomicGroup { gates, desc, .. } = node {
                    let mut hit_summaries = Vec::new();
                    let mut miss_summaries = Vec::new();
                    let mut hit_sites = Vec::new();
                    for g in *gates {
                        match g.resolve_in_ctx(ctx, true) {
                            Ok(gm) => {
                                let off = gm.offsets.first().copied().unwrap_or(0);
                                hit_summaries.push(format!(
                                    "{} ({}) @ 0x{off:x}",
                                    g.desc,
                                    gm.state.as_str()
                                ));
                                for w in &gm.writes {
                                    let (va, sym) = ctx.locate_site(w.offset);
                                    hit_sites.push(GateSiteDiagnostic {
                                        file_offset: w.offset,
                                        va,
                                        patch_len: w.bytes.len(),
                                        containing_func: sym,
                                    });
                                }
                            }
                            Err(e) => miss_summaries.push(format!("{} ({e})", g.desc)),
                        }
                    }
                    if !hit_summaries.is_empty() {
                        any_partial = true;
                        let mut detail = format!(
                            "incomplete ({}/{}): matched=[{}], missing=[{}]",
                            hit_summaries.len(),
                            gates.len(),
                            hit_summaries.join("; "),
                            miss_summaries.join("; ")
                        );
                        if let Some(ref sem) = semantic_note {
                            detail.push_str(&format!("; semantic_disasm: {sem}"));
                        }
                        out.push(GateDiagnostic {
                            category: "orchestrator".into(),
                            desc: (*desc).into(),
                            state: GateState::Unknown,
                            resolution: "partial_atomic_group".into(),
                            sites: hit_sites,
                            detail: Some(detail),
                        });
                    }
                }
            }

            if !any_partial {
                let has_orch_sym = ctx
                    .slices
                    .iter()
                    .any(|s| !s.tracked.new_orchestrator_role.is_empty());
                if has_orch_sym {
                    out.push(GateDiagnostic {
                        category: "orchestrator".into(),
                        desc: "CLI orchestrator role unlock".into(),
                        state: GateState::Unknown,
                        resolution: "unmatched".into(),
                        sites: Vec::new(),
                        detail: Some(semantic_note.unwrap_or_else(|| {
                            "store.newOrchestratorRole found in pclntab, but 0 sub-gates matched"
                                .into()
                        })),
                    });
                } else {
                    out.push(GateDiagnostic {
                        category: "orchestrator".into(),
                        desc: "CLI orchestrator role unlock".into(),
                        state: GateState::NotApplicable,
                        resolution: "pclntab_scoped".into(),
                        sites: Vec::new(),
                        detail: Some("no Orchestrator Go gates present in binary".into()),
                    });
                }
            }
        }
    }
}

/// Pure in-memory binary diagnostic pass (used both by `diagnose_target*` and synthetic unit tests).
pub fn diagnose_binary_bytes(
    role: BinaryRole,
    binary_path: &Path,
    data: &[u8],
) -> (
    GateState,
    GateState,
    Vec<ImageDiagnostic>,
    Vec<GateDiagnostic>,
) {
    let ctx = BinaryScanContext::new(data);
    let images = summarize_context(&ctx, role, binary_path);
    let mut gates = Vec::new();

    match role {
        BinaryRole::AppManager => {
            let auth_gates = manager_auth_gates();
            let auth_state = match resolve_manager_auth_gate(&ctx) {
                Ok(gm) => {
                    let st = gm.state;
                    gates.push(gate_match_to_diagnostic("eligibility", &gm, &ctx, None));
                    st
                }
                Err(_) => {
                    probe_failed_single_gates("eligibility", &auth_gates, &ctx, &mut gates);
                    GateState::Unknown
                }
            };

            let prot = protected_ranges(data);
            let old_cnt = count_sub_outside(data, MANAGER_CLIENT_GATE_OLD, &prot);
            let new_cnt = count_sub_outside(data, MANAGER_CLIENT_GATE_NEW, &prot);
            let cstate = client_gate_state(data, &prot);
            gates.push(GateDiagnostic {
                category: "client_data".into(),
                desc: MANAGER_CLIENT_GATE_DESC.into(),
                state: cstate,
                resolution: "non_exec_data".into(),
                sites: Vec::new(),
                detail: Some(format!(
                    "unpatched={old_cnt}, patched={new_cnt} (outside protected header/code ranges)"
                )),
            });

            let zip_diag = diagnose_embedded_zip(data, &ctx);
            let orch_state = zip_diag.state;
            gates.push(zip_diag);

            let elig_state = if auth_state == GateState::Unknown {
                GateState::Unknown
            } else if auth_state == GateState::Patched
                && matches!(cstate, GateState::Patched | GateState::NotApplicable)
            {
                GateState::Patched
            } else if auth_state == GateState::Unpatched
                && matches!(cstate, GateState::Unpatched | GateState::NotApplicable)
            {
                GateState::Unpatched
            } else {
                GateState::Partial
            };
            (elig_state, orch_state, images, gates)
        }
        BinaryRole::StandaloneCli => {
            match resolve_cli_required_gates(&ctx, None) {
                Ok(matches) => {
                    for gm in &matches {
                        gates.push(gate_match_to_diagnostic("eligibility", gm, &ctx, None));
                    }
                }
                Err(_) => {
                    let req_nodes = cli_required_nodes();
                    let singles: Vec<&BinaryGate> = req_nodes
                        .iter()
                        .filter_map(|n| match n {
                            GateNode::Single(g) => Some(*g),
                            _ => None,
                        })
                        .collect();
                    probe_failed_single_gates("eligibility", &singles, &ctx, &mut gates);
                }
            }

            match resolve_cli_embedded_auth_gates(&ctx) {
                Ok(matches) => {
                    for gm in &matches {
                        gates.push(gate_match_to_diagnostic("embedded_auth", gm, &ctx, None));
                    }
                }
                Err(PatchError::GateNotFound(_)) => {
                    gates.push(GateDiagnostic {
                        category: "embedded_auth".into(),
                        desc: "embedded server hasValidAuth".into(),
                        state: GateState::NotApplicable,
                        resolution: "pclntab_scoped".into(),
                        sites: Vec::new(),
                        detail: Some("optional embedded language_server gate not present".into()),
                    });
                }
                Err(e) => gates.push(unmatched_gate_diagnostic(
                    "embedded_auth",
                    "embedded server hasValidAuth",
                    &e,
                )),
            }

            diagnose_orchestrator_nodes(&ctx, &mut gates);
            gates.push(diagnose_embedded_zip(data, &ctx));

            let elig_state = agy_eligibility_state_in_ctx(&ctx);
            let orch_state = agy_orchestrator_state_in_ctx(&ctx);
            (elig_state, orch_state, images, gates)
        }
        BinaryRole::BundledBackend => {
            match resolve_manager_auth_gate(&ctx) {
                Ok(auth) => {
                    let arch = if auth.desc.contains("x64") {
                        BinaryArch::X64
                    } else {
                        BinaryArch::Arm64
                    };
                    gates.push(gate_match_to_diagnostic(
                        "eligibility",
                        &auth,
                        &ctx,
                        Some("bundled backend manager auth".into()),
                    ));
                    match resolve_cli_required_gates(&ctx, Some(arch)) {
                        Ok(matches) => {
                            for gm in &matches {
                                gates.push(gate_match_to_diagnostic(
                                    "eligibility",
                                    gm,
                                    &ctx,
                                    Some("bundled backend CLI gate".into()),
                                ));
                            }
                        }
                        Err(_) => {
                            let req = cli_required_nodes_for_arch(arch);
                            let singles: Vec<&BinaryGate> = req
                                .iter()
                                .filter_map(|n| match n {
                                    GateNode::Single(g) => Some(*g),
                                    _ => None,
                                })
                                .collect();
                            probe_failed_single_gates("eligibility", &singles, &ctx, &mut gates);
                        }
                    }
                }
                Err(PatchError::GateNotFound(_)) => {
                    let req = cli_required_nodes();
                    if let Ok(matches) = resolve_cli_required_gates(&ctx, None) {
                        for gm in &matches {
                            gates.push(gate_match_to_diagnostic(
                                "eligibility",
                                gm,
                                &ctx,
                                Some("legacy standalone backend fallback".into()),
                            ));
                        }
                    } else {
                        let singles: Vec<&BinaryGate> = req
                            .iter()
                            .filter_map(|n| match n {
                                GateNode::Single(g) => Some(*g),
                                _ => None,
                            })
                            .collect();
                        probe_failed_single_gates("eligibility", &singles, &ctx, &mut gates);
                    }
                }
                Err(e) => {
                    gates.push(unmatched_gate_diagnostic("eligibility", "hasValidAuth", &e));
                }
            }

            diagnose_orchestrator_nodes(&ctx, &mut gates);
            gates.push(diagnose_embedded_zip(data, &ctx));

            let elig_state = inspect_bundled_backend_state_in_ctx(&ctx);
            let orch_state = agy_orchestrator_state_in_ctx(&ctx);
            (elig_state, orch_state, images, gates)
        }
    }
}

pub fn diagnose_target(kind: TargetKind, override_path: Option<&str>) -> TargetDiagnosis {
    if matches!(kind, TargetKind::Ide | TargetKind::VsCode)
        && let Some(raw) = override_path.filter(|s| !s.trim().is_empty())
    {
        let cand = PathBuf::from(raw.trim());
        let is_js = cand
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("js"));
        if !is_js && cand.is_file() {
            return diagnose_target_at(kind, &cand);
        }
    }
    let Some(path) = discover_target(kind, override_path) else {
        return TargetDiagnosis::missing(kind);
    };
    diagnose_target_at(kind, &path)
}

pub fn diagnose_target_at(kind: TargetKind, path: &Path) -> TargetDiagnosis {
    if !path.is_file() {
        return TargetDiagnosis::missing(kind);
    }
    let started = Instant::now();
    let mut out = TargetDiagnosis::missing(kind);
    out.path = Some(path.to_path_buf());
    out.file_size = fs::metadata(path).ok().map(|m| m.len());

    match kind {
        TargetKind::App => {
            out.version = get_app_version(path);
            let bak = backup_path_for(path, BAK_EXT_AGY);
            out.backup_exists = bak.is_file();
            match fs::read(path) {
                Ok(data) => {
                    out.had_authenticode = has_pe_authenticode(&data);
                    let (elig, orch, images, gates) =
                        diagnose_binary_bytes(BinaryRole::AppManager, path, &data);
                    out.eligibility_state = elig;
                    out.orchestrator_state = orch;
                    out.images = images;
                    out.gates = gates;
                    if elig == GateState::Unpatched
                        && matches!(orch, GateState::Unpatched | GateState::NotApplicable)
                        && bak.is_file()
                        && !files_equal_streaming(path, &bak).unwrap_or(false)
                    {
                        out.backup_stale = true;
                    }
                }
                Err(e) => {
                    out.eligibility_state = GateState::Unknown;
                    out.orchestrator_state = GateState::Unknown;
                    out.notes.push(format!("Failed reading binary: {e}"));
                }
            }
        }
        TargetKind::Cli => {
            let bak = backup_path_for(path, BAK_EXT_AGY);
            out.backup_exists = bak.is_file();
            match fs::read(path) {
                Ok(data) => {
                    out.had_authenticode = has_pe_authenticode(&data);
                    let (elig, orch, images, gates) =
                        diagnose_binary_bytes(BinaryRole::StandaloneCli, path, &data);
                    out.eligibility_state = elig;
                    out.orchestrator_state = orch;
                    out.images = images;
                    out.gates = gates;
                    if elig == GateState::Unpatched
                        && matches!(orch, GateState::Unpatched | GateState::NotApplicable)
                        && bak.is_file()
                        && !files_equal_streaming(path, &bak).unwrap_or(false)
                    {
                        out.backup_stale = true;
                    }
                }
                Err(e) => {
                    out.eligibility_state = GateState::Unknown;
                    out.orchestrator_state = GateState::Unknown;
                    out.notes.push(format!("Failed reading binary: {e}"));
                }
            }
        }
        TargetKind::Ide | TargetKind::VsCode => {
            let is_js = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("js"));

            if !is_js {
                let bak = backup_path_for(path, BAK_EXT_AGY);
                out.backup_exists = bak.is_file();
                out.bundled_backend_path = Some(path.to_path_buf());
                if let Ok(bdata) = fs::read(path) {
                    out.had_authenticode = has_pe_authenticode(&bdata);
                    let (elig, orch, images, gates) =
                        diagnose_binary_bytes(BinaryRole::BundledBackend, path, &bdata);
                    out.eligibility_state = elig;
                    out.bundled_backend_state = Some(elig);
                    out.orchestrator_state = orch;
                    out.images = images;
                    out.gates = gates;
                } else {
                    out.eligibility_state = GateState::Unknown;
                    out.orchestrator_state = GateState::Unknown;
                }
            } else if kind == TargetKind::Ide {
                out.version = get_ide_version(path);
                out.backup_exists = backup_path_for(path, BAK_EXT_IDE).is_file();
                match fs::read_to_string(path) {
                    Ok(content) => {
                        let st = ide_main_js_state(&content);
                        out.eligibility_state = st;
                        out.gates.push(GateDiagnostic {
                            category: "js_transform".into(),
                            desc: "IDE main.js isGoogleInternal -> true".into(),
                            state: st,
                            resolution: "js_regex".into(),
                            sites: Vec::new(),
                            detail: Some(path.display().to_string()),
                        });
                    }
                    Err(e) => {
                        out.eligibility_state = GateState::Unknown;
                        out.notes.push(format!("Failed reading IDE main.js: {e}"));
                    }
                }
                if let Some(loader) = bundled_ide_loader(path) {
                    match fs::read_to_string(&loader) {
                        Ok(ltxt) => {
                            let lst = extension_js_state(&ltxt);
                            out.bundled_loader_state = Some(lst);
                            out.gates.push(GateDiagnostic {
                                category: "js_transform".into(),
                                desc: "IDE bundled extension.js .agybak guard".into(),
                                state: lst,
                                resolution: "js_regex".into(),
                                sites: Vec::new(),
                                detail: Some(loader.display().to_string()),
                            });
                        }
                        Err(e) => {
                            out.bundled_loader_state = Some(GateState::Unknown);
                            out.notes.push(format!("Failed reading loader: {e}"));
                        }
                    }
                    diagnose_attached_backend(&mut out);
                }
            } else {
                out.backup_exists = backup_path_for(path, BAK_EXT_VSCODE).is_file();
                match fs::read_to_string(path) {
                    Ok(content) => {
                        let st = extension_js_state(&content);
                        out.eligibility_state = st;
                        out.gates.push(GateDiagnostic {
                            category: "js_transform".into(),
                            desc: "VS Code extension.js .agybak guard".into(),
                            state: st,
                            resolution: "js_regex".into(),
                            sites: Vec::new(),
                            detail: Some(path.display().to_string()),
                        });
                    }
                    Err(e) => {
                        out.eligibility_state = GateState::Unknown;
                        out.notes.push(format!("Failed reading extension.js: {e}"));
                    }
                }
                diagnose_attached_backend(&mut out);
            }
        }
    }

    out.elapsed_ms = started.elapsed().as_millis() as u64;
    out
}

fn diagnose_attached_backend(out: &mut TargetDiagnosis) {
    if let Some(bin) = find_gemini_backend_binary() {
        out.bundled_backend_path = Some(bin.clone());
        match fs::read(&bin) {
            Ok(bdata) => {
                out.had_authenticode |= has_pe_authenticode(&bdata);
                let (belig, borch, bimgs, bgates) =
                    diagnose_binary_bytes(BinaryRole::BundledBackend, &bin, &bdata);
                out.bundled_backend_state = Some(belig);
                out.orchestrator_state = borch;
                out.images.extend(bimgs);
                out.gates.extend(bgates);
            }
            Err(e) => {
                out.bundled_backend_state = Some(GateState::Unknown);
                out.orchestrator_state = GateState::Unknown;
                out.notes.push(format!(
                    "Failed reading bundled backend {}: {e}",
                    bin.display()
                ));
            }
        }
    } else {
        if out.kind == TargetKind::Ide {
            out.bundled_backend_state = Some(GateState::Unknown);
        }
        out.notes
            .push("Bundled ~/.gemini/bin/agy not yet downloaded".into());
    }
}
