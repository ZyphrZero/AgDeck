use crate::arch::{BinaryArch, detect_binary_arch, merge_ranges};
use crate::error::{PatchError, Result};
use crate::gates::{
    cli_embedded_auth_nodes, cli_orch_nodes, cli_required_nodes, cli_required_nodes_for_arch,
    manager_auth_gates,
};
use crate::image::{ParsedImage, parse_binary_images};
use crate::pclntab::{GoFuncRef, GoPclntab, SymbolQuery};
use crate::semantic::{
    OrchestratorSemanticOutcome, resolve_cli_elig_check_functions, resolve_elig_error_function,
    resolve_orchestrator_x64_function, resolve_personal_auth_function,
};
use memchr::memmem;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateState {
    Unpatched,
    Patched,
    Partial,
    NotApplicable,
    Unknown,
}

impl GateState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unpatched => "unpatched",
            Self::Patched => "patched",
            Self::Partial => "partial",
            Self::NotApplicable => "not_applicable",
            Self::Unknown => "unknown",
        }
    }

    pub fn needs_attention(self) -> bool {
        matches!(self, Self::Unpatched | Self::Partial)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionPath {
    SemanticDisasm,
    PclntabEntry,
    PclntabScoped,
    ExecSectionScan,
    RawBufferScan,
}

impl ResolutionPath {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SemanticDisasm => "semantic_disasm",
            Self::PclntabEntry => "pclntab_entry",
            Self::PclntabScoped => "pclntab_scoped",
            Self::ExecSectionScan => "exec_section_scan",
            Self::RawBufferScan => "raw_buffer_scan",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateScope {
    AnyExec,
    PersonalAuthValidate,
    CliEligibilityCheck,
    AuthStatusEligibilityError,
    OrchestratorRole,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchWrite {
    pub offset: usize,
    pub bytes: Cow<'static, [u8]>,
}

#[derive(Debug, Clone)]
pub struct GateMatch {
    pub state: GateState,
    pub offsets: Vec<usize>,
    pub fix: Cow<'static, [u8]>,
    pub writes: Vec<PatchWrite>,
    pub desc: &'static str,
    pub resolution: ResolutionPath,
    pub matched_symbol: Option<String>,
}

impl GateMatch {
    pub fn from_static(
        state: GateState,
        offsets: Vec<usize>,
        fix: &'static [u8],
        desc: &'static str,
        resolution: ResolutionPath,
        matched_symbol: Option<String>,
    ) -> Self {
        let writes = offsets
            .iter()
            .map(|&offset| PatchWrite {
                offset,
                bytes: Cow::Borrowed(fix),
            })
            .collect();
        Self {
            state,
            offsets,
            fix: Cow::Borrowed(fix),
            writes,
            desc,
            resolution,
            matched_symbol,
        }
    }

    pub fn from_dynamic(
        state: GateState,
        writes: Vec<PatchWrite>,
        desc: &'static str,
        resolution: ResolutionPath,
        matched_symbol: Option<String>,
    ) -> Self {
        let offsets = writes.iter().map(|w| w.offset).collect();
        let fix = writes
            .first()
            .map(|w| w.bytes.clone())
            .unwrap_or(Cow::Borrowed(&[]));
        Self {
            state,
            offsets,
            fix,
            writes,
            desc,
            resolution,
            matched_symbol,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrackedGoSymbols<'a> {
    pub personal_auth_validate: Vec<GoFuncRef<'a>>,
    pub auth_status_elig_error: Vec<GoFuncRef<'a>>,
    pub ineligibility_from_result: Vec<GoFuncRef<'a>>,
    pub handle_auth_result: Vec<GoFuncRef<'a>>,
    pub handle_auth_result_closures: Vec<GoFuncRef<'a>>,
    pub new_orchestrator_role: Vec<GoFuncRef<'a>>,
    pub new_orchestrator_role_closures: Vec<GoFuncRef<'a>>,
    pub runtime_memequal: Vec<GoFuncRef<'a>>,
}

const TRACKED_QUERIES: [SymbolQuery<'static>; 8] = [
    SymbolQuery::ExactSuffix("authclient.(*PersonalAuthValidator).Validate"),
    SymbolQuery::ExactSuffix("backend.(*AuthStatus).EligibilityError"),
    SymbolQuery::ExactSuffix("backend.IneligibilityFromResult"),
    SymbolQuery::ExactSuffix("backend.(*ServerBackend).handleAuthResult"),
    SymbolQuery::ClosureFamily("backend.(*ServerBackend).handleAuthResult.func"),
    SymbolQuery::ExactSuffix("store.newOrchestratorRole"),
    SymbolQuery::ClosureFamily("store.newOrchestratorRole.func"),
    SymbolQuery::ExactSuffix("runtime.memequal"),
];

impl<'a> TrackedGoSymbols<'a> {
    pub fn resolve(pclntab: &GoPclntab<'a>, img: &ParsedImage) -> Self {
        let mut groups = pclntab.resolve_queries(img, &TRACKED_QUERIES).into_iter();
        Self {
            personal_auth_validate: groups.next().unwrap_or_default(),
            auth_status_elig_error: groups.next().unwrap_or_default(),
            ineligibility_from_result: groups.next().unwrap_or_default(),
            handle_auth_result: groups.next().unwrap_or_default(),
            handle_auth_result_closures: groups.next().unwrap_or_default(),
            new_orchestrator_role: groups.next().unwrap_or_default(),
            new_orchestrator_role_closures: groups.next().unwrap_or_default(),
            runtime_memequal: groups.next().unwrap_or_default(),
        }
    }

    pub fn funcs_for_scope(&self, scope: GateScope) -> Vec<GoFuncRef<'a>> {
        match scope {
            GateScope::AnyExec => Vec::new(),
            GateScope::PersonalAuthValidate => self.personal_auth_validate.clone(),
            GateScope::AuthStatusEligibilityError => self.auth_status_elig_error.clone(),
            GateScope::CliEligibilityCheck => {
                let mut out = Vec::new();
                out.extend_from_slice(&self.ineligibility_from_result);
                out.extend_from_slice(&self.handle_auth_result_closures);
                out.extend_from_slice(&self.handle_auth_result);
                out
            }
            GateScope::OrchestratorRole => {
                let mut out = Vec::new();
                out.extend_from_slice(&self.new_orchestrator_role);
                out.extend_from_slice(&self.new_orchestrator_role_closures);
                out
            }
        }
    }

    pub fn all_labeled(&self) -> Vec<(&'static str, GoFuncRef<'a>)> {
        let mut out = Vec::new();
        for &f in &self.personal_auth_validate {
            out.push(("personal_auth_validate", f));
        }
        for &f in &self.auth_status_elig_error {
            out.push(("auth_status_elig_error", f));
        }
        for &f in &self.ineligibility_from_result {
            out.push(("ineligibility_from_result", f));
        }
        for &f in &self.handle_auth_result {
            out.push(("handle_auth_result", f));
        }
        for &f in &self.handle_auth_result_closures {
            out.push(("handle_auth_result_closure", f));
        }
        for &f in &self.new_orchestrator_role {
            out.push(("new_orchestrator_role", f));
        }
        for &f in &self.new_orchestrator_role_closures {
            out.push(("new_orchestrator_role_closure", f));
        }
        for &f in &self.runtime_memequal {
            out.push(("runtime_memequal", f));
        }
        out
    }
}

pub struct ImageScanContext<'a> {
    pub image: ParsedImage,
    pub pclntab: Option<GoPclntab<'a>>,
    pub tracked: TrackedGoSymbols<'a>,
}

impl<'a> ImageScanContext<'a> {
    pub fn format_containing_symbol(&self, file_off: usize) -> Option<String> {
        let pcln = self.pclntab.as_ref()?;
        let (fref, delta) = pcln.func_containing_file_off(&self.image, file_off)?;
        Some(format!("{}+0x{delta:x}", fref.name))
    }
}

pub struct BinaryScanContext<'a> {
    pub data: &'a [u8],
    pub detected_arch: Option<BinaryArch>,
    pub slices: Vec<ImageScanContext<'a>>,
}

impl<'a> BinaryScanContext<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        let detected_arch = detect_binary_arch(data);
        let images = parse_binary_images(data);
        let slices = images
            .into_iter()
            .map(|image| {
                let pclntab = GoPclntab::parse(data, &image);
                let tracked = pclntab
                    .as_ref()
                    .map(|p| TrackedGoSymbols::resolve(p, &image))
                    .unwrap_or_default();
                ImageScanContext {
                    image,
                    pclntab,
                    tracked,
                }
            })
            .collect();
        Self {
            data,
            detected_arch,
            slices,
        }
    }

    pub fn locate_site(&self, file_off: usize) -> (Option<u64>, Option<String>) {
        for slice in &self.slices {
            if let Some(va) = slice.image.file_off_to_va(file_off) {
                let sym = slice.format_containing_symbol(file_off);
                return (Some(va), sym);
            }
        }
        (None, None)
    }

    fn has_scoped_symbols(&self, scope: GateScope, arch: Option<BinaryArch>) -> bool {
        if scope == GateScope::AnyExec {
            return false;
        }
        self.slices.iter().any(|s| {
            arch.is_none_or(|req| req == s.image.arch)
                && !s.tracked.funcs_for_scope(scope).is_empty()
        })
    }
}

pub struct BinaryGate {
    pub sig: Regex,
    pub sig_anchored: Regex,
    pub patched: Regex,
    pub patched_anchored: Regex,
    pub fix: &'static [u8],
    pub offset: usize,
    pub desc: &'static str,
    pub sig_anchor: Option<&'static [u8]>,
    pub arch: Option<BinaryArch>,
    pub require_unique: bool,
    pub scope: GateScope,
}

impl BinaryGate {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sig_pat: &str,
        patched_pat: &str,
        fix: &'static [u8],
        offset: usize,
        desc: &'static str,
        sig_anchor: Option<&'static [u8]>,
        arch: Option<BinaryArch>,
        require_unique: bool,
    ) -> Self {
        let sig = Regex::new(&format!("(?s-u){sig_pat}")).expect("valid gate sig regex");
        let sig_anchored =
            Regex::new(&format!(r"\A(?s-u:(?:{sig_pat}))")).expect("valid anchored sig regex");
        let patched =
            Regex::new(&format!("(?s-u){patched_pat}")).expect("valid gate patched regex");
        let patched_anchored = Regex::new(&format!(r"\A(?s-u:(?:{patched_pat}))"))
            .expect("valid anchored patched regex");
        Self {
            sig,
            sig_anchored,
            patched,
            patched_anchored,
            fix,
            offset,
            desc,
            sig_anchor,
            arch,
            require_unique,
            scope: GateScope::AnyExec,
        }
    }

    pub fn with_scope(mut self, scope: GateScope) -> Self {
        self.scope = scope;
        self
    }

    pub fn resolve_in_ranges(
        &self,
        data: &[u8],
        ranges: &[(usize, usize)],
        resolution: ResolutionPath,
        matched_symbol: Option<String>,
    ) -> Result<GateMatch> {
        let mut patched_offsets = Vec::new();
        let mut unpatched_offsets = Vec::new();

        for &(r_start, r_end) in ranges {
            let Some(slice) = data.get(r_start..r_end) else {
                continue;
            };
            if slice.is_empty() {
                continue;
            }
            if self.sig_anchor.is_some() {
                patched_offsets.extend(
                    find_anchored(slice, &self.patched_anchored, self.fix, self.offset)
                        .into_iter()
                        .map(|rel| r_start + rel),
                );
            } else {
                patched_offsets.extend(
                    self.patched
                        .find_iter(slice)
                        .map(|m| r_start + m.start() + self.offset),
                );
            }
            if let Some(anchor) = self.sig_anchor {
                unpatched_offsets.extend(
                    find_anchored(slice, &self.sig_anchored, anchor, self.offset)
                        .into_iter()
                        .map(|rel| r_start + rel),
                );
            } else {
                unpatched_offsets.extend(
                    self.sig
                        .find_iter(slice)
                        .map(|m| r_start + m.start() + self.offset),
                );
            }
        }

        if !patched_offsets.is_empty() && !unpatched_offsets.is_empty() {
            if self.require_unique {
                return Err(PatchError::AmbiguousMatch(format!(
                    "{}: found both {} patched and {} unpatched occurrences",
                    self.desc,
                    patched_offsets.len(),
                    unpatched_offsets.len()
                )));
            }
            return Ok(GateMatch::from_static(
                GateState::Partial,
                unpatched_offsets,
                self.fix,
                self.desc,
                resolution,
                matched_symbol,
            ));
        }

        if !patched_offsets.is_empty() {
            if self.require_unique && patched_offsets.len() != 1 {
                return Err(PatchError::AmbiguousMatch(format!(
                    "{}: patched signature matched {} times",
                    self.desc,
                    patched_offsets.len()
                )));
            }
            return Ok(GateMatch::from_static(
                GateState::Patched,
                patched_offsets,
                self.fix,
                self.desc,
                resolution,
                matched_symbol,
            ));
        }

        if unpatched_offsets.is_empty() {
            return Err(PatchError::GateNotFound(self.desc.into()));
        }
        if self.require_unique && unpatched_offsets.len() != 1 {
            return Err(PatchError::AmbiguousMatch(format!(
                "{}: unpatched signature matched {} times",
                self.desc,
                unpatched_offsets.len()
            )));
        }
        Ok(GateMatch::from_static(
            GateState::Unpatched,
            unpatched_offsets,
            self.fix,
            self.desc,
            resolution,
            matched_symbol,
        ))
    }

    pub fn resolve_in_ctx(
        &self,
        ctx: &BinaryScanContext<'_>,
        allow_exec_fallback: bool,
    ) -> Result<GateMatch> {
        let data = ctx.data;
        if ctx.slices.is_empty() {
            return self.resolve_in_ranges(
                data,
                &[(0, data.len())],
                ResolutionPath::RawBufferScan,
                None,
            );
        }

        // 1. Instruction-verified `pclntab` entry-point resolution for `(*AuthStatus).EligibilityError`.
        if self.scope == GateScope::AuthStatusEligibilityError {
            for slice in &ctx.slices {
                if self.arch.is_some_and(|req| req != slice.image.arch) {
                    continue;
                }
                if slice.tracked.auth_status_elig_error.len() == 1 {
                    let func = &slice.tracked.auth_status_elig_error[0];
                    if let Some(gm) =
                        resolve_elig_error_function(data, slice.image.arch, func, self.desc)
                    {
                        return Ok(gm);
                    }
                }
            }
        }

        // 2. Scoped `pclntab` function-body scan (~0.5..4 KB instead of ~325 MB).
        let mut scoped_ranges = Vec::new();
        if self.scope != GateScope::AnyExec {
            for slice in &ctx.slices {
                if self.arch.is_some_and(|req| req != slice.image.arch) {
                    continue;
                }
                for f in slice.tracked.funcs_for_scope(self.scope) {
                    if f.file_end > f.file_start {
                        scoped_ranges.push((f.file_start, f.file_end));
                    }
                }
            }
        }

        if !scoped_ranges.is_empty() {
            let merged = merge_ranges(scoped_ranges);
            match self.resolve_in_ranges(data, &merged, ResolutionPath::PclntabScoped, None) {
                Ok(mut gm) => {
                    if let Some(&first_off) = gm.offsets.first() {
                        gm.matched_symbol = ctx.locate_site(first_off).1;
                    }
                    return Ok(gm);
                }
                Err(PatchError::GateNotFound(_)) if !allow_exec_fallback => {
                    return Err(PatchError::GateNotFound(self.desc.into()));
                }
                Err(PatchError::GateNotFound(_)) => {}
                Err(e) => return Err(e),
            }
        } else if self.scope != GateScope::AnyExec && !allow_exec_fallback {
            let any_pclntab = ctx
                .slices
                .iter()
                .any(|s| self.arch.is_none_or(|req| req == s.image.arch) && s.pclntab.is_some());
            if any_pclntab {
                return Err(PatchError::GateNotFound(self.desc.into()));
            }
        }

        // 3. Fallback: scan executable sections (`.text` / `__text` / `PF_X`) only.
        let mut exec_ranges = Vec::new();
        for slice in &ctx.slices {
            if self.arch.is_none_or(|req| req == slice.image.arch) {
                exec_ranges.extend(slice.image.exec_file_ranges());
            }
        }
        let exec_ranges = merge_ranges(exec_ranges);
        if exec_ranges.is_empty() {
            return Err(PatchError::GateNotFound(self.desc.into()));
        }
        let mut gm =
            self.resolve_in_ranges(data, &exec_ranges, ResolutionPath::ExecSectionScan, None)?;
        if let Some(&first_off) = gm.offsets.first() {
            gm.matched_symbol = ctx.locate_site(first_off).1;
        }
        Ok(gm)
    }

    pub fn resolve(&self, data: &[u8]) -> Result<GateMatch> {
        let ctx = BinaryScanContext::new(data);
        self.resolve_in_ctx(&ctx, true)
    }
}

/// Fast SIMD `memmem` anchor pre-filter + O(1) anchored regex check.
/// `anchored_regex` MUST start with `\A` so non-matching candidates fail immediately without scanning to EOF.
pub fn find_anchored(
    data: &[u8],
    anchored_regex: &Regex,
    anchor: &[u8],
    offset: usize,
) -> Vec<usize> {
    if anchor.is_empty() {
        return Vec::new();
    }
    let mut offsets = Vec::new();
    let finder = memmem::Finder::new(anchor);
    let mut pos = 0usize;
    while let Some(rel) = finder.find(&data[pos..]) {
        let idx = pos + rel;
        if let Some(cand) = idx.checked_sub(offset)
            && let Some(m) = anchored_regex.find(&data[cand..])
            && m.start() == 0
        {
            offsets.push(idx);
            let next = cand
                .saturating_add(m.end())
                .saturating_add(offset)
                .max(idx + 1);
            pos = next.min(data.len());
            continue;
        }
        pos = idx + 1;
    }
    offsets
}

pub enum GateNode<'a> {
    Single(&'a BinaryGate),
    AtomicGroup {
        gates: &'a [&'a BinaryGate],
        desc: &'static str,
        arch: Option<BinaryArch>,
    },
}

impl<'a> GateNode<'a> {
    pub fn arch(&self) -> Option<BinaryArch> {
        match self {
            Self::Single(g) => g.arch,
            Self::AtomicGroup { arch, .. } => *arch,
        }
    }

    pub fn scope(&self) -> GateScope {
        match self {
            Self::Single(g) => g.scope,
            Self::AtomicGroup { gates, .. } => {
                gates.first().map_or(GateScope::AnyExec, |g| g.scope)
            }
        }
    }

    pub fn resolve_all(&self, data: &[u8]) -> Result<Vec<GateMatch>> {
        let ctx = BinaryScanContext::new(data);
        self.resolve_all_in_ctx(&ctx, true)
    }

    pub fn resolve_all_in_ctx(
        &self,
        ctx: &BinaryScanContext<'_>,
        allow_exec_fallback: bool,
    ) -> Result<Vec<GateMatch>> {
        match self {
            Self::Single(g) => Ok(vec![g.resolve_in_ctx(ctx, allow_exec_fallback)?]),
            Self::AtomicGroup { gates, desc, arch } => {
                if let (Some(detected), Some(expected)) = (ctx.detected_arch, *arch)
                    && detected != expected
                {
                    return Err(PatchError::GateNotFound(format!("{desc}: arch mismatch")));
                }
                let mut results = Vec::with_capacity(gates.len());
                let mut missing = 0usize;
                let mut first_err: Option<PatchError> = None;
                for g in *gates {
                    match g.resolve_in_ctx(ctx, allow_exec_fallback) {
                        Ok(gm) => {
                            if gm.offsets.len() != 1 {
                                return Err(PatchError::AmbiguousMatch(format!(
                                    "{}: expected 1 match, found {}",
                                    gm.desc,
                                    gm.offsets.len()
                                )));
                            }
                            results.push(gm);
                        }
                        Err(e @ PatchError::GateNotFound(_)) => {
                            missing += 1;
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
                if missing == gates.len() {
                    return Err(
                        first_err.unwrap_or_else(|| PatchError::GateNotFound((*desc).into()))
                    );
                }
                if missing > 0 {
                    return Err(PatchError::UnsupportedFormat(format!(
                        "{desc}: incomplete signature match ({}/{})",
                        results.len(),
                        gates.len()
                    )));
                }
                Ok(results)
            }
        }
    }
}

/// Resolve all architecture-matching sub-gates using `pclntab`-first scoping, falling back
/// to `.text` scan per `GateScope` only when zero variants in that scope matched via `pclntab`.
pub fn resolve_multi_all_in_ctx(
    nodes: &[GateNode<'_>],
    ctx: &BinaryScanContext<'_>,
    desc: &str,
) -> Result<Vec<GateMatch>> {
    let mut matches = Vec::new();
    let mut matched_scopes: Vec<GateScope> = Vec::new();
    let mut deferred_indices: Vec<usize> = Vec::new();
    let mut last_err: Option<PatchError> = None;

    for (idx, node) in nodes.iter().enumerate() {
        if let (Some(det), Some(req)) = (ctx.detected_arch, node.arch())
            && det != req
        {
            continue;
        }
        let scope = node.scope();
        let can_defer = !ctx.slices.is_empty() && scope != GateScope::AnyExec;
        match node.resolve_all_in_ctx(ctx, !can_defer) {
            Ok(mut found) => {
                if !matched_scopes.contains(&scope) {
                    matched_scopes.push(scope);
                }
                matches.append(&mut found);
            }
            Err(e @ PatchError::GateNotFound(_)) => {
                if can_defer {
                    deferred_indices.push(idx);
                }
                last_err = Some(e);
            }
            Err(e @ PatchError::UnsupportedFormat(_))
                if matches!(node, GateNode::AtomicGroup { .. }) =>
            {
                if can_defer {
                    deferred_indices.push(idx);
                }
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }

    for idx in deferred_indices {
        let node = &nodes[idx];
        let scope = node.scope();
        if matched_scopes.contains(&scope) {
            continue;
        }
        let _ = ctx.has_scoped_symbols(scope, node.arch());
        match node.resolve_all_in_ctx(ctx, true) {
            Ok(mut found) => matches.append(&mut found),
            Err(e @ PatchError::GateNotFound(_)) => last_err = Some(e),
            Err(e @ PatchError::UnsupportedFormat(_))
                if matches!(node, GateNode::AtomicGroup { .. }) =>
            {
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }

    if matches.is_empty() {
        return Err(last_err.unwrap_or_else(|| PatchError::GateNotFound(desc.into())));
    }
    Ok(matches)
}

pub fn resolve_multi_all(
    nodes: &[GateNode<'_>],
    data: &[u8],
    desc: &str,
) -> Result<Vec<GateMatch>> {
    let ctx = BinaryScanContext::new(data);
    resolve_multi_all_in_ctx(nodes, &ctx, desc)
}

/// Resolve the first matching single gate (used for mutually exclusive arch gates like `MANAGER_GATE`).
pub fn resolve_first_in_ctx(
    gates: &[&BinaryGate],
    ctx: &BinaryScanContext<'_>,
    desc: &str,
) -> Result<GateMatch> {
    let mut last_err: Option<PatchError> = None;
    let try_two_pass = !ctx.slices.is_empty();

    for allow_fallback in if try_two_pass {
        &[false, true][..]
    } else {
        &[true][..]
    } {
        for g in gates {
            if let (Some(det), Some(req)) = (ctx.detected_arch, g.arch)
                && det != req
            {
                continue;
            }
            match g.resolve_in_ctx(ctx, *allow_fallback) {
                Ok(gm) => return Ok(gm),
                Err(e @ PatchError::GateNotFound(_)) => last_err = Some(e),
                Err(e) => return Err(e),
            }
        }
    }
    Err(last_err.unwrap_or_else(|| PatchError::GateNotFound(desc.into())))
}

pub fn resolve_first(gates: &[&BinaryGate], data: &[u8], desc: &str) -> Result<GateMatch> {
    let ctx = BinaryScanContext::new(data);
    resolve_first_in_ctx(gates, &ctx, desc)
}

// ---------------------------------------------------------------------------
// High-level semantic-first resolvers (with seamless static-signature fallback)
// ---------------------------------------------------------------------------

pub fn resolve_manager_auth_gate(ctx: &BinaryScanContext<'_>) -> Result<GateMatch> {
    for slice in &ctx.slices {
        if let (Some(det), req) = (ctx.detected_arch, slice.image.arch)
            && det != req
        {
            continue;
        }
        if slice.tracked.personal_auth_validate.len() == 1 {
            let func = &slice.tracked.personal_auth_validate[0];
            let desc = match slice.image.arch {
                BinaryArch::X64 => "hasValidAuth=true (x64)",
                BinaryArch::Arm64 => "hasValidAuth=true (arm64)",
            };
            if let Some(gm) =
                resolve_personal_auth_function(ctx.data, slice.image.arch, func, desc)?
            {
                return Ok(gm);
            }
        }
    }
    resolve_first_in_ctx(&manager_auth_gates(), ctx, "hasValidAuth")
}

pub fn resolve_cli_embedded_auth_gates(ctx: &BinaryScanContext<'_>) -> Result<Vec<GateMatch>> {
    let mut out = Vec::new();
    for slice in &ctx.slices {
        if let (Some(det), req) = (ctx.detected_arch, slice.image.arch)
            && det != req
        {
            continue;
        }
        for func in &slice.tracked.personal_auth_validate {
            let desc = match slice.image.arch {
                BinaryArch::X64 => "embedded server hasValidAuth=true (x64)",
                BinaryArch::Arm64 => "embedded server hasValidAuth=true (arm64)",
            };
            if let Some(gm) =
                resolve_personal_auth_function(ctx.data, slice.image.arch, func, desc)?
            {
                out.push(gm);
            }
        }
    }
    if !out.is_empty() {
        return Ok(out);
    }
    resolve_multi_all_in_ctx(&cli_embedded_auth_nodes(), ctx, "CLI embedded auth")
}

pub fn resolve_cli_required_gates(
    ctx: &BinaryScanContext<'_>,
    arch_filter: Option<BinaryArch>,
) -> Result<Vec<GateMatch>> {
    if ctx.slices.is_empty() {
        let nodes = match arch_filter {
            Some(arch) => cli_required_nodes_for_arch(arch),
            None => cli_required_nodes(),
        };
        return resolve_multi_all_in_ctx(&nodes, ctx, "CLI eligibility");
    }

    let mut semantic_elig_checks = Vec::new();
    let mut semantic_elig_errs = Vec::new();
    let mut any_slice = false;

    for slice in &ctx.slices {
        let arch = slice.image.arch;
        if arch_filter.is_some_and(|req| req != arch)
            || ctx.detected_arch.is_some_and(|det| det != arch)
        {
            continue;
        }
        any_slice = true;
        let check_funcs = slice
            .tracked
            .funcs_for_scope(GateScope::CliEligibilityCheck);
        if !check_funcs.is_empty() {
            semantic_elig_checks.extend(resolve_cli_elig_check_functions(
                ctx.data,
                arch,
                &check_funcs,
            )?);
        }
        if slice.tracked.auth_status_elig_error.len() == 1 {
            let func = &slice.tracked.auth_status_elig_error[0];
            let desc = match arch {
                BinaryArch::X64 => "eligibility error nil (x64)",
                BinaryArch::Arm64 => "eligibility error nil (arm64)",
            };
            if let Some(gm) = resolve_elig_error_function(ctx.data, arch, func, desc) {
                semantic_elig_errs.push(gm);
            }
        }
    }

    if !any_slice {
        return Err(PatchError::GateNotFound("CLI eligibility".into()));
    }

    // If semantic disasm matched the primary eligibility checks, combine with semantic (or fallback)
    // `EligibilityError` exit gate; otherwise fall back to the static `GateNode` pipeline.
    if !semantic_elig_checks.is_empty() {
        let mut combined = semantic_elig_checks;
        if !semantic_elig_errs.is_empty() {
            combined.extend(semantic_elig_errs);
        } else {
            // Probe static fallback ONLY for `AuthStatusEligibilityError` in case `EligibilityError`
            // was renamed/stripped while `IneligibilityFromResult` remained intact.
            let g = crate::gates::gates();
            let err_nodes = [
                GateNode::Single(&g.cli_elig_err_x64),
                GateNode::Single(&g.cli_elig_err_arm64),
            ];
            let filtered: Vec<GateNode<'_>> = err_nodes
                .into_iter()
                .filter(|n| arch_filter.is_none_or(|req| n.arch() == Some(req)))
                .collect();
            match resolve_multi_all_in_ctx(&filtered, ctx, "CLI eligibility error") {
                Ok(mut fallback_errs) => combined.append(&mut fallback_errs),
                Err(PatchError::GateNotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        return Ok(combined);
    }

    let nodes = match arch_filter {
        Some(arch) => cli_required_nodes_for_arch(arch),
        None => cli_required_nodes(),
    };
    resolve_multi_all_in_ctx(&nodes, ctx, "CLI eligibility")
}

/// Resolve CLI Orchestrator Go gates via x64 instruction-level dynamic synthesis first,
/// falling back to `pclntab`-scoped / `.text` static `AtomicGroup`s (e.g. ARM64 or headless tests).
pub fn resolve_cli_orchestrator_gates(
    ctx: &BinaryScanContext<'_>,
) -> std::result::Result<Vec<GateMatch>, (PatchError, Option<String>)> {
    let mut semantic_notes: Vec<String> = Vec::new();
    let mut semantic_matches: Vec<GateMatch> = Vec::new();

    for slice in &ctx.slices {
        if ctx.detected_arch.is_some_and(|det| det != slice.image.arch) {
            continue;
        }
        if slice.image.arch == BinaryArch::X64 && slice.tracked.new_orchestrator_role.len() == 1 {
            let func = &slice.tracked.new_orchestrator_role[0];
            let memequal_va = slice.tracked.runtime_memequal.first().map(|f| f.va_start);
            match resolve_orchestrator_x64_function(ctx.data, func, memequal_va) {
                OrchestratorSemanticOutcome::Matched(mut found) => {
                    semantic_matches.append(&mut found);
                }
                OrchestratorSemanticOutcome::Incomplete(reason) => {
                    semantic_notes.push(reason);
                }
                OrchestratorSemanticOutcome::NotApplicable => {}
            }
        }
    }

    if !semantic_matches.is_empty() {
        return Ok(semantic_matches);
    }

    let note = (!semantic_notes.is_empty()).then(|| semantic_notes.join(" | "));
    resolve_multi_all_in_ctx(&cli_orch_nodes(), ctx, "CLI orchestrator").map_err(|e| (e, note))
}
