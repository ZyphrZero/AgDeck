use crate::arch::{BinaryArch, detect_binary_arch};
use crate::error::{PatchError, Result};
use memchr::memmem;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone)]
pub struct GateMatch {
    pub state: GateState,
    pub offsets: Vec<usize>,
    pub fix: &'static [u8],
    pub desc: &'static str,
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
        }
    }

    pub fn resolve(&self, data: &[u8]) -> Result<GateMatch> {
        let patched_offsets = if self.sig_anchor.is_some() {
            find_anchored(data, &self.patched_anchored, self.fix, self.offset)
        } else {
            self.patched
                .find_iter(data)
                .map(|m| m.start() + self.offset)
                .collect()
        };
        let unpatched_offsets = if let Some(anchor) = self.sig_anchor {
            find_anchored(data, &self.sig_anchored, anchor, self.offset)
        } else {
            self.sig
                .find_iter(data)
                .map(|m| m.start() + self.offset)
                .collect()
        };

        if !patched_offsets.is_empty() && !unpatched_offsets.is_empty() {
            if self.require_unique {
                return Err(PatchError::AmbiguousMatch(format!(
                    "{}: found both {} patched and {} unpatched occurrences",
                    self.desc,
                    patched_offsets.len(),
                    unpatched_offsets.len()
                )));
            }
            return Ok(GateMatch {
                state: GateState::Partial,
                offsets: unpatched_offsets,
                fix: self.fix,
                desc: self.desc,
            });
        }

        if !patched_offsets.is_empty() {
            if self.require_unique && patched_offsets.len() != 1 {
                return Err(PatchError::AmbiguousMatch(format!(
                    "{}: patched signature matched {} times",
                    self.desc,
                    patched_offsets.len()
                )));
            }
            return Ok(GateMatch {
                state: GateState::Patched,
                offsets: patched_offsets,
                fix: self.fix,
                desc: self.desc,
            });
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
        Ok(GateMatch {
            state: GateState::Unpatched,
            offsets: unpatched_offsets,
            fix: self.fix,
            desc: self.desc,
        })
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

    pub fn resolve_all(&self, data: &[u8]) -> Result<Vec<GateMatch>> {
        match self {
            Self::Single(g) => Ok(vec![g.resolve(data)?]),
            Self::AtomicGroup { gates, desc, arch } => {
                if let (Some(detected), Some(expected)) = (detect_binary_arch(data), *arch)
                    && detected != expected
                {
                    return Err(PatchError::GateNotFound(format!("{desc}: arch mismatch")));
                }
                let mut results = Vec::with_capacity(gates.len());
                let mut missing = 0usize;
                let mut first_err: Option<PatchError> = None;
                for g in *gates {
                    match g.resolve(data) {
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

/// Resolve all architecture-matching sub-gates; returns `GateNotFound` if zero match.
pub fn resolve_multi_all(
    nodes: &[GateNode<'_>],
    data: &[u8],
    desc: &str,
) -> Result<Vec<GateMatch>> {
    let detected = detect_binary_arch(data);
    let mut matches = Vec::new();
    let mut last_err: Option<PatchError> = None;
    for node in nodes {
        if let (Some(det), Some(req)) = (detected, node.arch())
            && det != req
        {
            continue;
        }
        match node.resolve_all(data) {
            Ok(mut found) => matches.append(&mut found),
            Err(e @ PatchError::GateNotFound(_)) => last_err = Some(e),
            // Version-specific AtomicGroups can share a patched byte pattern across releases
            // (e.g. the dedup-bypass nop fix is identical in 1.5.22 and 1.5.31+). A group that
            // only partially matches is treated as "not this version" while other groups are
            // still probed; the error is surfaced if no group resolves at all.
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

/// Resolve the first matching single gate (used for mutually exclusive arch gates like `MANAGER_GATE`).
pub fn resolve_first(gates: &[&BinaryGate], data: &[u8], desc: &str) -> Result<GateMatch> {
    let detected = detect_binary_arch(data);
    let mut last_err: Option<PatchError> = None;
    for g in gates {
        if let (Some(det), Some(req)) = (detected, g.arch)
            && det != req
        {
            continue;
        }
        match g.resolve(data) {
            Ok(gm) => return Ok(gm),
            Err(e @ PatchError::GateNotFound(_)) => last_err = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| PatchError::GateNotFound(desc.into())))
}
