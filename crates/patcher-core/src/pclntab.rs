//! Zero-copy Go 1.18+ / 1.20+ `pclntab` parser across PE64, ELF64 (glibc & musl), and Mach-O 64 / Fat.
//! Resolves target function `[file_start, file_end)` and `[va_start, va_end)` ranges in milliseconds
//! without heap-allocating the 250k+ unmatched symbols in large Go binaries.

use crate::arch::BinaryArch;
use crate::image::ParsedImage;
use memchr::memmem;
use serde::{Deserialize, Serialize};

const MAGIC_GO120: u32 = 0xFFFF_FFF1;
const MAGIC_GO118: u32 = 0xFFFF_FFF0;
const PC_HEADER_SIZE_64: usize = 0x48;
const MAX_REASONABLE_NFUNC: u64 = 5_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PclntabVersion {
    Go118To119,
    Go120Plus,
}

impl PclntabVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Go118To119 => "go1.18-1.19",
            Self::Go120Plus => "go1.20+",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextStartSource {
    PcHeader,
    Moduledata,
    TextSection,
}

impl TextStartSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PcHeader => "pc_header",
            Self::Moduledata => "moduledata",
            Self::TextSection => "text_section",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolQuery<'a> {
    /// Matches `name == suffix` or `name` ending with `/{suffix}` or `.{suffix}`.
    ExactSuffix(&'a str),
    /// Matches Go closure families such as `backend.(*ServerBackend).handleAuthResult.func`
    /// followed by digits/dots (`1`, `2`, `1.1`, `1.2`, ...).
    ClosureFamily(&'a str),
}

impl<'a> SymbolQuery<'a> {
    pub fn anchor_bytes(self) -> &'a [u8] {
        match self {
            Self::ExactSuffix(s) => s.as_bytes(),
            Self::ClosureFamily(p) => p.as_bytes(),
        }
    }

    pub fn matches(self, full_name: &str) -> bool {
        match self {
            Self::ExactSuffix(suffix) => {
                if full_name == suffix {
                    return true;
                }
                if full_name.len() > suffix.len() && full_name.ends_with(suffix) {
                    let sep = full_name.as_bytes()[full_name.len() - suffix.len() - 1];
                    return sep == b'/' || sep == b'.';
                }
                false
            }
            Self::ClosureFamily(prefix) => {
                let Some(pos) = full_name.find(prefix) else {
                    return false;
                };
                if pos > 0 {
                    let sep = full_name.as_bytes()[pos - 1];
                    if sep != b'/' && sep != b'.' {
                        return false;
                    }
                }
                let tail = &full_name[pos + prefix.len()..];
                !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GoFuncRef<'a> {
    pub index: usize,
    pub name: &'a str,
    pub entry_off: u32,
    pub end_off: u32,
    pub va_start: u64,
    pub va_end: u64,
    pub file_start: usize,
    pub file_end: usize,
}

impl<'a> GoFuncRef<'a> {
    pub fn size(&self) -> usize {
        self.file_end.saturating_sub(self.file_start)
    }
}

pub struct GoPclntab<'a> {
    data: &'a [u8],
    pub version: PclntabVersion,
    pub header_file_off: usize,
    pub min_lc: u8,
    pub ptr_size: u8,
    pub nfunc: usize,
    pub nfiles: usize,
    pub text_start_va: u64,
    pub text_start_source: TextStartSource,
    pub sentinel_end: u32,
    funcname_off: usize,
    funcname_end: usize,
    pcln_off: usize,
    pcln_end: usize,
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

fn read_i32_le(data: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?))
}

fn va_in_exec_section(img: &ParsedImage, va: u64) -> bool {
    img.sections.iter().any(|s| {
        s.is_exec
            && s.file_size > 0
            && va >= s.vaddr
            && va < s.vaddr.saturating_add(s.file_size as u64)
    })
}

impl<'a> GoPclntab<'a> {
    /// Locate and validate a Go 1.18+ / 1.20+ `pclntab` inside `img`.
    pub fn parse(data: &'a [u8], img: &ParsedImage) -> Option<Self> {
        let expected_min_lc: u8 = match img.arch {
            BinaryArch::X64 => 1,
            BinaryArch::Arm64 => 4,
        };
        let (_, slice_end) = img.slice_range();
        let slice_end = slice_end.min(data.len());

        // Fast path: named `.gopclntab` (ELF) or `__gopclntab` (Mach-O) section.
        if let Some(sec) = img.find_section(&[".gopclntab", "__gopclntab"])
            && let Some(parsed) =
                Self::try_parse_at(data, img, sec.file_off, slice_end, expected_min_lc)
        {
            return Some(parsed);
        }

        // Scan path: PE64 `.rdata`, stripped ELF `PT_LOAD`, or custom linker layouts.
        // Prefer non-executable sections first, then executable sections (e.g. static `musl` builds).
        for (magic, _ver) in [
            (MAGIC_GO120.to_le_bytes(), PclntabVersion::Go120Plus),
            (MAGIC_GO118.to_le_bytes(), PclntabVersion::Go118To119),
        ] {
            let needle = [
                magic[0],
                magic[1],
                magic[2],
                magic[3],
                0x00,
                0x00,
                expected_min_lc,
                0x08,
            ];
            let finder = memmem::Finder::new(&needle);
            for want_exec in [false, true] {
                for sec in &img.sections {
                    if sec.is_exec != want_exec || sec.file_size < PC_HEADER_SIZE_64 {
                        continue;
                    }
                    let sec_end = sec.file_off.saturating_add(sec.file_size).min(slice_end);
                    let Some(buf) = data.get(sec.file_off..sec_end) else {
                        continue;
                    };
                    for rel in finder.find_iter(buf) {
                        let cand = sec.file_off + rel;
                        if let Some(parsed) =
                            Self::try_parse_at(data, img, cand, slice_end, expected_min_lc)
                        {
                            return Some(parsed);
                        }
                    }
                }
            }
        }
        None
    }

    fn try_parse_at(
        data: &'a [u8],
        img: &ParsedImage,
        header_off: usize,
        slice_end: usize,
        expected_min_lc: u8,
    ) -> Option<Self> {
        if header_off < img.slice_offset || header_off.checked_add(PC_HEADER_SIZE_64)? > slice_end {
            return None;
        }
        let magic = read_u32_le(data, header_off)?;
        let version = match magic {
            MAGIC_GO120 => PclntabVersion::Go120Plus,
            MAGIC_GO118 => PclntabVersion::Go118To119,
            _ => return None,
        };
        if data[header_off + 4] != 0 || data[header_off + 5] != 0 {
            return None;
        }
        let min_lc = data[header_off + 6];
        let ptr_size = data[header_off + 7];
        if min_lc != expected_min_lc || ptr_size != 8 {
            return None;
        }

        let nfunc_u64 = read_u64_le(data, header_off + 8)?;
        let nfiles_u64 = read_u64_le(data, header_off + 16)?;
        let hdr_text_start = read_u64_le(data, header_off + 24)?;
        let funcname_rel = read_u64_le(data, header_off + 32)?;
        let cu_rel = read_u64_le(data, header_off + 40)?;
        let _filetab_rel = read_u64_le(data, header_off + 48)?;
        let _pctab_rel = read_u64_le(data, header_off + 56)?;
        let pcln_rel = read_u64_le(data, header_off + 64)?;

        if nfunc_u64 == 0
            || nfunc_u64 > MAX_REASONABLE_NFUNC
            || funcname_rel < PC_HEADER_SIZE_64 as u64
        {
            return None;
        }
        let nfunc = usize::try_from(nfunc_u64).ok()?;
        let nfiles = usize::try_from(nfiles_u64).unwrap_or(0);

        let funcname_off = header_off.checked_add(usize::try_from(funcname_rel).ok()?)?;
        let pcln_off = header_off.checked_add(usize::try_from(pcln_rel).ok()?)?;
        let ftab_bytes = nfunc.checked_mul(8)?.checked_add(4)?;
        if pcln_off.checked_add(ftab_bytes)? > slice_end {
            return None;
        }

        let funcname_end = if cu_rel > funcname_rel {
            usize::try_from(cu_rel)
                .ok()
                .and_then(|r| header_off.checked_add(r))
                .map(|e| e.min(slice_end))
                .unwrap_or(slice_end)
        } else if pcln_rel > funcname_rel {
            pcln_off.min(slice_end)
        } else {
            slice_end
        };
        if funcname_off >= funcname_end || funcname_end > slice_end {
            return None;
        }

        // Validate ftab[0], sentinel ftab[nfunc], and _func[0] consistency.
        let entry0 = read_u32_le(data, pcln_off)?;
        let funcoff0 = read_u32_le(data, pcln_off + 4)? as usize;
        let sentinel_end = read_u32_le(data, pcln_off + nfunc * 8)?;
        if sentinel_end <= entry0 {
            return None;
        }
        let func0_abs = pcln_off.checked_add(funcoff0)?;
        if func0_abs.checked_add(8)? > slice_end {
            return None;
        }
        if read_u32_le(data, func0_abs)? != entry0 {
            return None;
        }
        let name0_off = read_i32_le(data, func0_abs + 4)?;
        if name0_off < 0 {
            return None;
        }
        let name0_abs = funcname_off.checked_add(name0_off as usize)?;
        if name0_abs >= funcname_end {
            return None;
        }
        let name0_len = memchr::memchr(0, &data[name0_abs..funcname_end])?;
        if name0_len == 0 || std::str::from_utf8(&data[name0_abs..name0_abs + name0_len]).is_err() {
            return None;
        }

        let (text_start_va, text_start_source) = Self::resolve_text_start(
            data,
            img,
            header_off,
            slice_end,
            hdr_text_start,
            funcname_rel,
            nfunc_u64,
            sentinel_end,
        )?;

        Some(Self {
            data,
            version,
            header_file_off: header_off,
            min_lc,
            ptr_size,
            nfunc,
            nfiles,
            text_start_va,
            text_start_source,
            sentinel_end,
            funcname_off,
            funcname_end,
            pcln_off,
            pcln_end: slice_end,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_text_start(
        data: &[u8],
        img: &ParsedImage,
        header_off: usize,
        slice_end: usize,
        hdr_text_start: u64,
        funcname_rel: u64,
        nfunc_u64: u64,
        sentinel_end: u32,
    ) -> Option<(u64, TextStartSource)> {
        let span = u64::from(sentinel_end);

        // Tier 1: non-zero `pcHeader.textStart` directly inside an executable section.
        if hdr_text_start != 0
            && va_in_exec_section(img, hdr_text_start)
            && va_in_exec_section(img, hdr_text_start.wrapping_add(span.saturating_sub(1)))
        {
            return Some((hdr_text_start, TextStartSource::PcHeader));
        }

        // Tier 2: `runtime.firstmoduledata` pointer pair `(pcHeader_va, funcnametab_va)` + `minpc/maxpc`.
        if let Some(pch_va) = img.file_off_to_va(header_off) {
            let mut needle = [0u8; 16];
            needle[0..8].copy_from_slice(&pch_va.to_le_bytes());
            needle[8..16].copy_from_slice(&pch_va.wrapping_add(funcname_rel).to_le_bytes());
            let finder = memmem::Finder::new(&needle);

            for want_exec in [false, true] {
                for sec in &img.sections {
                    if sec.is_exec != want_exec || sec.file_size < 192 {
                        continue;
                    }
                    let sec_end = sec.file_off.saturating_add(sec.file_size).min(slice_end);
                    let Some(buf) = data.get(sec.file_off..sec_end) else {
                        continue;
                    };
                    for rel in finder.find_iter(buf) {
                        let md_off = sec.file_off + rel;
                        if md_off.saturating_add(192) > slice_end {
                            continue;
                        }
                        let Some(ftab_len) = read_u64_le(data, md_off + 136) else {
                            continue;
                        };
                        let Some(minpc) = read_u64_le(data, md_off + 160) else {
                            continue;
                        };
                        let Some(maxpc) = read_u64_le(data, md_off + 168) else {
                            continue;
                        };
                        if (ftab_len == nfunc_u64 + 1 || ftab_len == nfunc_u64)
                            && maxpc.wrapping_sub(minpc) == span
                            && va_in_exec_section(img, minpc)
                        {
                            return Some((minpc, TextStartSource::Moduledata));
                        }
                    }
                }
            }
        }

        // Tier 3: named `.text` / `__text` section, or first executable section able to hold `sentinel_end`.
        if let Some(sec) = img.find_section(&[".text", "__text"])
            && sec.is_exec
            && (sec.file_size as u64) >= span
        {
            return Some((sec.vaddr, TextStartSource::TextSection));
        }
        for sec in &img.sections {
            if sec.is_exec && (sec.file_size as u64) >= span {
                return Some((sec.vaddr, TextStartSource::TextSection));
            }
        }
        None
    }

    fn funcnametab(&self) -> &'a [u8] {
        &self.data[self.funcname_off..self.funcname_end]
    }

    fn func_name_at(&self, name_off: i32) -> Option<&'a str> {
        if name_off < 0 {
            return None;
        }
        let rel = name_off as usize;
        let tab = self.funcnametab();
        let tail = tab.get(rel..)?;
        let len = memchr::memchr(0, tail)?;
        std::str::from_utf8(&tail[..len]).ok()
    }

    fn build_func_ref(
        &self,
        img: &ParsedImage,
        index: usize,
        entry_off: u32,
        end_off: u32,
        name: &'a str,
    ) -> Option<GoFuncRef<'a>> {
        if end_off < entry_off {
            return None;
        }
        let va_start = self.text_start_va.wrapping_add(u64::from(entry_off));
        let va_end = self.text_start_va.wrapping_add(u64::from(end_off));
        let file_start = img.va_to_file_off(va_start)?;
        let byte_len = (end_off - entry_off) as usize;
        let file_end = if byte_len == 0 {
            file_start
        } else {
            let last_file = img.va_to_file_off(va_end.saturating_sub(1))?;
            if last_file + 1 != file_start.saturating_add(byte_len) {
                return None;
            }
            last_file + 1
        };
        if file_end > self.data.len() {
            return None;
        }
        Some(GoFuncRef {
            index,
            name,
            entry_off,
            end_off,
            va_start,
            va_end,
            file_start,
            file_end,
        })
    }

    /// Resolve multiple symbol queries in a single zero-copy pass over `funcnametab` and `ftab`.
    pub fn resolve_queries(
        &self,
        img: &ParsedImage,
        queries: &[SymbolQuery<'_>],
    ) -> Vec<Vec<GoFuncRef<'a>>> {
        let mut out = vec![Vec::new(); queries.len()];
        if queries.is_empty() {
            return out;
        }

        let tab = self.funcnametab();
        // (name_off, query_index, borrowed_full_name)
        let mut wanted_name_offs: Vec<(i32, usize, &'a str)> = Vec::new();

        for (q_idx, &query) in queries.iter().enumerate() {
            let anchor = query.anchor_bytes();
            if anchor.is_empty() {
                continue;
            }
            let mut last_start: Option<usize> = None;
            for hit in memmem::find_iter(tab, anchor) {
                let start = memchr::memrchr(0, &tab[..hit]).map_or(0, |p| p + 1);
                if last_start == Some(start) {
                    continue;
                }
                last_start = Some(start);
                let Some(nul_rel) = memchr::memchr(0, &tab[hit..]) else {
                    continue;
                };
                let end = hit + nul_rel;
                let Ok(full_name) = std::str::from_utf8(&tab[start..end]) else {
                    continue;
                };
                if query.matches(full_name)
                    && let Ok(noff) = i32::try_from(start)
                {
                    wanted_name_offs.push((noff, q_idx, full_name));
                }
            }
        }

        if wanted_name_offs.is_empty() {
            return out;
        }

        for i in 0..self.nfunc {
            let ftab_item = self.pcln_off + i * 8;
            let Some(eoff) = read_u32_le(self.data, ftab_item) else {
                break;
            };
            let Some(foff) = read_u32_le(self.data, ftab_item + 4).map(|v| v as usize) else {
                break;
            };
            let func_abs = self.pcln_off.saturating_add(foff);
            if func_abs.saturating_add(8) > self.pcln_end {
                continue;
            }
            let Some(name_off) = read_i32_le(self.data, func_abs + 4) else {
                continue;
            };
            for &(want_noff, q_idx, full_name) in &wanted_name_offs {
                if name_off == want_noff {
                    let end_off =
                        read_u32_le(self.data, ftab_item + 8).unwrap_or(self.sentinel_end);
                    if let Some(fref) = self.build_func_ref(img, i, eoff, end_off, full_name) {
                        out[q_idx].push(fref);
                    }
                }
            }
        }

        out
    }

    /// Resolve a single `SymbolQuery`.
    pub fn find_functions(&self, img: &ParsedImage, query: SymbolQuery<'_>) -> Vec<GoFuncRef<'a>> {
        self.resolve_queries(img, &[query])
            .into_iter()
            .next()
            .unwrap_or_default()
    }

    /// `O(log nfunc)` binary search to locate the Go function containing `file_off`,
    /// returning `(function_ref, byte_offset_within_function)`.
    pub fn func_containing_file_off(
        &self,
        img: &ParsedImage,
        file_off: usize,
    ) -> Option<(GoFuncRef<'a>, usize)> {
        let va = img.file_off_to_va(file_off)?;
        if va < self.text_start_va {
            return None;
        }
        let rel = va - self.text_start_va;
        if rel >= u64::from(self.sentinel_end) {
            return None;
        }
        let rel_u32 = rel as u32;

        let mut lo = 0usize;
        let mut hi = self.nfunc;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let eoff = read_u32_le(self.data, self.pcln_off + mid * 8)?;
            if eoff <= rel_u32 {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return None;
        }
        let idx = lo - 1;
        let ftab_item = self.pcln_off + idx * 8;
        let eoff = read_u32_le(self.data, ftab_item)?;
        let foff = read_u32_le(self.data, ftab_item + 4)? as usize;
        let end_off = read_u32_le(self.data, ftab_item + 8)?;
        if rel_u32 < eoff || rel_u32 >= end_off {
            return None;
        }
        let func_abs = self.pcln_off.checked_add(foff)?;
        if func_abs.checked_add(8)? > self.pcln_end {
            return None;
        }
        let name_off = read_i32_le(self.data, func_abs + 4)?;
        let name = self.func_name_at(name_off)?;
        let fref = self.build_func_ref(img, idx, eoff, end_off, name)?;
        Some((fref, (rel_u32 - eoff) as usize))
    }
}
