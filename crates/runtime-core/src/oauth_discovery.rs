use account_core::oauth::{
    builtin_oauth_client, oauth_id_secret_keys, resolve_custom_oauth_client, resolve_oauth_client,
};
use app_core::{AppConfig, AppPaths, OAuthClientKind, SecretStore, acquire_process_lock};
use memchr::memmem;
use patcher_core::arch::BinaryArch;
use patcher_core::discovery::{
    find_agy_binary, find_asar_relative_to_manager, find_gemini_backend_binary, find_manager_binary,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

const CLIENT_ID_SUFFIX: &[u8] = b".apps.googleusercontent.com";
const CLIENT_SECRET_PREFIX: &[u8] = b"GOCSPX-";
const CLIENT_SECRET_LEN: usize = 35; // "GOCSPX-" (7) + 28 token chars
const MAX_SCAN_BINARY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SCAN_ASAR_BYTES: u64 = 64 * 1024 * 1024;
const OAUTH_DISCOVERY_VERIFIED_PAIR_KEY: &str = "oauth:discovery_verified_pair";

#[derive(Clone, Default, PartialEq, Eq)]
pub struct DiscoveredOAuthClients {
    pub personal: Option<(String, String)>,
    pub gcp: Option<(String, String)>,
    pub source_path: Option<PathBuf>,
}

impl std::fmt::Debug for DiscoveredOAuthClients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscoveredOAuthClients")
            .field(
                "personal",
                &self
                    .personal
                    .as_ref()
                    .map(|(id, _)| (id.as_str(), "<redacted>")),
            )
            .field(
                "gcp",
                &self.gcp.as_ref().map(|(id, _)| (id.as_str(), "<redacted>")),
            )
            .field("source_path", &self.source_path)
            .finish()
    }
}

impl DiscoveredOAuthClients {
    pub fn is_complete(&self) -> bool {
        self.personal.is_some() && self.gcp.is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.personal.is_none() && self.gcp.is_none()
    }

    fn merge_from(&mut self, other: Self) {
        if self.personal.is_none() && other.personal.is_some() {
            self.personal = other.personal;
            if self.source_path.is_none() {
                self.source_path = other.source_path.clone();
            }
        }
        if self.gcp.is_none() && other.gcp.is_some() {
            self.gcp = other.gcp;
            if self.source_path.is_none() {
                self.source_path = other.source_path;
            }
        }
    }
}

#[derive(Debug, Clone)]
struct SectionMap {
    vaddr: u64,
    file_off: usize,
    file_size: usize,
    is_exec: bool,
}

#[derive(Debug, Clone)]
struct ParsedImage {
    arch: BinaryArch,
    sections: Vec<SectionMap>,
}

impl ParsedImage {
    fn file_off_to_va(&self, foff: usize) -> Option<u64> {
        for s in &self.sections {
            if foff >= s.file_off && foff < s.file_off.saturating_add(s.file_size) {
                return Some(s.vaddr.wrapping_add((foff - s.file_off) as u64));
            }
        }
        None
    }

    fn va_to_file_off(&self, va: u64) -> Option<usize> {
        for s in &self.sections {
            let end_va = s.vaddr.saturating_add(s.file_size as u64);
            if va >= s.vaddr && va < end_va {
                return Some(s.file_off + (va - s.vaddr) as usize);
            }
        }
        None
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?))
}

fn parse_pe64(data: &[u8]) -> Option<ParsedImage> {
    if data.len() < 0x100 || !data.starts_with(b"MZ") {
        return None;
    }
    let pe_off = read_u32_le(data, 0x3C)? as usize;
    if pe_off + 24 > data.len() || data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return None;
    }
    let arch = match read_u16_le(data, pe_off + 4)? {
        0x8664 => BinaryArch::X64,
        0xAA64 => BinaryArch::Arm64,
        _ => return None,
    };
    let num_sec = read_u16_le(data, pe_off + 6)? as usize;
    let opt_sz = read_u16_le(data, pe_off + 20)? as usize;
    let opt_off = pe_off + 24;
    if read_u16_le(data, opt_off)? != 0x20B {
        return None;
    }
    let image_base = read_u64_le(data, opt_off + 24)?;
    let sec_off = opt_off + opt_sz;
    if sec_off.saturating_add(num_sec * 40) > data.len() {
        return None;
    }
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    let mut sections = Vec::with_capacity(num_sec);
    for i in 0..num_sec {
        let o = sec_off + i * 40;
        let vaddr = image_base.wrapping_add(u64::from(read_u32_le(data, o + 12)?));
        let raw_size = read_u32_le(data, o + 16)? as usize;
        let raw_off = read_u32_le(data, o + 20)? as usize;
        let chars = read_u32_le(data, o + 36)?;
        if raw_size > 0 && raw_off.saturating_add(raw_size) <= data.len() {
            sections.push(SectionMap {
                vaddr,
                file_off: raw_off,
                file_size: raw_size,
                is_exec: (chars & IMAGE_SCN_MEM_EXECUTE) != 0,
            });
        }
    }
    (!sections.is_empty()).then_some(ParsedImage { arch, sections })
}

fn parse_elf64(data: &[u8]) -> Option<ParsedImage> {
    if data.len() < 64 || !data.starts_with(b"\x7fELF") || data[4] != 2 || data[5] != 1 {
        return None;
    }
    let arch = match read_u16_le(data, 0x12)? {
        62 => BinaryArch::X64,
        183 => BinaryArch::Arm64,
        _ => return None,
    };

    let mut sections = Vec::new();
    let shoff = read_u64_le(data, 0x28)? as usize;
    let shentsize = read_u16_le(data, 0x3A)? as usize;
    let shnum = read_u16_le(data, 0x3C)? as usize;
    const SHT_NULL: u32 = 0;
    const SHT_NOBITS: u32 = 8;
    const SHF_ALLOC: u64 = 0x2;
    const SHF_EXECINSTR: u64 = 0x4;
    if shoff > 0
        && shentsize >= 64
        && shnum > 0
        && shoff.saturating_add(shentsize.saturating_mul(shnum)) <= data.len()
    {
        for i in 0..shnum {
            let o = shoff + i * shentsize;
            let sh_type = read_u32_le(data, o + 4).unwrap_or(0);
            let sh_flags = read_u64_le(data, o + 8).unwrap_or(0);
            let sh_addr = read_u64_le(data, o + 16).unwrap_or(0);
            let sh_offset = read_u64_le(data, o + 24).unwrap_or(0) as usize;
            let sh_size = read_u64_le(data, o + 32).unwrap_or(0) as usize;
            if sh_type != SHT_NULL
                && sh_type != SHT_NOBITS
                && (sh_flags & SHF_ALLOC) != 0
                && sh_size > 0
                && sh_offset.saturating_add(sh_size) <= data.len()
            {
                sections.push(SectionMap {
                    vaddr: sh_addr,
                    file_off: sh_offset,
                    file_size: sh_size,
                    is_exec: (sh_flags & SHF_EXECINSTR) != 0,
                });
            }
        }
    }

    // Fallback to PT_LOAD segments when section headers are stripped.
    if sections.is_empty() {
        let phoff = read_u64_le(data, 0x20)? as usize;
        let phentsize = read_u16_le(data, 0x36)? as usize;
        let phnum = read_u16_le(data, 0x38)? as usize;
        const PT_LOAD: u32 = 1;
        const PF_X: u32 = 1;
        if phoff > 0
            && phentsize >= 56
            && phnum > 0
            && phoff.saturating_add(phentsize.saturating_mul(phnum)) <= data.len()
        {
            for i in 0..phnum {
                let po = phoff + i * phentsize;
                let p_type = read_u32_le(data, po).unwrap_or(0);
                let p_flags = read_u32_le(data, po + 4).unwrap_or(0);
                let p_offset = read_u64_le(data, po + 8).unwrap_or(0) as usize;
                let p_vaddr = read_u64_le(data, po + 16).unwrap_or(0);
                let p_filesz = read_u64_le(data, po + 32).unwrap_or(0) as usize;
                if p_type == PT_LOAD
                    && p_filesz > 0
                    && p_offset.saturating_add(p_filesz) <= data.len()
                {
                    sections.push(SectionMap {
                        vaddr: p_vaddr,
                        file_off: p_offset,
                        file_size: p_filesz,
                        is_exec: (p_flags & PF_X) != 0,
                    });
                }
            }
        }
    }

    (!sections.is_empty()).then_some(ParsedImage { arch, sections })
}

fn parse_macho64_slice(data: &[u8], slice_off: usize, slice_end: usize) -> Option<ParsedImage> {
    if slice_off + 32 > slice_end || read_u32_le(data, slice_off)? != 0xFEED_FACF {
        return None;
    }
    let arch = match read_u32_le(data, slice_off + 4)? {
        0x0100_0007 => BinaryArch::X64,
        0x0100_000C => BinaryArch::Arm64,
        _ => return None,
    };
    let ncmds = read_u32_le(data, slice_off + 16)?;
    let sizeofcmds = read_u32_le(data, slice_off + 20)? as usize;
    let hdr_end = slice_end.min(slice_off.saturating_add(32 + sizeofcmds));

    const LC_SEGMENT_64: u32 = 0x19;
    const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
    const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
    const S_ZEROFILL: u32 = 0x1;

    let mut sections = Vec::new();
    let mut cmd_off = slice_off + 32;
    for _ in 0..ncmds {
        if cmd_off + 8 > hdr_end {
            break;
        }
        let cmd = read_u32_le(data, cmd_off)?;
        let cmdsize = read_u32_le(data, cmd_off + 4)? as usize;
        if cmdsize < 8 || cmd_off + cmdsize > hdr_end {
            break;
        }
        if cmd == LC_SEGMENT_64 && cmdsize >= 72 {
            let nsects = read_u32_le(data, cmd_off + 64).unwrap_or(0);
            let mut sect_off = cmd_off + 72;
            for _ in 0..nsects {
                if sect_off + 80 > cmd_off + cmdsize {
                    break;
                }
                let addr = read_u64_le(data, sect_off + 32).unwrap_or(0);
                let size = read_u64_le(data, sect_off + 40).unwrap_or(0) as usize;
                let offset = read_u32_le(data, sect_off + 48).unwrap_or(0) as usize;
                let flags = read_u32_le(data, sect_off + 64).unwrap_or(0);
                let sect_type = flags & 0xFF;
                let abs_off = slice_off.saturating_add(offset);
                if size > 0
                    && offset > 0
                    && sect_type != S_ZEROFILL
                    && abs_off.saturating_add(size) <= slice_end
                {
                    sections.push(SectionMap {
                        vaddr: addr,
                        file_off: abs_off,
                        file_size: size,
                        is_exec: (flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))
                            != 0,
                    });
                }
                sect_off += 80;
            }
        }
        cmd_off += cmdsize;
    }

    (!sections.is_empty()).then_some(ParsedImage { arch, sections })
}

fn parse_binary_images(data: &[u8]) -> Vec<ParsedImage> {
    if let Some(pe) = parse_pe64(data) {
        return vec![pe];
    }
    if let Some(elf) = parse_elf64(data) {
        return vec![elf];
    }
    if read_u32_le(data, 0) == Some(0xFEED_FACF) {
        return parse_macho64_slice(data, 0, data.len())
            .into_iter()
            .collect();
    }
    if read_u32_be(data, 0) == Some(0xCAFE_BABE)
        && let Some(nfat) = read_u32_be(data, 4).map(|v| v as usize)
        && nfat > 0
        && nfat <= 16
        && 8 + nfat * 20 <= data.len()
    {
        let mut slices = Vec::new();
        for i in 0..nfat {
            let fo = 8 + i * 20;
            let offset = read_u32_be(data, fo + 8).unwrap_or(0) as usize;
            let size = read_u32_be(data, fo + 12).unwrap_or(0) as usize;
            if offset.saturating_add(size) <= data.len()
                && let Some(img) = parse_macho64_slice(data, offset, offset + size)
            {
                slices.push(img);
            }
        }
        return slices;
    }
    Vec::new()
}

fn is_secret_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_client_id_body_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

/// Candidate client_id hit in `data`, preserving all valid digit start offsets so packed Go
/// strings preceded by digits still resolve to the exact VA referenced by machine code.
#[derive(Debug, Clone)]
struct ClientIdSpan {
    /// Earliest valid start offset (greedy digit scan).
    min_start: usize,
    /// Dash index separating numeric project prefix from alphanumeric slug.
    dash_pos: usize,
    /// Exclusive end offset (right after `.apps.googleusercontent.com`).
    end: usize,
}

impl ClientIdSpan {
    fn valid_start_offsets(&self) -> Vec<usize> {
        // Google OAuth project numbers are 10..=14 digits; register each suffix in that range
        // so PC-relative references hit the exact Go string start even if the previous Go string
        // ended with digits.
        let total_digits = self.dash_pos.saturating_sub(self.min_start);
        let max_len = total_digits.min(14);
        let mut starts = Vec::new();
        for dlen in 10..=max_len {
            starts.push(self.dash_pos - dlen);
        }
        starts
    }
}

fn scan_client_id_spans(data: &[u8]) -> Vec<ClientIdSpan> {
    let mut out = Vec::new();
    for suffix_pos in memmem::find_iter(data, CLIENT_ID_SUFFIX) {
        let end = suffix_pos + CLIENT_ID_SUFFIX.len();
        // Walk backwards over the 20..=40 char lowercase-alphanumeric slug.
        let mut p = suffix_pos;
        let slug_limit = suffix_pos.saturating_sub(45);
        while p > slug_limit && is_client_id_body_byte(data[p - 1]) {
            p -= 1;
        }
        let slug_len = suffix_pos - p;
        if !(20..=40).contains(&slug_len) || p == 0 || data[p - 1] != b'-' {
            continue;
        }
        let dash_pos = p - 1;
        let mut d = dash_pos;
        let digit_limit = dash_pos.saturating_sub(24);
        while d > digit_limit && data[d - 1].is_ascii_digit() {
            d -= 1;
        }
        if dash_pos - d < 10 {
            continue;
        }
        out.push(ClientIdSpan {
            min_start: d,
            dash_pos,
            end,
        });
    }
    out
}

fn scan_client_secret_offsets(data: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    for pos in memmem::find_iter(data, CLIENT_SECRET_PREFIX) {
        let end = pos + CLIENT_SECRET_LEN;
        if end <= data.len()
            && data[pos + CLIENT_SECRET_PREFIX.len()..end]
                .iter()
                .all(|&b| is_secret_token_byte(b))
        {
            out.push(pos);
        }
    }
    out
}

#[derive(Debug, Clone, Copy)]
enum TargetRef {
    Id(usize),
    Sec(usize),
}

fn scan_x64_pc_rel_refs<F>(data: &[u8], img: &ParsedImage, mut on_ref: F)
where
    F: FnMut(u64, u64),
{
    for sec in &img.sections {
        if !sec.is_exec {
            continue;
        }
        let code = &data[sec.file_off..sec.file_off + sec.file_size];
        for idx in memchr::memchr_iter(0x8D, code) {
            if idx == 0 || idx + 6 > code.len() {
                continue;
            }
            let rex = code[idx - 1];
            if rex != 0x48 && rex != 0x4C {
                continue;
            }
            if (code[idx + 1] & 0xC7) != 0x05 {
                continue;
            }
            let disp =
                i32::from_le_bytes([code[idx + 2], code[idx + 3], code[idx + 4], code[idx + 5]]);
            let insn_va = sec.vaddr.wrapping_add((idx - 1) as u64);
            let next_va = sec.vaddr.wrapping_add((idx + 6) as u64);
            let target_va = next_va.wrapping_add_signed(i64::from(disp));
            on_ref(insn_va, target_va);
        }
    }
}

fn scan_arm64_pc_rel_refs<F>(data: &[u8], img: &ParsedImage, mut on_ref: F)
where
    F: FnMut(u64, u64),
{
    for sec in &img.sections {
        if !sec.is_exec {
            continue;
        }
        let code = &data[sec.file_off..sec.file_off + sec.file_size];
        let mut adrp_page = [(0u64, 0usize); 31];
        for (i, chunk) in code.as_chunks::<4>().0.iter().enumerate() {
            let insn = u32::from_le_bytes(*chunk);
            let pc_va = sec.vaddr.wrapping_add((i * 4) as u64);

            if (insn & 0x9F00_0000) == 0x9000_0000 {
                // ADRP Xd, imm21
                let rd = (insn & 0x1F) as usize;
                if rd < 31 {
                    let immlo = i64::from((insn >> 29) & 0x3);
                    let immhi = i64::from((insn >> 5) & 0x7_FFFF);
                    let raw21 = (immhi << 2) | immlo;
                    let imm21 = (raw21 << 43) >> 43;
                    let page_va = (pc_va & !0xFFF).wrapping_add_signed(imm21 << 12);
                    adrp_page[rd] = (page_va, i + 1);
                }
            } else if (insn & 0xFFC0_0000) == 0x9100_0000 {
                // ADD Xd, Xn, #imm12 (sh=0)
                let rd = (insn & 0x1F) as usize;
                let rn = ((insn >> 5) & 0x1F) as usize;
                if rn < 31 {
                    let (page_va, set_at) = adrp_page[rn];
                    if set_at != 0 && (i + 1).saturating_sub(set_at) <= 16 {
                        let imm12 = u64::from((insn >> 10) & 0xFFF);
                        let target_va = page_va.wrapping_add(imm12);
                        on_ref(pc_va, target_va);
                    }
                }
                if rd < 31 {
                    adrp_page[rd] = (0, 0);
                }
            } else if (insn & 0x9F00_0000) == 0x1000_0000 {
                // ADR Xd, imm21
                let rd = (insn & 0x1F) as usize;
                let immlo = i64::from((insn >> 29) & 0x3);
                let immhi = i64::from((insn >> 5) & 0x7_FFFF);
                let raw21 = (immhi << 2) | immlo;
                let imm21 = (raw21 << 43) >> 43;
                let target_va = pc_va.wrapping_add_signed(imm21);
                on_ref(pc_va, target_va);
                if rd < 31 {
                    adrp_page[rd] = (0, 0);
                }
            }
        }
    }
}

fn scan_image_pc_rel_refs<F>(data: &[u8], img: &ParsedImage, on_ref: F)
where
    F: FnMut(u64, u64),
{
    match img.arch {
        BinaryArch::X64 => scan_x64_pc_rel_refs(data, img, on_ref),
        BinaryArch::Arm64 => scan_arm64_pc_rel_refs(data, img, on_ref),
    }
}

fn classify_client_id_from_asar(client_id: &str, asar: &[u8]) -> Option<OAuthClientKind> {
    for pos in memmem::find_iter(asar, client_id.as_bytes()) {
        let start = pos.saturating_sub(240);
        let end = asar.len().min(pos + client_id.len() + 260);
        let snippet = String::from_utf8_lossy(&asar[start..end]);
        if snippet.contains("googleapis.com/auth/aicode") || snippet.contains("Personal accounts") {
            return Some(OAuthClientKind::Personal);
        }
        if snippet.contains("Google Cloud")
            || (snippet.contains("LS_GOOGLE_SCOPES")
                && !snippet.contains("googleapis.com/auth/aicode"))
        {
            return Some(OAuthClientKind::Gcp);
        }
    }
    None
}

#[derive(Default)]
struct ContextSignals {
    is_mcp: bool,
    has_aicode_scope: bool,
    has_antigravity_auth: bool,
}

fn collect_context_signals_for_sites(
    data: &[u8],
    img: &ParsedImage,
    sites: &[u64],
) -> ContextSignals {
    if sites.is_empty() {
        return ContextSignals::default();
    }
    // Build merged VA windows [site - 640 .. site + 640] to inspect nearby string refs in one pass.
    let mut windows: Vec<(u64, u64)> = sites
        .iter()
        .map(|&s| (s.saturating_sub(640), s.saturating_add(640)))
        .collect();
    windows.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(windows.len());
    for (s, e) in windows {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }

    let in_window = |va: u64| -> bool {
        merged
            .binary_search_by(|&(s, e)| {
                if va < s {
                    std::cmp::Ordering::Greater
                } else if va > e {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    };

    let mut sig = ContextSignals::default();
    let mut seen_prompt = false;
    let mut seen_consent = false;

    scan_image_pc_rel_refs(data, img, |code_va, target_va| {
        if !in_window(code_va) {
            return;
        }
        let Some(fo) = img.va_to_file_off(target_va) else {
            return;
        };
        let end = data.len().min(fo + 80);
        if end <= fo {
            return;
        }
        let sample = &data[fo..end];
        if memmem::find(sample, b"paydeveloper.googleapis.com").is_some()
            || memmem::find(sample, b"mcp_oauth_tokens.json").is_some()
            || memmem::find(sample, b"MCP_SERVER_INIT_ERROR").is_some()
        {
            sig.is_mcp = true;
        }
        if memmem::find(sample, b"googleapis.com/auth/aicode").is_some()
            || memmem::find(sample, b"UseAicodePreprodEndpoint").is_some()
        {
            sig.has_aicode_scope = true;
            sig.has_antigravity_auth = true;
        }
        if memmem::find(sample, b"gaiastaging.corp.google.com/o/oauth2").is_some() {
            sig.has_antigravity_auth = true;
        }
        if sample.starts_with(b"prompt") {
            seen_prompt = true;
        }
        if sample.starts_with(b"consent") {
            seen_consent = true;
        }
    });

    if seen_prompt && seen_consent {
        sig.has_antigravity_auth = true;
    }
    sig
}

fn extract_from_image(
    data: &[u8],
    img: &ParsedImage,
    id_spans: &[ClientIdSpan],
    sec_offsets: &[usize],
    app_asar: Option<&[u8]>,
) -> DiscoveredOAuthClients {
    // Map every candidate start VA of each client_id and each client_secret.
    let mut target_vas: HashMap<u64, TargetRef> = HashMap::new();
    let mut resolved_id_strings: Vec<(usize, String)> = Vec::new();
    let mut va_to_exact_id: HashMap<u64, usize> = HashMap::new();

    for span in id_spans {
        for start in span.valid_start_offsets() {
            if let Some(va) = img.file_off_to_va(start)
                && let Ok(s) = std::str::from_utf8(&data[start..span.end])
            {
                let idx = resolved_id_strings.len();
                resolved_id_strings.push((start, s.to_string()));
                va_to_exact_id.insert(va, idx);
                target_vas.insert(va, TargetRef::Id(idx));
            }
        }
    }

    let mut sec_strings: Vec<String> = Vec::with_capacity(sec_offsets.len());
    for &off in sec_offsets {
        if let Some(va) = img.file_off_to_va(off)
            && let Ok(s) = std::str::from_utf8(&data[off..off + CLIENT_SECRET_LEN])
        {
            let idx = sec_strings.len();
            sec_strings.push(s.to_string());
            target_vas.insert(va, TargetRef::Sec(idx));
        }
    }

    if va_to_exact_id.is_empty() || sec_strings.is_empty() {
        return DiscoveredOAuthClients::default();
    }

    // Collect code references to our target client_id and client_secret VAs.
    let mut refs: Vec<(u64, TargetRef)> = Vec::new();
    scan_image_pc_rel_refs(data, img, |code_va, target_va| {
        if let Some(&tref) = target_vas.get(&target_va) {
            refs.push((code_va, tref));
        }
    });

    if refs.is_empty() {
        return DiscoveredOAuthClients::default();
    }
    refs.sort_unstable_by_key(|&(va, _)| va);

    // Tally co-occurrence votes between nearby (Id, Sec) code references within <= 512 bytes.
    let mut pair_votes: BTreeMap<(usize, usize), (usize, u64, Vec<u64>)> = BTreeMap::new();
    for (idx, &(code_va, tref)) in refs.iter().enumerate() {
        let TargetRef::Id(id_idx) = tref else {
            continue;
        };
        let mut best: Option<(usize, u64)> = None;
        // Scan backward within 512 bytes.
        let mut b = idx;
        while b > 0 {
            b -= 1;
            let (other_va, other_ref) = refs[b];
            let dist = code_va.saturating_sub(other_va);
            if dist > 512 {
                break;
            }
            if let TargetRef::Sec(sec_idx) = other_ref
                && best.is_none_or(|(_, bd)| dist < bd)
            {
                best = Some((sec_idx, dist));
            }
        }
        // Scan forward within 512 bytes.
        for &(other_va, other_ref) in &refs[idx + 1..] {
            let dist = other_va.saturating_sub(code_va);
            if dist > 512 {
                break;
            }
            if let TargetRef::Sec(sec_idx) = other_ref
                && best.is_none_or(|(_, bd)| dist < bd)
            {
                best = Some((sec_idx, dist));
            }
        }
        if let Some((sec_idx, dist)) = best {
            let entry = pair_votes
                .entry((id_idx, sec_idx))
                .or_insert_with(|| (0, u64::MAX, Vec::new()));
            entry.0 += 1;
            entry.1 = entry.1.min(dist);
            entry.2.push(code_va);
        }
    }

    // Deduplicate by unique client_id string, selecting the strongest paired secret.
    struct PairedClient {
        client_id: String,
        client_secret: String,
        votes: usize,
        sites: Vec<u64>,
    }
    let mut by_id: HashMap<String, (usize, u64, String, Vec<u64>)> = HashMap::new();
    for ((id_idx, sec_idx), (votes, min_dist, sites)) in pair_votes {
        let cid = resolved_id_strings[id_idx].1.clone();
        let csec = sec_strings[sec_idx].clone();
        let replace = match by_id.get(&cid) {
            None => true,
            Some((prev_v, prev_d, _, _)) => {
                votes > *prev_v || (votes == *prev_v && min_dist < *prev_d)
            }
        };
        if replace {
            by_id.insert(cid, (votes, min_dist, csec, sites));
        }
    }

    let mut paired: Vec<PairedClient> = by_id
        .into_iter()
        .map(
            |(client_id, (votes, _, client_secret, sites))| PairedClient {
                client_id,
                client_secret,
                votes,
                sites,
            },
        )
        .collect();
    // Deterministic ordering by descending vote count, then client_id.
    paired.sort_by(|a, b| {
        b.votes
            .cmp(&a.votes)
            .then_with(|| a.client_id.cmp(&b.client_id))
    });

    let mut result = DiscoveredOAuthClients::default();
    let mut unclassified_auth: Vec<&PairedClient> = Vec::new();
    let mut used_ids: HashSet<String> = HashSet::new();

    // Pass 1: explicit classification via sibling app.asar `SIGN_IN_CLIENTS`.
    if let Some(asar) = app_asar {
        for p in &paired {
            if let Some(kind) = classify_client_id_from_asar(&p.client_id, asar) {
                match kind {
                    OAuthClientKind::Personal if result.personal.is_none() => {
                        result.personal = Some((p.client_id.clone(), p.client_secret.clone()));
                        used_ids.insert(p.client_id.clone());
                    }
                    OAuthClientKind::Gcp if result.gcp.is_none() => {
                        result.gcp = Some((p.client_id.clone(), p.client_secret.clone()));
                        used_ids.insert(p.client_id.clone());
                    }
                    _ => {}
                }
            }
        }
    }

    // Pass 2: binary-only classification using nearby string constants in `.text`.
    if !result.is_complete() {
        for p in &paired {
            if used_ids.contains(&p.client_id) {
                continue;
            }
            let sig = collect_context_signals_for_sites(data, img, &p.sites);
            if sig.is_mcp {
                continue;
            }
            if sig.has_aicode_scope && result.personal.is_none() {
                result.personal = Some((p.client_id.clone(), p.client_secret.clone()));
                used_ids.insert(p.client_id.clone());
            } else if sig.has_antigravity_auth || p.votes >= 2 {
                unclassified_auth.push(p);
            }
        }
        for p in unclassified_auth {
            if used_ids.contains(&p.client_id) {
                continue;
            }
            if result.gcp.is_none() && result.personal.is_some() {
                result.gcp = Some((p.client_id.clone(), p.client_secret.clone()));
                used_ids.insert(p.client_id.clone());
            } else if result.personal.is_none() {
                result.personal = Some((p.client_id.clone(), p.client_secret.clone()));
                used_ids.insert(p.client_id.clone());
            }
        }
    }

    result
}

/// Extract official Antigravity `personal` and `gcp` OAuth client credentials from an installed
/// `language_server` / `agy` binary buffer (PE64, Mach-O 64/FAT, or ELF64) and optional `app.asar`.
pub fn extract_oauth_clients_from_bytes(
    binary: &[u8],
    app_asar: Option<&[u8]>,
) -> DiscoveredOAuthClients {
    let images = parse_binary_images(binary);
    if images.is_empty() {
        return DiscoveredOAuthClients::default();
    }
    let id_spans = scan_client_id_spans(binary);
    let sec_offsets = scan_client_secret_offsets(binary);
    if id_spans.is_empty() || sec_offsets.is_empty() {
        return DiscoveredOAuthClients::default();
    }

    let mut merged = DiscoveredOAuthClients::default();
    for img in &images {
        let found = extract_from_image(binary, img, &id_spans, &sec_offsets, app_asar);
        merged.merge_from(found);
        if merged.is_complete() {
            break;
        }
    }
    merged
}

fn read_bounded_file(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > max_bytes {
        return None;
    }
    std::fs::read(path).ok()
}

fn non_empty_opt(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Discover Antigravity's installed-app OAuth client credentials locally on the user's machine
/// (scanning Antigravity APP `language_server` + `app.asar`, then CLI `agy` / `~/.gemini/bin/agy`).
pub fn discover_local_antigravity_oauth_clients(cfg: &AppConfig) -> DiscoveredOAuthClients {
    let mut candidates: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    let mut push_candidate = |bin: PathBuf, asar: Option<PathBuf>| {
        let key = std::fs::canonicalize(&bin).unwrap_or_else(|_| bin.clone());
        if seen.insert(key) {
            candidates.push((bin, asar));
        }
    };

    if let Some(ls) = find_manager_binary(non_empty_opt(&cfg.targets.antigravity_app_exe)) {
        let asar = find_asar_relative_to_manager(&ls);
        push_candidate(ls, asar);
    }
    if let Some(agy) = find_agy_binary(non_empty_opt(&cfg.targets.agy_exe)) {
        push_candidate(agy, None);
    }
    if let Some(backend) = find_gemini_backend_binary() {
        push_candidate(backend, None);
    }

    let mut discovered = DiscoveredOAuthClients::default();
    for (bin_path, asar_path) in candidates {
        let Some(bin_bytes) = read_bounded_file(&bin_path, MAX_SCAN_BINARY_BYTES) else {
            continue;
        };
        let asar_bytes = asar_path
            .as_deref()
            .and_then(|p| read_bounded_file(p, MAX_SCAN_ASAR_BYTES));
        let mut found = extract_oauth_clients_from_bytes(&bin_bytes, asar_bytes.as_deref());
        if !found.is_empty() {
            found.source_path = Some(bin_path);
            discovered.merge_from(found);
        }
        if discovered.is_complete() {
            break;
        }
    }
    discovered
}

fn has_runtime_oauth_env_override() -> bool {
    [
        "AGDECK_OAUTH_PERSONAL_CLIENT_ID",
        "AGDECK_OAUTH_PERSONAL_CLIENT_SECRET",
        "AGDECK_OAUTH_GCP_CLIENT_ID",
        "AGDECK_OAUTH_GCP_CLIENT_SECRET",
    ]
    .iter()
    .any(|k| std::env::var(k).ok().is_some_and(|v| !v.trim().is_empty()))
}

/// Reconcile an older vault where `oauth:personal:*` and `oauth:gcp:*` were saved in inverted order
/// against the locally installed Antigravity `(personal, gcp)` OAuth client pair. Never overwrites
/// custom user-configured client IDs that are not an exact swap of the discovered Antigravity pair.
///
/// Returns `(healed_inverted_pair, verified_marker_updated)`.
fn heal_inverted_oauth_clients_in_store(
    secrets: &mut SecretStore,
    discovered: &DiscoveredOAuthClients,
) -> (bool, bool) {
    let (p_id_key, p_sec_key) = oauth_id_secret_keys(OAuthClientKind::Personal);
    let (g_id_key, g_sec_key) = oauth_id_secret_keys(OAuthClientKind::Gcp);

    let Some(cur_p) = secrets
        .get(p_id_key)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return (false, false);
    };
    let Some(cur_g) = secrets
        .get(g_id_key)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return (false, false);
    };

    let (Some((disc_p_id, disc_p_sec)), Some((disc_g_id, disc_g_sec))) =
        (&discovered.personal, &discovered.gcp)
    else {
        return (false, false);
    };
    if disc_p_id == disc_g_id {
        return (false, false);
    }

    if cur_p == *disc_g_id && cur_g == *disc_p_id {
        secrets.set(p_id_key, disc_p_id.clone());
        secrets.set(p_sec_key, disc_p_sec.clone());
        secrets.set(g_id_key, disc_g_id.clone());
        secrets.set(g_sec_key, disc_g_sec.clone());
        secrets.set(
            OAUTH_DISCOVERY_VERIFIED_PAIR_KEY,
            format!("{disc_p_id}|{disc_g_id}"),
        );
        (true, true)
    } else {
        secrets.set(
            OAUTH_DISCOVERY_VERIFIED_PAIR_KEY,
            format!("{cur_p}|{cur_g}"),
        );
        (false, true)
    }
}

/// Ensure OAuth client credentials are available in `secrets`, automatically discovering them from
/// a locally installed Antigravity binary and persisting them into the encrypted local vault when
/// missing (and auto-healing any legacy inverted `personal <-> gcp` auto-discovery pair).
/// Never overwrites existing user-configured or environment-provided credentials.
///
/// Returns the list of client kinds newly discovered and added.
pub fn ensure_oauth_clients_available(
    paths: &AppPaths,
    cfg: &AppConfig,
    secrets: &mut SecretStore,
    required_kind: Option<OAuthClientKind>,
) -> Vec<OAuthClientKind> {
    let (p_id_key, p_sec_key) = oauth_id_secret_keys(OAuthClientKind::Personal);
    let (g_id_key, g_sec_key) = oauth_id_secret_keys(OAuthClientKind::Gcp);

    let mut cached_discovery: Option<DiscoveredOAuthClients> = None;

    if !has_runtime_oauth_env_override()
        && let (Some(cur_p), Some(cur_g), Some(_), Some(_)) = (
            secrets
                .get(p_id_key)
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            secrets
                .get(g_id_key)
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            secrets
                .get(p_sec_key)
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            secrets
                .get(g_sec_key)
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        )
    {
        let expected_marker = format!("{cur_p}|{cur_g}");
        if secrets
            .get(OAUTH_DISCOVERY_VERIFIED_PAIR_KEY)
            .map(str::trim)
            != Some(expected_marker.as_str())
        {
            let disc = discover_local_antigravity_oauth_clients(cfg);
            let (healed, marker_updated) = heal_inverted_oauth_clients_in_store(secrets, &disc);
            cached_discovery = Some(disc);
            if healed || marker_updated {
                if let Ok(_lock) = acquire_process_lock(paths) {
                    let mut disk = SecretStore::load_or_default(paths).unwrap_or_default();
                    if healed {
                        for key in [p_id_key, p_sec_key, g_id_key, g_sec_key] {
                            if let Some(val) = secrets.get(key) {
                                disk.set(key, val);
                            }
                        }
                    }
                    if let Some(marker) = secrets.get(OAUTH_DISCOVERY_VERIFIED_PAIR_KEY) {
                        disk.set(OAUTH_DISCOVERY_VERIFIED_PAIR_KEY, marker);
                    }
                    let _ = disk.save(paths);
                }
                if healed {
                    app_core::append_runtime_log(
                        paths,
                        "INFO healed inverted local Antigravity OAuth client pair in vault",
                    );
                }
            }
        }
    }

    let already_ready = match required_kind {
        Some(k) => resolve_oauth_client(k, secrets).is_ok(),
        None => {
            resolve_oauth_client(OAuthClientKind::Personal, secrets).is_ok()
                && resolve_oauth_client(OAuthClientKind::Gcp, secrets).is_ok()
        }
    };
    if already_ready {
        return Vec::new();
    }

    let discovered =
        cached_discovery.unwrap_or_else(|| discover_local_antigravity_oauth_clients(cfg));
    if discovered.is_empty() {
        return Vec::new();
    }

    let mut newly_added = Vec::new();
    for (kind, pair) in [
        (OAuthClientKind::Personal, discovered.personal),
        (OAuthClientKind::Gcp, discovered.gcp),
    ] {
        let Some((cid, csec)) = pair else {
            continue;
        };
        if resolve_custom_oauth_client(kind, secrets).is_some()
            || builtin_oauth_client(kind).is_some()
        {
            continue;
        }
        let (k_id, k_sec) = oauth_id_secret_keys(kind);
        secrets.set(k_id, cid);
        secrets.set(k_sec, csec);
        newly_added.push(kind);
    }

    if !newly_added.is_empty() {
        if let (Some(p_id), Some(g_id)) = (
            secrets
                .get(p_id_key)
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            secrets
                .get(g_id_key)
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            secrets.set(OAUTH_DISCOVERY_VERIFIED_PAIR_KEY, format!("{p_id}|{g_id}"));
        }
        // Persist newly discovered OAuth client pairs under process lock without clobbering
        // concurrent changes to other secrets.
        if let Ok(_lock) = acquire_process_lock(paths) {
            let mut disk = SecretStore::load_or_default(paths).unwrap_or_default();
            for &kind in &newly_added {
                let (k_id, k_sec) = oauth_id_secret_keys(kind);
                if let (Some(cid), Some(csec)) = (secrets.get(k_id), secrets.get(k_sec)) {
                    disk.set(k_id, cid);
                    disk.set(k_sec, csec);
                }
            }
            if let Some(marker) = secrets.get(OAUTH_DISCOVERY_VERIFIED_PAIR_KEY) {
                disk.set(OAUTH_DISCOVERY_VERIFIED_PAIR_KEY, marker);
            }
            let _ = disk.save(paths);
        }
        let kinds_str = newly_added
            .iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let src_name = discovered
            .source_path
            .as_deref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("antigravity");
        app_core::append_runtime_log(
            paths,
            &format!(
                "INFO auto-discovered local Antigravity OAuth client(s) [{kinds_str}] from {src_name}"
            ),
        );
    }

    newly_added
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_secret(tag: &str) -> String {
        // Build 35-byte synthetic token dynamically so static secret scanners never false-trigger.
        let mut s = String::from("GOCSPX");
        s.push('-');
        s.push_str(tag);
        while s.len() < CLIENT_SECRET_LEN {
            s.push('X');
        }
        s.truncate(CLIENT_SECRET_LEN);
        s
    }

    fn encode_arm64_adrp(rd: u32, pc_va: u64, target_va: u64) -> u32 {
        let delta_pages = ((target_va & !0xFFF) as i64 - (pc_va & !0xFFF) as i64) >> 12;
        let imm21 = (delta_pages as u32) & 0x1F_FFFF;
        let immlo = imm21 & 0x3;
        let immhi = (imm21 >> 2) & 0x7_FFFF;
        0x9000_0000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)
    }

    fn encode_arm64_add_imm12(rd: u32, rn: u32, target_va: u64) -> u32 {
        let imm12 = (target_va as u32) & 0xFFF;
        0x9100_0000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)
    }

    fn encode_x64_lea_rip(pc_va: u64, target_va: u64) -> [u8; 7] {
        let next_va = pc_va + 7;
        let disp = (target_va as i64 - next_va as i64) as i32;
        let d = disp.to_le_bytes();
        [0x48, 0x8D, 0x05, d[0], d[1], d[2], d[3]]
    }

    fn build_rodata_fixture() -> (
        Vec<u8>,
        HashMap<&'static str, usize>,
        String,
        String,
        String,
        String,
    ) {
        let p_id = "111122223333-personaltestclientid000001.apps.googleusercontent.com".to_string();
        let p_sec = synthetic_secret("PersonalSecret0123456789abcd");
        let g_id = "444455556666-gcptestclientid00000000002.apps.googleusercontent.com".to_string();
        let g_sec = synthetic_secret("GcpCloudSecret0123456789abcd");
        let m_id = "777788889999-mcptestclientid00000000003.apps.googleusercontent.com".to_string();
        let m_sec = synthetic_secret("McpDecoySecret0123456789abcd");

        let mut ro = Vec::new();
        let mut offs = HashMap::new();
        // Pack Go-style strings back-to-back INCLUDING a preceding digit suffix ("err503")
        // and trailing bytes right after byte 35 of each secret to verify exact VA boundary trimming!
        ro.extend_from_slice(b"err503");
        offs.insert("p_id", ro.len());
        ro.extend_from_slice(p_id.as_bytes());
        ro.extend_from_slice(b"next_go_str");

        offs.insert("p_sec", ro.len());
        ro.extend_from_slice(p_sec.as_bytes());
        ro.extend_from_slice(b"cloudcode-pa.sandbox.googleapis.com");

        ro.extend_from_slice(b"v2026");
        offs.insert("g_id", ro.len());
        ro.extend_from_slice(g_id.as_bytes());
        ro.extend_from_slice(b"tail");

        offs.insert("g_sec", ro.len());
        ro.extend_from_slice(g_sec.as_bytes());
        ro.extend_from_slice(b"https://cloudcode-pa.googleapis.com");

        offs.insert("m_id", ro.len());
        ro.extend_from_slice(m_id.as_bytes());
        offs.insert("m_sec", ro.len());
        ro.extend_from_slice(m_sec.as_bytes());
        ro.extend_from_slice(b"field name in McpVariable");

        offs.insert("aicode", ro.len());
        ro.extend_from_slice(b"https://www.googleapis.com/auth/aicode");
        offs.insert("gaia", ro.len());
        ro.extend_from_slice(b"https://gaiastaging.corp.google.com/o/oauth2/token");
        offs.insert("mcp_url", ro.len());
        ro.extend_from_slice(b"https://paydeveloper.googleapis.com/mcp");

        (ro, offs, p_id, p_sec, g_id, g_sec)
    }

    fn build_synthetic_macho_arm64(ro: &[u8], offs: &HashMap<&'static str, usize>) -> Vec<u8> {
        let text_off: usize = 0x1000;
        let text_va: u64 = 0x1_0000_1000;
        let ro_off: usize = 0x4000;
        let ro_va: u64 = 0x1_0000_4000;

        let mut code = Vec::new();
        let emit_ref = |buf: &mut Vec<u8>, rd: u32, key: &str| {
            let target_va = ro_va + offs[key] as u64;
            let pc_va = text_va + buf.len() as u64;
            buf.extend_from_slice(&encode_arm64_adrp(rd, pc_va, target_va).to_le_bytes());
            buf.extend_from_slice(&encode_arm64_add_imm12(rd, rd, target_va).to_le_bytes());
        };
        let pad_nops = |buf: &mut Vec<u8>, count: usize| {
            for _ in 0..count {
                buf.extend_from_slice(&0xD503_201Fu32.to_le_bytes());
            }
        };

        // Function 1: MCP decoy pair (far from Antigravity pairs)
        emit_ref(&mut code, 0, "mcp_url");
        emit_ref(&mut code, 1, "m_id");
        emit_ref(&mut code, 2, "m_sec");
        pad_nops(&mut code, 300);

        // Function 2: Personal pair with aicode scope (2 call sites)
        emit_ref(&mut code, 0, "gaia");
        emit_ref(&mut code, 1, "p_id");
        emit_ref(&mut code, 2, "p_sec");
        emit_ref(&mut code, 3, "aicode");
        pad_nops(&mut code, 300);

        // Function 3: GCP pair with gaia endpoint (no aicode scope)
        emit_ref(&mut code, 0, "gaia");
        emit_ref(&mut code, 1, "g_id");
        emit_ref(&mut code, 2, "g_sec");

        let mut img = vec![0u8; ro_off + ro.len()];
        // Mach-O 64 header (32 bytes)
        img[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        img[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // ARM64
        img[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        let cmdsize: u32 = 72 + 2 * 80;
        img[20..24].copy_from_slice(&cmdsize.to_le_bytes());

        // LC_SEGMENT_64 (72 bytes)
        let lc = 32;
        img[lc..lc + 4].copy_from_slice(&0x19u32.to_le_bytes());
        img[lc + 4..lc + 8].copy_from_slice(&cmdsize.to_le_bytes());
        img[lc + 64..lc + 68].copy_from_slice(&2u32.to_le_bytes()); // nsects = 2

        // Section 0: __text
        let s0 = lc + 72;
        img[s0..s0 + 6].copy_from_slice(b"__text");
        img[s0 + 32..s0 + 40].copy_from_slice(&text_va.to_le_bytes());
        img[s0 + 40..s0 + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
        img[s0 + 48..s0 + 52].copy_from_slice(&(text_off as u32).to_le_bytes());
        img[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());

        // Section 1: __rodata
        let s1 = s0 + 80;
        img[s1..s1 + 8].copy_from_slice(b"__rodata");
        img[s1 + 32..s1 + 40].copy_from_slice(&ro_va.to_le_bytes());
        img[s1 + 40..s1 + 48].copy_from_slice(&(ro.len() as u64).to_le_bytes());
        img[s1 + 48..s1 + 52].copy_from_slice(&(ro_off as u32).to_le_bytes());
        img[s1 + 64..s1 + 68].copy_from_slice(&0u32.to_le_bytes());

        img[text_off..text_off + code.len()].copy_from_slice(&code);
        img[ro_off..ro_off + ro.len()].copy_from_slice(ro);
        img
    }

    fn build_synthetic_elf64_x64(ro: &[u8], offs: &HashMap<&'static str, usize>) -> Vec<u8> {
        let text_off: usize = 0x1000;
        let text_va: u64 = 0x40_1000;
        let ro_off: usize = 0x4000;
        let ro_va: u64 = 0x40_4000;

        let mut code = Vec::new();
        let emit_lea = |buf: &mut Vec<u8>, key: &str| {
            let target_va = ro_va + offs[key] as u64;
            let pc_va = text_va + buf.len() as u64;
            buf.extend_from_slice(&encode_x64_lea_rip(pc_va, target_va));
        };

        emit_lea(&mut code, "mcp_url");
        emit_lea(&mut code, "m_id");
        emit_lea(&mut code, "m_sec");
        code.resize(code.len() + 900, 0x90);

        emit_lea(&mut code, "gaia");
        emit_lea(&mut code, "p_id");
        emit_lea(&mut code, "p_sec");
        emit_lea(&mut code, "aicode");
        code.resize(code.len() + 900, 0x90);

        emit_lea(&mut code, "gaia");
        emit_lea(&mut code, "g_id");
        emit_lea(&mut code, "g_sec");

        let shoff = (ro_off + ro.len() + 15) & !15;
        let mut img = vec![0u8; shoff + 3 * 64];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // 64-bit
        img[5] = 1; // little-endian
        img[0x12..0x14].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        img[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        img[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        img[0x3C..0x3E].copy_from_slice(&3u16.to_le_bytes());

        // Section 1: .text
        let s1 = shoff + 64;
        img[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        img[s1 + 8..s1 + 16].copy_from_slice(&0x6u64.to_le_bytes()); // ALLOC | EXEC
        img[s1 + 16..s1 + 24].copy_from_slice(&text_va.to_le_bytes());
        img[s1 + 24..s1 + 32].copy_from_slice(&(text_off as u64).to_le_bytes());
        img[s1 + 32..s1 + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());

        // Section 2: .rodata
        let s2 = shoff + 128;
        img[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes());
        img[s2 + 8..s2 + 16].copy_from_slice(&0x2u64.to_le_bytes()); // ALLOC
        img[s2 + 16..s2 + 24].copy_from_slice(&ro_va.to_le_bytes());
        img[s2 + 24..s2 + 32].copy_from_slice(&(ro_off as u64).to_le_bytes());
        img[s2 + 32..s2 + 40].copy_from_slice(&(ro.len() as u64).to_le_bytes());

        img[text_off..text_off + code.len()].copy_from_slice(&code);
        img[ro_off..ro_off + ro.len()].copy_from_slice(ro);
        img
    }

    fn build_synthetic_pe64_x64(ro: &[u8], offs: &HashMap<&'static str, usize>) -> Vec<u8> {
        let image_base: u64 = 0x1_4000_0000;
        let text_rva: u32 = 0x1000;
        let text_off: usize = 0x1000;
        let ro_rva: u32 = 0x4000;
        let ro_off: usize = 0x4000;
        let text_va = image_base + u64::from(text_rva);
        let ro_va = image_base + u64::from(ro_rva);

        let mut code = Vec::new();
        let emit_lea = |buf: &mut Vec<u8>, key: &str| {
            let target_va = ro_va + offs[key] as u64;
            let pc_va = text_va + buf.len() as u64;
            buf.extend_from_slice(&encode_x64_lea_rip(pc_va, target_va));
        };
        emit_lea(&mut code, "mcp_url");
        emit_lea(&mut code, "m_id");
        emit_lea(&mut code, "m_sec");
        code.resize(code.len() + 900, 0x90);
        emit_lea(&mut code, "gaia");
        emit_lea(&mut code, "p_id");
        emit_lea(&mut code, "p_sec");
        emit_lea(&mut code, "aicode");
        code.resize(code.len() + 900, 0x90);
        emit_lea(&mut code, "gaia");
        emit_lea(&mut code, "g_id");
        emit_lea(&mut code, "g_sec");

        let mut img = vec![0u8; ro_off + ro.len()];
        img[0..2].copy_from_slice(b"MZ");
        let pe_off: usize = 0x80;
        img[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        img[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        img[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        img[pe_off + 6..pe_off + 8].copy_from_slice(&2u16.to_le_bytes());
        let opt_sz: u16 = 240;
        img[pe_off + 20..pe_off + 22].copy_from_slice(&opt_sz.to_le_bytes());
        let opt_off = pe_off + 24;
        img[opt_off..opt_off + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        img[opt_off + 24..opt_off + 32].copy_from_slice(&image_base.to_le_bytes());

        let sec_off = opt_off + opt_sz as usize;
        // .text
        img[sec_off..sec_off + 5].copy_from_slice(b".text");
        img[sec_off + 12..sec_off + 16].copy_from_slice(&text_rva.to_le_bytes());
        img[sec_off + 16..sec_off + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
        img[sec_off + 20..sec_off + 24].copy_from_slice(&(text_off as u32).to_le_bytes());
        img[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        // .rdata
        let s1 = sec_off + 40;
        img[s1..s1 + 6].copy_from_slice(b".rdata");
        img[s1 + 12..s1 + 16].copy_from_slice(&ro_rva.to_le_bytes());
        img[s1 + 16..s1 + 20].copy_from_slice(&(ro.len() as u32).to_le_bytes());
        img[s1 + 20..s1 + 24].copy_from_slice(&(ro_off as u32).to_le_bytes());
        img[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

        img[text_off..text_off + code.len()].copy_from_slice(&code);
        img[ro_off..ro_off + ro.len()].copy_from_slice(ro);
        img
    }

    #[test]
    fn extracts_personal_and_gcp_oauth_pairs_across_macho_arm64_elf64_and_pe64() {
        let (ro, offs, p_id, p_sec, g_id, g_sec) = build_rodata_fixture();
        let asar_sample = format!(
            "const SIGN_IN_CLIENTS = [{{ // Personal accounts.\n clientId: '{p_id}', scopes: [...LS_GOOGLE_SCOPES, 'https://www.googleapis.com/auth/aicode'] }}, {{ // Google Cloud (business) accounts.\n clientId: '{g_id}', scopes: LS_GOOGLE_SCOPES }}];"
        );

        let macho = build_synthetic_macho_arm64(&ro, &offs);
        let elf = build_synthetic_elf64_x64(&ro, &offs);
        let pe = build_synthetic_pe64_x64(&ro, &offs);

        // Wrap Mach-O ARM64 slice inside a Universal/FAT container (0xCAFEBABE).
        let fat_slice_off: usize = 0x1000;
        let mut macho_fat = vec![0u8; fat_slice_off + macho.len()];
        macho_fat[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        macho_fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        macho_fat[8..12].copy_from_slice(&0x0100_000Cu32.to_be_bytes());
        macho_fat[16..20].copy_from_slice(&(fat_slice_off as u32).to_be_bytes());
        macho_fat[20..24].copy_from_slice(&(macho.len() as u32).to_be_bytes());
        macho_fat[fat_slice_off..fat_slice_off + macho.len()].copy_from_slice(&macho);

        for (name, bin) in [
            ("macho-arm64", &macho),
            ("macho-fat", &macho_fat),
            ("elf64-x64", &elf),
            ("pe64-x64", &pe),
        ] {
            // Works BOTH without app.asar (pure binary context) AND with app.asar!
            for asar in [None, Some(asar_sample.as_bytes())] {
                let got = extract_oauth_clients_from_bytes(bin, asar);
                assert_eq!(
                    got.personal.as_ref(),
                    Some(&(p_id.clone(), p_sec.clone())),
                    "{name} (asar={}) personal mismatch",
                    asar.is_some()
                );
                assert_eq!(
                    got.gcp.as_ref(),
                    Some(&(g_id.clone(), g_sec.clone())),
                    "{name} (asar={}) gcp mismatch",
                    asar.is_some()
                );
            }
        }
    }

    #[test]
    fn heals_legacy_inverted_personal_and_gcp_oauth_pair_without_clobbering_custom_clients() {
        let p_id = "111122223333-personaltestclientid000001.apps.googleusercontent.com".to_string();
        let p_sec = synthetic_secret("PersonalSecret0123456789abcd");
        let g_id = "444455556666-gcptestclientid00000000002.apps.googleusercontent.com".to_string();
        let g_sec = synthetic_secret("GcpCloudSecret0123456789abcd");

        let discovered = DiscoveredOAuthClients {
            personal: Some((p_id.clone(), p_sec.clone())),
            gcp: Some((g_id.clone(), g_sec.clone())),
            source_path: None,
        };

        // 1. Legacy inverted auto-discovery store gets healed in-place and stamped verified.
        let mut inverted = SecretStore::default();
        inverted.set("oauth:personal:client_id", g_id.clone());
        inverted.set("oauth:personal:client_secret", g_sec.clone());
        inverted.set("oauth:gcp:client_id", p_id.clone());
        inverted.set("oauth:gcp:client_secret", p_sec.clone());

        let (healed, stamped) = heal_inverted_oauth_clients_in_store(&mut inverted, &discovered);
        assert!(healed);
        assert!(stamped);
        assert_eq!(
            inverted.get("oauth:personal:client_id"),
            Some(p_id.as_str())
        );
        assert_eq!(
            inverted.get("oauth:personal:client_secret"),
            Some(p_sec.as_str())
        );
        assert_eq!(inverted.get("oauth:gcp:client_id"), Some(g_id.as_str()));
        assert_eq!(
            inverted.get("oauth:gcp:client_secret"),
            Some(g_sec.as_str())
        );
        assert_eq!(
            inverted.get(OAUTH_DISCOVERY_VERIFIED_PAIR_KEY),
            Some(format!("{p_id}|{g_id}").as_str())
        );

        // 2. Custom user-configured OAuth clients are never overwritten, only stamped verified.
        let custom_p = "999900001111-customuseroauthclient00001.apps.googleusercontent.com";
        let custom_sec = synthetic_secret("CustomUserSecret0123456789ab");
        let mut custom = SecretStore::default();
        custom.set("oauth:personal:client_id", custom_p);
        custom.set("oauth:personal:client_secret", custom_sec.clone());
        custom.set("oauth:gcp:client_id", g_id.clone());
        custom.set("oauth:gcp:client_secret", g_sec.clone());

        let (healed_custom, stamped_custom) =
            heal_inverted_oauth_clients_in_store(&mut custom, &discovered);
        assert!(!healed_custom);
        assert!(stamped_custom);
        assert_eq!(custom.get("oauth:personal:client_id"), Some(custom_p));
        assert_eq!(
            custom.get("oauth:personal:client_secret"),
            Some(custom_sec.as_str())
        );
    }

    #[test]
    #[ignore = "requires a real local Antigravity installation"]
    fn real_local_antigravity_install_discovers_both_oauth_clients_safely() {
        let cfg = AppConfig::default();
        let got = discover_local_antigravity_oauth_clients(&cfg);
        let (p_id, p_sec) = got
            .personal
            .expect("personal OAuth client should be discovered");
        let (g_id, g_sec) = got.gcp.expect("gcp OAuth client should be discovered");
        assert!(p_id.ends_with(".apps.googleusercontent.com"));
        assert!(g_id.ends_with(".apps.googleusercontent.com"));
        assert_eq!(p_sec.len(), CLIENT_SECRET_LEN);
        assert_eq!(g_sec.len(), CLIENT_SECRET_LEN);
        assert!(p_sec.starts_with("GOCSPX-"));
        assert!(g_sec.starts_with("GOCSPX-"));
        assert_ne!(p_id, g_id);
        assert_ne!(p_sec, g_sec);
    }
}
