use crate::arch::{BinaryArch, merge_ranges};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerFormat {
    Pe64,
    Elf64,
    MachO64,
    MachOFat64,
}

impl ContainerFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pe64 => "pe64",
            Self::Elf64 => "elf64",
            Self::MachO64 => "macho64",
            Self::MachOFat64 => "macho_fat64",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionMap {
    pub name: String,
    pub vaddr: u64,
    pub file_off: usize,
    pub file_size: usize,
    pub is_exec: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedImage {
    pub format: ContainerFormat,
    pub arch: BinaryArch,
    pub slice_offset: usize,
    pub slice_size: usize,
    pub sections: Vec<SectionMap>,
}

impl ParsedImage {
    pub fn slice_range(&self) -> (usize, usize) {
        (
            self.slice_offset,
            self.slice_offset.saturating_add(self.slice_size),
        )
    }

    pub fn file_off_to_va(&self, foff: usize) -> Option<u64> {
        for s in &self.sections {
            if foff >= s.file_off && foff < s.file_off.saturating_add(s.file_size) {
                return Some(s.vaddr.wrapping_add((foff - s.file_off) as u64));
            }
        }
        None
    }

    pub fn va_to_file_off(&self, va: u64) -> Option<usize> {
        for s in &self.sections {
            let end_va = s.vaddr.saturating_add(s.file_size as u64);
            if va >= s.vaddr && va < end_va {
                return Some(s.file_off + (va - s.vaddr) as usize);
            }
        }
        None
    }

    pub fn exec_file_ranges(&self) -> Vec<(usize, usize)> {
        let ranges = self
            .sections
            .iter()
            .filter(|s| s.is_exec && s.file_size > 0)
            .map(|s| (s.file_off, s.file_off.saturating_add(s.file_size)))
            .collect();
        merge_ranges(ranges)
    }

    pub fn find_section(&self, names: &[&str]) -> Option<&SectionMap> {
        self.sections
            .iter()
            .find(|s| names.iter().any(|&want| s.name == want))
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

fn parse_fixed_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_strtab_entry(strtab: &[u8], offset: usize) -> String {
    let Some(tail) = strtab.get(offset..) else {
        return String::new();
    };
    let end = memchr::memchr(0, tail).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).into_owned()
}

pub fn parse_pe64(data: &[u8]) -> Option<ParsedImage> {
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
    if sec_off.saturating_add(num_sec.saturating_mul(40)) > data.len() {
        return None;
    }
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    let mut sections = Vec::with_capacity(num_sec);
    for i in 0..num_sec {
        let o = sec_off + i * 40;
        let name = parse_fixed_cstr(data.get(o..o + 8)?);
        let vaddr = image_base.wrapping_add(u64::from(read_u32_le(data, o + 12)?));
        let raw_size = read_u32_le(data, o + 16)? as usize;
        let raw_off = read_u32_le(data, o + 20)? as usize;
        let chars = read_u32_le(data, o + 36)?;
        if raw_size > 0 && raw_off.saturating_add(raw_size) <= data.len() {
            sections.push(SectionMap {
                name,
                vaddr,
                file_off: raw_off,
                file_size: raw_size,
                is_exec: (chars & IMAGE_SCN_MEM_EXECUTE) != 0,
            });
        }
    }
    (!sections.is_empty()).then_some(ParsedImage {
        format: ContainerFormat::Pe64,
        arch,
        slice_offset: 0,
        slice_size: data.len(),
        sections,
    })
}

pub fn parse_elf64(data: &[u8]) -> Option<ParsedImage> {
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
    let raw_shstrndx = read_u16_le(data, 0x3E).unwrap_or(0);

    const SHT_NULL: u32 = 0;
    const SHT_STRTAB: u32 = 3;
    const SHT_NOBITS: u32 = 8;
    const SHF_ALLOC: u64 = 0x2;
    const SHF_EXECINSTR: u64 = 0x4;
    const SHN_XINDEX: u16 = 0xFFFF;

    if shoff > 0
        && shentsize >= 64
        && shnum > 0
        && shoff.saturating_add(shentsize.saturating_mul(shnum)) <= data.len()
    {
        let shstrndx = if raw_shstrndx == SHN_XINDEX {
            read_u32_le(data, shoff + 40).unwrap_or(0) as usize
        } else {
            raw_shstrndx as usize
        };
        let shstrtab: Option<&[u8]> = if shstrndx > 0 && shstrndx < shnum {
            let so = shoff + shstrndx * shentsize;
            let stype = read_u32_le(data, so + 4).unwrap_or(0);
            let soff = read_u64_le(data, so + 24).unwrap_or(0) as usize;
            let ssz = read_u64_le(data, so + 32).unwrap_or(0) as usize;
            if stype == SHT_STRTAB {
                data.get(soff..soff.saturating_add(ssz))
            } else {
                None
            }
        } else {
            None
        };

        for i in 0..shnum {
            let o = shoff + i * shentsize;
            let sh_name = read_u32_le(data, o).unwrap_or(0) as usize;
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
                let name = shstrtab
                    .map(|tab| parse_strtab_entry(tab, sh_name))
                    .unwrap_or_default();
                sections.push(SectionMap {
                    name,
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
                        name: format!("PT_LOAD[{i}]"),
                        vaddr: p_vaddr,
                        file_off: p_offset,
                        file_size: p_filesz,
                        is_exec: (p_flags & PF_X) != 0,
                    });
                }
            }
        }
    }

    (!sections.is_empty()).then_some(ParsedImage {
        format: ContainerFormat::Elf64,
        arch,
        slice_offset: 0,
        slice_size: data.len(),
        sections,
    })
}

pub fn parse_macho64_slice(
    data: &[u8],
    slice_off: usize,
    slice_end: usize,
    format: ContainerFormat,
) -> Option<ParsedImage> {
    if slice_end > data.len()
        || slice_off + 32 > slice_end
        || read_u32_le(data, slice_off)? != 0xFEED_FACF
    {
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
                let name = parse_fixed_cstr(data.get(sect_off..sect_off + 16)?);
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
                        name,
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

    (!sections.is_empty()).then_some(ParsedImage {
        format,
        arch,
        slice_offset: slice_off,
        slice_size: slice_end - slice_off,
        sections,
    })
}

pub fn parse_binary_images(data: &[u8]) -> Vec<ParsedImage> {
    if let Some(pe) = parse_pe64(data) {
        return vec![pe];
    }
    if let Some(elf) = parse_elf64(data) {
        return vec![elf];
    }
    if read_u32_le(data, 0) == Some(0xFEED_FACF) {
        return parse_macho64_slice(data, 0, data.len(), ContainerFormat::MachO64)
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
            if size > 0
                && offset.saturating_add(size) <= data.len()
                && let Some(img) =
                    parse_macho64_slice(data, offset, offset + size, ContainerFormat::MachOFat64)
            {
                slices.push(img);
            }
        }
        return slices;
    }
    Vec::new()
}

pub fn scan_x64_pc_rel_refs<F>(data: &[u8], img: &ParsedImage, mut on_ref: F)
where
    F: FnMut(u64, u64),
{
    for sec in &img.sections {
        if !sec.is_exec {
            continue;
        }
        let Some(code) = data.get(sec.file_off..sec.file_off.saturating_add(sec.file_size)) else {
            continue;
        };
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

pub fn scan_arm64_pc_rel_refs<F>(data: &[u8], img: &ParsedImage, mut on_ref: F)
where
    F: FnMut(u64, u64),
{
    for sec in &img.sections {
        if !sec.is_exec {
            continue;
        }
        let Some(code) = data.get(sec.file_off..sec.file_off.saturating_add(sec.file_size)) else {
            continue;
        };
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

pub fn scan_image_pc_rel_refs<F>(data: &[u8], img: &ParsedImage, on_ref: F)
where
    F: FnMut(u64, u64),
{
    match img.arch {
        BinaryArch::X64 => scan_x64_pc_rel_refs(data, img, on_ref),
        BinaryArch::Arm64 => scan_arm64_pc_rel_refs(data, img, on_ref),
    }
}
