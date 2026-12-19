use crate::error::{PatchError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BinaryArch {
    X64,
    Arm64,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// Detect CPU architecture from PE64 / ELF64 / Mach-O 64 headers.
/// Returns `None` for plain buffers (e.g. minimal unit-test fixtures) so all gates are tried.
pub fn detect_binary_arch(data: &[u8]) -> Option<BinaryArch> {
    if data.len() < 64 {
        return None;
    }
    if data.starts_with(b"MZ") {
        let pe_off = read_u32_le(data, 0x3C)? as usize;
        if pe_off <= data.len().saturating_sub(6) && data.get(pe_off..pe_off + 4) == Some(b"PE\0\0")
        {
            let mach = read_u16_le(data, pe_off + 4)?;
            return match mach {
                0x8664 => Some(BinaryArch::X64),
                0xAA64 => Some(BinaryArch::Arm64),
                _ => None,
            };
        }
    }
    if data.starts_with(b"\x7fELF") {
        let mach = read_u16_le(data, 0x12)?;
        return match mach {
            62 => Some(BinaryArch::X64),
            183 => Some(BinaryArch::Arm64),
            _ => None,
        };
    }
    if read_u32_le(data, 0) == Some(0xFEED_FACF) {
        let cputype = read_u32_le(data, 4)?;
        return match cputype {
            0x0100_0007 => Some(BinaryArch::X64),
            0x0100_000C => Some(BinaryArch::Arm64),
            _ => None,
        };
    }
    if read_u32_be(data, 0) == Some(0xCAFE_BABE)
        && let Some(nfat) = read_u32_be(data, 4).map(|v| v as usize)
        && nfat > 0
        && nfat <= 16
        && 8 + nfat * 20 <= data.len()
    {
        let mut unified: Option<BinaryArch> = None;
        for i in 0..nfat {
            let fo = 8 + i * 20;
            let cputype = read_u32_be(data, fo)?;
            let slice_arch = match cputype {
                0x0100_0007 => BinaryArch::X64,
                0x0100_000C => BinaryArch::Arm64,
                _ => continue,
            };
            match unified {
                None => unified = Some(slice_arch),
                Some(prev) if prev == slice_arch => {}
                Some(_) => return None,
            }
        }
        return unified;
    }
    None
}

/// Return true when `data` is a Windows PE image carrying a non-empty Authenticode SecurityDir.
pub fn has_pe_authenticode(data: &[u8]) -> bool {
    if data.len() < 0x100 || !data.starts_with(b"MZ") {
        return false;
    }
    let Some(pe_off) = read_u32_le(data, 0x3C).map(|v| v as usize) else {
        return false;
    };
    if pe_off + 24 > data.len() || data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return false;
    }
    let opt_off = pe_off + 24;
    let Some(magic) = read_u16_le(data, opt_off) else {
        return false;
    };
    let dd_base = match magic {
        0x20B => opt_off + 112,
        0x10B => opt_off + 96,
        _ => return false,
    };
    let Some(num_rva_and_sizes) = read_u32_le(data, dd_base - 4) else {
        return false;
    };
    if num_rva_and_sizes <= 4 {
        return false;
    }
    // DataDirectory[4] = IMAGE_DIRECTORY_ENTRY_SECURITY
    let sec_dd_off = dd_base + 4 * 8;
    let (Some(rva), Some(size)) = (
        read_u32_le(data, sec_dd_off),
        read_u32_le(data, sec_dd_off + 4),
    ) else {
        return false;
    };
    rva > 0 && size > 0
}

pub fn merge_ranges(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    ranges.retain(|(s, e)| e > s);
    if ranges.is_empty() {
        return Vec::new();
    }
    ranges.sort_unstable();
    let mut merged = Vec::with_capacity(ranges.len());
    merged.push(ranges[0]);
    for (s, e) in ranges.into_iter().skip(1) {
        let last = merged.last_mut().expect("non-empty");
        if s <= last.1 {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    merged
}

fn macho64_protected_ranges(
    data: &[u8],
    slice_off: usize,
    slice_end: usize,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if slice_off + 32 > slice_end || read_u32_le(data, slice_off) != Some(0xFEED_FACF) {
        return out;
    }
    let (Some(ncmds), Some(sizeofcmds)) = (
        read_u32_le(data, slice_off + 16),
        read_u32_le(data, slice_off + 20),
    ) else {
        return out;
    };
    let hdr_end = slice_end.min(slice_off.saturating_add(32 + sizeofcmds as usize));
    out.push((slice_off, hdr_end));

    let mut cmd_off = slice_off + 32;
    const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
    const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
    for _ in 0..ncmds {
        if cmd_off + 8 > hdr_end {
            break;
        }
        let (Some(cmd), Some(cmdsize)) =
            (read_u32_le(data, cmd_off), read_u32_le(data, cmd_off + 4))
        else {
            break;
        };
        let cmdsize = cmdsize as usize;
        if cmdsize < 8 || cmd_off + cmdsize > hdr_end {
            break;
        }
        if cmd == 0x19 && cmdsize >= 72 {
            // LC_SEGMENT_64
            let nsects = read_u32_le(data, cmd_off + 64).unwrap_or(0);
            let mut sect_off = cmd_off + 72;
            for _ in 0..nsects {
                if sect_off + 80 > cmd_off + cmdsize {
                    break;
                }
                let size = read_u64_le(data, sect_off + 40).unwrap_or(0) as usize;
                let offset = read_u32_le(data, sect_off + 48).unwrap_or(0) as usize;
                let flags = read_u32_le(data, sect_off + 64).unwrap_or(0);
                if size > 0 && (flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0
                {
                    let s_start = slice_off.saturating_add(offset);
                    let s_end = slice_end.min(s_start.saturating_add(size));
                    if s_end > s_start {
                        out.push((s_start, s_end));
                    }
                }
                sect_off += 80;
            }
        }
        cmd_off += cmdsize;
    }
    out
}

/// Return sorted, merged byte ranges covering executable headers and machine-code sections
/// for PE, ELF, and Mach-O binaries. Gate 2 string renames never touch bytes inside these ranges.
pub fn protected_ranges(data: &[u8]) -> Vec<(usize, usize)> {
    let n = data.len();
    if n < 64 {
        return Vec::new();
    }

    // 1. Windows PE
    if data.starts_with(b"MZ")
        && let Some(e_lfanew) = read_u32_le(data, 0x3C).map(|v| v as usize)
        && e_lfanew <= n.saturating_sub(24)
        && data.get(e_lfanew..e_lfanew + 4) == Some(b"PE\0\0")
        && let (Some(num_sec), Some(opt_size)) = (
            read_u16_le(data, e_lfanew + 6).map(|v| v as usize),
            read_u16_le(data, e_lfanew + 20).map(|v| v as usize),
        )
    {
        let sec_off = e_lfanew + 24 + opt_size;
        if sec_off.saturating_add(num_sec * 40) <= n {
            let mut ranges = Vec::new();
            let mut first_raw = sec_off + num_sec * 40;
            const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
            for i in 0..num_sec {
                let o = sec_off + i * 40;
                let rsize = read_u32_le(data, o + 16).unwrap_or(0) as usize;
                let rptr = read_u32_le(data, o + 20).unwrap_or(0) as usize;
                let chars = read_u32_le(data, o + 36).unwrap_or(0);
                if rptr > 0 {
                    first_raw = first_raw.min(rptr);
                }
                if rsize > 0 && (chars & IMAGE_SCN_MEM_EXECUTE) != 0 {
                    ranges.push((rptr, n.min(rptr.saturating_add(rsize))));
                }
            }
            ranges.push((0, n.min(first_raw)));
            return merge_ranges(ranges);
        }
    }

    // 2. Linux ELF (little-endian 32/64-bit)
    if data.starts_with(b"\x7fELF") && data[5] == 1 {
        let ei_class = data[4];
        const PF_X: u32 = 0x1;
        const PT_LOAD: u32 = 1;
        if ei_class == 2
            && let (Some(e_phoff), Some(e_phentsize), Some(e_phnum)) = (
                read_u64_le(data, 0x20).map(|v| v as usize),
                read_u16_le(data, 0x36).map(|v| v as usize),
                read_u16_le(data, 0x38).map(|v| v as usize),
            )
            && e_phentsize >= 56
            && e_phoff.saturating_add(e_phentsize * e_phnum) <= n
        {
            let mut ranges = vec![(0, n.min(e_phoff + e_phentsize * e_phnum))];
            for i in 0..e_phnum {
                let po = e_phoff + i * e_phentsize;
                let p_type = read_u32_le(data, po).unwrap_or(0);
                let p_flags = read_u32_le(data, po + 4).unwrap_or(0);
                let p_offset = read_u64_le(data, po + 8).unwrap_or(0) as usize;
                let p_filesz = read_u64_le(data, po + 32).unwrap_or(0) as usize;
                if p_type == PT_LOAD && (p_flags & PF_X) != 0 && p_filesz > 0 {
                    ranges.push((p_offset, n.min(p_offset.saturating_add(p_filesz))));
                }
            }
            return merge_ranges(ranges);
        } else if ei_class == 1
            && let (Some(e_phoff), Some(e_phentsize), Some(e_phnum)) = (
                read_u32_le(data, 0x1C).map(|v| v as usize),
                read_u16_le(data, 0x2A).map(|v| v as usize),
                read_u16_le(data, 0x2C).map(|v| v as usize),
            )
            && e_phentsize >= 32
            && e_phoff.saturating_add(e_phentsize * e_phnum) <= n
        {
            let mut ranges = vec![(0, n.min(e_phoff + e_phentsize * e_phnum))];
            for i in 0..e_phnum {
                let po = e_phoff + i * e_phentsize;
                let p_type = read_u32_le(data, po).unwrap_or(0);
                let p_offset = read_u32_le(data, po + 4).unwrap_or(0) as usize;
                let p_filesz = read_u32_le(data, po + 16).unwrap_or(0) as usize;
                let p_flags = read_u32_le(data, po + 24).unwrap_or(0);
                if p_type == PT_LOAD && (p_flags & PF_X) != 0 && p_filesz > 0 {
                    ranges.push((p_offset, n.min(p_offset.saturating_add(p_filesz))));
                }
            }
            return merge_ranges(ranges);
        }
    }

    // 3. macOS Mach-O 64 or Universal/Fat
    if read_u32_le(data, 0) == Some(0xFEED_FACF) {
        return merge_ranges(macho64_protected_ranges(data, 0, n));
    }
    if read_u32_be(data, 0) == Some(0xCAFE_BABE)
        && let Some(nfat) = read_u32_be(data, 4).map(|v| v as usize)
        && nfat > 0
        && nfat <= 16
        && 8 + nfat * 20 <= n
    {
        let mut ranges = vec![(0, 8 + nfat * 20)];
        for i in 0..nfat {
            let fo = 8 + i * 20;
            let offset = read_u32_be(data, fo + 8).unwrap_or(0) as usize;
            let size = read_u32_be(data, fo + 12).unwrap_or(0) as usize;
            if offset.saturating_add(size) <= n {
                ranges.extend(macho64_protected_ranges(data, offset, offset + size));
            }
        }
        return merge_ranges(ranges);
    }

    Vec::new()
}

pub fn overlaps_protected(pos: usize, len: usize, protected: &[(usize, usize)]) -> bool {
    if protected.is_empty() {
        return false;
    }
    let end = pos.saturating_add(len);
    let mut lo = 0usize;
    let mut hi = protected.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (rs, re) = protected[mid];
        if end <= rs {
            hi = mid;
        } else if pos >= re {
            lo = mid + 1;
        } else {
            return true;
        }
    }
    false
}

/// Verify no byte inside `protected` changed outside explicitly allowed write spans.
pub fn verify_protected_ranges_intact(
    before: &[u8],
    after: &[u8],
    protected: &[(usize, usize)],
    allowed_writes: &[(usize, usize)],
) -> Result<()> {
    if before.len() != after.len() {
        return Err(PatchError::IntegrityViolation(format!(
            "binary size changed ({} -> {})",
            before.len(),
            after.len()
        )));
    }
    let spans = merge_ranges(allowed_writes.to_vec());
    for &(rs, re) in protected {
        let mut cursor = rs;
        for &(aw_s, aw_e) in &spans {
            if aw_e <= cursor {
                continue;
            }
            if aw_s >= re {
                break;
            }
            if cursor < aw_s && before[cursor..aw_s] != after[cursor..aw_s] {
                return Err(PatchError::IntegrityViolation(format!(
                    "unexpected modification in protected range 0x{cursor:x}..0x{aw_s:x}"
                )));
            }
            cursor = cursor.max(aw_e);
            if cursor >= re {
                break;
            }
        }
        if cursor < re && before[cursor..re] != after[cursor..re] {
            return Err(PatchError::IntegrityViolation(format!(
                "unexpected modification in protected range 0x{cursor:x}..0x{re:x}"
            )));
        }
    }
    Ok(())
}
