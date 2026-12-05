//! In-place embedded renderer (ZIP `main.js`) Orchestrator role-filter patcher.
//! Preserves total binary size and all section offsets by recompressing Deflate payloads
//! within the original ZIP slot, zero-padding the tail, and updating Local/Central metadata.

use crate::error::{PatchError, Result};
use crate::scan::GateState;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use memchr::memmem;
use regex::Regex;
use std::io::{Read, Write};
use std::sync::OnceLock;

pub const RENDERER_ROLE_MARKER: &str = "/*agy-orch*/";
pub const RENDERER_ROLE_DESC: &str = "orchestrator role filter off (embedded UI)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedRendererLoc {
    pub local_off: usize,
    pub central_off: usize,
    pub data_start: usize,
    pub compressed_size: usize,
    pub raw_size: u32,
    pub crc: u32,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(b))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

/// Linear-time regex counterpart to Python's `ROLE_FILTER_RE` (identifier equality verified in Rust).
fn role_filter_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"var (?P<set>[A-Za-z_$][\w$]*)=new Set\((?P<role>[A-Za-z_$][\w$]*)==="orchestrator"\?(?P<cfg>[A-Za-z_$][\w$]*)\.orchestrators:(?P<cfg2>[A-Za-z_$][\w$]*)\.executors\);(?P<keep>return (?P<arr>[A-Za-z_$][\w$]*)\.filter\((?P<item>[A-Za-z_$][\w$]*)=>[^;{}]+?(?P<item2>[A-Za-z_$][\w$]*)\.modelId!==void 0)&&(?P<set2>[A-Za-z_$][\w$]*)\.has\((?P<item3>[A-Za-z_$][\w$]*)\.modelId\.replace\([A-Za-z_$][\w$]*,""\)\)"#,
        )
        .expect("valid role filter regex")
    })
}

struct RoleFilterHit<'a> {
    start: usize,
    end: usize,
    keep: &'a str,
}

fn find_role_filter_matches(source: &str) -> Vec<RoleFilterHit<'_>> {
    let re = role_filter_regex();
    let mut hits = Vec::new();
    for caps in re.captures_iter(source) {
        let cfg = &caps["cfg"];
        let cfg2 = &caps["cfg2"];
        let set = &caps["set"];
        let set2 = &caps["set2"];
        let item = &caps["item"];
        let item2 = &caps["item2"];
        let item3 = &caps["item3"];
        if cfg == cfg2 && set == set2 && item == item2 && item == item3 {
            let m = caps.get(0).expect("group 0");
            let keep = caps.name("keep").expect("keep group").as_str();
            hits.push(RoleFilterHit {
                start: m.start(),
                end: m.end(),
                keep,
            });
        }
    }
    hits
}

pub fn find_embedded_renderer(data: &[u8]) -> Result<Option<EmbeddedRendererLoc>> {
    let n = data.len();
    if n < 98 {
        return Ok(None);
    }

    let finder = memmem::Finder::new(b"main.js");
    let mut local_matches = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = finder.find(&data[pos..]) {
        let idx = pos + rel;
        if idx >= 30 && data.get(idx - 30..idx - 26) == Some(b"PK\x03\x04") {
            let name_len = read_u16_le(data, idx - 30 + 26).unwrap_or(0);
            if name_len == 7 {
                local_matches.push(idx - 30);
            }
        }
        pos = idx + 7;
    }

    if local_matches.is_empty() {
        return Ok(None);
    }
    if local_matches.len() != 1 {
        return Err(PatchError::UnsupportedFormat(format!(
            "Embedded renderer local ZIP entry is not unique (found {})",
            local_matches.len()
        )));
    }

    let local = local_matches[0];
    let flags = read_u16_le(data, local + 6).unwrap_or(0);
    let method = read_u16_le(data, local + 8).unwrap_or(0);
    let crc = read_u32_le(data, local + 14).unwrap_or(0);
    let size = read_u32_le(data, local + 18).unwrap_or(0) as usize;
    let raw_size = read_u32_le(data, local + 22).unwrap_or(0);
    let name_len = read_u16_le(data, local + 26).unwrap_or(0) as usize;
    let extra_len = read_u16_le(data, local + 28).unwrap_or(0) as usize;

    if raw_size == u32::MAX || size == u32::MAX as usize {
        return Err(PatchError::UnsupportedFormat(
            "Embedded renderer ZIP64 entry is unsupported".into(),
        ));
    }
    if (flags & !(0x0800 | 0x0006)) != 0 || method != 8 {
        return Err(PatchError::UnsupportedFormat(
            "Embedded renderer ZIP layout is unsupported".into(),
        ));
    }

    let data_start = local + 30 + name_len + extra_len;
    if data_start.saturating_add(size) > n {
        return Err(PatchError::UnsupportedFormat(
            "Embedded renderer ZIP payload is truncated".into(),
        ));
    }

    let mut central_matches = Vec::new();
    let mut cpos = data_start + size;
    while let Some(rel) = finder.find(&data[cpos..]) {
        let idx = cpos + rel;
        if idx >= 46 && data.get(idx - 46..idx - 42) == Some(b"PK\x01\x02") {
            let c_off = idx - 46;
            let c_name_len = read_u16_le(data, c_off + 28).unwrap_or(0);
            let c_crc = read_u32_le(data, c_off + 16).unwrap_or(0);
            let c_size = read_u32_le(data, c_off + 20).unwrap_or(0) as usize;
            let c_raw = read_u32_le(data, c_off + 24).unwrap_or(0);
            if c_name_len == 7 && (c_crc, c_size, c_raw) == (crc, size, raw_size) {
                central_matches.push(c_off);
            }
        }
        cpos = idx + 7;
    }

    if central_matches.len() != 1 {
        return Err(PatchError::UnsupportedFormat(format!(
            "Embedded renderer central ZIP entry is not unique (found {})",
            central_matches.len()
        )));
    }

    let central = central_matches[0];
    let local_offset_u32 = read_u32_le(data, central + 42).unwrap_or(0);
    if local_offset_u32 == u32::MAX {
        return Err(PatchError::UnsupportedFormat(
            "Embedded renderer ZIP64 local header offset is unsupported".into(),
        ));
    }
    let local_offset = local_offset_u32 as usize;
    let Some(archive_start) = local.checked_sub(local_offset) else {
        return Err(PatchError::UnsupportedFormat(
            "Embedded renderer ZIP archive start offset is invalid".into(),
        ));
    };

    // Scan all PK\x05\x06 candidates after `central` so stray 4-byte matches inside subsequent
    // central directory entries do not hide the genuine EOCD record.
    let eocd_finder = memmem::Finder::new(b"PK\x05\x06");
    let mut eocd_pos = central;
    let mut matched_eocd = false;
    while let Some(rel) = eocd_finder.find(&data[eocd_pos..]) {
        let eocd = eocd_pos + rel;
        if eocd + 22 <= n {
            let central_size_u32 = read_u32_le(data, eocd + 12).unwrap_or(0);
            let central_offset_u32 = read_u32_le(data, eocd + 16).unwrap_or(0);
            if central_size_u32 != u32::MAX && central_offset_u32 != u32::MAX {
                let computed_start = eocd
                    .checked_sub(central_size_u32 as usize)
                    .and_then(|v| v.checked_sub(central_offset_u32 as usize));
                if computed_start == Some(archive_start) {
                    matched_eocd = true;
                    break;
                }
            }
        }
        eocd_pos = eocd + 4;
    }
    if !matched_eocd {
        return Err(PatchError::UnsupportedFormat(
            "Embedded renderer ZIP EOCD directory not found or offsets inconsistent".into(),
        ));
    }

    Ok(Some(EmbeddedRendererLoc {
        local_off: local,
        central_off: central,
        data_start,
        compressed_size: size,
        raw_size,
        crc,
    }))
}

fn decompress_renderer(data: &[u8], loc: EmbeddedRendererLoc) -> Result<String> {
    const MAX_RENDERER_BYTES: u64 = 64 * 1024 * 1024;
    let expected = loc.raw_size as u64;
    if expected > MAX_RENDERER_BYTES {
        return Err(PatchError::UnsupportedFormat(format!(
            "Embedded renderer declared uncompressed size ({expected} B) exceeds safety limit"
        )));
    }
    let slice = &data[loc.data_start..loc.data_start + loc.compressed_size];
    let decoder = DeflateDecoder::new(slice);
    let mut bounded = decoder.take(expected + 1);
    let mut raw = Vec::with_capacity(loc.raw_size as usize);
    bounded.read_to_end(&mut raw).map_err(|e| {
        PatchError::UnsupportedFormat(format!("Embedded renderer decompression failed: {e}"))
    })?;
    if raw.len() != loc.raw_size as usize {
        return Err(PatchError::UnsupportedFormat(format!(
            "Embedded renderer size mismatch (got {} B, expected {} B)",
            raw.len(),
            loc.raw_size
        )));
    }
    let actual_crc = crc32fast::hash(&raw);
    if actual_crc != loc.crc {
        return Err(PatchError::UnsupportedFormat(format!(
            "Embedded renderer CRC32 mismatch (got 0x{actual_crc:08x}, expected 0x{:08x})",
            loc.crc
        )));
    }
    String::from_utf8(raw).map_err(|e| {
        PatchError::UnsupportedFormat(format!("Embedded renderer UTF-8 decode failed: {e}"))
    })
}

fn compress_raw_deflate(payload: &[u8], max_size: usize) -> Result<Vec<u8>> {
    let mut last_len = 0usize;
    for level in [Compression::new(6), Compression::best()] {
        let mut enc = DeflateEncoder::new(Vec::new(), level);
        enc.write_all(payload)?;
        let out = enc.finish()?;
        last_len = out.len();
        if out.len() <= max_size {
            return Ok(out);
        }
    }
    Err(PatchError::UnsupportedFormat(format!(
        "Patched embedded renderer ({last_len} B) exceeds original ZIP slot ({max_size} B)"
    )))
}

pub fn renderer_role_state(data: &[u8]) -> Result<GateState> {
    let Some(loc) = find_embedded_renderer(data)? else {
        return Ok(GateState::NotApplicable);
    };
    let source = decompress_renderer(data, loc)?;
    let hits = find_role_filter_matches(&source);
    if source.contains(RENDERER_ROLE_MARKER) {
        return Ok(if hits.is_empty() {
            GateState::Patched
        } else {
            GateState::Partial
        });
    }
    if hits.len() == 1 {
        return Ok(GateState::Unpatched);
    }
    if hits.len() > 1 {
        return Err(PatchError::UnsupportedFormat(format!(
            "Expected 1 Orchestrator role filter, found {}",
            hits.len()
        )));
    }
    if source.contains(".orchestrators:") {
        return Err(PatchError::UnsupportedFormat(
            "Embedded renderer Orchestrator role filter format changed".into(),
        ));
    }
    Ok(GateState::NotApplicable)
}

/// Apply in-place Orchestrator role unlock to an embedded `main.js` ZIP inside `buf`.
/// Returns `(applied, write_spans)`.
pub fn apply_renderer_role_patch(buf: &mut [u8]) -> Result<(bool, Vec<(usize, usize)>)> {
    let Some(loc) = find_embedded_renderer(buf)? else {
        return Ok((false, Vec::new()));
    };
    let source = decompress_renderer(buf, loc)?;
    let hits = find_role_filter_matches(&source);
    if source.contains(RENDERER_ROLE_MARKER) {
        if !hits.is_empty() {
            return Err(PatchError::UnsupportedFormat(
                "Embedded renderer is in an inconsistent partially patched state".into(),
            ));
        }
        return Ok((false, Vec::new()));
    }
    if hits.is_empty() {
        if source.contains(".orchestrators:") {
            return Err(PatchError::UnsupportedFormat(
                "Embedded renderer Orchestrator role filter format changed".into(),
            ));
        }
        return Ok((false, Vec::new()));
    }
    if hits.len() > 1 {
        return Err(PatchError::UnsupportedFormat(format!(
            "Expected 1 Orchestrator role filter, found {}",
            hits.len()
        )));
    }

    let hit = &hits[0];
    let mut patched = String::with_capacity(source.len());
    patched.push_str(&source[..hit.start]);
    patched.push_str(RENDERER_ROLE_MARKER);
    patched.push_str(hit.keep);
    patched.push_str(&source[hit.end..]);

    let updated_bytes = patched.as_bytes();
    let compressed = compress_raw_deflate(updated_bytes, loc.compressed_size)?;
    let crc = crc32fast::hash(updated_bytes);
    let comp_u32 = u32::try_from(compressed.len()).map_err(|_| {
        PatchError::UnsupportedFormat("Compressed renderer exceeds 4 GiB ZIP32 limit".into())
    })?;
    let raw_u32 = u32::try_from(updated_bytes.len()).map_err(|_| {
        PatchError::UnsupportedFormat("Uncompressed renderer exceeds 4 GiB ZIP32 limit".into())
    })?;
    let mut meta = [0u8; 12];
    meta[0..4].copy_from_slice(&crc.to_le_bytes());
    meta[4..8].copy_from_slice(&comp_u32.to_le_bytes());
    meta[8..12].copy_from_slice(&raw_u32.to_le_bytes());

    buf[loc.local_off + 14..loc.local_off + 26].copy_from_slice(&meta);
    buf[loc.central_off + 16..loc.central_off + 28].copy_from_slice(&meta);
    buf[loc.data_start..loc.data_start + compressed.len()].copy_from_slice(&compressed);
    buf[loc.data_start + compressed.len()..loc.data_start + loc.compressed_size].fill(0);

    Ok((
        true,
        vec![
            (loc.local_off + 14, loc.local_off + 26),
            (loc.data_start, loc.data_start + loc.compressed_size),
            (loc.central_off + 16, loc.central_off + 28),
        ],
    ))
}
