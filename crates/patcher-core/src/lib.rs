pub mod arch;
pub mod atomic;
pub mod cache;
pub mod discovery;
pub mod error;
pub mod gates;
pub mod scan;
pub mod targets;
pub mod zip_patch;

pub use cache::PatchCache;
pub use discovery::TargetKind;
pub use error::{PatchError, Result};
pub use scan::GateState;
pub use targets::{
    PatchReport, TargetInspection, apply_eligibility_patch, apply_orchestrator_unlock,
    discover_target, inspect_target, inspect_target_at, restore_target, restore_target_with_force,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::targets::{
        agy_orchestrator_state, apply_client_gate, extension_js_state, ide_main_js_state,
        inspect_agy_bytes, inspect_manager_bytes, transform_agy_eligibility,
        transform_agy_orchestrator, transform_extension_js, transform_ide_main_js,
        transform_manager_eligibility,
    };
    use crate::zip_patch::{apply_renderer_role_patch, renderer_role_state};
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;
    use tempfile::TempDir;

    fn build_synthetic_zip_entry(filename: &str, payload: &[u8]) -> Vec<u8> {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::new(6));
        enc.write_all(payload).unwrap();
        let comp = enc.finish().unwrap();
        let crc = crc32fast::hash(payload);

        let mut zip = Vec::new();
        // Local file header
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&20u16.to_le_bytes()); // version
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&8u16.to_le_bytes()); // deflate
        zip.extend_from_slice(&0u16.to_le_bytes()); // time
        zip.extend_from_slice(&0u16.to_le_bytes()); // date
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(filename.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(filename.as_bytes());
        zip.extend_from_slice(&comp);

        let central_off = zip.len() as u32;
        // Central directory header
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&8u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(filename.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        zip.extend_from_slice(filename.as_bytes());
        let central_size = (zip.len() as u32) - central_off;

        // EOCD
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&central_size.to_le_bytes());
        zip.extend_from_slice(&central_off.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip
    }

    #[test]
    fn manager_dual_gate_and_client_gate_roundtrip() {
        let manager_gates: [&[u8]; 3] = [
            b"\x80\x78\x08\x00\x74\x3b\x48\x8b\x54\x24\x70\x48\x89\x50\x60",
            b"\x80\x78\x08\x00\x74\x2d\x48\x8b\x94\x24\x90\x00\x00\x00\x48\x89\x50\x60",
            // 2.41.1: disp32 moved from [rsp+0x90] to [rsp+0x88]
            b"\x80\x78\x08\x00\x74\x47\x48\x8b\x94\x24\x88\x00\x00\x00\x48\x89\x50\x60",
        ];

        for manager_gate in manager_gates {
            let mut bin = Vec::new();
            bin.extend_from_slice(&[0x90; 32]);
            bin.extend_from_slice(manager_gate);
            bin.extend_from_slice(&[0x00; 32]);
            bin.extend_from_slice(b"{\"ineligible\":true,\"ineligible_tiers\":[]}");

            let (elig, orch, _) = inspect_manager_bytes(&bin);
            assert_eq!(elig, GateState::Unpatched);
            assert_eq!(orch, GateState::NotApplicable);

            let (patched, prev, applied) = transform_manager_eligibility(&bin, false).unwrap();
            assert_eq!(prev, GateState::Unpatched);
            assert_eq!(applied.len(), 2);
            assert_eq!(patched.len(), bin.len());

            let (elig2, _, _) = inspect_manager_bytes(&patched);
            assert_eq!(elig2, GateState::Patched);

            let mut partial = patched.clone();
            let pos = partial
                .windows(10)
                .position(|w| w == b"inexigible")
                .unwrap();
            partial[pos..pos + 10].copy_from_slice(b"ineligible");
            assert_eq!(inspect_manager_bytes(&partial).0, GateState::Partial);
            let (repaired, prev2, _) = transform_manager_eligibility(&partial, false).unwrap();
            assert_eq!(prev2, GateState::Partial);
            assert_eq!(inspect_manager_bytes(&repaired).0, GateState::Patched);
            assert_eq!(apply_client_gate(&mut repaired.clone(), &[]), 0);
        }
    }

    #[test]
    fn manager_arm64_w4_gate_roundtrip() {
        let mut bin = vec![0x90; 32];
        bin.extend_from_slice(b"\x64\x20\x40\x39\xa4\x01\x00\x36\xe4\x17\x4a\xa9\x64\x14\x06\xa9");
        bin.extend_from_slice(&[0x00; 32]);
        bin.extend_from_slice(b"{\"ineligible\":true,\"ineligible_tiers\":[]}");

        let (elig, orch, _) = inspect_manager_bytes(&bin);
        assert_eq!(elig, GateState::Unpatched);
        assert_eq!(orch, GateState::NotApplicable);

        let (patched, prev, applied) = transform_manager_eligibility(&bin, false).unwrap();
        assert_eq!(prev, GateState::Unpatched);
        assert_eq!(applied.len(), 2);
        assert_eq!(inspect_manager_bytes(&patched).0, GateState::Patched);
        assert!(
            patched
                .windows(8)
                .any(|w| w == b"\x24\x00\x80\x52\x64\x20\x00\x39")
        );
    }

    #[test]
    fn cli_embedded_auth_accepts_disp32_manager_gate() {
        let gate = &crate::gates::gates().cli_embedded_auth_x64;
        let mut bin = vec![0x90; 32];
        bin.extend_from_slice(
            b"\x80\x78\x08\x00\x74\x2d\x48\x8b\x94\x24\x90\x00\x00\x00\x48\x89\x50\x60",
        );

        let unpatched = gate.resolve(&bin).unwrap();
        assert_eq!(unpatched.state, GateState::Unpatched);
        let offset = unpatched.offsets[0];
        bin[offset..offset + unpatched.fix.len()].copy_from_slice(unpatched.fix);
        assert_eq!(gate.resolve(&bin).unwrap().state, GateState::Patched);
    }

    #[test]
    fn cli_embedded_auth_accepts_arm64_w4_gate() {
        let gate = &crate::gates::gates().cli_embedded_auth_arm64_w4;
        let mut bin = vec![0x90; 32];
        bin.extend_from_slice(b"\x64\x20\x40\x39\xa4\x01\x00\x36\xe4\x17\x4a\xa9\x64\x14\x06\xa9");

        let unpatched = gate.resolve(&bin).unwrap();
        assert_eq!(unpatched.state, GateState::Unpatched);
        let offset = unpatched.offsets[0];
        bin[offset..offset + unpatched.fix.len()].copy_from_slice(unpatched.fix);
        assert_eq!(gate.resolve(&bin).unwrap().state, GateState::Patched);
    }

    #[test]
    fn cli_x64_padded_helper_roundtrip() {
        let gate = &crate::gates::gates().cli_x64_padded;
        let mut bin = b"prefix".to_vec();
        bin.extend_from_slice(
            b"\x48\x85\xc0\x0f\x84\xbb\x01\x00\x00\x80\x78\x08\x00\x0f\x1f\x40\x00\x0f\x85\xad\x01\x00\x00\x48\x8b\x48\x50",
        );
        bin.extend_from_slice(b"suffix");

        let unpatched = gate.resolve(&bin).unwrap();
        assert_eq!(unpatched.state, GateState::Unpatched);
        let offset = unpatched.offsets[0];
        bin[offset..offset + unpatched.fix.len()].copy_from_slice(unpatched.fix);
        assert_eq!(gate.resolve(&bin).unwrap().state, GateState::Patched);
    }

    #[test]
    fn cli_x64_multi_gate_and_orchestrator_zip_patch() {
        let mut bin = vec![0x00; 64];
        // CLI_GATE_X64
        bin.extend_from_slice(
            b"\x48\x85\xc0\x0f\x84\x11\x22\x33\x44\x80\x78\x08\x00\x0f\x85\x55\x66\x77\x88",
        );
        bin.extend_from_slice(&[0x00; 16]);
        // CLI_GATE_X64_PADDED
        bin.extend_from_slice(
            b"\x48\x85\xc0\x0f\x84\xbb\x01\x00\x00\x80\x78\x08\x00\x0f\x1f\x40\x00\x0f\x85\xad\x01\x00\x00\x48\x8b\x48\x50",
        );
        bin.extend_from_slice(&[0x00; 16]);
        // CLI_GATE_X64_RCX
        bin.extend_from_slice(
            b"\x48\x85\xc0\x0f\x85\x62\x03\x00\x00\x48\x85\xc9\x0f\x84\xc7\x01\x00\x00\x80\x79\x08\x00\x0f\x85\xbd\x01\x00\x00\x48\x89\xc8\xe8\xfa\x6b\xfa\xff",
        );
        bin.extend_from_slice(&[0x00; 16]);
        // Embedded ZIP main.js with Orchestrator role filter
        let js = concat!(
            "function pick(m,r,c){",
            "var d=new Set(r===\"orchestrator\"?c.orchestrators:c.executors);",
            "return m.filter(x=>!x.disabled&&x.modelId!==void 0&&d.has(x.modelId.replace(PRE,\"\")));",
            "}",
            "/* padding to ensure comfortable deflate slot */",
            "const keepMe = 'antigravity-orchestrator-test-padding-0123456789abcdef';"
        );
        bin.extend_from_slice(&build_synthetic_zip_entry("main.js", js.as_bytes()));

        let (elig, orch) = inspect_agy_bytes(&bin);
        assert_eq!(elig, GateState::Unpatched);
        assert_eq!(orch, GateState::Unpatched);
        assert_eq!(renderer_role_state(&bin).unwrap(), GateState::Unpatched);

        // Apply eligibility only -> orchestrator remains untouched
        let (bin_elig, _, applied) = transform_agy_eligibility(&bin, false).unwrap();
        assert_eq!(applied.len(), 3);
        assert_eq!(
            inspect_agy_bytes(&bin_elig),
            (GateState::Patched, GateState::Unpatched)
        );

        // Apply orchestrator independently -> both become patched and file size is invariant
        let (bin_both, prev_orch, orch_applied) = transform_agy_orchestrator(&bin_elig).unwrap();
        assert_eq!(prev_orch, GateState::Unpatched);
        assert_eq!(orch_applied.len(), 1);
        assert_eq!(bin_both.len(), bin.len());
        assert_eq!(
            inspect_agy_bytes(&bin_both),
            (GateState::Patched, GateState::Patched)
        );

        // Direct in-place helper check
        let mut copy = bin.clone();
        let (ok, spans) = apply_renderer_role_patch(&mut copy).unwrap();
        assert!(ok);
        assert_eq!(spans.len(), 3);
        assert_eq!(renderer_role_state(&copy).unwrap(), GateState::Patched);
    }

    #[test]
    fn cli_x64_v1531_orchestrator_gates_roundtrip() {
        let mut bin = vec![0x00u8; 64];
        // CLI_ORCH_HEAD_X64_V1531
        bin.extend_from_slice(
            b"\x48\x89\xda\x31\xff\xeb\x07\x48\x83\xc3\x10\x48\xff\xc7\x48\x39\xf9\x0f\x8e\x4f\x06\x00\x00\x48\x89\xbc\x24\x78\x01\x00\x00",
        );
        bin.extend_from_slice(&[0u8; 16]);
        // CLI_ORCH_SEEN_X64_V1531
        bin.extend_from_slice(
            b"\x49\xc7\xc3\xff\xff\xff\xff\x4d\x85\xdb\x41\x0f\x9d\xc3\x45\x84\xdb\x0f\x85\xc0\xfe\xff\xff\x4c\x8b\x18\x4c\x8b\x60\x08",
        );
        bin.extend_from_slice(&[0u8; 16]);
        // CLI_ORCH_CMP_X64_V1531
        bin.extend_from_slice(
            b"\x48\x8b\x94\x24\x70\x01\x00\x00\x48\x39\xd3\x74\x04\x31\xc0\xeb\x11\x48\x89\xd9\x48\x8b\x9c\x24\x50\x02\x00\x00\x90\xe8\xdb\x35\x29\xfb\x84\xc0\x0f\x84\x95\xfd\xff\xff\x48\x8b\x8c\x24\xa8\x02\x00\x00",
        );
        bin.extend_from_slice(&[0u8; 32]);

        assert_eq!(agy_orchestrator_state(&bin), GateState::Unpatched);
        let (patched, prev, applied) = transform_agy_orchestrator(&bin).unwrap();
        assert_eq!(prev, GateState::Unpatched);
        assert_eq!(applied.len(), 3);
        assert_eq!(patched.len(), bin.len());
        assert_eq!(agy_orchestrator_state(&patched), GateState::Patched);
        assert!(patched.windows(4).any(|w| w == b"\x6a\x02\x59\x90"));
        assert!(patched.windows(6).any(|w| w == b"\x0f\x1f\x44\x00\x00\x90"));
        assert!(
            patched
                .windows(8)
                .any(|w| w == b"\x3a\x85\xf0\xfe\xff\xff\x74\xa6")
        );
    }

    #[test]
    fn cli_x64_v160_orchestrator_gates_roundtrip() {
        let mut bin = vec![0x00u8; 64];
        // CLI_ORCH_HEAD_X64_V1531 (wildcarded stack slot, shared by 1.5.31+ / 1.6.0+)
        bin.extend_from_slice(
            b"\x48\x89\xda\x31\xff\xeb\x07\x48\x83\xc3\x10\x48\xff\xc7\x48\x39\xf9\x0f\x8e\x4f\x06\x00\x00\x48\x89\xbc\x24\x88\x01\x00\x00",
        );
        bin.extend_from_slice(&[0u8; 16]);
        // CLI_ORCH_SEEN_X64_V1531
        bin.extend_from_slice(
            b"\x49\xc7\xc3\xff\xff\xff\xff\x4d\x85\xdb\x41\x0f\x9d\xc3\x45\x84\xdb\x0f\x85\xc0\xfe\xff\xff\x4c\x8b\x18\x4c\x8b\x60\x08",
        );
        bin.extend_from_slice(&[0u8; 16]);
        // CLI_ORCH_CMP_X64_V160 (1.6.0 stack slots: [rsp+0x180]/[rsp+0x270]/[rsp+0x2c0])
        bin.extend_from_slice(
            b"\x48\x8b\x94\x24\x80\x01\x00\x00\x48\x39\xd3\x74\x04\x31\xc0\xeb\x11\x48\x89\xd9\x48\x8b\x9c\x24\x70\x02\x00\x00\x90\xe8\x3b\x95\xd7\xfa\x84\xc0\x0f\x84\x95\xfd\xff\xff\x48\x8b\x8c\x24\xc0\x02\x00\x00",
        );
        bin.extend_from_slice(&[0u8; 32]);

        assert_eq!(agy_orchestrator_state(&bin), GateState::Unpatched);
        let (patched, prev, applied) = transform_agy_orchestrator(&bin).unwrap();
        assert_eq!(prev, GateState::Unpatched);
        assert_eq!(applied.len(), 3);
        assert_eq!(patched.len(), bin.len());
        assert_eq!(agy_orchestrator_state(&patched), GateState::Patched);
        assert!(
            patched
                .windows(8)
                .any(|w| w == b"\x3a\x85\xe8\xfe\xff\xff\x74\xa6")
        );
        assert!(
            !patched
                .windows(8)
                .any(|w| w == b"\x3a\x85\xf0\xfe\xff\xff\x74\xa6")
        );
    }

    #[test]
    fn ide_and_vscode_modern_loader_transforms() {
        let ide_src = "foo(),resetIsTierGCPTos(),this.abc123.isGoogleInternal&&bar()";
        assert_eq!(ide_main_js_state(ide_src), GateState::Unpatched);
        let (patched, n) = transform_ide_main_js(ide_src).unwrap();
        assert_eq!(n, 1);
        assert!(patched.contains("resetIsTierGCPTos(),true"));
        assert_eq!(ide_main_js_state(&patched), GateState::Patched);

        let modern_ext = concat!(
            "const x={targetPathOverride:o};console.log('[INSTALL] Initializing update check.');",
            "let t=o!=null?o:getDefault(),d=(0,p.dirname)(t);return t;"
        );
        assert_eq!(extension_js_state(modern_ext), GateState::Unpatched);
        let (ext_patched, items) = transform_extension_js(modern_ext).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(extension_js_state(&ext_patched), GateState::Patched);
    }

    #[test]
    fn patch_cache_invalidates_on_file_update() {
        let tmp = TempDir::new().unwrap();
        let js_path = tmp.path().join("main.js");
        std::fs::write(&js_path, "resetIsTierGCPTos(),this.auth.isGoogleInternal").unwrap();

        let mut cache = PatchCache::default();
        let s1 = cache.inspect(TargetKind::Ide, js_path.to_str(), false);
        assert_eq!(s1.eligibility_state, GateState::Unpatched);

        apply_eligibility_patch(TargetKind::Ide, &js_path, false).unwrap();
        let s2 = cache.inspect(TargetKind::Ide, js_path.to_str(), false);
        assert_eq!(s2.eligibility_state, GateState::Patched);

        restore_target(TargetKind::Ide, &js_path).unwrap();
        let s3 = cache.inspect(TargetKind::Ide, js_path.to_str(), false);
        assert_eq!(s3.eligibility_state, GateState::Unpatched);
    }

    #[test]
    fn explicit_missing_path_does_not_fallback_and_restore_validates_backup() {
        let tmp = TempDir::new().unwrap();
        let missing = tmp.path().join("does-not-exist-language_server.exe");
        assert!(discover_target(TargetKind::App, missing.to_str()).is_none());
        assert!(discover_target(TargetKind::Ide, missing.to_str()).is_none());
        assert!(discover_target(TargetKind::Cli, missing.to_str()).is_none());
        assert!(discover_target(TargetKind::VsCode, missing.to_str()).is_none());

        // Restore must reject a stale backup whose size differs from an auto-updated binary.
        let app_bin = tmp.path().join("language_server.exe");
        let mut orig = vec![0x90u8; 32];
        orig.extend_from_slice(b"\x80\x78\x08\x00\x74\x3b\x48\x8b\x54\x24\x70\x48\x89\x50\x60");
        orig.extend_from_slice(&[0x00; 32]);
        std::fs::write(&app_bin, &orig).unwrap();
        apply_eligibility_patch(TargetKind::App, &app_bin, false).unwrap();

        // Simulate an official auto-update growing the binary size.
        let mut updated_release = orig.clone();
        updated_release.extend_from_slice(&[0xCC; 64]);
        std::fs::write(&app_bin, &updated_release).unwrap();
        assert!(restore_target(TargetKind::App, &app_bin).is_err());
        assert!(restore_target_with_force(TargetKind::App, &app_bin, true).is_ok());
    }

    #[test]
    fn anchored_scan_handles_many_false_anchors_fast() {
        // 2 MiB buffer saturated with 6-byte NOP anchor bytes that do not match the full gate.
        let mut buf = Vec::with_capacity(2 * 1024 * 1024);
        for _ in 0..100_000 {
            buf.extend_from_slice(b"\x0f\x1f\x44\x00\x00\x90\xAA\xBB");
        }
        let g = crate::gates::gates();
        let start = std::time::Instant::now();
        let res = g.cli_orch_seen_x64.resolve(&buf);
        assert!(res.is_err());
        assert!(
            start.elapsed().as_secs() < 2,
            "anchored scan took too long: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn multi_site_gate_detects_partial_empty_anchor_safe_and_streaming_compare() {
        let g = crate::gates::gates();
        // Multi-occurrence gate (`cli_gate_x64`) with one patched site and one unpatched site MUST report Partial.
        let mut mixed = vec![0x90u8; 16];
        // Patched CLI_GATE_X64 (offset 9: cmp byte [rax+8], 0 -> test rax, rax; nop)
        mixed.extend_from_slice(
            b"\x48\x85\xc0\x0f\x84\x11\x22\x33\x44\x48\x85\xc0\x90\x0f\x85\x55\x66\x77\x88",
        );
        mixed.extend_from_slice(&[0x00; 16]);
        // Unpatched CLI_GATE_X64
        mixed.extend_from_slice(
            b"\x48\x85\xc0\x0f\x84\x11\x22\x33\x44\x80\x78\x08\x00\x0f\x85\x55\x66\x77\x88",
        );
        let gm = g.cli_x64.resolve(&mixed).unwrap();
        assert_eq!(gm.state, GateState::Partial);
        assert_eq!(gm.offsets.len(), 1);

        // Empty anchor must never panic or loop infinitely.
        let dummy_re = regex::bytes::Regex::new("(?s-u)^hello").unwrap();
        assert!(crate::scan::find_anchored(b"hello world", &dummy_re, &[], 0).is_empty());

        // Streaming file comparator checks equality accurately across chunk boundaries.
        let tmp = TempDir::new().unwrap();
        let f1 = tmp.path().join("a.bin");
        let f2 = tmp.path().join("b.bin");
        let f3 = tmp.path().join("c.bin");
        let payload = vec![0x5Au8; 150_000];
        std::fs::write(&f1, &payload).unwrap();
        std::fs::write(&f2, &payload).unwrap();
        let mut diff = payload;
        diff[140_000] = 0xAA;
        std::fs::write(&f3, &diff).unwrap();
        assert!(crate::atomic::files_equal_streaming(&f1, &f2).unwrap());
        assert!(!crate::atomic::files_equal_streaming(&f1, &f3).unwrap());
    }
}
