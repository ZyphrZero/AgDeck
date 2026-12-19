pub mod arch;
pub mod arm64_codec;
pub mod atomic;
pub mod cache;
pub mod diagnose;
pub mod discovery;
pub mod error;
pub mod gates;
pub mod image;
pub mod pclntab;
pub mod scan;
pub mod semantic;
pub mod targets;
pub mod zip_patch;

pub use cache::PatchCache;
pub use diagnose::{
    BinaryRole, GateDiagnostic, GateSiteDiagnostic, ImageDiagnostic, PclntabDiagnostic,
    SectionDiagnostic, SymbolDiagnostic, TargetDiagnosis, diagnose_binary_bytes, diagnose_target,
    diagnose_target_at,
};
pub use discovery::TargetKind;
pub use error::{PatchError, Result};
pub use scan::{GateState, ResolutionPath};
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
        bin[offset..offset + unpatched.fix.len()].copy_from_slice(&unpatched.fix);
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
        bin[offset..offset + unpatched.fix.len()].copy_from_slice(&unpatched.fix);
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
        bin[offset..offset + unpatched.fix.len()].copy_from_slice(&unpatched.fix);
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

    fn build_synthetic_gopclntab(
        min_lc: u8,
        hdr_text_start: u64,
        funcs: &[(&str, &[u8])],
    ) -> (Vec<u8>, Vec<u8>) {
        let mut code = Vec::new();
        let mut entries: Vec<(u32, i32)> = Vec::with_capacity(funcs.len());
        let mut funcnames = Vec::new();

        for &(name, body) in funcs {
            while code.len() % 16 != 0 {
                if min_lc == 4 {
                    code.extend_from_slice(&0xD503_201Fu32.to_le_bytes());
                } else {
                    code.push(0x90);
                }
            }
            let entry_off = code.len() as u32;
            code.extend_from_slice(body);
            let name_off = funcnames.len() as i32;
            funcnames.extend_from_slice(name.as_bytes());
            funcnames.push(0);
            entries.push((entry_off, name_off));
        }
        while code.len() % 16 != 0 {
            if min_lc == 4 {
                code.extend_from_slice(&0xD503_201Fu32.to_le_bytes());
            } else {
                code.push(0x90);
            }
        }
        let sentinel_end = code.len() as u32;

        let nfunc = entries.len();
        let funcname_rel = 0x48usize;
        let cu_rel = (funcname_rel + funcnames.len() + 7) & !7;
        let pcln_rel = cu_rel + 16;
        let ftab_size = (nfunc + 1) * 8;
        let total_pcln = pcln_rel + ftab_size + nfunc * 16;

        let mut pcln = vec![0u8; total_pcln];
        pcln[0..4].copy_from_slice(&0xFFFF_FFF1u32.to_le_bytes());
        pcln[4..8].copy_from_slice(&[0, 0, min_lc, 8]);
        pcln[8..16].copy_from_slice(&(nfunc as u64).to_le_bytes());
        pcln[16..24].copy_from_slice(&1u64.to_le_bytes());
        pcln[24..32].copy_from_slice(&hdr_text_start.to_le_bytes());
        pcln[32..40].copy_from_slice(&(funcname_rel as u64).to_le_bytes());
        pcln[40..48].copy_from_slice(&(cu_rel as u64).to_le_bytes());
        pcln[48..56].copy_from_slice(&(cu_rel as u64).to_le_bytes());
        pcln[56..64].copy_from_slice(&(cu_rel as u64).to_le_bytes());
        pcln[64..72].copy_from_slice(&(pcln_rel as u64).to_le_bytes());
        pcln[funcname_rel..funcname_rel + funcnames.len()].copy_from_slice(&funcnames);

        for (i, &(eoff, noff)) in entries.iter().enumerate() {
            let funcoff = (ftab_size + i * 16) as u32;
            let ftab_pos = pcln_rel + i * 8;
            pcln[ftab_pos..ftab_pos + 4].copy_from_slice(&eoff.to_le_bytes());
            pcln[ftab_pos + 4..ftab_pos + 8].copy_from_slice(&funcoff.to_le_bytes());

            let fn_pos = pcln_rel + funcoff as usize;
            pcln[fn_pos..fn_pos + 4].copy_from_slice(&eoff.to_le_bytes());
            pcln[fn_pos + 4..fn_pos + 8].copy_from_slice(&noff.to_le_bytes());
        }
        let sent_pos = pcln_rel + nfunc * 8;
        pcln[sent_pos..sent_pos + 4].copy_from_slice(&sentinel_end.to_le_bytes());

        (code, pcln)
    }

    #[test]
    fn pe64_pclntab_moduledata_and_large_frame_elig_error_roundtrip() {
        // Store decoy EligibilityError (must NEVER be touched!)
        let store_elig_decoy: &[u8] = b"\x49\x3b\x66\x10\x0f\x86\x40\x00\x00\x00\x55\x48\x89\xe5\x48\x83\xec\x20\x48\x8b\x48\x30\xc3";
        // Unrelated function holding a decoy MANAGER_AUTH_X64_SIG (must be ignored by pclntab scoping!)
        let unrelated_decoy: &[u8] =
            b"\x80\x78\x08\x00\x74\x47\x48\x8b\x94\x24\x88\x00\x00\x00\x48\x89\x50\x60\xc3";
        // Real PersonalAuthValidator.Validate
        let personal_auth: &[u8] =
            b"\x90\x90\x80\x78\x08\x00\x74\x47\x48\x8b\x94\x24\x88\x00\x00\x00\x48\x89\x50\x60\xc3";
        // Real AuthStatus.EligibilityError using a 7-byte disp32 `sub rsp, 0x120` (`48 81 ec 20 01 00 00`)
        // that does NOT match the legacy `\x48\x83\xec.` static regex -> requires `PclntabEntry`!
        let auth_status_elig_err: &[u8] = b"\x49\x3b\x66\x10\x0f\x86\x82\x03\x00\x00\x55\x48\x89\xe5\x48\x81\xec\x20\x01\x00\x00\x48\x85\xc0\x0f\x84\x6b\x03\x00\x00\x48\x8b\x48\x30\x90\x48\x85\xc9\x0f\x84\x5d\x03\x00\x00\xc3";
        // Real IneligibilityFromResult (padded x64)
        let inelig_from_res: &[u8] =
            b"\x48\x85\xc0\x0f\x84\xbb\x01\x00\x00\x80\x78\x08\x00\x0f\x1f\x40\x00\x0f\x85\xad\x01\x00\x00\x48\x8b\x48\x50\xc3";
        // Real handleAuthResult closure shifted to `.func2`
        let handle_closure_func2: &[u8] =
            b"\x48\x85\xc9\x0f\x84\xd0\x01\x00\x00\x80\x79\x08\x00\x0f\x85\xc6\x01\x00\x00\x48\x89\xc8\xc3";

        let funcs = [
            ("jetski/other.Decoy", unrelated_decoy),
            (
                "google3/third_party/jetski/cli/store/store.(*Store).EligibilityError",
                store_elig_decoy,
            ),
            (
                "google3/third_party/jetski/language_server/auth_client/authclient.(*PersonalAuthValidator).Validate",
                personal_auth,
            ),
            (
                "google3/third_party/jetski/cli/backend/backend.(*AuthStatus).EligibilityError",
                auth_status_elig_err,
            ),
            (
                "google3/third_party/jetski/cli/backend/backend.IneligibilityFromResult",
                inelig_from_res,
            ),
            (
                "google3/third_party/jetski/cli/backend/backend.(*ServerBackend).handleAuthResult.func2",
                handle_closure_func2,
            ),
        ];

        // `hdr_text_start = 0` forces Tier-2 `moduledata` resolution!
        let (code, pcln) = build_synthetic_gopclntab(1, 0, &funcs);

        let image_base: u64 = 0x1_4000_0000;
        let text_off = 0x600usize;
        let text_rva = 0x1000u32;
        let text_va = image_base + u64::from(text_rva);
        let text_raw_sz = (code.len() + 0x1FF) & !0x1FF;

        let mut rdata = Vec::new();
        // Plant a decoy `CLI_GATE_X64_RCX` byte sequence inside `.rdata` (must never be touched!).
        rdata.extend_from_slice(handle_closure_func2);
        while rdata.len() % 16 != 0 {
            rdata.push(0);
        }
        let pcln_rel_in_rdata = rdata.len();
        rdata.extend_from_slice(&pcln);
        let rdata_off = text_off + text_raw_sz;
        let rdata_rva = text_rva + ((text_raw_sz as u32 + 0xFFF) & !0xFFF);
        let rdata_va = image_base + u64::from(rdata_rva);
        let rdata_raw_sz = (rdata.len() + 0x1FF) & !0x1FF;

        // Build `runtime.firstmoduledata` in `.data` pointing to `pcHeader` VA.
        let pch_va = rdata_va + pcln_rel_in_rdata as u64;
        let mut data_sec = vec![0u8; 0x200];
        data_sec[0..8].copy_from_slice(&pch_va.to_le_bytes());
        data_sec[8..16].copy_from_slice(&(pch_va + 0x48).to_le_bytes());
        data_sec[136..144].copy_from_slice(&((funcs.len() + 1) as u64).to_le_bytes());
        data_sec[160..168].copy_from_slice(&text_va.to_le_bytes());
        data_sec[168..176].copy_from_slice(&(text_va + code.len() as u64).to_le_bytes());
        let data_off = rdata_off + rdata_raw_sz;
        let data_rva = rdata_rva + ((rdata_raw_sz as u32 + 0xFFF) & !0xFFF);

        let mut pe = vec![0u8; data_off + data_sec.len()];
        pe[0..2].copy_from_slice(b"MZ");
        let pe_off = 0x80usize;
        pe[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        pe[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        pe[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[pe_off + 6..pe_off + 8].copy_from_slice(&3u16.to_le_bytes());
        let opt_sz = 240u16;
        pe[pe_off + 20..pe_off + 22].copy_from_slice(&opt_sz.to_le_bytes());
        let opt_off = pe_off + 24;
        pe[opt_off..opt_off + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        pe[opt_off + 24..opt_off + 32].copy_from_slice(&image_base.to_le_bytes());

        let sec_off = opt_off + opt_sz as usize;
        let write_sec = |buf: &mut [u8],
                         idx: usize,
                         name: &[u8],
                         rva: u32,
                         rsz: usize,
                         roff: usize,
                         ch: u32| {
            let o = sec_off + idx * 40;
            buf[o..o + name.len()].copy_from_slice(name);
            buf[o + 8..o + 12].copy_from_slice(&(rsz as u32).to_le_bytes());
            buf[o + 12..o + 16].copy_from_slice(&rva.to_le_bytes());
            buf[o + 16..o + 20].copy_from_slice(&(rsz as u32).to_le_bytes());
            buf[o + 20..o + 24].copy_from_slice(&(roff as u32).to_le_bytes());
            buf[o + 36..o + 40].copy_from_slice(&ch.to_le_bytes());
        };
        write_sec(
            &mut pe,
            0,
            b".text",
            text_rva,
            text_raw_sz,
            text_off,
            0x6000_0020,
        );
        write_sec(
            &mut pe,
            1,
            b".rdata",
            rdata_rva,
            rdata_raw_sz,
            rdata_off,
            0x4000_0040,
        );
        write_sec(
            &mut pe,
            2,
            b".data",
            data_rva,
            data_sec.len(),
            data_off,
            0xC000_0040,
        );

        pe[text_off..text_off + code.len()].copy_from_slice(&code);
        pe[rdata_off..rdata_off + rdata.len()].copy_from_slice(&rdata);
        pe[data_off..data_off + data_sec.len()].copy_from_slice(&data_sec);

        let (elig, orch, imgs, gdiags) = diagnose_binary_bytes(
            BinaryRole::StandaloneCli,
            std::path::Path::new("synthetic_agy.exe"),
            &pe,
        );
        assert_eq!(elig, GateState::Unpatched);
        assert_eq!(orch, GateState::NotApplicable);
        assert_eq!(imgs.len(), 1);
        let pcln_diag = imgs[0].pclntab.as_ref().expect("pclntab should parse");
        assert_eq!(pcln_diag.text_start_source, "moduledata");
        assert_eq!(pcln_diag.text_start_va, text_va);
        assert!(
            gdiags
                .iter()
                .any(|g| g.desc == "eligibility error nil (x64)" && g.resolution == "pclntab_entry")
        );

        let (patched, prev, applied) = transform_agy_eligibility(&pe, false).unwrap();
        assert_eq!(prev, GateState::Unpatched);
        assert_eq!(applied.len(), 4);
        assert_eq!(patched.len(), pe.len());
        // Decoy functions at start of `.text` and decoy bytes in `.rdata` MUST remain untouched!
        assert_eq!(
            &patched[text_off..text_off + 64],
            &pe[text_off..text_off + 64]
        );
        assert_eq!(
            &patched[rdata_off..rdata_off + rdata.len()],
            &pe[rdata_off..rdata_off + rdata.len()]
        );

        let (elig_after, _, _, gdiags_after) = diagnose_binary_bytes(
            BinaryRole::StandaloneCli,
            std::path::Path::new("synthetic_agy.exe"),
            &patched,
        );
        assert_eq!(elig_after, GateState::Patched);
        assert!(
            gdiags_after
                .iter()
                .filter(|g| g.category == "eligibility" || g.category == "embedded_auth")
                .all(|g| g.state == GateState::Patched)
        );
    }

    #[test]
    fn macho_fat_arm64_gopclntab_section_and_entry_resolution() {
        let arm64_auth: &[u8] =
            b"\x64\x20\x40\x39\xa4\x01\x00\x36\xe4\x17\x4a\xa9\x64\x14\x06\xa9\xc0\x03\x5f\xd6";
        let arm64_cli_w8: &[u8] =
            b"\x60\x01\x00\xb4\x08\x20\x40\x39\x88\x00\x00\x37\x08\xa4\x44\xa9\xc0\x03\x5f\xd6";
        // ARM64 EligibilityError with non-standard frame setup + `ldp x8, x9, [x0, #0x30]` (`08 24 43 a9`)
        let mut arm64_elig_err = Vec::new();
        arm64_elig_err.extend_from_slice(&[
            0x90, 0x0b, 0x40, 0xf9, // ldr x16, [x28, #0x10]
            0xff, 0x63, 0x30, 0xeb, // cmp sp, x16
            0x49, 0x01, 0x00, 0x54, // b.ls morestack
            0xff, 0x83, 0x04, 0xd1, // sub sp, sp, #0x120 (custom frame size!)
            0x60, 0x00, 0x00, 0xb4, // cbz x0, nil
            0x08, 0x24, 0x43, 0xa9, // ldp x8, x9, [x0, #0x30]
            0x1f, 0x20, 0x03, 0xd5, // nop
            0xc0, 0x03, 0x5f, 0xd6, // ret
        ]);

        let text_va = 0x1_0000_1000u64;
        let funcs = [
            (
                "google3/third_party/jetski/language_server/auth_client/authclient.(*PersonalAuthValidator).Validate",
                arm64_auth,
            ),
            (
                "google3/third_party/jetski/cli/backend/backend.IneligibilityFromResult",
                arm64_cli_w8,
            ),
            (
                "google3/third_party/jetski/cli/backend/backend.(*AuthStatus).EligibilityError",
                arm64_elig_err.as_slice(),
            ),
        ];
        let (code, pcln) = build_synthetic_gopclntab(4, text_va, &funcs);

        let text_off = 0x1000usize;
        let pcln_off = (text_off + code.len() + 0xFFF) & !0xFFF;
        let pcln_va = 0x1_0000_0000u64 + pcln_off as u64;
        let mut macho = vec![0u8; pcln_off + pcln.len()];
        macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
        macho[16..20].copy_from_slice(&1u32.to_le_bytes());
        let cmdsize = 72u32 + 2 * 80;
        macho[20..24].copy_from_slice(&cmdsize.to_le_bytes());

        let lc = 32usize;
        macho[lc..lc + 4].copy_from_slice(&0x19u32.to_le_bytes());
        macho[lc + 4..lc + 8].copy_from_slice(&cmdsize.to_le_bytes());
        macho[lc + 64..lc + 68].copy_from_slice(&2u32.to_le_bytes());

        let s0 = lc + 72;
        macho[s0..s0 + 6].copy_from_slice(b"__text");
        macho[s0 + 32..s0 + 40].copy_from_slice(&text_va.to_le_bytes());
        macho[s0 + 40..s0 + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
        macho[s0 + 48..s0 + 52].copy_from_slice(&(text_off as u32).to_le_bytes());
        macho[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());

        let s1 = s0 + 80;
        macho[s1..s1 + 11].copy_from_slice(b"__gopclntab");
        macho[s1 + 32..s1 + 40].copy_from_slice(&pcln_va.to_le_bytes());
        macho[s1 + 40..s1 + 48].copy_from_slice(&(pcln.len() as u64).to_le_bytes());
        macho[s1 + 48..s1 + 52].copy_from_slice(&(pcln_off as u32).to_le_bytes());

        macho[text_off..text_off + code.len()].copy_from_slice(&code);
        macho[pcln_off..pcln_off + pcln.len()].copy_from_slice(&pcln);

        // Wrap in a Universal/Fat container (0xCAFEBABE).
        let slice_off = 0x1000usize;
        let mut fat = vec![0u8; slice_off + macho.len()];
        fat[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat[8..12].copy_from_slice(&0x0100_000Cu32.to_be_bytes());
        fat[16..20].copy_from_slice(&(slice_off as u32).to_be_bytes());
        fat[20..24].copy_from_slice(&(macho.len() as u32).to_be_bytes());
        fat[slice_off..slice_off + macho.len()].copy_from_slice(&macho);

        assert_eq!(
            crate::arch::detect_binary_arch(&fat),
            Some(crate::arch::BinaryArch::Arm64)
        );

        let (patched, prev, applied) = transform_agy_eligibility(&fat, false).unwrap();
        assert_eq!(prev, GateState::Unpatched);
        assert_eq!(applied.len(), 3);
        assert_eq!(inspect_agy_bytes(&patched).0, GateState::Patched);

        let (elig, _, imgs, gdiags) = diagnose_binary_bytes(
            BinaryRole::StandaloneCli,
            std::path::Path::new("agy_mac_universal"),
            &patched,
        );
        assert_eq!(elig, GateState::Patched);
        assert_eq!(imgs[0].format, "macho_fat64");
        assert_eq!(
            imgs[0].pclntab.as_ref().unwrap().text_start_source,
            "pc_header"
        );
        assert!(
            gdiags
                .iter()
                .any(|g| g.desc == "eligibility error nil (arm64)"
                    && g.resolution == "pclntab_entry")
        );
    }

    #[test]
    fn elf64_exec_fallback_locates_renamed_symbol_and_diagnoses_partial_orch_group() {
        // Manager gate placed in a renamed function (testing `.text` fallback + reverse pclntab symbol attribution).
        let renamed_auth: &[u8] =
            b"\x90\x90\x90\x90\x80\x78\x08\x00\x74\x47\x48\x8b\x94\x24\x88\x00\x00\x00\x48\x89\x50\x60\xc3";
        // Partial Orchestrator function: `head` and `seen` match 1.5.31+, `cmp` stack slot drifted to `0x999` (miss).
        let mut drifted_orch = Vec::new();
        drifted_orch.extend_from_slice(
            b"\x48\x89\xda\x31\xff\xeb\x07\x48\x83\xc3\x10\x48\xff\xc7\x48\x39\xf9\x0f\x8e\x4f\x06\x00\x00\x48\x89\xbc\x24\x88\x01\x00\x00",
        );
        drifted_orch.extend_from_slice(&[0x90; 16]);
        drifted_orch.extend_from_slice(
            b"\x49\xc7\xc3\xff\xff\xff\xff\x4d\x85\xdb\x41\x0f\x9d\xc3\x45\x84\xdb\x0f\x85\xc0\xfe\xff\xff\x4c\x8b\x18\x4c\x8b\x60\x08",
        );
        drifted_orch.extend_from_slice(b"\xc3");

        let text_va = 0x40_1000u64;
        let funcs = [
            ("jetski/authv2.checkPersonal", renamed_auth),
            (
                "google3/third_party/jetski/cli/store/store.newOrchestratorRole",
                drifted_orch.as_slice(),
            ),
        ];
        let (code, pcln) = build_synthetic_gopclntab(1, text_va, &funcs);

        let shstrtab = b"\0.text\0.gopclntab\0.shstrtab\0";
        let text_off = 0x1000usize;
        let pcln_off = (text_off + code.len() + 0xFF) & !0xFF;
        let pcln_va = 0x40_0000u64 + pcln_off as u64;
        let str_off = pcln_off + pcln.len();
        let shoff = (str_off + shstrtab.len() + 15) & !15;

        let mut elf = vec![0u8; shoff + 4 * 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        elf[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        elf[0x3C..0x3E].copy_from_slice(&4u16.to_le_bytes());
        elf[0x3E..0x40].copy_from_slice(&3u16.to_le_bytes());

        let write_sh = |buf: &mut [u8],
                        idx: usize,
                        name_off: u32,
                        stype: u32,
                        flags: u64,
                        va: u64,
                        foff: usize,
                        sz: usize| {
            let o = shoff + idx * 64;
            buf[o..o + 4].copy_from_slice(&name_off.to_le_bytes());
            buf[o + 4..o + 8].copy_from_slice(&stype.to_le_bytes());
            buf[o + 8..o + 16].copy_from_slice(&flags.to_le_bytes());
            buf[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
            buf[o + 24..o + 32].copy_from_slice(&(foff as u64).to_le_bytes());
            buf[o + 32..o + 40].copy_from_slice(&(sz as u64).to_le_bytes());
        };
        write_sh(&mut elf, 1, 1, 1, 0x6, text_va, text_off, code.len());
        write_sh(&mut elf, 2, 7, 1, 0x2, pcln_va, pcln_off, pcln.len());
        write_sh(&mut elf, 3, 18, 3, 0x0, 0, str_off, shstrtab.len());

        elf[text_off..text_off + code.len()].copy_from_slice(&code);
        elf[pcln_off..pcln_off + pcln.len()].copy_from_slice(&pcln);
        elf[str_off..str_off + shstrtab.len()].copy_from_slice(shstrtab);

        // App diagnosis should fall back to `.text` scan and attribute the hit to `jetski/authv2.checkPersonal+0x4`.
        let (app_elig, _, _, app_gates) = diagnose_binary_bytes(
            BinaryRole::AppManager,
            std::path::Path::new("language_server"),
            &elf,
        );
        assert_eq!(app_elig, GateState::Unpatched);
        let auth_diag = app_gates
            .iter()
            .find(|g| g.category == "eligibility")
            .unwrap();
        assert_eq!(auth_diag.resolution, "exec_section_scan");
        assert_eq!(
            auth_diag.sites[0].containing_func.as_deref(),
            Some("jetski/authv2.checkPersonal+0x4")
        );

        // CLI Orchestrator diagnosis should surface the 2/3 partial AtomicGroup mismatch cleanly.
        let (_, cli_orch, _, cli_gates) =
            diagnose_binary_bytes(BinaryRole::StandaloneCli, std::path::Path::new("agy"), &elf);
        assert_eq!(cli_orch, GateState::Unknown);
        assert!(cli_gates.iter().any(|g| {
            g.category == "orchestrator"
                && g.resolution == "partial_atomic_group"
                && g.detail
                    .as_deref()
                    .is_some_and(|d| d.contains("incomplete (2/3)"))
        }));
    }

    fn emit_x64(buf: &mut Vec<u8>, base_ip: u64, ins: iced_x86::Instruction) {
        let ip = base_ip + buf.len() as u64;
        let mut enc = iced_x86::Encoder::new(64);
        enc.encode(&ins, ip).expect("valid synthetic x64 insn");
        buf.extend_from_slice(&enc.take_buffer());
    }

    fn assemble_x64(base_ip: u64, insns: &[iced_x86::Instruction]) -> Vec<u8> {
        let mut out = Vec::new();
        for &ins in insns {
            emit_x64(&mut out, base_ip, ins);
        }
        out
    }

    fn wrap_synthetic_elf64_with_pclntab(
        is_arm64: bool,
        text_va: u64,
        funcs: &[(&str, &[u8])],
    ) -> Vec<u8> {
        let min_lc = if is_arm64 { 4 } else { 1 };
        let (code, pcln) = build_synthetic_gopclntab(min_lc, text_va, funcs);
        let shstrtab = b"\0.text\0.gopclntab\0.shstrtab\0";
        let text_off = 0x1000usize;
        let pcln_off = (text_off + code.len() + 0xFF) & !0xFF;
        let pcln_va = (text_va & !0xFFFF) + pcln_off as u64;
        let str_off = pcln_off + pcln.len();
        let shoff = (str_off + shstrtab.len() + 15) & !15;

        let mut elf = vec![0u8; shoff + 4 * 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        let mach: u16 = if is_arm64 { 183 } else { 62 };
        elf[0x12..0x14].copy_from_slice(&mach.to_le_bytes());
        elf[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        elf[0x3C..0x3E].copy_from_slice(&4u16.to_le_bytes());
        elf[0x3E..0x40].copy_from_slice(&3u16.to_le_bytes());

        let write_sh = |buf: &mut [u8],
                        idx: usize,
                        name_off: u32,
                        stype: u32,
                        flags: u64,
                        va: u64,
                        foff: usize,
                        sz: usize| {
            let o = shoff + idx * 64;
            buf[o..o + 4].copy_from_slice(&name_off.to_le_bytes());
            buf[o + 4..o + 8].copy_from_slice(&stype.to_le_bytes());
            buf[o + 8..o + 16].copy_from_slice(&flags.to_le_bytes());
            buf[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
            buf[o + 24..o + 32].copy_from_slice(&(foff as u64).to_le_bytes());
            buf[o + 32..o + 40].copy_from_slice(&(sz as u64).to_le_bytes());
        };
        write_sh(&mut elf, 1, 1, 1, 0x6, text_va, text_off, code.len());
        write_sh(&mut elf, 2, 7, 1, 0x2, pcln_va, pcln_off, pcln.len());
        write_sh(&mut elf, 3, 18, 3, 0x0, 0, str_off, shstrtab.len());

        elf[text_off..text_off + code.len()].copy_from_slice(&code);
        elf[pcln_off..pcln_off + pcln.len()].copy_from_slice(&pcln);
        elf[str_off..str_off + shstrtab.len()].copy_from_slice(shstrtab);
        elf
    }

    #[test]
    fn semantic_x64_handles_drifted_registers_near_branch_and_custom_orchestrator_frame() {
        use iced_x86::{Code, Instruction, MemoryOperand, Register};

        let text_va = 0x40_1000u64;
        // 0. `runtime.memequal` at offset 0 (`VA = text_va`)
        let memequal_fn = assemble_x64(text_va, &[Instruction::with(Code::Retnq)]);

        // 1. `PersonalAuthValidator.Validate` using `R13` + 6-byte near `je` (`Code::Je_rel32_64`)
        let auth_base = text_va + 0x10;
        let auth_fn = assemble_x64(
            auth_base,
            &[
                Instruction::with2(
                    Code::Cmp_rm8_imm8,
                    MemoryOperand::with_base_displ(Register::R13, 8),
                    0u32,
                )
                .unwrap(),
                Instruction::with_branch(Code::Je_rel32_64, auth_base + 0x16).unwrap(),
                Instruction::with2(
                    Code::Mov_rm64_r64,
                    MemoryOperand::with_base_displ(Register::R13, 0x60),
                    Register::RDX,
                )
                .unwrap(),
                Instruction::with(Code::Retnq),
            ],
        );

        // 2. `IneligibilityFromResult` using `R9` + alignment NOP
        let inelig_base = auth_base + ((auth_fn.len() + 15) & !15) as u64;
        let inelig_fn = assemble_x64(
            inelig_base,
            &[
                Instruction::with2(Code::Test_rm64_r64, Register::R9, Register::R9).unwrap(),
                Instruction::with_branch(Code::Je_rel32_64, inelig_base + 0x18).unwrap(),
                Instruction::with2(
                    Code::Cmp_rm8_imm8,
                    MemoryOperand::with_base_displ(Register::R9, 8),
                    0u32,
                )
                .unwrap(),
                Instruction::with(Code::Nopd),
                Instruction::with_branch(Code::Jne_rel32_64, inelig_base + 0x18).unwrap(),
                Instruction::with(Code::Retnq),
            ],
        );

        // 3. `handleAuthResult.func3` using `RBX`
        let closure_base = inelig_base + ((inelig_fn.len() + 15) & !15) as u64;
        let closure_fn = assemble_x64(
            closure_base,
            &[
                Instruction::with2(Code::Test_rm64_r64, Register::RBX, Register::RBX).unwrap(),
                Instruction::with_branch(Code::Je_rel32_64, closure_base + 0x16).unwrap(),
                Instruction::with2(
                    Code::Cmp_rm8_imm8,
                    MemoryOperand::with_base_displ(Register::RBX, 8),
                    0u32,
                )
                .unwrap(),
                Instruction::with_branch(Code::Jne_rel32_64, closure_base + 0x16).unwrap(),
                Instruction::with(Code::Retnq),
            ],
        );

        // 4. `store.newOrchestratorRole` with novel frame `0x340`, loop index `R10` spilled at `[rsp+0x1f0]`
        // (`rbp_disp = 0x1f0 - 0x340 = -0x150`), and count register `R8`.
        let orch_base = closure_base + ((closure_fn.len() + 15) & !15) as u64;
        let mut orch_fn = Vec::new();
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with1(Code::Push_r64, Register::RBP).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with2(Code::Mov_r64_rm64, Register::RBP, Register::RSP).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with2(Code::Sub_rm64_imm32, Register::RSP, 0x340).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with2(Code::Xor_r32_rm32, Register::R10D, Register::R10D).unwrap(),
        );
        let jmp_ip = orch_base + orch_fn.len() as u64;
        // `jmp short +7` over `add rbx, 0x10` (4B) + `inc r10` (3B)
        let latch_va = jmp_ip + 2;
        let cmp_va = latch_va + 7;
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with_branch(Code::Jmp_rel8_64, cmp_va).unwrap(),
        );
        assert_eq!(orch_base + orch_fn.len() as u64, latch_va);
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with2(Code::Add_rm64_imm8, Register::RBX, 0x10).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with1(Code::Inc_rm64, Register::R10).unwrap(),
        );
        assert_eq!(orch_base + orch_fn.len() as u64, cmp_va);
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with2(Code::Cmp_r64_rm64, Register::R8, Register::R10).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with_branch(Code::Jle_rel32_64, orch_base + 0x120).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with2(
                Code::Mov_rm64_r64,
                MemoryOperand::with_base_displ(Register::RSP, 0x1F0),
                Register::R10,
            )
            .unwrap(),
        );
        // Seen dedup check jumping back to `latch_va`
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with2(Code::Test_rm64_r64, Register::R11, Register::R11).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with1(Code::Setg_rm8, Register::R11L).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with2(Code::Test_rm8_r8, Register::R11L, Register::R11L).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with_branch(Code::Jne_rel32_64, latch_va).unwrap(),
        );
        // Inner-loop continue target
        let inner_continue_va = orch_base + orch_fn.len() as u64;
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with1(Code::Inc_rm64, Register::RCX).unwrap(),
        );
        // Earlier `je inner_continue_va` within `rel8` reach (`[-128, +127]`)
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with2(Code::Test_rm8_r8, Register::AL, Register::AL).unwrap(),
        );
        let tramp_va = orch_base + orch_fn.len() as u64;
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with_branch(Code::Je_rel32_64, inner_continue_va).unwrap(),
        );
        assert!(inner_continue_va < tramp_va);
        // Call `runtime.memequal` (`text_va`), then `test al, al; je inner_continue_va`
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with_branch(Code::Call_rel32_64, text_va).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with2(Code::Test_rm8_r8, Register::AL, Register::AL).unwrap(),
        );
        emit_x64(
            &mut orch_fn,
            orch_base,
            Instruction::with_branch(Code::Je_rel32_64, inner_continue_va).unwrap(),
        );
        while orch_fn.len() < 0x120 {
            orch_fn.push(0x90);
        }
        emit_x64(&mut orch_fn, orch_base, Instruction::with(Code::Retnq));

        let funcs = [
            ("runtime.memequal", memequal_fn.as_slice()),
            (
                "google3/third_party/jetski/language_server/auth_client/authclient.(*PersonalAuthValidator).Validate",
                auth_fn.as_slice(),
            ),
            (
                "google3/third_party/jetski/cli/backend/backend.IneligibilityFromResult",
                inelig_fn.as_slice(),
            ),
            (
                "google3/third_party/jetski/cli/backend/backend.(*ServerBackend).handleAuthResult.func3",
                closure_fn.as_slice(),
            ),
            (
                "google3/third_party/jetski/cli/store/store.newOrchestratorRole",
                orch_fn.as_slice(),
            ),
        ];
        let elf = wrap_synthetic_elf64_with_pclntab(false, text_va, &funcs);

        assert_eq!(
            inspect_agy_bytes(&elf),
            (GateState::Unpatched, GateState::Unpatched)
        );
        let (bin_elig, prev_e, applied_e) = transform_agy_eligibility(&elf, false).unwrap();
        assert_eq!(prev_e, GateState::Unpatched);
        assert_eq!(applied_e.len(), 3);

        let (bin_both, prev_o, applied_o) = transform_agy_orchestrator(&bin_elig).unwrap();
        assert_eq!(prev_o, GateState::Unpatched);
        assert_eq!(applied_o.len(), 3);
        assert_eq!(bin_both.len(), elf.len());
        assert_eq!(
            inspect_agy_bytes(&bin_both),
            (GateState::Patched, GateState::Patched)
        );

        // Verify `cmp al, [rbp - 0x150]` (`3a 85 b0 fe ff ff`) was dynamically synthesized!
        let expected_disp = (-0x150i32).to_le_bytes();
        assert!(
            bin_both
                .windows(6)
                .any(|w| w[0] == 0x3A && w[1] == 0x85 && w[2..6] == expected_disp)
        );

        let (d_elig, d_orch, _, gdiags) = diagnose_binary_bytes(
            BinaryRole::StandaloneCli,
            std::path::Path::new("agy_novel_x64"),
            &bin_both,
        );
        assert_eq!(d_elig, GateState::Patched);
        assert_eq!(d_orch, GateState::Patched);
        assert!(
            gdiags
                .iter()
                .filter(|g| g.category != "embedded_ui_zip")
                .all(|g| g.resolution == "semantic_disasm")
        );
    }

    #[test]
    fn semantic_arm64_handles_drifted_registers_and_interior_branch_guard() {
        use crate::arm64_codec::{encode_movz_w, encode_strb_uimm};

        let enc_ldrb = |rt: u32, rn: u32, off: u32| -> [u8; 4] {
            (0x3940_0000u32 | (off << 10) | (rn << 5) | rt).to_le_bytes()
        };
        let enc_tbz = |rt: u32, is_nz: bool, imm_words: i32| -> [u8; 4] {
            let nz = if is_nz { 1u32 << 24 } else { 0 };
            let imm14 = (imm_words as u32) & 0x3FFF;
            (0x3600_0000u32 | nz | (imm14 << 5) | rt).to_le_bytes()
        };
        let enc_cbz_x = |rt: u32, imm_words: i32| -> [u8; 4] {
            let imm19 = (imm_words as u32) & 0x7_FFFF;
            (0xB400_0000u32 | (imm19 << 5) | rt).to_le_bytes()
        };
        let enc_stp_x = |rt1: u32, rt2: u32, rn: u32, off_bytes: i32| -> [u8; 4] {
            let imm7 = ((off_bytes / 8) as u32) & 0x7F;
            (0xA900_0000u32 | (imm7 << 15) | (rt2 << 10) | (rn << 5) | rt1).to_le_bytes()
        };
        let enc_b = |imm_words: i32| -> [u8; 4] {
            (0x1400_0000u32 | ((imm_words as u32) & 0x03FF_FFFF)).to_le_bytes()
        };
        let nop = 0xD503_201Fu32.to_le_bytes();
        let ret = 0xD65F_03C0u32.to_le_bytes();

        // 1. Novel ARM64 registers: `ldrb w11, [x19, #8]; tbz w11, #0, +12; stp x10, x11, [x19, #0x60]; ret`
        let mut auth_arm = Vec::new();
        auth_arm.extend_from_slice(&enc_ldrb(11, 19, 8));
        auth_arm.extend_from_slice(&enc_tbz(11, false, 3));
        auth_arm.extend_from_slice(&enc_stp_x(10, 11, 19, 0x60));
        auth_arm.extend_from_slice(&ret);

        // 2. Novel ARM64 CLI registers + NOP padding: `cbz x20, +16; nop; ldrb w15, [x20, #8]; tbnz w15, #0, +8; ret`
        let mut cli_arm = Vec::new();
        cli_arm.extend_from_slice(&enc_cbz_x(20, 4));
        cli_arm.extend_from_slice(&nop);
        cli_arm.extend_from_slice(&enc_ldrb(15, 20, 8));
        cli_arm.extend_from_slice(&enc_tbz(15, true, 2));
        cli_arm.extend_from_slice(&ret);

        let text_va = 0x40_1000u64;
        let funcs = [
            (
                "google3/third_party/jetski/language_server/auth_client/authclient.(*PersonalAuthValidator).Validate",
                auth_arm.as_slice(),
            ),
            (
                "google3/third_party/jetski/cli/backend/backend.IneligibilityFromResult",
                cli_arm.as_slice(),
            ),
        ];
        let elf = wrap_synthetic_elf64_with_pclntab(true, text_va, &funcs);
        assert_eq!(inspect_agy_bytes(&elf).0, GateState::Unpatched);

        let (patched, prev, applied) = transform_agy_eligibility(&elf, false).unwrap();
        assert_eq!(prev, GateState::Unpatched);
        assert_eq!(applied.len(), 2);
        assert_eq!(inspect_agy_bytes(&patched).0, GateState::Patched);

        // Verify `movz w11, #1; strb w11, [x19, #8]` and `movz w15, #1` were synthesized!
        let mut want_auth = Vec::new();
        want_auth.extend_from_slice(&encode_movz_w(11, 1));
        want_auth.extend_from_slice(&encode_strb_uimm(11, 19, 8).unwrap());
        assert!(patched.windows(8).any(|w| w == want_auth.as_slice()));
        assert!(patched.windows(4).any(|w| w == encode_movz_w(15, 1)));

        // 3. Interior branch collision test: a branch landing on `tbz` (`+4` inside `[0..8)`) MUST be rejected!
        let mut unsafe_auth = Vec::new();
        unsafe_auth.extend_from_slice(&enc_b(2)); // jumps to index 2 (`tbz`, interior of `[ldrb, tbz]`)!
        unsafe_auth.extend_from_slice(&enc_ldrb(11, 19, 8));
        unsafe_auth.extend_from_slice(&enc_tbz(11, false, 3));
        unsafe_auth.extend_from_slice(&enc_stp_x(10, 11, 19, 0x60));
        unsafe_auth.extend_from_slice(&ret);
        let unsafe_elf = wrap_synthetic_elf64_with_pclntab(
            true,
            text_va,
            &[(
                "google3/third_party/jetski/language_server/auth_client/authclient.(*PersonalAuthValidator).Validate",
                unsafe_auth.as_slice(),
            )],
        );
        assert!(transform_manager_eligibility(&unsafe_elf, false).is_err());
    }

    #[test]
    #[ignore = "requires local Antigravity installation with .agybak backup"]
    fn real_local_backups_in_memory_semantic_patch_matches_live_binaries() {
        if let Some(app_path) = discover_target(TargetKind::App, None) {
            let bak = crate::atomic::backup_path_for(&app_path, crate::targets::BAK_EXT_AGY);
            if bak.is_file() {
                let live = std::fs::read(&app_path).unwrap();
                let orig = std::fs::read(&bak).unwrap();
                if live.len() == orig.len() && inspect_manager_bytes(&live).0 == GateState::Patched
                {
                    let (rebuilt, _, _) = transform_manager_eligibility(&orig, false).unwrap();
                    let prot = crate::arch::protected_ranges(&orig);
                    for &(s, e) in &prot {
                        assert_eq!(
                            &rebuilt[s..e],
                            &live[s..e],
                            "App .text mismatch in 0x{s:x}..0x{e:x}"
                        );
                    }
                }
            }
        }
        if let Some(cli_path) = discover_target(TargetKind::Cli, None) {
            let bak = crate::atomic::backup_path_for(&cli_path, crate::targets::BAK_EXT_AGY);
            if bak.is_file() {
                let live = std::fs::read(&cli_path).unwrap();
                let orig = std::fs::read(&bak).unwrap();
                if live.len() == orig.len()
                    && inspect_agy_bytes(&live) == (GateState::Patched, GateState::Patched)
                {
                    let (elig_out, _, _) = transform_agy_eligibility(&orig, false).unwrap();
                    let (both_out, _, _) = transform_agy_orchestrator(&elig_out).unwrap();
                    let prot = crate::arch::protected_ranges(&orig);
                    for &(s, e) in &prot {
                        assert_eq!(
                            &both_out[s..e],
                            &live[s..e],
                            "CLI .text mismatch in 0x{s:x}..0x{e:x}"
                        );
                    }
                }
            }
        }
    }
}
