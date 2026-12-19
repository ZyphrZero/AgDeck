use crate::arch::BinaryArch;
use crate::scan::{BinaryGate, GateNode, GateScope};
use std::sync::OnceLock;

pub const MANAGER_CLIENT_GATE_OLD: &[u8] = b"ineligible";
pub const MANAGER_CLIENT_GATE_NEW: &[u8] = b"inexigible";
pub const MANAGER_CLIENT_GATE_DESC: &str = "ineligible->inexigible";
const MANAGER_AUTH_X64_SIG: &str = r"(?:\x80\x78\x08\x00\x74.\x48\x8b.\x24.\x48\x89.\x60|\x80\x78\x08\x00\x74.\x48\x8b\x94\x24....\x48\x89\x50\x60)";
const MANAGER_AUTH_X64_PATCHED: &str = r"(?:\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24.\x48\x89.\x60|\xc6\x40\x08\x01\x90\x90\x48\x8b\x94\x24....\x48\x89\x50\x60)";
const MANAGER_AUTH_ARM64_W4_SIG: &str =
    r"\x64\x20\x40\x39[\x04\x24\x44\x64\x84\xa4\xc4\xe4]..\x36(?:....){1,2}\x64\x14\x06\xa9";
const MANAGER_AUTH_ARM64_W4_PATCHED: &str =
    r"\x24\x00\x80\x52\x64\x20\x00\x39(?:....){1,2}\x64\x14\x06\xa9";

pub struct GateSet {
    pub manager_x64: BinaryGate,
    pub manager_arm64: BinaryGate,
    pub manager_arm64_w4: BinaryGate,
    pub cli_x64: BinaryGate,
    pub cli_x64_padded: BinaryGate,
    pub cli_x64_rcx: BinaryGate,
    pub cli_elig_err_x64: BinaryGate,
    pub cli_arm64: BinaryGate,
    pub cli_arm64_w2: BinaryGate,
    pub cli_arm64_w4: BinaryGate,
    pub cli_arm64_w8: BinaryGate,
    pub cli_elig_err_arm64: BinaryGate,
    pub cli_embedded_auth_x64: BinaryGate,
    pub cli_embedded_auth_arm64: BinaryGate,
    pub cli_embedded_auth_arm64_w4: BinaryGate,
    pub cli_orch_head_x64: BinaryGate,
    pub cli_orch_seen_x64: BinaryGate,
    pub cli_orch_cmp_x64: BinaryGate,
    pub cli_orch_head_x64_v1531: BinaryGate,
    pub cli_orch_seen_x64_v1531: BinaryGate,
    pub cli_orch_cmp_x64_v1531: BinaryGate,
    pub cli_orch_cmp_x64_v160: BinaryGate,
    pub cli_orch_head_arm64: BinaryGate,
    pub cli_orch_cmp1_arm64: BinaryGate,
    pub cli_orch_cmp2_arm64: BinaryGate,
}

const ARM64_ORCH_HEAD_ORIG: &[u8] = &[
    0x21, 0x40, 0x00, 0x91, 0xc6, 0x04, 0x00, 0x91, 0x5f, 0x00, 0x06, 0xeb, 0x6d, 0x11, 0x00, 0x54,
    0x27, 0x20, 0x40, 0xa9, 0x68, 0xff, 0xff, 0xb4, 0xe6, 0x83, 0x00, 0xf9, 0xe1, 0x5b, 0x01, 0xf9,
    0xe8, 0x77, 0x00, 0xf9, 0xe7, 0x43, 0x01, 0xf9, 0xe9, 0x03, 0x1f, 0xaa, 0x02, 0x00, 0x00, 0x14,
    0x29, 0x05, 0x00, 0x91, 0x3f, 0x01, 0x06, 0xeb, 0xea, 0x03, 0x00, 0x54, 0x6a, 0x10, 0x09, 0x8b,
];

const ARM64_ORCH_HEAD_FIX: &[u8] = &[
    0x42, 0x00, 0x80, 0xd2, 0xc6, 0x04, 0x00, 0x91, 0x5f, 0x00, 0x06, 0xeb, 0x6d, 0x11, 0x00, 0x54,
    0x27, 0x20, 0x40, 0xa9, 0x1f, 0x20, 0x03, 0xd5, 0xe6, 0x83, 0x00, 0xf9, 0xe1, 0x5b, 0x01, 0xf9,
    0xe8, 0x77, 0x00, 0xf9, 0xe7, 0x43, 0x01, 0xf9, 0x25, 0x00, 0x00, 0x14, 0x00, 0x00, 0x80, 0x52,
    0xe6, 0x83, 0x40, 0xf9, 0x1f, 0x00, 0x06, 0x6b, 0x60, 0x04, 0x00, 0x54, 0x51, 0x00, 0x00, 0x14,
];

fn escape_bytes_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 4);
    for b in bytes {
        s.push_str(&format!("\\x{b:02x}"));
    }
    s
}

static GATES: OnceLock<GateSet> = OnceLock::new();

pub fn gates() -> &'static GateSet {
    GATES.get_or_init(|| {
        let arm64_orch_orig_pat = escape_bytes_hex(ARM64_ORCH_HEAD_ORIG);
        let arm64_orch_fix_pat = escape_bytes_hex(ARM64_ORCH_HEAD_FIX);

        GateSet {
            manager_x64: BinaryGate::new(
                MANAGER_AUTH_X64_SIG,
                MANAGER_AUTH_X64_PATCHED,
                b"\xc6\x40\x08\x01\x90\x90",
                0,
                "hasValidAuth=true (x64)",
                Some(b"\x80\x78\x08\x00"),
                Some(BinaryArch::X64),
                true,
            )
            .with_scope(GateScope::PersonalAuthValidate),
            manager_arm64: BinaryGate::new(
                r"\x03\x20\x40\x39[\x03\x23\x43\x63\x83\xa3\xc3\xe3]..\x36(?:....){1,2}\x03\x10\x06\xa9",
                r"\x23\x00\x80\x52\x03\x20\x00\x39(?:....){1,2}\x03\x10\x06\xa9",
                b"\x23\x00\x80\x52\x03\x20\x00\x39",
                0,
                "hasValidAuth=true (arm64)",
                Some(b"\x03\x20\x40\x39"),
                Some(BinaryArch::Arm64),
                true,
            )
            .with_scope(GateScope::PersonalAuthValidate),
            manager_arm64_w4: BinaryGate::new(
                MANAGER_AUTH_ARM64_W4_SIG,
                MANAGER_AUTH_ARM64_W4_PATCHED,
                b"\x24\x00\x80\x52\x64\x20\x00\x39",
                0,
                "hasValidAuth=true (arm64, w4)",
                Some(b"\x64\x20\x40\x39"),
                Some(BinaryArch::Arm64),
                true,
            )
            .with_scope(GateScope::PersonalAuthValidate),
            cli_x64: BinaryGate::new(
                r"\x48\x85\xc0\x0f\x84....\x80\x78\x08\x00\x0f\x85....",
                r"\x48\x85\xc0\x0f\x84....\x48\x85\xc0\x90\x0f\x85....",
                b"\x48\x85\xc0\x90",
                9,
                "eligibility screen off (x64, rax)",
                Some(b"\x80\x78\x08\x00"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::CliEligibilityCheck),
            cli_x64_padded: BinaryGate::new(
                r"\x48\x85\xc0\x0f\x84....\x80\x78\x08\x00\x0f\x1f\x40\x00\x0f\x85....\x48\x8b\x48\x50",
                r"\x48\x85\xc0\x0f\x84....\x48\x85\xc0\x90\x0f\x1f\x40\x00\x0f\x85....\x48\x8b\x48\x50",
                b"\x48\x85\xc0\x90",
                9,
                "eligibility screen off (x64, padded helper)",
                Some(b"\x80\x78\x08\x00"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::CliEligibilityCheck),
            cli_x64_rcx: BinaryGate::new(
                r"\x48\x85\xc9\x0f\x84....\x80\x79\x08\x00\x0f\x85....\x48\x89\xc8",
                r"\x48\x85\xc9\x0f\x84....\x48\x85\xc9\x90\x0f\x85....\x48\x89\xc8",
                b"\x48\x85\xc9\x90",
                9,
                "eligibility screen off (x64, rcx)",
                Some(b"\x80\x79\x08\x00"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::CliEligibilityCheck),
            cli_elig_err_x64: BinaryGate::new(
                r"\x49\x3b\x66\x10\x0f\x86....\x55\x48\x89\xe5\x48\x83\xec.\x48\x85\xc0\x0f\x84....\x48\x8b\x48\x30\x90?\x48\x85\xc9\x0f\x84....",
                r"\x31\xc0\x31\xdb\xc3\x86....\x55\x48\x89\xe5\x48\x83\xec.\x48\x85\xc0\x0f\x84....\x48\x8b\x48\x30\x90?\x48\x85\xc9\x0f\x84....",
                b"\x31\xc0\x31\xdb\xc3",
                0,
                "eligibility error nil (x64)",
                Some(b"\x49\x3b\x66\x10\x0f\x86"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::AuthStatusEligibilityError),
            cli_arm64: BinaryGate::new(
                r"...\xb5...\xb4\x01\x20\x40\x39[\x01\x21\x41\x61\x81\xa1\xc1\xe1].[\x00-\x07]\x37...[\x94-\x97](?:\xe0\x4b\x00\xf9\xe1\x33\x00\xf9\xe2\x43\x00\xf9|\xe0\x4f\x00\xf9\xe1\x33\x00\xf9\xe2\x47\x00\xf9\xe3\x2f\x00\xf9)",
                r"...\xb5...\xb4\x21\x00\x80\x52[\x01\x21\x41\x61\x81\xa1\xc1\xe1].[\x00-\x07]\x37...[\x94-\x97](?:\xe0\x4b\x00\xf9\xe1\x33\x00\xf9\xe2\x43\x00\xf9|\xe0\x4f\x00\xf9\xe1\x33\x00\xf9\xe2\x47\x00\xf9\xe3\x2f\x00\xf9)",
                b"\x21\x00\x80\x52",
                8,
                "eligibility screen off (arm64)",
                Some(b"\x01\x20\x40\x39"),
                Some(BinaryArch::Arm64),
                false,
            )
            .with_scope(GateScope::CliEligibilityCheck),
            cli_arm64_w4: BinaryGate::new(
                r"[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x04\x20\x40\x39[\x04\x24\x44\x64\x84\xa4\xc4\xe4].[\x00-\x07]\x37\x04\x94\x44\xa9",
                r"[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x24\x00\x80\x52[\x04\x24\x44\x64\x84\xa4\xc4\xe4].[\x00-\x07]\x37\x04\x94\x44\xa9",
                b"\x24\x00\x80\x52",
                4,
                "eligibility screen off (arm64, w4)",
                Some(b"\x04\x20\x40\x39"),
                Some(BinaryArch::Arm64),
                false,
            )
            .with_scope(GateScope::CliEligibilityCheck),
            cli_arm64_w2: BinaryGate::new(
                r"[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x02\x20\x40\x39[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37...[\x94-\x97]",
                r"[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x22\x00\x80\x52[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37...[\x94-\x97]",
                b"\x22\x00\x80\x52",
                8,
                "eligibility screen off (arm64, w2)",
                Some(b"\x02\x20\x40\x39"),
                Some(BinaryArch::Arm64),
                false,
            )
            .with_scope(GateScope::CliEligibilityCheck),
            cli_arm64_w8: BinaryGate::new(
                r"[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x08\x20\x40\x39[\x08\x28\x48\x68\x88\xa8\xc8\xe8].[\x00-\x07]\x37\x08\xa4\x44\xa9",
                r"[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4\x28\x00\x80\x52[\x08\x28\x48\x68\x88\xa8\xc8\xe8].[\x00-\x07]\x37\x08\xa4\x44\xa9",
                b"\x28\x00\x80\x52",
                4,
                "eligibility screen off (arm64, w8)",
                Some(b"\x08\x20\x40\x39"),
                Some(BinaryArch::Arm64),
                false,
            )
            .with_scope(GateScope::CliEligibilityCheck),
            cli_elig_err_arm64: BinaryGate::new(
                r"\x90\x0b\x40\xf9\xff\x63\x30\xeb...\x54\xfe\x0f\x18\xf8\xfd\x83\x1f\xf8\xfd\x23\x00\xd1...\xb4\x02\x0c\x43\xa9...\xb4",
                r"\xe0\x03\x1f\xaa\xe1\x03\x1f\xaa\xc0\x03\x5f\xd6\xfe\x0f\x18\xf8\xfd\x83\x1f\xf8\xfd\x23\x00\xd1...\xb4\x02\x0c\x43\xa9...\xb4",
                b"\xe0\x03\x1f\xaa\xe1\x03\x1f\xaa\xc0\x03\x5f\xd6",
                0,
                "eligibility error nil (arm64)",
                Some(b"\x90\x0b\x40\xf9\xff\x63\x30\xeb"),
                Some(BinaryArch::Arm64),
                false,
            )
            .with_scope(GateScope::AuthStatusEligibilityError),
            cli_embedded_auth_x64: BinaryGate::new(
                MANAGER_AUTH_X64_SIG,
                MANAGER_AUTH_X64_PATCHED,
                b"\xc6\x40\x08\x01\x90\x90",
                0,
                "embedded server hasValidAuth=true (x64)",
                Some(b"\x80\x78\x08\x00"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::PersonalAuthValidate),
            cli_embedded_auth_arm64: BinaryGate::new(
                r"\x03\x20\x40\x39[\x03\x23\x43\x63\x83\xa3\xc3\xe3]..\x36(?:....){1,2}\x03\x10\x06\xa9",
                r"\x23\x00\x80\x52\x03\x20\x00\x39(?:....){1,2}\x03\x10\x06\xa9",
                b"\x23\x00\x80\x52\x03\x20\x00\x39",
                0,
                "embedded server hasValidAuth=true (arm64)",
                Some(b"\x03\x20\x40\x39"),
                Some(BinaryArch::Arm64),
                false,
            )
            .with_scope(GateScope::PersonalAuthValidate),
            cli_embedded_auth_arm64_w4: BinaryGate::new(
                MANAGER_AUTH_ARM64_W4_SIG,
                MANAGER_AUTH_ARM64_W4_PATCHED,
                b"\x24\x00\x80\x52\x64\x20\x00\x39",
                0,
                "embedded server hasValidAuth=true (arm64, w4)",
                Some(b"\x64\x20\x40\x39"),
                Some(BinaryArch::Arm64),
                false,
            )
            .with_scope(GateScope::PersonalAuthValidate),
            cli_orch_head_x64: BinaryGate::new(
                r"\x48\x89\xda\x31\xff\xeb\x0c\x48\x83\xc3\x10\x48\xff\xc7\x0f\x1f\x44\x00\x00\x48\x39\xf9\x0f\x8e\x09\x04\x00\x00\x48\x89\xbc\x24\xe0\x00\x00\x00",
                r"\x48\x89\xda\x31\xff\xeb\x0c\xb9\x02\x00\x00\x00\x48\xff\xc7\x0f\x1f\x40\x00\x48\x39\xf9\x0f\x8e\x09\x04\x00\x00\x48\x89\xbc\x24\xe0\x00\x00\x00",
                b"\xb9\x02\x00\x00\x00\x48\xff\xc7\x0f\x1f\x40\x00",
                7,
                "orchestrator role loop 2-pass (x64)",
                Some(b"\x48\x83\xc3\x10\x48\xff\xc7\x0f\x1f\x44\x00\x00"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::OrchestratorRole),
            cli_orch_seen_x64: BinaryGate::new(
                r"\x49\xc7\xc3\xff\xff\xff\xff\x4d\x85\xdb\x41\x0f\x9d\xc3\x45\x84\xdb\x0f\x85\xbb\xfe\xff\xff\x4c\x8b\x18\x4c\x8b\x60\x08",
                r"\x49\xc7\xc3\xff\xff\xff\xff\x4d\x85\xdb\x41\x0f\x9d\xc3\x45\x84\xdb\x0f\x1f\x44\x00\x00\x90\x4c\x8b\x18\x4c\x8b\x60\x08",
                b"\x0f\x1f\x44\x00\x00\x90",
                17,
                "orchestrator role dedup bypass (x64)",
                Some(b"\x0f\x85\xbb\xfe\xff\xff"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::OrchestratorRole),
            cli_orch_cmp_x64: BinaryGate::new(
                r"\x48\x8b\x94\x24\xd8\x00\x00\x00\x48\x39\xd3\x74\x04\x31\xc0\xeb\x10\x48\x89\xd9\x48\x8b\x9c\x24\x68\x02\x00\x00\xe8....\x84\xc0\x0f\x84\x72\xfe\xff\xff\x48\x8b\x8c\x24\xc0\x02\x00\x00",
                r"\x48\x8b\x94\x24\xd8\x00\x00\x00\x48\x39\xd3\x74\x04\x31\xc0\xeb\x10\x48\x89\xd9\x48\x8b\x9c\x24\x68\x02\x00\x00\xe8....\x3a\x85\x40\xfe\xff\xff\x74\x97\x48\x8b\x8c\x24\xc0\x02\x00\x00",
                b"\x3a\x85\x40\xfe\xff\xff\x74\x97",
                33,
                "orchestrator role partition filter (x64)",
                Some(b"\x84\xc0\x0f\x84\x72\xfe\xff\xff"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::OrchestratorRole),
            cli_orch_head_x64_v1531: BinaryGate::new(
                r"\x48\x89\xda\x31\xff\xeb\x07\x48\x83\xc3\x10\x48\xff\xc7\x48\x39\xf9\x0f\x8e....\x48\x89\xbc\x24....",
                r"\x48\x89\xda\x31\xff\xeb\x07\x6a\x02\x59\x90\x48\xff\xc7\x48\x39\xf9\x0f\x8e....\x48\x89\xbc\x24....",
                b"\x6a\x02\x59\x90",
                7,
                "orchestrator role loop 2-pass (x64, 1.5.31+)",
                Some(b"\x48\x83\xc3\x10\x48\xff\xc7\x48\x39\xf9"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::OrchestratorRole),
            cli_orch_seen_x64_v1531: BinaryGate::new(
                r"\x49\xc7\xc3\xff\xff\xff\xff\x4d\x85\xdb\x41\x0f\x9d\xc3\x45\x84\xdb\x0f\x85....\x4c\x8b\x18\x4c\x8b\x60\x08",
                r"\x49\xc7\xc3\xff\xff\xff\xff\x4d\x85\xdb\x41\x0f\x9d\xc3\x45\x84\xdb\x0f\x1f\x44\x00\x00\x90\x4c\x8b\x18\x4c\x8b\x60\x08",
                b"\x0f\x1f\x44\x00\x00\x90",
                17,
                "orchestrator role dedup bypass (x64, 1.5.31+)",
                Some(b"\x0f\x85"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::OrchestratorRole),
            cli_orch_cmp_x64_v1531: BinaryGate::new(
                r"\x48\x8b\x94\x24\x70\x01\x00\x00\x48\x39\xd3\x74\x04\x31\xc0\xeb\x11\x48\x89\xd9\x48\x8b\x9c\x24\x50\x02\x00\x00\x90\xe8....\x84\xc0\x0f\x84....\x48\x8b\x8c\x24\xa8\x02\x00\x00",
                r"\x48\x8b\x94\x24\x70\x01\x00\x00\x48\x39\xd3\x74\x04\x31\xc0\xeb\x11\x48\x89\xd9\x48\x8b\x9c\x24\x50\x02\x00\x00\x90\xe8....\x3a\x85\xf0\xfe\xff\xff\x74\xa6\x48\x8b\x8c\x24\xa8\x02\x00\x00",
                b"\x3a\x85\xf0\xfe\xff\xff\x74\xa6",
                34,
                "orchestrator role partition filter (x64, 1.5.31)",
                Some(b"\x84\xc0\x0f\x84"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::OrchestratorRole),
            cli_orch_cmp_x64_v160: BinaryGate::new(
                r"\x48\x8b\x94\x24\x80\x01\x00\x00\x48\x39\xd3\x74\x04\x31\xc0\xeb\x11\x48\x89\xd9\x48\x8b\x9c\x24\x70\x02\x00\x00\x90\xe8....\x84\xc0\x0f\x84....\x48\x8b\x8c\x24\xc0\x02\x00\x00",
                r"\x48\x8b\x94\x24\x80\x01\x00\x00\x48\x39\xd3\x74\x04\x31\xc0\xeb\x11\x48\x89\xd9\x48\x8b\x9c\x24\x70\x02\x00\x00\x90\xe8....\x3a\x85\xe8\xfe\xff\xff\x74\xa6\x48\x8b\x8c\x24\xc0\x02\x00\x00",
                b"\x3a\x85\xe8\xfe\xff\xff\x74\xa6",
                34,
                "orchestrator role partition filter (x64, 1.6.0+)",
                Some(b"\x84\xc0\x0f\x84"),
                Some(BinaryArch::X64),
                false,
            )
            .with_scope(GateScope::OrchestratorRole),
            cli_orch_head_arm64: BinaryGate::new(
                &arm64_orch_orig_pat,
                &arm64_orch_fix_pat,
                ARM64_ORCH_HEAD_FIX,
                0,
                "orchestrator role loop & trampoline (arm64)",
                Some(&ARM64_ORCH_HEAD_ORIG[..12]),
                Some(BinaryArch::Arm64),
                false,
            )
            .with_scope(GateScope::OrchestratorRole),
            cli_orch_cmp1_arm64: BinaryGate::new(
                r"\xe3\x77\x40\xf9\x5f\x00\x03\xeb\xa1\xfa\xff\x54\xe1\x43\x41\xf9...[\x94-\x97]",
                r"\xe3\x77\x40\xf9\x5f\x00\x03\xeb\xe1\xf5\xff\x54\xe1\x43\x41\xf9...[\x94-\x97]",
                b"\xe1\xf5\xff\x54",
                8,
                "orchestrator role len mismatch branch (arm64)",
                Some(b"\xa1\xfa\xff\x54"),
                Some(BinaryArch::Arm64),
                false,
            )
            .with_scope(GateScope::OrchestratorRole),
            cli_orch_cmp2_arm64: BinaryGate::new(
                r"\xe1\x43\x41\xf9...[\x94-\x97]\x40\xfa\x07\x36\xfb\x23\x0b\x91\x60\x17\x40\xa9",
                r"\xe1\x43\x41\xf9...[\x94-\x97]\xad\xff\xff\x17\xfb\x23\x0b\x91\x60\x17\x40\xa9",
                b"\xad\xff\xff\x17",
                8,
                "orchestrator role memequal branch (arm64)",
                Some(b"\x40\xfa\x07\x36"),
                Some(BinaryArch::Arm64),
                false,
            )
            .with_scope(GateScope::OrchestratorRole),
        }
    })
}

pub fn manager_auth_gates() -> [&'static BinaryGate; 3] {
    let g = gates();
    [&g.manager_x64, &g.manager_arm64, &g.manager_arm64_w4]
}

pub fn cli_required_nodes() -> Vec<GateNode<'static>> {
    let g = gates();
    vec![
        GateNode::Single(&g.cli_x64),
        GateNode::Single(&g.cli_x64_padded),
        GateNode::Single(&g.cli_x64_rcx),
        GateNode::Single(&g.cli_elig_err_x64),
        GateNode::Single(&g.cli_arm64),
        GateNode::Single(&g.cli_arm64_w2),
        GateNode::Single(&g.cli_arm64_w4),
        GateNode::Single(&g.cli_arm64_w8),
        GateNode::Single(&g.cli_elig_err_arm64),
    ]
}

pub fn cli_required_nodes_for_arch(arch: BinaryArch) -> Vec<GateNode<'static>> {
    let g = gates();
    match arch {
        BinaryArch::X64 => vec![
            GateNode::Single(&g.cli_x64),
            GateNode::Single(&g.cli_x64_padded),
            GateNode::Single(&g.cli_x64_rcx),
            GateNode::Single(&g.cli_elig_err_x64),
        ],
        BinaryArch::Arm64 => vec![
            GateNode::Single(&g.cli_arm64),
            GateNode::Single(&g.cli_arm64_w2),
            GateNode::Single(&g.cli_arm64_w4),
            GateNode::Single(&g.cli_arm64_w8),
            GateNode::Single(&g.cli_elig_err_arm64),
        ],
    }
}

pub fn cli_embedded_auth_nodes() -> Vec<GateNode<'static>> {
    let g = gates();
    vec![
        GateNode::Single(&g.cli_embedded_auth_x64),
        GateNode::Single(&g.cli_embedded_auth_arm64),
        GateNode::Single(&g.cli_embedded_auth_arm64_w4),
    ]
}

static ORCH_X64_GROUP: OnceLock<[&'static BinaryGate; 3]> = OnceLock::new();
static ORCH_X64_V1531_GROUP: OnceLock<[&'static BinaryGate; 3]> = OnceLock::new();
static ORCH_X64_V160_GROUP: OnceLock<[&'static BinaryGate; 3]> = OnceLock::new();
static ORCH_ARM64_GROUP: OnceLock<[&'static BinaryGate; 3]> = OnceLock::new();

pub fn cli_orch_nodes() -> Vec<GateNode<'static>> {
    let g = gates();
    let x64 = ORCH_X64_GROUP.get_or_init(|| {
        [
            &g.cli_orch_head_x64,
            &g.cli_orch_seen_x64,
            &g.cli_orch_cmp_x64,
        ]
    });
    let x64_v1531 = ORCH_X64_V1531_GROUP.get_or_init(|| {
        [
            &g.cli_orch_head_x64_v1531,
            &g.cli_orch_seen_x64_v1531,
            &g.cli_orch_cmp_x64_v1531,
        ]
    });
    let x64_v160 = ORCH_X64_V160_GROUP.get_or_init(|| {
        [
            &g.cli_orch_head_x64_v1531,
            &g.cli_orch_seen_x64_v1531,
            &g.cli_orch_cmp_x64_v160,
        ]
    });
    let arm64 = ORCH_ARM64_GROUP.get_or_init(|| {
        [
            &g.cli_orch_head_arm64,
            &g.cli_orch_cmp1_arm64,
            &g.cli_orch_cmp2_arm64,
        ]
    });
    vec![
        GateNode::AtomicGroup {
            gates: x64,
            desc: "orchestrator role unlock (x64)",
            arch: Some(BinaryArch::X64),
        },
        GateNode::AtomicGroup {
            gates: x64_v1531,
            desc: "orchestrator role unlock (x64, 1.5.31+)",
            arch: Some(BinaryArch::X64),
        },
        GateNode::AtomicGroup {
            gates: x64_v160,
            desc: "orchestrator role unlock (x64, 1.6.0+)",
            arch: Some(BinaryArch::X64),
        },
        GateNode::AtomicGroup {
            gates: arm64,
            desc: "orchestrator role unlock (arm64)",
            arch: Some(BinaryArch::Arm64),
        },
    ]
}
