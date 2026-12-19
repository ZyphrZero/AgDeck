//! Instruction-level semantic gate analysis and dynamic machine-code patch synthesis
//! for x86-64 (`iced-x86`) and ARM64 (`arm64_codec`) inside `pclntab`-located Go functions.
//!
//! Eliminates register-allocation drift (`rax`/`rcx`/`r8..r15`, `w1..w30`, `x0..x30`),
//! alignment `NOP` drift, `short`/`near` branch encoding differences, prologue stack-frame
//! size changes, and `store.newOrchestratorRole` stack-slot / `rel8` trampoline drift.

use crate::arch::BinaryArch;
use crate::arm64_codec::{
    ARM64_NIL_ERROR_RETURN, Arm64Insn, decode_arm64_stream, encode_movz_w, encode_strb_uimm,
    has_arm64_interior_branch_target,
};
use crate::error::{PatchError, Result};
use crate::pclntab::GoFuncRef;
use crate::scan::{GateMatch, GateState, PatchWrite, ResolutionPath};
use iced_x86::{
    Code, Decoder, DecoderOptions, Encoder, Instruction, MemoryOperand, MemorySize, Mnemonic,
    OpKind, Register,
};
use std::borrow::Cow;

const X64_NIL_ERROR_RETURN: &[u8] = b"\x31\xc0\x31\xdb\xc3";
const CANONICAL_NOP6_X64: &[u8] = b"\x0f\x1f\x44\x00\x00\x90";
const CANONICAL_NOP2_X64: &[u8] = b"\x66\x90";

fn decode_x64_stream(bytes: &[u8], base_va: u64) -> Vec<Instruction> {
    let mut decoder = Decoder::with_ip(64, bytes, base_va, DecoderOptions::NONE);
    let mut out = Vec::with_capacity(bytes.len() / 3);
    while decoder.can_decode() {
        out.push(decoder.decode());
    }
    out
}

fn collect_x64_branch_targets(insns: &[Instruction]) -> Vec<u64> {
    let mut targets = Vec::new();
    for insn in insns {
        if insn.mnemonic() != Mnemonic::Call
            && matches!(
                insn.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        {
            targets.push(insn.near_branch_target());
        }
    }
    targets.sort_unstable();
    targets.dedup();
    targets
}

/// Return true if any branch inside the function lands strictly inside `(span_va_start, span_va_end)`.
fn has_x64_interior_branch_target(
    branch_targets: &[u64],
    span_va_start: u64,
    span_va_end: u64,
) -> bool {
    if span_va_end <= span_va_start.saturating_add(1) {
        return false;
    }
    let first_interior = span_va_start + 1;
    let idx = branch_targets.partition_point(|&t| t < first_interior);
    branch_targets.get(idx).is_some_and(|&t| t < span_va_end)
}

#[inline]
fn is_x64_nop(insn: &Instruction) -> bool {
    matches!(insn.mnemonic(), Mnemonic::Nop | Mnemonic::Fnop)
}

fn next_non_nop_x64(insns: &[Instruction], mut idx: usize) -> Option<usize> {
    while idx < insns.len() {
        if !is_x64_nop(&insns[idx]) {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

fn is_usable_gpr64(reg: Register) -> bool {
    matches!(
        reg,
        Register::RAX
            | Register::RCX
            | Register::RDX
            | Register::RBX
            | Register::RSI
            | Register::RDI
            | Register::R8
            | Register::R9
            | Register::R10
            | Register::R11
            | Register::R12
            | Register::R13
            | Register::R14
            | Register::R15
    )
}

fn gpr32_to_gpr64(reg: Register) -> Option<Register> {
    Some(match reg {
        Register::EAX => Register::RAX,
        Register::ECX => Register::RCX,
        Register::EDX => Register::RDX,
        Register::EBX => Register::RBX,
        Register::ESI => Register::RSI,
        Register::EDI => Register::RDI,
        Register::R8D => Register::R8,
        Register::R9D => Register::R9,
        Register::R10D => Register::R10,
        Register::R11D => Register::R11,
        Register::R12D => Register::R12,
        Register::R13D => Register::R13,
        Register::R14D => Register::R14,
        Register::R15D => Register::R15,
        _ if is_usable_gpr64(reg) => reg,
        _ => return None,
    })
}

fn encode_x64_insn(insn: &Instruction, rip: u64) -> Option<Vec<u8>> {
    let mut enc = Encoder::new(64);
    enc.encode(insn, rip).ok()?;
    Some(enc.take_buffer())
}

fn encode_x64_nops(len: usize) -> Vec<u8> {
    match len {
        0 => Vec::new(),
        2 => CANONICAL_NOP2_X64.to_vec(),
        6 => CANONICAL_NOP6_X64.to_vec(),
        n => vec![0x90; n],
    }
}

fn is_imm_u64(insn: &Instruction, op: u32, expected: u64) -> bool {
    match insn.op_kind(op) {
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => insn.immediate(op) == expected,
        _ => false,
    }
}

fn match_cmp_byte_disp_imm(insn: &Instruction, disp: u64, imm: u64) -> Option<Register> {
    if insn.mnemonic() != Mnemonic::Cmp
        || insn.op0_kind() != OpKind::Memory
        || insn.memory_size() != MemorySize::UInt8
        || insn.memory_index() != Register::None
        || insn.memory_displacement64() != disp
        || !is_imm_u64(insn, 1, imm)
    {
        return None;
    }
    let base = insn.memory_base();
    is_usable_gpr64(base).then_some(base)
}

fn match_mov_byte_disp_imm(insn: &Instruction, disp: u64, imm: u64) -> Option<Register> {
    if insn.mnemonic() != Mnemonic::Mov
        || insn.op0_kind() != OpKind::Memory
        || insn.memory_size() != MemorySize::UInt8
        || insn.memory_index() != Register::None
        || insn.memory_displacement64() != disp
        || !is_imm_u64(insn, 1, imm)
    {
        return None;
    }
    let base = insn.memory_base();
    is_usable_gpr64(base).then_some(base)
}

fn has_x64_struct_store_nearby(insns: &[Instruction], start_idx: usize, base: Register) -> bool {
    let mut seen = 0usize;
    let mut idx = start_idx;
    while idx < insns.len() && seen < 6 {
        let insn = &insns[idx];
        idx += 1;
        if is_x64_nop(insn) {
            continue;
        }
        seen += 1;
        if insn.op0_kind() == OpKind::Memory
            && insn.memory_base() == base
            && insn.memory_index() == Register::None
        {
            let d = insn.memory_displacement64();
            if (0x40..=0x100).contains(&d) {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 1. `(*PersonalAuthValidator).Validate` (`MANAGER_GATE` & `CLI_EMBEDDED_AUTH`)
// ---------------------------------------------------------------------------

pub fn resolve_personal_auth_function(
    data: &[u8],
    arch: BinaryArch,
    func: &GoFuncRef<'_>,
    desc: &'static str,
) -> Result<Option<GateMatch>> {
    let Some(fn_bytes) = data.get(func.file_start..func.file_end) else {
        return Ok(None);
    };
    match arch {
        BinaryArch::X64 => resolve_personal_auth_x64(fn_bytes, func, desc),
        BinaryArch::Arm64 => resolve_personal_auth_arm64(fn_bytes, func, desc),
    }
}

fn resolve_personal_auth_x64(
    fn_bytes: &[u8],
    func: &GoFuncRef<'_>,
    desc: &'static str,
) -> Result<Option<GateMatch>> {
    let insns = decode_x64_stream(fn_bytes, func.va_start);
    let branch_targets = collect_x64_branch_targets(&insns);
    let mut unpatched: Vec<PatchWrite> = Vec::new();
    let mut patched: Vec<PatchWrite> = Vec::new();

    let mut i = 0usize;
    while i < insns.len() {
        let insn = &insns[i];
        // Unpatched: `cmp byte ptr [base + 8], 0` -> (optional NOPs) -> `je skip` -> store `[base + 0x60]`
        if let Some(base) = match_cmp_byte_disp_imm(insn, 8, 0)
            && let Some(je_idx) = next_non_nop_x64(&insns, i + 1)
            && insns[je_idx].mnemonic() == Mnemonic::Je
            && has_x64_struct_store_nearby(&insns, je_idx + 1, base)
        {
            let span_va_start = insn.ip();
            let span_va_end = insns[je_idx].next_ip();
            let span_len = (span_va_end - span_va_start) as usize;
            if !has_x64_interior_branch_target(&branch_targets, span_va_start, span_va_end)
                && let Ok(mov_insn) = Instruction::with2(
                    Code::Mov_rm8_imm8,
                    MemoryOperand::with_base_displ(base, 8),
                    1u32,
                )
                && let Some(mut fix_bytes) = encode_x64_insn(&mov_insn, span_va_start)
                && fix_bytes.len() <= span_len
            {
                fix_bytes.resize(span_len, 0x90);
                let file_off = func.file_start + (span_va_start - func.va_start) as usize;
                unpatched.push(PatchWrite {
                    offset: file_off,
                    bytes: Cow::Owned(fix_bytes),
                });
                i = je_idx + 1;
                continue;
            }
        }

        // Patched: `mov byte ptr [base + 8], 1` -> 1..=6 bytes of NOP -> store `[base + 0x60]`
        if let Some(base) = match_mov_byte_disp_imm(insn, 8, 1) {
            let mut k = i + 1;
            let mut nop_bytes = 0usize;
            while k < insns.len() && is_x64_nop(&insns[k]) && nop_bytes < 8 {
                nop_bytes += insns[k].len();
                k += 1;
            }
            if nop_bytes >= 2 && has_x64_struct_store_nearby(&insns, k, base) {
                let span_len = insn.len() + nop_bytes;
                let file_off = func.file_start + (insn.ip() - func.va_start) as usize;
                let cur_bytes =
                    fn_bytes[(insn.ip() - func.va_start) as usize..][..span_len].to_vec();
                patched.push(PatchWrite {
                    offset: file_off,
                    bytes: Cow::Owned(cur_bytes),
                });
                i = k;
                continue;
            }
        }
        i += 1;
    }

    finalize_unique_semantic_match(func, desc, unpatched, patched)
}

fn has_arm64_struct_store_nearby(
    stream: &[crate::arm64_codec::DecodedArm64],
    start_idx: usize,
    want_rn: u8,
) -> bool {
    let mut seen = 0usize;
    let mut idx = start_idx;
    while idx < stream.len() && seen < 6 {
        let insn = stream[idx].insn;
        idx += 1;
        if insn == Arm64Insn::Nop {
            continue;
        }
        seen += 1;
        match insn {
            Arm64Insn::StpX { rn, offset, .. }
                if rn == want_rn && (0x40..=0x100).contains(&offset) =>
            {
                return true;
            }
            Arm64Insn::StrXImm { rn, offset, .. }
                if rn == want_rn && (0x40..=0x100).contains(&offset) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn resolve_personal_auth_arm64(
    fn_bytes: &[u8],
    func: &GoFuncRef<'_>,
    desc: &'static str,
) -> Result<Option<GateMatch>> {
    let stream = decode_arm64_stream(fn_bytes, func.va_start);
    let mut unpatched: Vec<PatchWrite> = Vec::new();
    let mut patched: Vec<PatchWrite> = Vec::new();

    let mut i = 0usize;
    while i + 1 < stream.len() {
        let d0 = stream[i];
        let d1 = stream[i + 1];

        // Unpatched: `ldrb wt, [xn, #8]` followed by `tbz wt, #0, skip` (or `cbz wt, skip`)
        if let Arm64Insn::LdrbImm { rt, rn, offset: 8 } = d0.insn {
            let is_zero_branch = matches!(
                d1.insn,
                Arm64Insn::Tbz {
                    bit: 0,
                    rt: bt,
                    is_nz: false,
                    ..
                } if bt == rt
            ) || matches!(
                d1.insn,
                Arm64Insn::Cbz {
                    is_64: false,
                    rt: bt,
                    is_nz: false,
                    ..
                } if bt == rt
            );
            if is_zero_branch
                && has_arm64_struct_store_nearby(&stream, i + 2, rn)
                && !has_arm64_interior_branch_target(&stream, d0.va, d0.va + 8)
                && let Some(strb) = encode_strb_uimm(rt, rn, 8)
            {
                let mut fix = Vec::with_capacity(8);
                fix.extend_from_slice(&encode_movz_w(rt, 1));
                fix.extend_from_slice(&strb);
                unpatched.push(PatchWrite {
                    offset: func.file_start + d0.rel_off,
                    bytes: Cow::Owned(fix),
                });
                i += 2;
                continue;
            }
        }

        // Patched: `movz wt, #1` + `strb wt, [xn, #8]`
        if let (
            Arm64Insn::Movz {
                is_64: false,
                rd: rt,
                imm16: 1,
                shift: 0,
            },
            Arm64Insn::StrbImm {
                rt: st,
                rn,
                offset: 8,
            },
        ) = (d0.insn, d1.insn)
            && rt == st
            && has_arm64_struct_store_nearby(&stream, i + 2, rn)
        {
            let cur = fn_bytes[d0.rel_off..d0.rel_off + 8].to_vec();
            patched.push(PatchWrite {
                offset: func.file_start + d0.rel_off,
                bytes: Cow::Owned(cur),
            });
            i += 2;
            continue;
        }

        i += 1;
    }

    finalize_unique_semantic_match(func, desc, unpatched, patched)
}

fn finalize_unique_semantic_match(
    func: &GoFuncRef<'_>,
    desc: &'static str,
    unpatched: Vec<PatchWrite>,
    patched: Vec<PatchWrite>,
) -> Result<Option<GateMatch>> {
    if unpatched.is_empty() && patched.is_empty() {
        return Ok(None);
    }
    if !unpatched.is_empty() && !patched.is_empty() {
        return Err(PatchError::AmbiguousMatch(format!(
            "{desc}: found both {} patched and {} unpatched sites in {}",
            patched.len(),
            unpatched.len(),
            func.name
        )));
    }
    if patched.len() > 1 || unpatched.len() > 1 {
        return Err(PatchError::AmbiguousMatch(format!(
            "{desc}: semantic pattern matched {} times in {}",
            patched.len() + unpatched.len(),
            func.name
        )));
    }
    let (state, writes) = if !patched.is_empty() {
        (GateState::Patched, patched)
    } else {
        (GateState::Unpatched, unpatched)
    };
    let delta = writes[0].offset.saturating_sub(func.file_start);
    Ok(Some(GateMatch::from_dynamic(
        state,
        writes,
        desc,
        ResolutionPath::SemanticDisasm,
        Some(format!("{}+0x{delta:x}", func.name)),
    )))
}

// ---------------------------------------------------------------------------
// 2. CLI Eligibility Screen Off (`IneligibilityFromResult` & `handleAuthResult.func*`)
// ---------------------------------------------------------------------------

pub fn resolve_cli_elig_check_functions(
    data: &[u8],
    arch: BinaryArch,
    funcs: &[GoFuncRef<'_>],
) -> Result<Vec<GateMatch>> {
    let mut out = Vec::new();
    for func in funcs {
        let Some(fn_bytes) = data.get(func.file_start..func.file_end) else {
            continue;
        };
        if fn_bytes.is_empty() {
            continue;
        }
        let matches = match arch {
            BinaryArch::X64 => resolve_cli_elig_in_fn_x64(fn_bytes, func)?,
            BinaryArch::Arm64 => resolve_cli_elig_in_fn_arm64(fn_bytes, func)?,
        };
        out.extend(matches);
    }
    Ok(out)
}

fn match_test_same_gpr64(insn: &Instruction) -> Option<Register> {
    if insn.mnemonic() == Mnemonic::Test
        && insn.op0_kind() == OpKind::Register
        && insn.op1_kind() == OpKind::Register
    {
        let r0 = insn.op0_register();
        let r1 = insn.op1_register();
        if r0 == r1 && is_usable_gpr64(r0) {
            return Some(r0);
        }
    }
    None
}

fn resolve_cli_elig_in_fn_x64(fn_bytes: &[u8], func: &GoFuncRef<'_>) -> Result<Vec<GateMatch>> {
    let insns = decode_x64_stream(fn_bytes, func.va_start);
    let branch_targets = collect_x64_branch_targets(&insns);
    let mut results = Vec::new();
    let desc = "eligibility screen off (x64)";

    let mut i = 0usize;
    while i < insns.len() {
        let Some(reg) = match_test_same_gpr64(&insns[i]) else {
            i += 1;
            continue;
        };
        let Some(je_idx) = next_non_nop_x64(&insns, i + 1) else {
            break;
        };
        if insns[je_idx].mnemonic() != Mnemonic::Je {
            i += 1;
            continue;
        }
        let Some(mid_idx) = next_non_nop_x64(&insns, je_idx + 1) else {
            break;
        };
        let mid = &insns[mid_idx];

        // Unpatched: `cmp byte ptr [reg + 8], 0` -> (optional alignment NOPs) -> `jne eligible`
        if match_cmp_byte_disp_imm(mid, 8, 0) == Some(reg)
            && let Some(jne_idx) = next_non_nop_x64(&insns, mid_idx + 1)
            && insns[jne_idx].mnemonic() == Mnemonic::Jne
            && !has_x64_interior_branch_target(&branch_targets, mid.ip(), mid.next_ip())
            && let Ok(test_insn) = Instruction::with2(Code::Test_rm64_r64, reg, reg)
            && let Some(mut fix_bytes) = encode_x64_insn(&test_insn, mid.ip())
            && fix_bytes.len() <= mid.len()
        {
            fix_bytes.resize(mid.len(), 0x90);
            let delta = (mid.ip() - func.va_start) as usize;
            let file_off = func.file_start + delta;
            results.push(GateMatch::from_dynamic(
                GateState::Unpatched,
                vec![PatchWrite {
                    offset: file_off,
                    bytes: Cow::Owned(fix_bytes),
                }],
                desc,
                ResolutionPath::SemanticDisasm,
                Some(format!("{}+0x{delta:x}", func.name)),
            ));
            i = jne_idx + 1;
            continue;
        }

        // Patched: `test reg, reg` + 1..=2 single-byte `0x90` NOPs -> (optional alignment NOPs) -> `jne eligible`
        if match_test_same_gpr64(mid) == Some(reg)
            && mid_idx + 1 < insns.len()
            && is_x64_nop(&insns[mid_idx + 1])
            && let Some(jne_idx) = next_non_nop_x64(&insns, mid_idx + 1)
            && insns[jne_idx].mnemonic() == Mnemonic::Jne
        {
            let delta = (mid.ip() - func.va_start) as usize;
            let file_off = func.file_start + delta;
            let pad_len = insns[mid_idx + 1].len();
            let span_len = mid.len() + pad_len;
            let cur_bytes = fn_bytes[delta..delta + span_len].to_vec();
            results.push(GateMatch::from_dynamic(
                GateState::Patched,
                vec![PatchWrite {
                    offset: file_off,
                    bytes: Cow::Owned(cur_bytes),
                }],
                desc,
                ResolutionPath::SemanticDisasm,
                Some(format!("{}+0x{delta:x}", func.name)),
            ));
            i = jne_idx + 1;
            continue;
        }

        i += 1;
    }

    Ok(results)
}

fn next_non_nop_arm64(
    stream: &[crate::arm64_codec::DecodedArm64],
    mut idx: usize,
) -> Option<usize> {
    while idx < stream.len() {
        if stream[idx].insn != Arm64Insn::Nop {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

fn resolve_cli_elig_in_fn_arm64(fn_bytes: &[u8], func: &GoFuncRef<'_>) -> Result<Vec<GateMatch>> {
    let stream = decode_arm64_stream(fn_bytes, func.va_start);
    let mut results = Vec::new();
    let desc = "eligibility screen off (arm64)";

    let mut i = 0usize;
    while i < stream.len() {
        let Arm64Insn::Cbz {
            is_64: true,
            rt: ptr_reg,
            is_nz: false,
            ..
        } = stream[i].insn
        else {
            i += 1;
            continue;
        };
        let Some(mid_idx) = next_non_nop_arm64(&stream, i + 1) else {
            break;
        };
        let Some(br_idx) = next_non_nop_arm64(&stream, mid_idx + 1) else {
            break;
        };
        let mid = stream[mid_idx];
        let br = stream[br_idx];

        let is_eligible_branch = |val_reg: u8| -> bool {
            matches!(
                br.insn,
                Arm64Insn::Tbz {
                    bit: 0,
                    rt,
                    is_nz: true,
                    ..
                } if rt == val_reg
            ) || matches!(
                br.insn,
                Arm64Insn::Cbz {
                    is_64: false,
                    rt,
                    is_nz: true,
                    ..
                } if rt == val_reg
            )
        };

        // Unpatched: `cbz x_ptr, nil` -> `ldrb w_val, [x_ptr, #8]` -> `tbnz w_val, #0, eligible`
        if let Arm64Insn::LdrbImm {
            rt: val_reg,
            rn: base_reg,
            offset: 8,
        } = mid.insn
            && base_reg == ptr_reg
            && is_eligible_branch(val_reg)
        {
            let fix = encode_movz_w(val_reg, 1).to_vec();
            results.push(GateMatch::from_dynamic(
                GateState::Unpatched,
                vec![PatchWrite {
                    offset: func.file_start + mid.rel_off,
                    bytes: Cow::Owned(fix),
                }],
                desc,
                ResolutionPath::SemanticDisasm,
                Some(format!("{}+0x{:x}", func.name, mid.rel_off)),
            ));
            i = br_idx + 1;
            continue;
        }

        // Patched: `cbz x_ptr, nil` -> `movz w_val, #1` -> `tbnz w_val, #0, eligible`
        if let Arm64Insn::Movz {
            is_64: false,
            rd: val_reg,
            imm16: 1,
            shift: 0,
        } = mid.insn
            && is_eligible_branch(val_reg)
        {
            let cur = fn_bytes[mid.rel_off..mid.rel_off + 4].to_vec();
            results.push(GateMatch::from_dynamic(
                GateState::Patched,
                vec![PatchWrite {
                    offset: func.file_start + mid.rel_off,
                    bytes: Cow::Owned(cur),
                }],
                desc,
                ResolutionPath::SemanticDisasm,
                Some(format!("{}+0x{:x}", func.name, mid.rel_off)),
            ));
            i = br_idx + 1;
            continue;
        }

        i += 1;
    }

    Ok(results)
}

// ---------------------------------------------------------------------------
// 3. `(*AuthStatus).EligibilityError` Function-Entry Instruction Verification
// ---------------------------------------------------------------------------

pub fn resolve_elig_error_function(
    data: &[u8],
    arch: BinaryArch,
    func: &GoFuncRef<'_>,
    desc: &'static str,
) -> Option<GateMatch> {
    let fn_bytes = data.get(func.file_start..func.file_end)?;
    match arch {
        BinaryArch::X64 => resolve_elig_error_x64(fn_bytes, func, desc),
        BinaryArch::Arm64 => resolve_elig_error_arm64(fn_bytes, func, desc),
    }
}

fn has_decoded_x64_err_field_load(insns: &[Instruction]) -> bool {
    insns.iter().any(|insn| {
        insn.mnemonic() == Mnemonic::Mov
            && insn.op0_kind() == OpKind::Register
            && insn.op1_kind() == OpKind::Memory
            && is_usable_gpr64(insn.memory_base())
            && insn.memory_index() == Register::None
            && insn.memory_displacement64() == 0x30
    })
}

fn is_decoded_go_x64_stack_prologue(insns: &[Instruction]) -> bool {
    // Small frame: `cmp rsp, [r14 + 0x10]; jbe morestack`
    if let (Some(i0), Some(i1)) = (insns.first(), insns.get(1))
        && i0.mnemonic() == Mnemonic::Cmp
        && i0.op0_register() == Register::RSP
        && i0.op1_kind() == OpKind::Memory
        && i0.memory_base() == Register::R14
        && i0.memory_displacement64() == 0x10
        && i1.mnemonic() == Mnemonic::Jbe
    {
        return true;
    }
    // Medium frame: `lea r12, [rsp - disp]; cmp r12, [r14 + 0x10]; jbe morestack`
    if let (Some(i0), Some(i1), Some(i2)) = (insns.first(), insns.get(1), insns.get(2))
        && i0.mnemonic() == Mnemonic::Lea
        && i1.mnemonic() == Mnemonic::Cmp
        && i1.op1_kind() == OpKind::Memory
        && i1.memory_base() == Register::R14
        && i1.memory_displacement64() == 0x10
        && i2.mnemonic() == Mnemonic::Jbe
    {
        return true;
    }
    false
}

fn resolve_elig_error_x64(
    fn_bytes: &[u8],
    func: &GoFuncRef<'_>,
    desc: &'static str,
) -> Option<GateMatch> {
    if fn_bytes.len() < 24 {
        return None;
    }
    let head_len = fn_bytes.len().min(112);
    let sym = Some(format!("{}+0x0", func.name));

    if fn_bytes.starts_with(X64_NIL_ERROR_RETURN) {
        // The 5-byte stub overwrites the start of the 10-byte/18-byte Go stack check;
        // resume clean instruction decoding at `push rbp; mov rbp, rsp` (`55 48 89 e5`).
        let body_start = fn_bytes[5..head_len.min(28)]
            .windows(4)
            .position(|w| w == b"\x55\x48\x89\xe5")
            .map(|rel| 5 + rel)
            .unwrap_or(10);
        if body_start < head_len {
            let insns = decode_x64_stream(
                &fn_bytes[body_start..head_len],
                func.va_start + body_start as u64,
            );
            if has_decoded_x64_err_field_load(&insns) {
                return Some(GateMatch::from_static(
                    GateState::Patched,
                    vec![func.file_start],
                    X64_NIL_ERROR_RETURN,
                    desc,
                    ResolutionPath::PclntabEntry,
                    sym,
                ));
            }
        }
        return None;
    }

    let insns = decode_x64_stream(&fn_bytes[..head_len], func.va_start);
    if is_decoded_go_x64_stack_prologue(&insns) && has_decoded_x64_err_field_load(&insns) {
        return Some(GateMatch::from_static(
            GateState::Unpatched,
            vec![func.file_start],
            X64_NIL_ERROR_RETURN,
            desc,
            ResolutionPath::PclntabEntry,
            sym,
        ));
    }
    None
}

fn resolve_elig_error_arm64(
    fn_bytes: &[u8],
    func: &GoFuncRef<'_>,
    desc: &'static str,
) -> Option<GateMatch> {
    if fn_bytes.len() < 32 {
        return None;
    }
    let stream = decode_arm64_stream(&fn_bytes[..fn_bytes.len().min(112)], func.va_start);
    if stream.len() < 6 {
        return None;
    }
    let has_err_load = stream.iter().any(|d| {
        matches!(
            d.insn,
            Arm64Insn::LdpX { offset: 0x30, .. } | Arm64Insn::LdrXImm { offset: 0x30, .. }
        )
    });
    if !has_err_load {
        return None;
    }
    let sym = Some(format!("{}+0x0", func.name));

    // Patched: `mov x0, xzr; mov x1, xzr; ret`
    if stream[0].insn.is_zero_x_reg(0)
        && stream[1].insn.is_zero_x_reg(1)
        && stream[2].insn == (Arm64Insn::Ret { rn: 30 })
    {
        return Some(GateMatch::from_static(
            GateState::Patched,
            vec![func.file_start],
            &ARM64_NIL_ERROR_RETURN,
            desc,
            ResolutionPath::PclntabEntry,
            sym,
        ));
    }

    // Unpatched: Go ARM64 stack guard prologue `ldr x16, [x28, #0x10]`
    if stream[0].insn
        == (Arm64Insn::LdrXImm {
            rt: 16,
            rn: 28,
            offset: 0x10,
        })
    {
        return Some(GateMatch::from_static(
            GateState::Unpatched,
            vec![func.file_start],
            &ARM64_NIL_ERROR_RETURN,
            desc,
            ResolutionPath::PclntabEntry,
            sym,
        ));
    }
    None
}

// ---------------------------------------------------------------------------
// 4. `store.newOrchestratorRole` x64 Dynamic Synthesis (3-Gate Atomic Set)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum OrchestratorSemanticOutcome {
    Matched(Vec<GateMatch>),
    NotApplicable,
    Incomplete(String),
}

fn extract_x64_rbp_frame_size(insns: &[Instruction]) -> Option<i64> {
    let limit = insns.len().min(20);
    for i in 0..limit.saturating_sub(2) {
        if insns[i].mnemonic() == Mnemonic::Push
            && insns[i].op0_register() == Register::RBP
            && insns[i + 1].mnemonic() == Mnemonic::Mov
            && insns[i + 1].op0_register() == Register::RBP
            && insns[i + 1].op1_register() == Register::RSP
            && insns[i + 2].mnemonic() == Mnemonic::Sub
            && insns[i + 2].op0_register() == Register::RSP
        {
            let sz = insns[i + 2].immediate(1) as i64;
            if (0x40..=0x1_0000).contains(&sz) {
                return Some(sz);
            }
        }
    }
    None
}

fn zeroed_gpr64(insn: &Instruction) -> Option<Register> {
    if insn.mnemonic() == Mnemonic::Xor
        && insn.op0_kind() == OpKind::Register
        && insn.op1_kind() == OpKind::Register
        && insn.op0_register() == insn.op1_register()
    {
        return gpr32_to_gpr64(insn.op0_register());
    }
    if insn.mnemonic() == Mnemonic::Mov
        && insn.op0_kind() == OpKind::Register
        && is_imm_u64(insn, 1, 0)
    {
        return gpr32_to_gpr64(insn.op0_register());
    }
    None
}

fn is_inc_of_gpr64(insn: &Instruction, reg: Register) -> bool {
    if insn.mnemonic() == Mnemonic::Inc && insn.op0_register() == reg {
        return true;
    }
    insn.mnemonic() == Mnemonic::Add && insn.op0_register() == reg && is_imm_u64(insn, 1, 1)
}

pub fn resolve_orchestrator_x64_function(
    data: &[u8],
    func: &GoFuncRef<'_>,
    memequal_va: Option<u64>,
) -> OrchestratorSemanticOutcome {
    let Some(fn_bytes) = data.get(func.file_start..func.file_end) else {
        return OrchestratorSemanticOutcome::NotApplicable;
    };
    if fn_bytes.len() < 128 {
        return OrchestratorSemanticOutcome::NotApplicable;
    }
    let insns = decode_x64_stream(fn_bytes, func.va_start);
    let branch_targets = collect_x64_branch_targets(&insns);

    let Some(frame_size) = extract_x64_rbp_frame_size(&insns) else {
        return OrchestratorSemanticOutcome::Incomplete(format!(
            "{}: standard `push rbp; mov rbp, rsp; sub rsp, imm` frame not found",
            func.name
        ));
    };

    // --- Site 1: Outer role loop header (`head`) + `latch_va` + `idx_rsp_disp` ---
    let mut head_match: Option<(GateMatch, u64, i64, usize)> = None;
    for i in 1..insns.len().saturating_sub(4) {
        let jmp = &insns[i];
        if jmp.mnemonic() != Mnemonic::Jmp {
            continue;
        }
        let latch_va = jmp.next_ip();
        let cmp_va = jmp.near_branch_target();
        if cmp_va <= latch_va || cmp_va - latch_va > 24 {
            continue;
        }
        let mut idx_reg_opt = None;
        for back in 1..=3 {
            if i >= back
                && let Some(r) = zeroed_gpr64(&insns[i - back])
            {
                idx_reg_opt = Some(r);
                break;
            }
        }
        let Some(idx_reg) = idx_reg_opt else {
            continue;
        };
        let Ok(cmp_idx) = insns.binary_search_by_key(&cmp_va, |ins| ins.ip()) else {
            continue;
        };
        if cmp_idx + 2 >= insns.len() || insns[cmp_idx].mnemonic() != Mnemonic::Cmp {
            continue;
        }
        let cmp_ins = &insns[cmp_idx];
        if cmp_ins.op0_kind() != OpKind::Register || cmp_ins.op1_kind() != OpKind::Register {
            continue;
        }
        let (r0, r1) = (cmp_ins.op0_register(), cmp_ins.op1_register());
        let count_reg = if r1 == idx_reg && is_usable_gpr64(r0) && r0 != idx_reg {
            r0
        } else if r0 == idx_reg && is_usable_gpr64(r1) && r1 != idx_reg {
            r1
        } else {
            continue;
        };

        // Locate `[rsp + idx_rsp_disp]` spill of `idx_reg` right after the loop exit check.
        let mut idx_rsp_disp: Option<i64> = None;
        for st in &insns[(cmp_idx + 2)..(cmp_idx + 8).min(insns.len())] {
            if st.mnemonic() == Mnemonic::Mov
                && st.op0_kind() == OpKind::Memory
                && st.memory_base() == Register::RSP
                && st.memory_index() == Register::None
                && st.op1_kind() == OpKind::Register
                && st.op1_register() == idx_reg
            {
                idx_rsp_disp = Some(st.memory_displacement64() as i64);
                break;
            }
        }
        let Some(slot_disp) = idx_rsp_disp else {
            continue;
        };

        let Some(inc_idx) = ((i + 1)..cmp_idx).find(|&k| is_inc_of_gpr64(&insns[k], idx_reg))
        else {
            continue;
        };
        let head_end_va = insns[inc_idx].ip();
        let span_len = (head_end_va - latch_va) as usize;
        let delta = (latch_va - func.va_start) as usize;
        let file_off = func.file_start + delta;
        let desc = "orchestrator role loop 2-pass (x64)";

        // Check unpatched: `add ptr_reg, 0x10` right at `latch_va`
        let first_latch = &insns[i + 1];
        if inc_idx == i + 2
            && first_latch.mnemonic() == Mnemonic::Add
            && first_latch.op0_kind() == OpKind::Register
            && is_imm_u64(first_latch, 1, 0x10)
            && span_len >= 4
            && !has_x64_interior_branch_target(&branch_targets, latch_va, head_end_va)
            && let Ok(push_ins) = Instruction::with1(Code::Pushq_imm8, 2i32)
            && let Ok(pop_ins) = Instruction::with1(Code::Pop_r64, count_reg)
            && let Some(mut fix) = encode_x64_insn(&push_ins, latch_va)
            && let Some(pop_bytes) = encode_x64_insn(&pop_ins, latch_va + fix.len() as u64)
            && fix.len() + pop_bytes.len() <= span_len
        {
            fix.extend_from_slice(&pop_bytes);
            fix.resize(span_len, 0x90);
            let gm = GateMatch::from_dynamic(
                GateState::Unpatched,
                vec![PatchWrite {
                    offset: file_off,
                    bytes: Cow::Owned(fix),
                }],
                desc,
                ResolutionPath::SemanticDisasm,
                Some(format!("{}+0x{delta:x}", func.name)),
            );
            head_match = Some((gm, latch_va, slot_disp, cmp_idx));
            break;
        }

        // Check patched (modern `push 2; pop count_reg` OR legacy 1.5.22 `mov count_reg, 2`)
        let is_modern_patched = i + 2 < inc_idx + 1
            && first_latch.mnemonic() == Mnemonic::Push
            && is_imm_u64(first_latch, 0, 2)
            && insns[i + 2].mnemonic() == Mnemonic::Pop
            && insns[i + 2].op0_register() == count_reg
            && ((i + 3)..inc_idx).all(|k| is_x64_nop(&insns[k]));
        let is_legacy_patched = first_latch.mnemonic() == Mnemonic::Mov
            && first_latch.op0_kind() == OpKind::Register
            && gpr32_to_gpr64(first_latch.op0_register()) == Some(count_reg)
            && is_imm_u64(first_latch, 1, 2)
            && ((i + 2)..inc_idx).all(|k| is_x64_nop(&insns[k]));

        if (is_modern_patched || is_legacy_patched) && span_len >= 3 {
            let cur = fn_bytes[delta..delta + span_len].to_vec();
            let gm = GateMatch::from_dynamic(
                GateState::Patched,
                vec![PatchWrite {
                    offset: file_off,
                    bytes: Cow::Owned(cur),
                }],
                desc,
                ResolutionPath::SemanticDisasm,
                Some(format!("{}+0x{delta:x}", func.name)),
            );
            head_match = Some((gm, latch_va, slot_disp, cmp_idx));
            break;
        }
    }

    let Some((gm_head, latch_va, idx_rsp_disp, cmp_idx)) = head_match else {
        return OrchestratorSemanticOutcome::Incomplete(format!(
            "{}: outer role loop header (`head`) not matched",
            func.name
        ));
    };

    // --- Site 2: Dedup / `seen` bypass (`jne latch_va` -> NOP) ---
    let mut seen_match: Option<(GateMatch, usize)> = None;
    for i in (cmp_idx + 2)..insns.len().saturating_sub(2) {
        let is_setcc = matches!(
            insns[i].mnemonic(),
            Mnemonic::Setg | Mnemonic::Setge | Mnemonic::Setne
        );
        if !is_setcc || insns[i + 1].mnemonic() != Mnemonic::Test {
            continue;
        }
        let br = &insns[i + 2];
        let desc = "orchestrator role dedup bypass (x64)";
        let delta = (br.ip() - func.va_start) as usize;
        let file_off = func.file_start + delta;

        if br.mnemonic() == Mnemonic::Jne
            && br.near_branch_target() == latch_va
            && !has_x64_interior_branch_target(&branch_targets, br.ip(), br.next_ip())
        {
            let fix = encode_x64_nops(br.len());
            let gm = GateMatch::from_dynamic(
                GateState::Unpatched,
                vec![PatchWrite {
                    offset: file_off,
                    bytes: Cow::Owned(fix),
                }],
                desc,
                ResolutionPath::SemanticDisasm,
                Some(format!("{}+0x{delta:x}", func.name)),
            );
            seen_match = Some((gm, i + 3));
            break;
        }

        if is_x64_nop(br) {
            let mut k = i + 2;
            let mut nop_len = 0usize;
            while k < insns.len() && is_x64_nop(&insns[k]) && nop_len < 8 {
                nop_len += insns[k].len();
                k += 1;
            }
            if matches!(nop_len, 2 | 6) {
                let cur = fn_bytes[delta..delta + nop_len].to_vec();
                let gm = GateMatch::from_dynamic(
                    GateState::Patched,
                    vec![PatchWrite {
                        offset: file_off,
                        bytes: Cow::Owned(cur),
                    }],
                    desc,
                    ResolutionPath::SemanticDisasm,
                    Some(format!("{}+0x{delta:x}", func.name)),
                );
                seen_match = Some((gm, k));
                break;
            }
        }
    }

    let Some((gm_seen, after_seen_idx)) = seen_match else {
        return OrchestratorSemanticOutcome::Incomplete(format!(
            "{}: head matched, but dedup bypass (`seen` branch to 0x{latch_va:x}) not matched",
            func.name
        ));
    };

    // --- Site 3: Partition filter (`call runtime.memequal` -> `cmp al, [rbp+disp]; je rel8`) ---
    let Ok(rbp_disp) = i32::try_from(idx_rsp_disp - frame_size) else {
        return OrchestratorSemanticOutcome::Incomplete(format!(
            "{}: rbp displacement overflow (slot=0x{idx_rsp_disp:x}, frame=0x{frame_size:x})",
            func.name
        ));
    };

    let mut cmp_candidates: Vec<GateMatch> = Vec::new();
    let mut tramp_err: Option<String> = None;

    for i in after_seen_idx..insns.len().saturating_sub(2) {
        let call_ins = &insns[i];
        if call_ins.mnemonic() != Mnemonic::Call {
            continue;
        }
        let is_memequal_call = if let Some(want_va) = memequal_va {
            call_ins.near_branch_target() == want_va
        } else {
            // Fallback heuristic when `runtime.memequal` isn't in a minimal synthetic pclntab:
            // Go emits `cmp r64, r64; je +4; xor eax, eax; jmp +N` shortly before `call memequal`.
            let win_start = i.saturating_sub(8);
            insns[win_start..i].iter().any(|x| {
                x.mnemonic() == Mnemonic::Xor
                    && x.op0_register() == Register::EAX
                    && x.op1_register() == Register::EAX
            })
        };
        if !is_memequal_call {
            continue;
        }

        let p1 = &insns[i + 1];
        let p2 = &insns[i + 2];
        let desc = "orchestrator role partition filter (x64)";
        let delta = (p1.ip() - func.va_start) as usize;
        let file_off = func.file_start + delta;

        // Unpatched: `test al, al` (2 B) + `je inner_continue_va` (6 B) = 8 B
        if p1.mnemonic() == Mnemonic::Test
            && p1.op0_register() == Register::AL
            && p1.op1_register() == Register::AL
            && p2.mnemonic() == Mnemonic::Je
            && p1.len() + p2.len() == 8
        {
            let patch_va = p1.ip();
            let after_va = p2.next_ip();
            if has_x64_interior_branch_target(&branch_targets, patch_va, after_va) {
                tramp_err = Some("interior branch target inside 8-byte cmp/je site".into());
                continue;
            }
            let inner_continue_va = p2.near_branch_target();
            let hop_va = if i8::try_from(inner_continue_va as i64 - after_va as i64).is_ok() {
                Some(inner_continue_va)
            } else {
                insns
                    .iter()
                    .filter(|cand| {
                        cand.ip() != p2.ip()
                            && matches!(cand.mnemonic(), Mnemonic::Je | Mnemonic::Jmp)
                            && cand.near_branch_target() == inner_continue_va
                            && i8::try_from(cand.ip() as i64 - after_va as i64).is_ok()
                    })
                    .min_by_key(|cand| (cand.ip() as i64 - after_va as i64).unsigned_abs())
                    .map(Instruction::ip)
            };

            let Some(target_hop_va) = hop_va else {
                tramp_err = Some(format!(
                    "no `rel8`-reachable trampoline to 0x{inner_continue_va:x} from 0x{after_va:x}"
                ));
                continue;
            };
            let Ok(rel8) = i8::try_from(target_hop_va as i64 - after_va as i64) else {
                continue;
            };
            let Ok(cmp_new) = Instruction::with2(
                Code::Cmp_r8_rm8,
                Register::AL,
                MemoryOperand::with_base_displ(Register::RBP, i64::from(rbp_disp)),
            ) else {
                continue;
            };
            let Some(mut fix) = encode_x64_insn(&cmp_new, patch_va) else {
                continue;
            };
            if fix.len() != 6 {
                tramp_err = Some(format!(
                    "unexpected encoded cmp length {} (expected 6)",
                    fix.len()
                ));
                continue;
            }
            fix.push(0x74);
            fix.push(rel8 as u8);

            cmp_candidates.push(GateMatch::from_dynamic(
                GateState::Unpatched,
                vec![PatchWrite {
                    offset: file_off,
                    bytes: Cow::Owned(fix),
                }],
                desc,
                ResolutionPath::SemanticDisasm,
                Some(format!("{}+0x{delta:x}", func.name)),
            ));
            continue;
        }

        // Patched: `cmp al, byte ptr [rbp + rbp_disp]` (6 B) + `je rel8` (2 B) = 8 B
        if p1.mnemonic() == Mnemonic::Cmp
            && p1.op0_register() == Register::AL
            && p1.op1_kind() == OpKind::Memory
            && p1.memory_base() == Register::RBP
            && p1.memory_index() == Register::None
            && (p1.memory_displacement64() as i64) == i64::from(rbp_disp)
            && p2.mnemonic() == Mnemonic::Je
            && p1.len() + p2.len() == 8
        {
            let cur = fn_bytes[delta..delta + 8].to_vec();
            cmp_candidates.push(GateMatch::from_dynamic(
                GateState::Patched,
                vec![PatchWrite {
                    offset: file_off,
                    bytes: Cow::Owned(cur),
                }],
                desc,
                ResolutionPath::SemanticDisasm,
                Some(format!("{}+0x{delta:x}", func.name)),
            ));
        }
    }

    if cmp_candidates.len() != 1 {
        let reason = if cmp_candidates.is_empty() {
            tramp_err.unwrap_or_else(|| "memequal partition filter site not matched".into())
        } else {
            format!(
                "ambiguous partition filter matches ({})",
                cmp_candidates.len()
            )
        };
        return OrchestratorSemanticOutcome::Incomplete(format!(
            "{}: head+seen matched, but cmp failed ({reason})",
            func.name
        ));
    }

    let gm_cmp = cmp_candidates.into_iter().next().unwrap();
    OrchestratorSemanticOutcome::Matched(vec![gm_head, gm_seen, gm_cmp])
}
