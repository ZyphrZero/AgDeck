//! Focused zero-dependency AArch64 (ARM64) instruction decoder and encoder covering the
//! load/store, move, branch, prologue, and return forms emitted by the Go compiler around
//! Antigravity's authentication and eligibility gates.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arm64Insn {
    Nop,
    Ret {
        rn: u8,
    },
    /// `LDRB Wt, [Xn|SP, #imm12]` (unsigned byte offset `0..=4095`)
    LdrbImm {
        rt: u8,
        rn: u8,
        offset: u16,
    },
    /// `STRB Wt, [Xn|SP, #imm12]` (unsigned byte offset `0..=4095`)
    StrbImm {
        rt: u8,
        rn: u8,
        offset: u16,
    },
    /// `LDR Xt, [Xn|SP, #pimm]` (64-bit unsigned offset scaled by 8)
    LdrXImm {
        rt: u8,
        rn: u8,
        offset: u16,
    },
    /// `STR Xt, [Xn|SP, #pimm]` (64-bit unsigned offset scaled by 8)
    StrXImm {
        rt: u8,
        rn: u8,
        offset: u16,
    },
    /// `LDP Xt1, Xt2, [Xn|SP, #imm7*8]` (64-bit signed-offset pair load)
    LdpX {
        rt1: u8,
        rt2: u8,
        rn: u8,
        offset: i16,
    },
    /// `STP Xt1, Xt2, [Xn|SP, #imm7*8]` (64-bit signed-offset pair store)
    StpX {
        rt1: u8,
        rt2: u8,
        rn: u8,
        offset: i16,
    },
    /// `MOVZ Wd/Xd, #imm16, LSL #shift`
    Movz {
        is_64: bool,
        rd: u8,
        imm16: u16,
        shift: u8,
    },
    /// `ORR Wd/Xd, WZR/XZR, WZR/XZR` (`mov wd/xd, wzr/xzr`)
    MovZeroReg {
        is_64: bool,
        rd: u8,
    },
    /// Unconditional branch `B label`
    B {
        target_va: u64,
    },
    /// Branch with link `BL label`
    Bl {
        target_va: u64,
    },
    /// Conditional branch `B.<cond> label`
    BCond {
        cond: u8,
        target_va: u64,
    },
    /// Compare and branch on zero / non-zero `CBZ` / `CBNZ`
    Cbz {
        is_64: bool,
        rt: u8,
        is_nz: bool,
        target_va: u64,
    },
    /// Test bit and branch on zero / non-zero `TBZ` / `TBNZ`
    Tbz {
        bit: u8,
        rt: u8,
        is_nz: bool,
        target_va: u64,
    },
    Other {
        raw: u32,
    },
}

impl Arm64Insn {
    /// Intra-function control-flow branch target (excludes `BL` function calls).
    pub fn intra_branch_target(self) -> Option<u64> {
        match self {
            Self::B { target_va }
            | Self::BCond { target_va, .. }
            | Self::Cbz { target_va, .. }
            | Self::Tbz { target_va, .. } => Some(target_va),
            _ => None,
        }
    }

    pub fn is_zero_x_reg(self, want_rd: u8) -> bool {
        match self {
            Self::MovZeroReg { is_64: true, rd } => rd == want_rd,
            Self::Movz {
                is_64: true,
                rd,
                imm16: 0,
                ..
            } => rd == want_rd,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedArm64 {
    pub rel_off: usize,
    pub va: u64,
    pub raw: u32,
    pub insn: Arm64Insn,
}

#[inline]
fn sign_extend(val: u32, bits: u32) -> i64 {
    debug_assert!(bits > 0 && bits <= 32);
    let shift = 64 - bits;
    ((val as i64) << shift) >> shift
}

pub fn decode_arm64(word: u32, pc_va: u64) -> Arm64Insn {
    if word == 0xD503_201F {
        return Arm64Insn::Nop;
    }
    if (word & 0xFFFF_FC1F) == 0xD65F_0000 {
        let rn = ((word >> 5) & 0x1F) as u8;
        return Arm64Insn::Ret { rn };
    }
    if (word & 0xFFC0_0000) == 0x3940_0000 {
        let offset = ((word >> 10) & 0xFFF) as u16;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rt = (word & 0x1F) as u8;
        return Arm64Insn::LdrbImm { rt, rn, offset };
    }
    if (word & 0xFFC0_0000) == 0x3900_0000 {
        let offset = ((word >> 10) & 0xFFF) as u16;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rt = (word & 0x1F) as u8;
        return Arm64Insn::StrbImm { rt, rn, offset };
    }
    if (word & 0xFFC0_0000) == 0xF940_0000 {
        let offset = (((word >> 10) & 0xFFF) as u16).saturating_mul(8);
        let rn = ((word >> 5) & 0x1F) as u8;
        let rt = (word & 0x1F) as u8;
        return Arm64Insn::LdrXImm { rt, rn, offset };
    }
    if (word & 0xFFC0_0000) == 0xF900_0000 {
        let offset = (((word >> 10) & 0xFFF) as u16).saturating_mul(8);
        let rn = ((word >> 5) & 0x1F) as u8;
        let rt = (word & 0x1F) as u8;
        return Arm64Insn::StrXImm { rt, rn, offset };
    }
    if (word & 0xFFC0_0000) == 0xA940_0000 {
        let imm7 = sign_extend((word >> 15) & 0x7F, 7) as i16;
        let rt2 = ((word >> 10) & 0x1F) as u8;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rt1 = (word & 0x1F) as u8;
        return Arm64Insn::LdpX {
            rt1,
            rt2,
            rn,
            offset: imm7 * 8,
        };
    }
    if (word & 0xFFC0_0000) == 0xA900_0000 {
        let imm7 = sign_extend((word >> 15) & 0x7F, 7) as i16;
        let rt2 = ((word >> 10) & 0x1F) as u8;
        let rn = ((word >> 5) & 0x1F) as u8;
        let rt1 = (word & 0x1F) as u8;
        return Arm64Insn::StpX {
            rt1,
            rt2,
            rn,
            offset: imm7 * 8,
        };
    }
    if (word & 0x7F80_0000) == 0x5280_0000 {
        let is_64 = (word >> 31) != 0;
        let hw = ((word >> 21) & 0x3) as u8;
        if !is_64 && hw >= 2 {
            return Arm64Insn::Other { raw: word };
        }
        let imm16 = ((word >> 5) & 0xFFFF) as u16;
        let rd = (word & 0x1F) as u8;
        return Arm64Insn::Movz {
            is_64,
            rd,
            imm16,
            shift: hw * 16,
        };
    }
    if (word & 0x7FFF_FFE0) == 0x2A1F_03E0 {
        let is_64 = (word >> 31) != 0;
        let rd = (word & 0x1F) as u8;
        return Arm64Insn::MovZeroReg { is_64, rd };
    }
    if (word & 0xFC00_0000) == 0x1400_0000 {
        let rel = sign_extend(word & 0x03FF_FFFF, 26) * 4;
        return Arm64Insn::B {
            target_va: pc_va.wrapping_add_signed(rel),
        };
    }
    if (word & 0xFC00_0000) == 0x9400_0000 {
        let rel = sign_extend(word & 0x03FF_FFFF, 26) * 4;
        return Arm64Insn::Bl {
            target_va: pc_va.wrapping_add_signed(rel),
        };
    }
    if (word & 0xFF00_0010) == 0x5400_0000 {
        let rel = sign_extend((word >> 5) & 0x7_FFFF, 19) * 4;
        let cond = (word & 0xF) as u8;
        return Arm64Insn::BCond {
            cond,
            target_va: pc_va.wrapping_add_signed(rel),
        };
    }
    if (word & 0x7E00_0000) == 0x3400_0000 {
        let is_64 = (word >> 31) != 0;
        let is_nz = ((word >> 24) & 1) != 0;
        let rel = sign_extend((word >> 5) & 0x7_FFFF, 19) * 4;
        let rt = (word & 0x1F) as u8;
        return Arm64Insn::Cbz {
            is_64,
            rt,
            is_nz,
            target_va: pc_va.wrapping_add_signed(rel),
        };
    }
    if (word & 0x7E00_0000) == 0x3600_0000 {
        let b5 = ((word >> 31) & 1) as u8;
        let b40 = ((word >> 19) & 0x1F) as u8;
        let bit = (b5 << 5) | b40;
        let is_nz = ((word >> 24) & 1) != 0;
        let rel = sign_extend((word >> 5) & 0x3FFF, 14) * 4;
        let rt = (word & 0x1F) as u8;
        return Arm64Insn::Tbz {
            bit,
            rt,
            is_nz,
            target_va: pc_va.wrapping_add_signed(rel),
        };
    }
    Arm64Insn::Other { raw: word }
}

pub fn decode_arm64_stream(bytes: &[u8], base_va: u64) -> Vec<DecodedArm64> {
    let chunks = bytes.as_chunks::<4>().0;
    let mut out = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        let rel_off = idx * 4;
        let va = base_va.wrapping_add(rel_off as u64);
        let raw = u32::from_le_bytes(*chunk);
        out.push(DecodedArm64 {
            rel_off,
            va,
            raw,
            insn: decode_arm64(raw, va),
        });
    }
    out
}

/// Return true if any intra-function branch in `stream` targets an instruction strictly inside
/// `(span_va_start, span_va_end)` (which would jump into the middle of a multi-instruction patch).
pub fn has_arm64_interior_branch_target(
    stream: &[DecodedArm64],
    span_va_start: u64,
    span_va_end: u64,
) -> bool {
    if span_va_end <= span_va_start.saturating_add(4) {
        return false;
    }
    stream.iter().any(|d| {
        d.insn
            .intra_branch_target()
            .is_some_and(|t| t > span_va_start && t < span_va_end)
    })
}

/// Encode `MOVZ Wd, #imm16` (32-bit move immediate with zero).
pub fn encode_movz_w(rd: u8, imm16: u16) -> [u8; 4] {
    let word = 0x5280_0000u32 | (u32::from(imm16) << 5) | u32::from(rd & 0x1F);
    word.to_le_bytes()
}

/// Encode `STRB Wt, [Xn|SP, #offset]` (`offset <= 4095`).
pub fn encode_strb_uimm(rt: u8, rn: u8, offset: u16) -> Option<[u8; 4]> {
    if offset > 0xFFF {
        return None;
    }
    let word = 0x3900_0000u32
        | (u32::from(offset) << 10)
        | (u32::from(rn & 0x1F) << 5)
        | u32::from(rt & 0x1F);
    Some(word.to_le_bytes())
}

/// `mov x0, xzr; mov x1, xzr; ret` (Go ARM64 `ABIInternal` zero `error` interface return).
pub const ARM64_NIL_ERROR_RETURN: [u8; 12] = *b"\xe0\x03\x1f\xaa\xe1\x03\x1f\xaa\xc0\x03\x5f\xd6";
