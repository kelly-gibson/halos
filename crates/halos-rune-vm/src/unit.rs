//! Canonical 96-byte little-endian `HRNEUNIT` v2 binary format
//! (`SENTINELPROC-CONTRACT-v0_6_0.md §2.1, §6.1–§6.2`, `EXEC-MODEL-SPEC §5.5`,
//! `HTRACE-SPEC §5.1`, `ARCH-QA-LOG QA-019`).
//!
//! ## 96-Byte Header (`UNIT_HEADER_SIZE = 96`, `UNIT_VERSION = 2`)
//! - `0..8`:   `magic` = `*b"HRNEUNIT"`
//! - `8..10`:  `version` = `2u16` LE
//! - `10..11`: `kind` (`1 = Policy`, `2 = SentinelProcStackless`, `3 = Stackful`, `4 = TraceProbe`)
//! - `11..12`: `cspace_slot_count` (`u8`: `0` for `Policy`/`TraceProbe`; `0..=63` for `2`/`3`)
//! - `12..16`: `frame_bytes` (`u32` LE: `frame_slots * 8` in `8..=1024` for kind `2`; `0` otherwise)
//! - `16..18`: `frame_slots` (`u16` LE: `1..=128` for kind `2`; `0` otherwise)
//! - `18..20`: `global_slots` (`u16` LE: `0..=64`)
//! - `20..24`: `entry_pc` (`u32` LE: `< code_len / 8`)
//! - `24..28`: `code_len` (`u32` LE: `> 0`, multiple of `8`)
//! - `28..32`: `const_count` (`u32` LE: `<= 4096`)
//! - `32..64`: `schema_hash` (`[u8; 32]`: non-zero for kind `2`; `[0; 32]` otherwise)
//! - `64..96`: `unit_blake3` (`[u8; 32]`: `BLAKE3_derive("HALOS-v0.6.0-HRNEUNIT-v2", bytes[0..64] || bytes[96..end])`)
//!
//! ## Four Deterministic 8-Byte-Aligned Body Sections (Starting at Offset `96`)
//! 1. `init_globals`: `global_slots * 8` bytes (`i64` LE)
//! 2. `cspace_layout`: `((cspace_slot_count * 4) + 7) & !7` bytes (sorted `CSpaceSlotSpec`, zero padding)
//! 3. `consts`: `const_count * 8` bytes (`i64` LE)
//! 4. `code`: `code_len` bytes (`code_len / 8` × 8-byte `Opcode`)

use halos_abi::{
    CSPACE_SLOT_SPEC_WIRE_SIZE, CSpaceSlotSpec, ExpectedCapKind, MAX_CSPACE_SLOTS, ct_eq_32,
};
use halos_hash::Hasher;
use halos_trace::MAX_AGG_ENTRIES;

use crate::bytecode::{INSN_BYTES, Opcode};
use crate::effects::{MAX_FRAME_SLOTS, MAX_GLOBALS, MAX_LOCALS};
use crate::vm::MAX_CAP_INVOKE_ARGS;

/// 8-byte magic prefix identifying a canonical HALOS Rune bytecode unit.
pub const UNIT_MAGIC: [u8; 8] = *b"HRNEUNIT";

/// Normative v0.6.0 binary format version (`UNIT_VERSION = 2`).
pub const UNIT_VERSION: u16 = 2;

/// Exact byte length of the canonical `HRNEUNIT` v2 header (`96` bytes).
pub const UNIT_HEADER_SIZE: usize = 96;

/// Domain-separation context for `unit_blake3` (`SENTINELPROC-CONTRACT §6.1`).
pub const UNIT_HASH_DOMAIN: &str = "HALOS-v0.6.0-HRNEUNIT-v2";

/// Domain-separation context for stackless `schema_hash` (`SENTINELPROC-CONTRACT §6.1`).
pub const RUNE_FRAME_SCHEMA_DOMAIN: &str = "HALOS-v0.6.0-RUNE-FRAME-SCHEMA-v2";

/// Maximum `i64` entries permitted in the constant pool (`SENTINELPROC-CONTRACT §6.1`).
pub const MAX_UNIT_CONSTS: usize = 4096;

/// Maximum `cspace_layout` slot specs in a `HRNEUNIT` v2 unit (slots `1..64` => max 63).
pub const MAX_UNIT_CSPACE_SLOTS: usize = MAX_CSPACE_SLOTS - 1;

/// Default constant-pool capacity for the zero-alloc [`UnitBuilder`].
pub const DEFAULT_MAX_CONSTS: usize = 256;

/// Default instruction capacity for the zero-alloc [`UnitBuilder`].
pub const DEFAULT_MAX_INSNS: usize = 2048;

/// Maximum distinct function entry points audited by the zero-alloc call-graph
/// acyclicity verifier in `Unit::parse`.
const MAX_STATIC_FUNCS: usize = 64;

/// Four first-class `HRNEUNIT` v2 unit schemas (`SENTINELPROC-CONTRACT §2`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum UnitKind {
    /// Supervision policy transducer hosted by `services/sentinel-logic`.
    Policy = 1,
    /// Cooperative flat-state stackless actor hosted by `apps/rune-stackless`.
    SentinelProcStackless = 2,
    /// Conventional stackful Rune program hosted by `apps/rune-stackful`.
    Stackful = 3,
    /// Zero-syscall `HTrace` probe predicate & aggregator hosted by `services/trace-svc`.
    TraceProbe = 4,
}

impl UnitKind {
    /// Decode a raw header byte (`1..=4`) into a [`UnitKind`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Policy),
            2 => Some(Self::SentinelProcStackless),
            3 => Some(Self::Stackful),
            4 => Some(Self::TraceProbe),
            _ => None,
        }
    }

    /// Returns `true` if this kind permits a non-empty `cspace_layout` section.
    #[inline]
    pub const fn allows_cspace_layout(self) -> bool {
        matches!(self, Self::SentinelProcStackless | Self::Stackful)
    }

    /// Returns `true` if this kind requires a statically acyclic call graph.
    #[inline]
    pub const fn requires_acyclic_calls(self) -> bool {
        matches!(self, Self::SentinelProcStackless | Self::TraceProbe)
    }
}

/// Fail-closed errors returned during `HRNEUNIT` v2 parsing or encoding.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum UnitError {
    /// Input buffer is shorter than [`UNIT_HEADER_SIZE`] or truncated.
    Truncated,
    /// Trailing bytes exist past the declared section sizes.
    TrailingBytes,
    /// Magic header does not equal [`UNIT_MAGIC`].
    InvalidMagic,
    /// Unsupported format version (e.g., legacy v1 rejected fail-closed).
    UnsupportedVersion,
    /// Unknown [`UnitKind`] discriminant (or mismatch in `load_checked`).
    InvalidKind,
    /// Invalid `cspace_slot_count`, unsorted/duplicate/slot-0/malformed `CSpaceSlotSpec`.
    InvalidCSpaceLayout,
    /// Non-zero alignment padding bytes in `cspace_layout`.
    NonZeroPadding,
    /// Invalid `frame_bytes` / `frame_slots` for `kind`.
    InvalidFrameLayout,
    /// `schema_hash` is zero for `SentinelProcStackless` or non-zero for kinds `1, 3, 4`.
    InvalidSchemaHash,
    /// `global_slots` exceeds [`MAX_GLOBALS`].
    TooManyGlobals,
    /// `const_count` exceeds [`MAX_UNIT_CONSTS`].
    TooManyConsts,
    /// `code_len` is zero or not a multiple of [`INSN_BYTES`].
    InvalidCodeLength,
    /// Integer overflow while validating header lengths.
    LengthOverflow,
    /// `entry_pc` exceeds the number of encoded instructions.
    EntryPcOutOfBounds,
    /// Constant-time domain-separated BLAKE3 integrity digest mismatch.
    DigestMismatch,
    /// Malformed or unknown opcode encountered in instruction stream.
    InvalidOpcode { pc: u32 },
    /// Opcode forbidden by the `UnitKind` capability matrix (`SENTINELPROC-CONTRACT §2.1`).
    ModeIllegalOpcode { pc: u32, tag: u8, kind: UnitKind },
    /// Statically out-of-bounds operand at instruction `pc`.
    InvalidOperand { pc: u32 },
    /// `NativeCapInvoke`, `TryRecvEndpoint`, or `ParkAwait` targeted a slot absent from `cspace_layout`.
    UndeclaredCSpaceSlot { pc: u32, slot: u16 },
    /// `TryRecvEndpoint` or `ParkAwait` targeted a slot whose kind is not `EndpointRecv`/`EndpointSendRecv`.
    IncompatibleCSpaceSlotKind { pc: u32, slot: u16 },
    /// Direct or indirect call cycle detected in `SentinelProcStackless` or `TraceProbe`.
    RecursionForbidden { pc: u32 },
    /// Builder fixed capacity or caller output slice exceeded.
    CapacityExceeded,
    /// Patch target instruction index out of range.
    InvalidPatchPc,
}

/// Decoded 96-byte metadata header of a validated `HRNEUNIT` v2 unit.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct UnitHeader {
    pub version: u16,
    pub kind: UnitKind,
    pub cspace_slot_count: u8,
    pub frame_bytes: u32,
    pub frame_slots: u16,
    pub global_slots: u16,
    pub entry_pc: u32,
    pub code_len: u32,
    pub const_count: u32,
    pub schema_hash: [u8; 32],
    pub unit_blake3: [u8; 32],
}

/// Compute 8-byte-aligned byte length of a `cspace_layout` section.
#[inline]
pub const fn cspace_section_aligned_len(slot_count: u8) -> usize {
    ((slot_count as usize * CSPACE_SLOT_SPEC_WIRE_SIZE) + 7) & !7
}

/// Zero-copy, BLAKE3-verified view over a canonical `HRNEUNIT` v2 byte slice.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct UnitView<'a> {
    header: UnitHeader,
    init_globals_bytes: &'a [u8],
    cspace_bytes: &'a [u8],
    consts_bytes: &'a [u8],
    code_bytes: &'a [u8],
}

impl UnitView<'_> {
    #[inline]
    pub const fn header(&self) -> &UnitHeader {
        &self.header
    }

    #[inline]
    pub const fn kind(&self) -> UnitKind {
        self.header.kind
    }

    #[inline]
    pub const fn cspace_slot_count(&self) -> usize {
        self.header.cspace_slot_count as usize
    }

    #[inline]
    pub const fn frame_bytes(&self) -> u32 {
        self.header.frame_bytes
    }

    #[inline]
    pub const fn frame_slots(&self) -> u16 {
        self.header.frame_slots
    }

    #[inline]
    pub const fn global_slots(&self) -> u16 {
        self.header.global_slots
    }

    #[inline]
    pub const fn entry_pc(&self) -> u32 {
        self.header.entry_pc
    }

    #[inline]
    pub const fn schema_hash(&self) -> &[u8; 32] {
        &self.header.schema_hash
    }

    #[inline]
    pub const fn blake3(&self) -> &[u8; 32] {
        &self.header.unit_blake3
    }

    #[inline]
    pub const fn const_count(&self) -> usize {
        self.header.const_count as usize
    }

    #[inline]
    pub const fn insn_count(&self) -> usize {
        (self.header.code_len as usize) / INSN_BYTES
    }

    /// Read initial global value `idx` from the `init_globals` section.
    #[inline]
    pub fn init_global(&self, idx: u16) -> Option<i64> {
        let i = idx as usize;
        if i >= self.header.global_slots as usize {
            return None;
        }
        let off = i * 8;
        let s = self.init_globals_bytes.get(off..off + 8)?;
        Some(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    /// Copy all declared `init_globals` into `dst[0..global_slots]` and zero the tail.
    pub fn load_init_globals(&self, dst: &mut [i64; MAX_GLOBALS]) {
        *dst = [0; MAX_GLOBALS];
        let count = (self.header.global_slots as usize).min(MAX_GLOBALS);
        for (i, slot) in dst.iter_mut().take(count).enumerate() {
            if let Ok(idx) = u16::try_from(i)
                && let Some(val) = self.init_global(idx)
            {
                *slot = val;
            }
        }
    }

    /// Read the `idx`-th declared [`CSpaceSlotSpec`] from the sorted `cspace_layout` section.
    #[inline]
    pub fn cspace_slot(&self, idx: usize) -> Option<CSpaceSlotSpec> {
        if idx >= self.cspace_slot_count() {
            return None;
        }
        let off = idx * CSPACE_SLOT_SPEC_WIRE_SIZE;
        let s = self.cspace_bytes.get(off..off + CSPACE_SLOT_SPEC_WIRE_SIZE)?;
        CSpaceSlotSpec::from_le_bytes([s[0], s[1], s[2], s[3]])
    }

    /// Binary-search the sorted `cspace_layout` section for `slot`.
    pub fn find_cspace_slot(&self, slot: u8) -> Option<CSpaceSlotSpec> {
        let mut lo = 0usize;
        let mut hi = self.cspace_slot_count();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let spec = self.cspace_slot(mid)?;
            match spec.slot.cmp(&slot) {
                core::cmp::Ordering::Equal => return Some(spec),
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    /// Read constant pool entry `idx` (`i64` LE).
    #[inline]
    pub fn get_const(&self, idx: u16) -> Option<i64> {
        let i = idx as usize;
        if i >= self.const_count() {
            return None;
        }
        let off = i * 8;
        let s = self.consts_bytes.get(off..off + 8)?;
        Some(i64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    /// Fetch and decode instruction at index `pc`.
    #[inline]
    pub fn fetch_insn(&self, pc: u32) -> Option<Opcode> {
        let i = pc as usize;
        if i >= self.insn_count() {
            return None;
        }
        let off = i * INSN_BYTES;
        let s = self.code_bytes.get(off..off + INSN_BYTES)?;
        Opcode::decode([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    }
}

/// Namespace entry point for parsing canonical `HRNEUNIT` v2 images.
pub struct Unit;

impl Unit {
    /// Zero-copy, overflow-checked, constant-time domain-separated BLAKE3-verified
    /// parser and static verifier for canonical `HRNEUNIT` v2 binary images.
    pub fn parse(bytes: &[u8]) -> Result<UnitView<'_>, UnitError> {
        let header = parse_and_validate_header(bytes)?;
        let (init_globals_end, cspace_end, consts_end, expected_len) =
            compute_section_bounds(&header)?;

        if bytes.len() < expected_len {
            return Err(UnitError::Truncated);
        }
        if bytes.len() > expected_len {
            return Err(UnitError::TrailingBytes);
        }

        // Constant-time domain-separated BLAKE3 verification over bytes[0..64] || bytes[96..end].
        let mut hasher = Hasher::new_derive_key(UNIT_HASH_DOMAIN);
        hasher.update(&bytes[0..64]);
        hasher.update(&bytes[UNIT_HEADER_SIZE..expected_len]);
        let computed = hasher.finalize();
        if !ct_eq_32(&header.unit_blake3, &computed) {
            return Err(UnitError::DigestMismatch);
        }

        let insn_count = (header.code_len as usize) / INSN_BYTES;
        if (header.entry_pc as usize) >= insn_count {
            return Err(UnitError::EntryPcOutOfBounds);
        }

        let init_globals_bytes = &bytes[UNIT_HEADER_SIZE..init_globals_end];
        let cspace_bytes = &bytes[init_globals_end..cspace_end];
        let consts_bytes = &bytes[cspace_end..consts_end];
        let code_bytes = &bytes[consts_end..expected_len];

        validate_cspace_section(cspace_bytes, header.cspace_slot_count)?;

        let view = UnitView {
            header,
            init_globals_bytes,
            cspace_bytes,
            consts_bytes,
            code_bytes,
        };

        verify_instruction_stream(&view, code_bytes, insn_count)?;

        if header.kind.requires_acyclic_calls() {
            verify_acyclic_call_graph(&view)?;
        }

        Ok(view)
    }
}

fn parse_and_validate_header(bytes: &[u8]) -> Result<UnitHeader, UnitError> {
    if bytes.len() < UNIT_HEADER_SIZE {
        return Err(UnitError::Truncated);
    }
    if bytes[0..8] != UNIT_MAGIC {
        return Err(UnitError::InvalidMagic);
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    if version != UNIT_VERSION {
        return Err(UnitError::UnsupportedVersion);
    }
    let kind = UnitKind::from_u8(bytes[10]).ok_or(UnitError::InvalidKind)?;
    let cspace_slot_count = bytes[11];
    let frame_bytes = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let frame_slots = u16::from_le_bytes([bytes[16], bytes[17]]);
    let global_slots = u16::from_le_bytes([bytes[18], bytes[19]]);
    let entry_pc = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let code_len = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
    let const_count = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);

    let mut schema_hash = [0u8; 32];
    schema_hash.copy_from_slice(&bytes[32..64]);
    let mut stored_digest = [0u8; 32];
    stored_digest.copy_from_slice(&bytes[64..96]);

    if !kind.allows_cspace_layout() {
        if cspace_slot_count != 0 {
            return Err(UnitError::InvalidCSpaceLayout);
        }
    } else if (cspace_slot_count as usize) > MAX_UNIT_CSPACE_SLOTS {
        return Err(UnitError::InvalidCSpaceLayout);
    }

    if kind == UnitKind::SentinelProcStackless {
        if frame_slots == 0 || (frame_slots as usize) > MAX_FRAME_SLOTS {
            return Err(UnitError::InvalidFrameLayout);
        }
        if frame_bytes != u32::from(frame_slots) * 8 {
            return Err(UnitError::InvalidFrameLayout);
        }
        if schema_hash == [0u8; 32] {
            return Err(UnitError::InvalidSchemaHash);
        }
    } else {
        if frame_slots != 0 || frame_bytes != 0 {
            return Err(UnitError::InvalidFrameLayout);
        }
        if schema_hash != [0u8; 32] {
            return Err(UnitError::InvalidSchemaHash);
        }
    }

    if (global_slots as usize) > MAX_GLOBALS {
        return Err(UnitError::TooManyGlobals);
    }
    if (const_count as usize) > MAX_UNIT_CONSTS {
        return Err(UnitError::TooManyConsts);
    }
    if code_len == 0 || !(code_len as usize).is_multiple_of(INSN_BYTES) {
        return Err(UnitError::InvalidCodeLength);
    }

    Ok(UnitHeader {
        version,
        kind,
        cspace_slot_count,
        frame_bytes,
        frame_slots,
        global_slots,
        entry_pc,
        code_len,
        const_count,
        schema_hash,
        unit_blake3: stored_digest,
    })
}

fn compute_section_bounds(header: &UnitHeader) -> Result<(usize, usize, usize, usize), UnitError> {
    let init_globals_len = (header.global_slots as usize)
        .checked_mul(8)
        .ok_or(UnitError::LengthOverflow)?;
    let cspace_aligned_len = cspace_section_aligned_len(header.cspace_slot_count);
    let const_bytes_len = (header.const_count as usize)
        .checked_mul(8)
        .ok_or(UnitError::LengthOverflow)?;
    let init_globals_end = UNIT_HEADER_SIZE
        .checked_add(init_globals_len)
        .ok_or(UnitError::LengthOverflow)?;
    let cspace_end = init_globals_end
        .checked_add(cspace_aligned_len)
        .ok_or(UnitError::LengthOverflow)?;
    let consts_end = cspace_end
        .checked_add(const_bytes_len)
        .ok_or(UnitError::LengthOverflow)?;
    let expected_len = consts_end
        .checked_add(header.code_len as usize)
        .ok_or(UnitError::LengthOverflow)?;
    Ok((init_globals_end, cspace_end, consts_end, expected_len))
}

fn validate_cspace_section(cspace_bytes: &[u8], cspace_slot_count: u8) -> Result<(), UnitError> {
    let mut prev_slot = 0u8;
    let slot_count = cspace_slot_count as usize;
    for i in 0..slot_count {
        let off = i * CSPACE_SLOT_SPEC_WIRE_SIZE;
        let raw = [
            cspace_bytes[off],
            cspace_bytes[off + 1],
            cspace_bytes[off + 2],
            cspace_bytes[off + 3],
        ];
        let spec = CSpaceSlotSpec::from_le_bytes(raw).ok_or(UnitError::InvalidCSpaceLayout)?;
        if spec.slot == 0 || spec.slot <= prev_slot {
            return Err(UnitError::InvalidCSpaceLayout);
        }
        prev_slot = spec.slot;
    }
    let raw_cspace_len = slot_count * CSPACE_SLOT_SPEC_WIRE_SIZE;
    for &pad in &cspace_bytes[raw_cspace_len..] {
        if pad != 0 {
            return Err(UnitError::NonZeroPadding);
        }
    }
    Ok(())
}

fn verify_instruction_stream(
    view: &UnitView<'_>,
    code_bytes: &[u8],
    insn_count: usize,
) -> Result<(), UnitError> {
    let hdr = view.header();
    for pc in 0..insn_count {
        let pc_u32 = u32::try_from(pc).map_err(|_| UnitError::LengthOverflow)?;
        let off = pc * INSN_BYTES;
        let raw = [
            code_bytes[off],
            code_bytes[off + 1],
            code_bytes[off + 2],
            code_bytes[off + 3],
            code_bytes[off + 4],
            code_bytes[off + 5],
            code_bytes[off + 6],
            code_bytes[off + 7],
        ];
        let op = Opcode::decode(raw).ok_or(UnitError::InvalidOpcode { pc: pc_u32 })?;
        if !op.allowed_in(hdr.kind) {
            return Err(UnitError::ModeIllegalOpcode {
                pc: pc_u32,
                tag: op.tag(),
                kind: hdr.kind,
            });
        }
        verify_instruction_operands(view, op, pc_u32, insn_count)?;
    }
    Ok(())
}

fn verify_instruction_operands(
    view: &UnitView<'_>,
    op: Opcode,
    pc_u32: u32,
    insn_count: usize,
) -> Result<(), UnitError> {
    let hdr = view.header();
    match op {
        Opcode::Jump(t) | Opcode::JumpIfFalse(t) => {
            if (t as usize) >= insn_count {
                return Err(UnitError::InvalidOperand { pc: pc_u32 });
            }
        }
        Opcode::Call { target, argc } => {
            if (target as usize) >= insn_count || (argc as usize) > MAX_LOCALS {
                return Err(UnitError::InvalidOperand { pc: pc_u32 });
            }
        }
        Opcode::PushConst(idx) => {
            if (idx as usize) >= (hdr.const_count as usize) {
                return Err(UnitError::InvalidOperand { pc: pc_u32 });
            }
        }
        Opcode::LoadLocal(s) | Opcode::StoreLocal(s) => {
            if (s as usize) >= MAX_LOCALS {
                return Err(UnitError::InvalidOperand { pc: pc_u32 });
            }
        }
        Opcode::LoadGlobal(s) | Opcode::StoreGlobal(s) => {
            if s >= hdr.global_slots {
                return Err(UnitError::InvalidOperand { pc: pc_u32 });
            }
        }
        Opcode::LoadFrameSlot(s) | Opcode::StoreFrameSlot(s) => {
            if s >= hdr.frame_slots {
                return Err(UnitError::InvalidOperand { pc: pc_u32 });
            }
        }
        Opcode::TryRecvEndpoint(slot) | Opcode::ParkAwait { ep_slot: slot, .. } => {
            let slot_u8 = u8::try_from(slot)
                .map_err(|_| UnitError::UndeclaredCSpaceSlot { pc: pc_u32, slot })?;
            let spec = view
                .find_cspace_slot(slot_u8)
                .ok_or(UnitError::UndeclaredCSpaceSlot { pc: pc_u32, slot })?;
            if !matches!(
                spec.expected_kind,
                ExpectedCapKind::EndpointRecv | ExpectedCapKind::EndpointSendRecv
            ) {
                return Err(UnitError::IncompatibleCSpaceSlotKind { pc: pc_u32, slot });
            }
        }
        Opcode::NativeCapInvoke { argc, cap_slot } => {
            if (argc as usize) > MAX_CAP_INVOKE_ARGS {
                return Err(UnitError::InvalidOperand { pc: pc_u32 });
            }
            let slot_u8 = u8::try_from(cap_slot).map_err(|_| UnitError::UndeclaredCSpaceSlot {
                pc: pc_u32,
                slot: cap_slot,
            })?;
            if view.find_cspace_slot(slot_u8).is_none() {
                return Err(UnitError::UndeclaredCSpaceSlot {
                    pc: pc_u32,
                    slot: cap_slot,
                });
            }
        }
        Opcode::EmitProbeCount(agg_id)
        | Opcode::EmitProbeQuantize(agg_id)
        | Opcode::EmitProbeScalar { agg_id, .. } => {
            if (agg_id as usize) >= MAX_AGG_ENTRIES {
                return Err(UnitError::InvalidOperand { pc: pc_u32 });
            }
        }
        Opcode::EmitProbeLQuantize {
            steps,
            agg_id,
            step,
        } if (agg_id as usize) >= MAX_AGG_ENTRIES || steps == 0 || steps > 62 || step == 0 => {
            return Err(UnitError::InvalidOperand { pc: pc_u32 });
        }
        _ => {}
    }
    Ok(())
}

/// Zero-allocation static call-graph acyclicity verifier for `UnitKind::SentinelProcStackless`
/// and `UnitKind::TraceProbe` (`SENTINELPROC-CONTRACT §2.1`, `HTRACE-SPEC §5.2`).
fn verify_acyclic_call_graph(view: &UnitView<'_>) -> Result<(), UnitError> {
    let insn_count = view.insn_count();
    let (entries, num_funcs) = collect_sorted_func_entries(view, insn_count)?;
    let func_entries = &entries[..num_funcs];
    let adj = build_call_graph_adj(view, insn_count, func_entries)?;

    // Iterative 3-color DFS over at most 64 nodes (state: 0=unvisited, 1=visiting, 2=done).
    let mut state = [0u8; MAX_STATIC_FUNCS];
    let mut stack_node = [0usize; MAX_STATIC_FUNCS];
    let mut stack_rem = [0u64; MAX_STATIC_FUNCS];

    for start in 0..num_funcs {
        if state[start] != 0 {
            continue;
        }
        let mut sp = 0usize;
        state[start] = 1;
        stack_node[sp] = start;
        stack_rem[sp] = adj[start];
        sp += 1;

        while sp > 0 {
            let top = sp - 1;
            let rem = stack_rem[top];
            if rem == 0 {
                state[stack_node[top]] = 2;
                sp -= 1;
            } else {
                let next = rem.trailing_zeros() as usize;
                stack_rem[top] = rem & (rem - 1);
                if state[next] == 1 {
                    return Err(UnitError::RecursionForbidden {
                        pc: func_entries[next],
                    });
                }
                if state[next] == 0 {
                    state[next] = 1;
                    stack_node[sp] = next;
                    stack_rem[sp] = adj[next];
                    sp += 1;
                }
            }
        }
    }
    Ok(())
}

fn collect_sorted_func_entries(
    view: &UnitView<'_>,
    insn_count: usize,
) -> Result<([u32; MAX_STATIC_FUNCS], usize), UnitError> {
    let mut entries = [0u32; MAX_STATIC_FUNCS];
    let mut num_funcs = 1usize;
    entries[0] = view.entry_pc();

    for pc in 0..insn_count {
        let pc_u32 = u32::try_from(pc).map_err(|_| UnitError::LengthOverflow)?;
        if let Some(Opcode::Call { target, .. }) = view.fetch_insn(pc_u32)
            && !entries[..num_funcs].contains(&target)
        {
            if num_funcs >= MAX_STATIC_FUNCS {
                return Err(UnitError::RecursionForbidden { pc: pc_u32 });
            }
            entries[num_funcs] = target;
            num_funcs += 1;
        }
    }

    for i in 1..num_funcs {
        let key = entries[i];
        let mut j = i;
        while j > 0 && entries[j - 1] > key {
            entries[j] = entries[j - 1];
            j -= 1;
        }
        entries[j] = key;
    }
    Ok((entries, num_funcs))
}

fn build_call_graph_adj(
    view: &UnitView<'_>,
    insn_count: usize,
    func_entries: &[u32],
) -> Result<[u64; MAX_STATIC_FUNCS], UnitError> {
    let owner_of = |pc: u32| -> Option<usize> {
        let mut owner = None;
        for (idx, &start) in func_entries.iter().enumerate() {
            if start <= pc {
                owner = Some(idx);
            } else {
                break;
            }
        }
        owner
    };

    let mut adj = [0u64; MAX_STATIC_FUNCS];
    for pc in 0..insn_count {
        let pc_u32 = u32::try_from(pc).map_err(|_| UnitError::LengthOverflow)?;
        let Some(f) = owner_of(pc_u32) else {
            continue;
        };
        if let Some(op) = view.fetch_insn(pc_u32) {
            match op {
                Opcode::Call { target, .. } => {
                    if let Some(g) = owner_of(target) {
                        adj[f] |= 1u64 << g;
                    }
                }
                Opcode::Jump(target) | Opcode::JumpIfFalse(target) => {
                    if let Some(g) = owner_of(target)
                        && g != f
                    {
                        adj[f] |= 1u64 << g;
                    }
                }
                _ => {}
            }
        }
    }
    Ok(adj)
}

/// Fixed-capacity owned `HRNEUNIT` v2 store that parses, BLAKE3-verifies, and
/// statically validates opcodes **once** at load time, then lends a [`UnitView`]
/// in O(1) on every subsequent dispatch without re-hashing.
pub struct OwnedUnit<const MAX_BYTES: usize> {
    buf: [u8; MAX_BYTES],
    len: usize,
    header: Option<UnitHeader>,
    init_globals_end: usize,
    cspace_end: usize,
    consts_end: usize,
}

impl<const MAX_BYTES: usize> OwnedUnit<MAX_BYTES> {
    /// Construct an empty, unloaded [`OwnedUnit`].
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; MAX_BYTES],
            len: 0,
            header: None,
            init_globals_end: UNIT_HEADER_SIZE,
            cspace_end: UNIT_HEADER_SIZE,
            consts_end: UNIT_HEADER_SIZE,
        }
    }

    #[inline]
    pub const fn is_loaded(&self) -> bool {
        self.header.is_some()
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.header.is_none()
    }

    /// Parse, BLAKE3-verify, and statically validate `bytes` once, then
    /// atomically install the unit into `self`.
    pub fn load_from_slice(&mut self, bytes: &[u8]) -> Result<UnitView<'_>, UnitError> {
        self.load_checked(bytes, None)
    }

    /// Parse, verify, and validate `bytes`, additionally requiring `expected_kind`
    /// when `Some`, before atomically replacing any previously loaded unit.
    pub fn load_checked(
        &mut self,
        bytes: &[u8],
        expected_kind: Option<UnitKind>,
    ) -> Result<UnitView<'_>, UnitError> {
        if bytes.len() > MAX_BYTES {
            return Err(UnitError::CapacityExceeded);
        }
        let parsed = Unit::parse(bytes)?;
        if let Some(expected) = expected_kind
            && parsed.kind() != expected
        {
            return Err(UnitError::InvalidKind);
        }
        let header = *parsed.header();
        let init_globals_end = UNIT_HEADER_SIZE + (header.global_slots as usize) * 8;
        let cspace_end = init_globals_end + cspace_section_aligned_len(header.cspace_slot_count);
        let consts_end = cspace_end + (header.const_count as usize) * 8;
        self.buf[..bytes.len()].copy_from_slice(bytes);
        self.len = bytes.len();
        self.header = Some(header);
        self.init_globals_end = init_globals_end;
        self.cspace_end = cspace_end;
        self.consts_end = consts_end;
        Ok(UnitView {
            header,
            init_globals_bytes: &self.buf[UNIT_HEADER_SIZE..self.init_globals_end],
            cspace_bytes: &self.buf[self.init_globals_end..self.cspace_end],
            consts_bytes: &self.buf[self.cspace_end..self.consts_end],
            code_bytes: &self.buf[self.consts_end..self.len],
        })
    }

    /// Lend an O(1) validated [`UnitView`] over the loaded unit without re-hashing.
    #[inline]
    pub fn view(&self) -> Option<UnitView<'_>> {
        let header = self.header?;
        Some(UnitView {
            header,
            init_globals_bytes: &self.buf[UNIT_HEADER_SIZE..self.init_globals_end],
            cspace_bytes: &self.buf[self.init_globals_end..self.cspace_end],
            consts_bytes: &self.buf[self.cspace_end..self.consts_end],
            code_bytes: &self.buf[self.consts_end..self.len],
        })
    }
}

/// Zero-allocation fixed-capacity builder encoding canonical domain-separated
/// BLAKE3-verified `HRNEUNIT` v2 binary images.
pub struct UnitBuilder<
    const MAX_CONSTS: usize = DEFAULT_MAX_CONSTS,
    const MAX_INSNS: usize = DEFAULT_MAX_INSNS,
> {
    kind: UnitKind,
    frame_slots: u16,
    schema_hash: [u8; 32],
    init_globals: [i64; MAX_GLOBALS],
    global_slots: u16,
    cspace_slots: [CSpaceSlotSpec; MAX_UNIT_CSPACE_SLOTS],
    cspace_slot_count: u8,
    entry_pc: u32,
    consts: [i64; MAX_CONSTS],
    const_len: usize,
    insns: [[u8; INSN_BYTES]; MAX_INSNS],
    insn_len: u32,
}

impl UnitBuilder<DEFAULT_MAX_CONSTS, DEFAULT_MAX_INSNS> {
    pub const fn new(kind: UnitKind) -> Self {
        Self::new_with_capacity(kind)
    }
}

impl<const MAX_CONSTS: usize, const MAX_INSNS: usize> UnitBuilder<MAX_CONSTS, MAX_INSNS> {
    pub const fn new_with_capacity(kind: UnitKind) -> Self {
        Self {
            kind,
            frame_slots: 0,
            schema_hash: [0u8; 32],
            init_globals: [0; MAX_GLOBALS],
            global_slots: 0,
            cspace_slots: [CSpaceSlotSpec::EMPTY; MAX_UNIT_CSPACE_SLOTS],
            cspace_slot_count: 0,
            entry_pc: 0,
            consts: [0; MAX_CONSTS],
            const_len: 0,
            insns: [[0; INSN_BYTES]; MAX_INSNS],
            insn_len: 0,
        }
    }

    /// Set hoisted frame slot count and canonical `schema_hash` (`UnitKind::SentinelProcStackless`).
    pub fn set_frame_layout(&mut self, frame_slots: u16, schema_hash: [u8; 32]) -> &mut Self {
        self.frame_slots = frame_slots;
        self.schema_hash = schema_hash;
        self
    }

    /// Declare `global_slots` zero-initialized persistent globals.
    pub fn set_global_slots(&mut self, global_slots: u16) -> Result<&mut Self, UnitError> {
        if (global_slots as usize) > MAX_GLOBALS {
            return Err(UnitError::TooManyGlobals);
        }
        self.init_globals = [0; MAX_GLOBALS];
        self.global_slots = global_slots;
        Ok(self)
    }

    /// Declare persistent globals with explicit initial values (`init_globals` section).
    pub fn set_init_globals(&mut self, values: &[i64]) -> Result<&mut Self, UnitError> {
        if values.len() > MAX_GLOBALS {
            return Err(UnitError::TooManyGlobals);
        }
        self.init_globals = [0; MAX_GLOBALS];
        self.init_globals[..values.len()].copy_from_slice(values);
        self.global_slots = u16::try_from(values.len()).map_err(|_| UnitError::TooManyGlobals)?;
        Ok(self)
    }

    /// Declare a required `CSpace` slot (inserted in strictly ascending `slot` order).
    pub fn add_cspace_slot(&mut self, spec: CSpaceSlotSpec) -> Result<&mut Self, UnitError> {
        if !self.kind.allows_cspace_layout() {
            return Err(UnitError::InvalidCSpaceLayout);
        }
        if spec.slot == 0 || !spec.is_well_formed() {
            return Err(UnitError::InvalidCSpaceLayout);
        }
        let count = self.cspace_slot_count as usize;
        if count >= MAX_UNIT_CSPACE_SLOTS {
            return Err(UnitError::CapacityExceeded);
        }
        // Check duplicates and insert sorted ascending.
        let mut insert_at = count;
        for (i, existing) in self.cspace_slots.iter().enumerate().take(count) {
            if existing.slot == spec.slot {
                return Err(UnitError::InvalidCSpaceLayout);
            }
            if existing.slot > spec.slot {
                insert_at = i;
                break;
            }
        }
        let mut j = count;
        while j > insert_at {
            self.cspace_slots[j] = self.cspace_slots[j - 1];
            j -= 1;
        }
        self.cspace_slots[insert_at] = spec;
        self.cspace_slot_count += 1;
        Ok(self)
    }

    /// Set the unit's entry instruction index.
    pub fn set_entry_pc(&mut self, entry_pc: u32) -> &mut Self {
        self.entry_pc = entry_pc;
        self
    }

    #[inline]
    pub const fn current_pc(&self) -> u32 {
        self.insn_len
    }

    /// Intern an `i64` constant in the constant pool, returning its `u16` index.
    pub fn add_const(&mut self, value: i64) -> Result<u16, UnitError> {
        for (i, &existing) in self.consts[..self.const_len].iter().enumerate() {
            if existing == value {
                return u16::try_from(i).map_err(|_| UnitError::CapacityExceeded);
            }
        }
        if self.const_len >= MAX_CONSTS
            || self.const_len >= MAX_UNIT_CONSTS
            || self.const_len > u16::MAX as usize
        {
            return Err(UnitError::CapacityExceeded);
        }
        let idx = self.const_len;
        let idx_u16 = u16::try_from(idx).map_err(|_| UnitError::CapacityExceeded)?;
        self.consts[idx] = value;
        self.const_len += 1;
        Ok(idx_u16)
    }

    /// Append one instruction, returning its instruction index (`pc`).
    pub fn emit(&mut self, op: Opcode) -> Result<u32, UnitError> {
        let idx = self.insn_len as usize;
        if idx >= MAX_INSNS {
            return Err(UnitError::CapacityExceeded);
        }
        let pc = self.insn_len;
        self.insns[idx] = op.encode();
        self.insn_len = self.insn_len.checked_add(1).ok_or(UnitError::CapacityExceeded)?;
        Ok(pc)
    }

    /// Overwrite an already-emitted instruction at `pc` (used for jump backpatching).
    pub fn patch(&mut self, pc: u32, op: Opcode) -> Result<(), UnitError> {
        if pc >= self.insn_len {
            return Err(UnitError::InvalidPatchPc);
        }
        self.insns[pc as usize] = op.encode();
        Ok(())
    }

    /// Exact encoded byte length of the resulting `HRNEUNIT` v2 image.
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        UNIT_HEADER_SIZE
            + (self.global_slots as usize) * 8
            + cspace_section_aligned_len(self.cspace_slot_count)
            + self.const_len * 8
            + (self.insn_len as usize) * INSN_BYTES
    }

    /// Encode the unit into `out`, computing and embedding the canonical
    /// domain-separated `unit_blake3` digest. Returns exact bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, UnitError> {
        if self.insn_len == 0 {
            return Err(UnitError::InvalidCodeLength);
        }
        if self.entry_pc >= self.insn_len {
            return Err(UnitError::EntryPcOutOfBounds);
        }
        if (self.global_slots as usize) > MAX_GLOBALS {
            return Err(UnitError::TooManyGlobals);
        }
        if !self.kind.allows_cspace_layout() && self.cspace_slot_count != 0 {
            return Err(UnitError::InvalidCSpaceLayout);
        }
        let frame_bytes: u32 = if self.kind == UnitKind::SentinelProcStackless {
            if self.frame_slots == 0 || (self.frame_slots as usize) > MAX_FRAME_SLOTS {
                return Err(UnitError::InvalidFrameLayout);
            }
            if self.schema_hash == [0u8; 32] {
                return Err(UnitError::InvalidSchemaHash);
            }
            u32::from(self.frame_slots) * 8
        } else {
            if self.frame_slots != 0 {
                return Err(UnitError::InvalidFrameLayout);
            }
            if self.schema_hash != [0u8; 32] {
                return Err(UnitError::InvalidSchemaHash);
            }
            0
        };

        let total = self.encoded_len();
        if out.len() < total {
            return Err(UnitError::CapacityExceeded);
        }

        let code_len = u32::try_from((self.insn_len as usize) * INSN_BYTES)
            .map_err(|_| UnitError::InvalidCodeLength)?;
        let const_count = u32::try_from(self.const_len).map_err(|_| UnitError::TooManyConsts)?;

        // Header bytes [0..64]
        out[0..8].copy_from_slice(&UNIT_MAGIC);
        out[8..10].copy_from_slice(&UNIT_VERSION.to_le_bytes());
        out[10] = self.kind as u8;
        out[11] = self.cspace_slot_count;
        out[12..16].copy_from_slice(&frame_bytes.to_le_bytes());
        out[16..18].copy_from_slice(&self.frame_slots.to_le_bytes());
        out[18..20].copy_from_slice(&self.global_slots.to_le_bytes());
        out[20..24].copy_from_slice(&self.entry_pc.to_le_bytes());
        out[24..28].copy_from_slice(&code_len.to_le_bytes());
        out[28..32].copy_from_slice(&const_count.to_le_bytes());
        out[32..64].copy_from_slice(&self.schema_hash);

        // Body starting at offset 96:
        let mut cursor = UNIT_HEADER_SIZE;

        // 1. init_globals
        for &g in &self.init_globals[..self.global_slots as usize] {
            out[cursor..cursor + 8].copy_from_slice(&g.to_le_bytes());
            cursor += 8;
        }

        // 2. cspace_layout (+ zero alignment padding)
        let cspace_start = cursor;
        for spec in &self.cspace_slots[..self.cspace_slot_count as usize] {
            out[cursor..cursor + CSPACE_SLOT_SPEC_WIRE_SIZE].copy_from_slice(&spec.to_le_bytes());
            cursor += CSPACE_SLOT_SPEC_WIRE_SIZE;
        }
        let cspace_aligned = cspace_section_aligned_len(self.cspace_slot_count);
        let pad_end = cspace_start + cspace_aligned;
        for b in &mut out[cursor..pad_end] {
            *b = 0;
        }
        cursor = pad_end;

        // 3. consts
        for &c in &self.consts[..self.const_len] {
            out[cursor..cursor + 8].copy_from_slice(&c.to_le_bytes());
            cursor += 8;
        }

        // 4. code
        for insn in &self.insns[..self.insn_len as usize] {
            out[cursor..cursor + INSN_BYTES].copy_from_slice(insn);
            cursor += INSN_BYTES;
        }
        assert_eq!(cursor, total);

        // Domain-separated BLAKE3 digest over bytes[0..64] || bytes[96..total].
        let mut hasher = Hasher::new_derive_key(UNIT_HASH_DOMAIN);
        hasher.update(&out[0..64]);
        hasher.update(&out[UNIT_HEADER_SIZE..total]);
        let digest = hasher.finalize();
        out[64..96].copy_from_slice(&digest);

        Ok(total)
    }
}
