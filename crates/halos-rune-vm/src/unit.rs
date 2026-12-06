//! Canonical little-endian BLAKE3-verified `HRNEUNIT` binary format.
//!
//! Layout (exact byte offsets):
//! - `0..8`:   `magic` = `*b"HRNEUNIT"`
//! - `8..10`:  `version` = `1u16` LE
//! - `10..11`: `kind` (`UnitKind`: `1 = Policy`, `2 = SentinelProcStackless`, `3 = Stackful`)
//! - `11..12`: `flags` (`0u8`, reserved)
//! - `12..16`: `root_frame_size` (`u32` LE)
//! - `16..18`: `frame_slots` (`u16` LE — number of hoisted `i64` locals after `FrameHeader`)
//! - `18..20`: `global_slots` (`u16` LE — persistent policy state slots)
//! - `20..24`: `entry_pc` (`u32` LE — instruction index into code section)
//! - `24..28`: `code_len` (`u32` LE — byte length of code section, multiple of 8)
//! - `28..32`: `const_count` (`u32` LE — number of `i64` entries in constant pool)
//! - `32..64`: `unit_blake3` (`[u8; 32]` — BLAKE3 over `bytes[0..32] || bytes[64..end]`)
//! - `64 .. 64 + const_count * 8`: constant pool (`i64` LE entries)
//! - `64 + const_count * 8 .. end`: instruction stream (`code_len / 8` × 8-byte opcodes)

use halos_hash::Hasher;

use crate::bytecode::{INSN_BYTES, Opcode};
use crate::vm::{FRAME_HEADER_BYTES, MAX_CAP_INVOKE_ARGS, MAX_GLOBALS, MAX_LOCALS};

/// 8-byte magic prefix identifying a canonical HALOS Rune bytecode unit.
pub const UNIT_MAGIC: [u8; 8] = *b"HRNEUNIT";

/// Schema version of the `HRNEUNIT` binary format.
pub const UNIT_VERSION: u16 = 1;

/// Exact byte length of the canonical `HRNEUNIT` header.
pub const UNIT_HEADER_SIZE: usize = 64;

/// Default constant-pool capacity for the zero-alloc [`UnitBuilder`].
pub const DEFAULT_MAX_CONSTS: usize = 256;

/// Default instruction capacity for the zero-alloc [`UnitBuilder`].
pub const DEFAULT_MAX_INSNS: usize = 2048;

/// Execution flavor encoded in a `HRNEUNIT` header.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum UnitKind {
    /// Sentinel-Logic synchronous `on_event(ev) -> Decision` policy unit.
    Policy = 1,
    /// `#[sentinelproc]` flat-state stackless Rune actor.
    SentinelProcStackless = 2,
    /// `HalosRune(RuneMode::Stackful)` conventional Rune program.
    Stackful = 3,
}

impl UnitKind {
    /// Decode a raw header byte into a [`UnitKind`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Policy),
            2 => Some(Self::SentinelProcStackless),
            3 => Some(Self::Stackful),
            _ => None,
        }
    }
}

/// Errors returned during `HRNEUNIT` parsing or encoding.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum UnitError {
    /// Input buffer is shorter than [`UNIT_HEADER_SIZE`] or truncated.
    Truncated,
    /// Trailing bytes exist past the declared section sizes.
    TrailingBytes,
    /// Magic header does not equal [`UNIT_MAGIC`].
    InvalidMagic,
    /// Unsupported format version.
    UnsupportedVersion,
    /// Non-zero reserved flags byte.
    InvalidFlags,
    /// Unknown [`UnitKind`] discriminant.
    InvalidKind,
    /// `code_len` is zero or not a multiple of [`INSN_BYTES`].
    InvalidCodeLength,
    /// Integer overflow while validating header lengths.
    LengthOverflow,
    /// `entry_pc` exceeds the number of encoded instructions.
    EntryPcOutOfBounds,
    /// `global_slots` exceeds [`MAX_GLOBALS`].
    TooManyGlobals,
    /// `root_frame_size` is too small for `FrameHeader` + `frame_slots * 8`.
    InvalidFrameLayout,
    /// BLAKE3 integrity digest does not match payload bytes.
    DigestMismatch,
    /// Malformed or unknown opcode encountered in instruction stream.
    InvalidOpcode { pc: u32 },
    /// Statically invalid operand or mode-illegal opcode at instruction `pc`.
    InvalidOperand { pc: u32 },
    /// Builder fixed capacity or caller output slice exceeded.
    CapacityExceeded,
    /// Patch target instruction index out of range.
    InvalidPatchPc,
}

/// Decoded metadata header of a validated `HRNEUNIT`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct UnitHeader {
    pub version: u16,
    pub kind: UnitKind,
    pub root_frame_size: u32,
    pub frame_slots: u16,
    pub global_slots: u16,
    pub entry_pc: u32,
    pub code_len: u32,
    pub const_count: u32,
    pub unit_blake3: [u8; 32],
}

/// Zero-copy, BLAKE3-verified view over a canonical `HRNEUNIT` byte slice.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct UnitView<'a> {
    header: UnitHeader,
    consts_bytes: &'a [u8],
    code_bytes: &'a [u8],
}

impl<'a> UnitView<'a> {
    /// Parsed header metadata.
    #[inline]
    pub const fn header(&self) -> &UnitHeader {
        &self.header
    }

    /// Execution flavor of this unit.
    #[inline]
    pub const fn kind(&self) -> UnitKind {
        self.header.kind
    }

    /// Declared `root_frame_size` in bytes (header + hoisted slots).
    #[inline]
    pub const fn root_frame_size(&self) -> u32 {
        self.header.root_frame_size
    }

    /// Number of hoisted `i64` locals following `FrameHeader`.
    #[inline]
    pub const fn frame_slots(&self) -> u16 {
        self.header.frame_slots
    }

    /// Number of persistent global slots declared by this unit.
    #[inline]
    pub const fn global_slots(&self) -> u16 {
        self.header.global_slots
    }

    /// Entry instruction index.
    #[inline]
    pub const fn entry_pc(&self) -> u32 {
        self.header.entry_pc
    }

    /// BLAKE3 integrity digest of this unit.
    #[inline]
    pub const fn blake3(&self) -> &[u8; 32] {
        &self.header.unit_blake3
    }

    /// Number of `i64` entries in the constant pool.
    #[inline]
    pub const fn const_count(&self) -> usize {
        self.header.const_count as usize
    }

    /// Number of encoded bytecode instructions.
    #[inline]
    pub const fn insn_count(&self) -> usize {
        (self.header.code_len as usize) / INSN_BYTES
    }

    /// Read constant pool entry `idx` (`i64` LE).
    #[inline]
    pub fn get_const(&self, idx: u16) -> Option<i64> {
        let i = idx as usize;
        if i >= self.const_count() {
            return None;
        }
        let off = i * 8;
        let slice = self.consts_bytes.get(off..off + 8)?;
        Some(i64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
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

/// Namespace entry point for parsing canonical `HRNEUNIT` images.
pub struct Unit;

impl Unit {
    /// Zero-copy, overflow-checked, constant-time BLAKE3-verified parser for
    /// canonical `HRNEUNIT` binary images.
    pub fn parse(bytes: &[u8]) -> Result<UnitView<'_>, UnitError> {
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
        if bytes[11] != 0 {
            return Err(UnitError::InvalidFlags);
        }
        let root_frame_size = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let frame_slots = u16::from_le_bytes([bytes[16], bytes[17]]);
        let global_slots = u16::from_le_bytes([bytes[18], bytes[19]]);
        let entry_pc = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let code_len = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let const_count = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);

        if (global_slots as usize) > MAX_GLOBALS {
            return Err(UnitError::TooManyGlobals);
        }
        if code_len == 0 || !(code_len as usize).is_multiple_of(INSN_BYTES) {
            return Err(UnitError::InvalidCodeLength);
        }
        if kind == UnitKind::SentinelProcStackless {
            let min_frame = (FRAME_HEADER_BYTES as u32)
                .checked_add((frame_slots as u32) * 8)
                .ok_or(UnitError::LengthOverflow)?;
            if root_frame_size < min_frame {
                return Err(UnitError::InvalidFrameLayout);
            }
        } else if frame_slots != 0 || root_frame_size != 0 {
            return Err(UnitError::InvalidFrameLayout);
        }

        let const_bytes_len = (const_count as usize)
            .checked_mul(8)
            .ok_or(UnitError::LengthOverflow)?;
        let body_len = const_bytes_len
            .checked_add(code_len as usize)
            .ok_or(UnitError::LengthOverflow)?;
        let expected_len = UNIT_HEADER_SIZE
            .checked_add(body_len)
            .ok_or(UnitError::LengthOverflow)?;

        if bytes.len() < expected_len {
            return Err(UnitError::Truncated);
        }
        if bytes.len() > expected_len {
            return Err(UnitError::TrailingBytes);
        }

        let mut stored_digest = [0u8; 32];
        stored_digest.copy_from_slice(&bytes[32..64]);

        // Constant-time BLAKE3 verification over metadata [0..32] + body [64..end].
        let mut hasher = Hasher::new();
        hasher.update(&bytes[0..32]);
        hasher.update(&bytes[UNIT_HEADER_SIZE..expected_len]);
        let computed = hasher.finalize();
        if !ct_eq_32(&stored_digest, &computed) {
            return Err(UnitError::DigestMismatch);
        }

        let insn_count = (code_len as usize) / INSN_BYTES;
        if (entry_pc as usize) >= insn_count {
            return Err(UnitError::EntryPcOutOfBounds);
        }

        let consts_end = UNIT_HEADER_SIZE + const_bytes_len;
        let consts_bytes = &bytes[UNIT_HEADER_SIZE..consts_end];
        let code_bytes = &bytes[consts_end..expected_len];

        // Upfront instruction stream validation ensures no malformed opcodes,
        // out-of-bounds operands, or mode-illegal instructions survive parse.
        for pc in 0..insn_count {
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
            let op = Opcode::decode(raw).ok_or(UnitError::InvalidOpcode { pc: pc as u32 })?;
            let valid = match op {
                Opcode::Jump(t) | Opcode::JumpIfFalse(t) => (t as usize) < insn_count,
                Opcode::Call(t, argc) => (t as usize) < insn_count && (argc as usize) <= MAX_LOCALS,
                Opcode::PushConst(idx) => (idx as usize) < (const_count as usize),
                Opcode::LoadLocal(s) | Opcode::StoreLocal(s) => (s as usize) < MAX_LOCALS,
                Opcode::LoadGlobal(s) | Opcode::StoreGlobal(s) => s < global_slots,
                Opcode::LoadFrameSlot(s) | Opcode::StoreFrameSlot(s) => {
                    kind == UnitKind::SentinelProcStackless && s < frame_slots
                }
                Opcode::SetFrameState(_) | Opcode::GetFrameState | Opcode::YieldSuspend(_) => {
                    kind == UnitKind::SentinelProcStackless
                }
                Opcode::LoadEventField(_) | Opcode::ReturnDecision => kind == UnitKind::Policy,
                Opcode::NativeCapInvoke(argc) => (argc as usize) <= MAX_CAP_INVOKE_ARGS,
                _ => true,
            };
            if !valid {
                return Err(UnitError::InvalidOperand { pc: pc as u32 });
            }
        }

        Ok(UnitView {
            header: UnitHeader {
                version,
                kind,
                root_frame_size,
                frame_slots,
                global_slots,
                entry_pc,
                code_len,
                const_count,
                unit_blake3: stored_digest,
            },
            consts_bytes,
            code_bytes,
        })
    }
}

/// Constant-time 32-byte digest comparison (no early exit on mismatch).
#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    core::hint::black_box(diff) == 0
}

/// Fixed-capacity owned `HRNEUNIT` store that parses, BLAKE3-verifies, and
/// statically validates opcodes **once** at load time, then lends a [`UnitView`]
/// in O(1) on every subsequent dispatch without re-hashing.
pub struct OwnedUnit<const MAX_BYTES: usize> {
    buf: [u8; MAX_BYTES],
    len: usize,
    header: Option<UnitHeader>,
    consts_end: usize,
}

impl<const MAX_BYTES: usize> OwnedUnit<MAX_BYTES> {
    /// Construct an empty, unloaded [`OwnedUnit`].
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; MAX_BYTES],
            len: 0,
            header: None,
            consts_end: UNIT_HEADER_SIZE,
        }
    }

    /// Returns `true` if a validated unit is currently loaded.
    #[inline]
    pub const fn is_loaded(&self) -> bool {
        self.header.is_some()
    }

    /// Encoded byte length of the currently loaded unit (`0` if empty).
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no unit is currently loaded.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.header.is_none()
    }

    /// Parse, BLAKE3-verify, and statically validate `bytes` once, then
    /// atomically install the unit into `self`.
    ///
    /// On error, any previously loaded unit remains intact.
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
        let consts_end = UNIT_HEADER_SIZE + (header.const_count as usize) * 8;
        self.buf[..bytes.len()].copy_from_slice(bytes);
        self.len = bytes.len();
        self.header = Some(header);
        self.consts_end = consts_end;
        Ok(UnitView {
            header,
            consts_bytes: &self.buf[UNIT_HEADER_SIZE..self.consts_end],
            code_bytes: &self.buf[self.consts_end..self.len],
        })
    }

    /// Lend an O(1) validated [`UnitView`] over the loaded unit without re-hashing.
    #[inline]
    pub fn view(&self) -> Option<UnitView<'_>> {
        let header = self.header?;
        Some(UnitView {
            header,
            consts_bytes: &self.buf[UNIT_HEADER_SIZE..self.consts_end],
            code_bytes: &self.buf[self.consts_end..self.len],
        })
    }
}

/// Zero-allocation fixed-capacity builder encoding canonical BLAKE3-verified
/// `HRNEUNIT` binary images.
pub struct UnitBuilder<
    const MAX_CONSTS: usize = DEFAULT_MAX_CONSTS,
    const MAX_INSNS: usize = DEFAULT_MAX_INSNS,
> {
    kind: UnitKind,
    root_frame_size: u32,
    frame_slots: u16,
    global_slots: u16,
    entry_pc: u32,
    consts: [i64; MAX_CONSTS],
    const_len: usize,
    insns: [[u8; INSN_BYTES]; MAX_INSNS],
    insn_len: usize,
}

impl UnitBuilder<DEFAULT_MAX_CONSTS, DEFAULT_MAX_INSNS> {
    /// Create a new builder with default fixed capacities.
    pub const fn new(kind: UnitKind) -> Self {
        Self::new_with_capacity(kind)
    }
}

impl<const MAX_CONSTS: usize, const MAX_INSNS: usize> UnitBuilder<MAX_CONSTS, MAX_INSNS> {
    /// Create a new builder with custom const-generic capacities.
    pub const fn new_with_capacity(kind: UnitKind) -> Self {
        Self {
            kind,
            root_frame_size: 0,
            frame_slots: 0,
            global_slots: 0,
            entry_pc: 0,
            consts: [0; MAX_CONSTS],
            const_len: 0,
            insns: [[0; INSN_BYTES]; MAX_INSNS],
            insn_len: 0,
        }
    }

    /// Set `root_frame_size` and `frame_slots` (for `SentinelProcStackless`).
    pub fn set_frame_layout(&mut self, root_frame_size: u32, frame_slots: u16) -> &mut Self {
        self.root_frame_size = root_frame_size;
        self.frame_slots = frame_slots;
        self
    }

    /// Set number of persistent global state slots.
    pub fn set_global_slots(&mut self, global_slots: u16) -> &mut Self {
        self.global_slots = global_slots;
        self
    }

    /// Set the unit's entry instruction index.
    pub fn set_entry_pc(&mut self, entry_pc: u32) -> &mut Self {
        self.entry_pc = entry_pc;
        self
    }

    /// Return the current instruction cursor (next emitted instruction index).
    #[inline]
    pub const fn current_pc(&self) -> u32 {
        self.insn_len as u32
    }

    /// Intern an `i64` constant in the constant pool, returning its `u16` index.
    pub fn add_const(&mut self, value: i64) -> Result<u16, UnitError> {
        // Deduplicate identical constants to keep units compact.
        for (i, &existing) in self.consts[..self.const_len].iter().enumerate() {
            if existing == value {
                return Ok(i as u16);
            }
        }
        if self.const_len >= MAX_CONSTS || self.const_len > u16::MAX as usize {
            return Err(UnitError::CapacityExceeded);
        }
        let idx = self.const_len;
        self.consts[idx] = value;
        self.const_len += 1;
        Ok(idx as u16)
    }

    /// Append one instruction, returning its instruction index (`pc`).
    pub fn emit(&mut self, op: Opcode) -> Result<u32, UnitError> {
        if self.insn_len >= MAX_INSNS {
            return Err(UnitError::CapacityExceeded);
        }
        let pc = self.insn_len as u32;
        self.insns[self.insn_len] = op.encode();
        self.insn_len += 1;
        Ok(pc)
    }

    /// Overwrite an already-emitted instruction at `pc` (used for jump backpatching).
    pub fn patch(&mut self, pc: u32, op: Opcode) -> Result<(), UnitError> {
        let idx = pc as usize;
        if idx >= self.insn_len {
            return Err(UnitError::InvalidPatchPc);
        }
        self.insns[idx] = op.encode();
        Ok(())
    }

    /// Exact encoded byte length of the resulting `HRNEUNIT` image.
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        UNIT_HEADER_SIZE + self.const_len * 8 + self.insn_len * INSN_BYTES
    }

    /// Encode the unit into `out`, computing and embedding the canonical BLAKE3
    /// integrity digest. Returns the exact number of bytes written.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, UnitError> {
        if self.insn_len == 0 {
            return Err(UnitError::InvalidCodeLength);
        }
        if (self.entry_pc as usize) >= self.insn_len {
            return Err(UnitError::EntryPcOutOfBounds);
        }
        if (self.global_slots as usize) > MAX_GLOBALS {
            return Err(UnitError::TooManyGlobals);
        }
        if self.kind == UnitKind::SentinelProcStackless {
            let min_frame = (FRAME_HEADER_BYTES as u32)
                .checked_add((self.frame_slots as u32) * 8)
                .ok_or(UnitError::LengthOverflow)?;
            if self.root_frame_size < min_frame {
                return Err(UnitError::InvalidFrameLayout);
            }
        } else if self.frame_slots != 0 || self.root_frame_size != 0 {
            return Err(UnitError::InvalidFrameLayout);
        }

        let total = self.encoded_len();
        if out.len() < total {
            return Err(UnitError::CapacityExceeded);
        }

        let code_len = (self.insn_len * INSN_BYTES) as u32;
        let const_count = self.const_len as u32;

        // Write header prefix [0..32].
        out[0..8].copy_from_slice(&UNIT_MAGIC);
        out[8..10].copy_from_slice(&UNIT_VERSION.to_le_bytes());
        out[10] = self.kind as u8;
        out[11] = 0;
        out[12..16].copy_from_slice(&self.root_frame_size.to_le_bytes());
        out[16..18].copy_from_slice(&self.frame_slots.to_le_bytes());
        out[18..20].copy_from_slice(&self.global_slots.to_le_bytes());
        out[20..24].copy_from_slice(&self.entry_pc.to_le_bytes());
        out[24..28].copy_from_slice(&code_len.to_le_bytes());
        out[28..32].copy_from_slice(&const_count.to_le_bytes());

        // Write body starting at byte 64: consts then code.
        let mut cursor = UNIT_HEADER_SIZE;
        for &c in &self.consts[..self.const_len] {
            out[cursor..cursor + 8].copy_from_slice(&c.to_le_bytes());
            cursor += 8;
        }
        for insn in &self.insns[..self.insn_len] {
            out[cursor..cursor + INSN_BYTES].copy_from_slice(insn);
            cursor += INSN_BYTES;
        }

        // Compute canonical BLAKE3 digest over metadata [0..32] + body [64..total].
        let mut hasher = Hasher::new();
        hasher.update(&out[0..32]);
        hasher.update(&out[UNIT_HEADER_SIZE..total]);
        let digest = hasher.finalize();
        out[32..64].copy_from_slice(&digest);

        Ok(total)
    }
}
