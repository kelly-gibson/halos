//! Canonical Binary `HTRACE02` Framing & Zero-Alloc Streaming Verifier
//! (`crates/halos-trace::wire`, `HTRACE-SPEC-v0_6_0.md §6.2`, `ARCH-QA-LOG QA-031`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation.
//! Every frame begins with a cache-line-aligned 64-byte [`Htrace02FrameHeader`]
//! authenticated by BLAKE3 derive-key mode (`"HALOS-HTRACE02-FRAME"`) over
//! `header[0x00..0x20] || payload[0..payload_len]` and verified via constant-time
//! `halos_abi::ct_eq_32`.

use halos_abi::{
    DomainId, Epoch, HTRACE_SYMBOL_RECORD_WIRE_SIZE, HtraceSymbolRecord, NonZeroEpoch, ProcessId,
    TraceScope, WireCodec, ct_eq_32,
};
use halos_hash::Hasher;

use crate::agg::{
    AGG_V2_FULL_WIRE_SIZE, AGG_V2_SUMMARY_WIRE_SIZE, AggEntryV2, AggKey, AggKind,
    AggregationTableV2, MAX_AGG_ENTRIES,
};
use crate::event::{PROBE_EVENT_WIRE_SIZE, ProbeEvent};
use crate::provider::ProbeProvider;

/// 8-byte ASCII magic header identifying an `HTRACE02` binary frame.
pub const HTRACE02_MAGIC: [u8; 8] = *b"HTRACE02";

/// Normative `HTRACE02` wire format version (`2`).
pub const HTRACE02_VERSION: u16 = 2;

/// Fixed cache-line-aligned byte size of [`Htrace02FrameHeader`] (`64` B).
pub const HTRACE02_HEADER_SIZE: usize = 64;

/// Maximum payload length carried in one `HTRACE02` frame (`61,440` B, fits inside
/// a single 64 KiB Tier-B IPC message; `HTRACE-SPEC §6.2`).
pub const HTRACE02_MAX_PAYLOAD_LEN: usize = 61_440;

/// Maximum total encoded byte length of one `HTRACE02` frame (`64 + 61,440`).
pub const HTRACE02_MAX_FRAME_LEN: usize = HTRACE02_HEADER_SIZE + HTRACE02_MAX_PAYLOAD_LEN;

/// Canonical BLAKE3 `new_derive_key` domain-separation context string (`QA-031 §2`).
pub const HTRACE02_HASH_CONTEXT: &str = "HALOS-HTRACE02-FRAME";

/// Fixed payload size of [`Htrace02SessionStart`] (`56` B; `QA-031 §3c`).
pub const HTRACE02_SESSION_START_SIZE: usize = 56;

/// Fixed prefix size of [`Htrace02AggBatchHeader`] (`32` B; `HTRACE-SPEC §6.2`).
pub const HTRACE02_AGG_BATCH_HEADER_SIZE: usize = 32;

/// Fixed payload size of [`Htrace02DropAudit`] (`24` B; `HTRACE-SPEC §6.2`).
pub const HTRACE02_DROP_AUDIT_SIZE: usize = 24;

/// Fixed byte size of one `TopologySymbolBatch` entry (`96` B; `HTRACE-SPEC §6.2`).
pub const HTRACE02_SYMBOL_RECORD_SIZE: usize = HTRACE_SYMBOL_RECORD_WIRE_SIZE;

/// Fixed payload size of [`Htrace02UnitHotSwap`] (`72` B; `HTRACE-SPEC §6.2`).
pub const HTRACE02_UNIT_HOT_SWAP_SIZE: usize = 72;

/// Maximum SMP CPU count accepted in [`Htrace02SessionStart::online_cpus`].
pub const HTRACE02_MAX_ONLINE_CPUS: u16 = 64;

/// Fail-closed error returned by `HTRACE02` frame encoding, decoding, and
/// streaming verification.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum Htrace02Error {
    /// Destination buffer cannot fit the encoded frame or payload.
    BufferTooSmall,
    /// Input slice ended before a complete header or payload could be read.
    UnexpectedEof,
    /// Header bytes `0x00..0x08` did not equal `*b"HTRACE02"`.
    InvalidMagic,
    /// Header `version` was not `2`.
    UnsupportedVersion(u16),
    /// Header `frame_kind` was outside `1..=6`.
    InvalidFrameKind(u8),
    /// Header `flags` was non-zero (`HTRACE-SPEC §6.2`, `QA-031 §3c`).
    NonZeroFlags(u8),
    /// Header `payload_len` exceeded `HTRACE02_MAX_PAYLOAD_LEN (61_440)`.
    PayloadTooLarge(u32),
    /// Header `session_epoch` was `0` (forbidden sentinel).
    ZeroSessionEpoch,
    /// Constant-time BLAKE3 frame digest verification failed.
    IntegrityMismatch,
    /// Stream sequence number did not equal the expected monotonic next value.
    SequenceGap { expected: u64, found: u64 },
    /// Frame carried a different `session_epoch` than the stream's active session.
    SessionEpochMismatch { expected: Epoch, found: Epoch },
    /// Payload failed structural, range, or invariant validation.
    InvalidPayload,
    /// `AggSnapshotBatch` contained duplicate `(agg_id, AggKey)` entries.
    DuplicateAggKey,
    /// `AggSnapshotBatch` exceeded `MAX_AGG_ENTRIES (128)` entries.
    TooManyAggEntries,
    /// Unexpected trailing bytes remained in a single-frame decode.
    TrailingBytes(usize),
}

/// Normative `HTRACE02` frame payload kind discriminant (`1..=6`; `HTRACE-SPEC §6.2`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum Htrace02FrameKind {
    SessionStart = 1,
    ProbeEventBatch = 2,
    AggSnapshotBatch = 3,
    DropAudit = 4,
    TopologySymbolBatch = 5,
    UnitHotSwap = 6,
}

impl Htrace02FrameKind {
    /// Decode a raw `u8` discriminant (`1..=6`) into an [`Htrace02FrameKind`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::SessionStart),
            2 => Some(Self::ProbeEventBatch),
            3 => Some(Self::AggSnapshotBatch),
            4 => Some(Self::DropAudit),
            5 => Some(Self::TopologySymbolBatch),
            6 => Some(Self::UnitHotSwap),
            _ => None,
        }
    }
}

/// Canonical 64-byte cache-line-aligned `HTRACE02` frame header (`HTRACE-SPEC §6.2`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Htrace02FrameHeader {
    pub frame_kind: Htrace02FrameKind,
    pub payload_len: u32,
    pub session_epoch: NonZeroEpoch,
    pub frame_seq: u64,
    pub frame_blake3: [u8; 32],
}

impl Htrace02FrameHeader {
    /// Compute the canonical BLAKE3 derive-key frame digest over `header[0x00..0x20] || payload`.
    #[inline]
    pub fn compute_digest(header_prefix: &[u8; 32], payload: &[u8]) -> [u8; 32] {
        let mut h = Hasher::new_derive_key(HTRACE02_HASH_CONTEXT);
        h.update(header_prefix);
        h.update(payload);
        h.finalize()
    }

    /// Encode the first 32 authenticated header bytes (`0x00..0x20`).
    #[inline]
    pub const fn prefix_bytes(
        frame_kind: Htrace02FrameKind,
        payload_len: u32,
        session_epoch: NonZeroEpoch,
        frame_seq: u64,
    ) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 8 {
            out[i] = HTRACE02_MAGIC[i];
            i += 1;
        }
        let ver = HTRACE02_VERSION.to_le_bytes();
        out[0x08] = ver[0];
        out[0x09] = ver[1];
        out[0x0A] = frame_kind as u8;
        out[0x0B] = 0; // flags strictly 0
        let plen = payload_len.to_le_bytes();
        out[0x0C] = plen[0];
        out[0x0D] = plen[1];
        out[0x0E] = plen[2];
        out[0x0F] = plen[3];
        let ep = session_epoch.get().to_le_bytes();
        let mut j = 0;
        while j < 8 {
            out[0x10 + j] = ep[j];
            j += 1;
        }
        let seq = frame_seq.to_le_bytes();
        let mut k = 0;
        while k < 8 {
            out[0x18 + k] = seq[k];
            k += 1;
        }
        out
    }

    /// Encode this 64-byte header into `dst`.
    pub fn encode_bytes(&self, dst: &mut [u8]) -> Result<usize, Htrace02Error> {
        if dst.len() < HTRACE02_HEADER_SIZE {
            return Err(Htrace02Error::BufferTooSmall);
        }
        if (self.payload_len as usize) > HTRACE02_MAX_PAYLOAD_LEN {
            return Err(Htrace02Error::PayloadTooLarge(self.payload_len));
        }
        let prefix = Self::prefix_bytes(
            self.frame_kind,
            self.payload_len,
            self.session_epoch,
            self.frame_seq,
        );
        dst[0x00..0x20].copy_from_slice(&prefix);
        dst[0x20..0x40].copy_from_slice(&self.frame_blake3);
        Ok(HTRACE02_HEADER_SIZE)
    }

    /// Decode a 64-byte header fail-closed (without yet verifying `frame_blake3`
    /// against the payload).
    pub fn decode_bytes(src: &[u8]) -> Result<Self, Htrace02Error> {
        if src.len() < HTRACE02_HEADER_SIZE {
            return Err(Htrace02Error::UnexpectedEof);
        }
        if src[0x00..0x08] != HTRACE02_MAGIC {
            return Err(Htrace02Error::InvalidMagic);
        }
        let version = u16::from_le_bytes([src[0x08], src[0x09]]);
        if version != HTRACE02_VERSION {
            return Err(Htrace02Error::UnsupportedVersion(version));
        }
        let frame_kind = Htrace02FrameKind::from_u8(src[0x0A])
            .ok_or(Htrace02Error::InvalidFrameKind(src[0x0A]))?;
        let flags = src[0x0B];
        if flags != 0 {
            return Err(Htrace02Error::NonZeroFlags(flags));
        }
        let payload_len = u32::from_le_bytes([src[0x0C], src[0x0D], src[0x0E], src[0x0F]]);
        if (payload_len as usize) > HTRACE02_MAX_PAYLOAD_LEN {
            return Err(Htrace02Error::PayloadTooLarge(payload_len));
        }
        let epoch_raw = read_u64_le(src, 0x10);
        let session_epoch = Epoch::new(epoch_raw).ok_or(Htrace02Error::ZeroSessionEpoch)?;
        let frame_seq = read_u64_le(src, 0x18);
        let mut frame_blake3 = [0u8; 32];
        frame_blake3.copy_from_slice(&src[0x20..0x40]);
        Ok(Self {
            frame_kind,
            payload_len,
            session_epoch,
            frame_seq,
            frame_blake3,
        })
    }
}

/// `0x01` `SessionStart` payload (`56` B exact; `HTRACE-SPEC §6.2`, `QA-031 §3c`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Htrace02SessionStart {
    pub scope_subject: u64,
    pub provider_mask: u32,
    pub online_cpus: u16,
    /// `0 = System` (iff `scope_subject == 0`), `1 = Process` (iff `!= 0`), `2 = Domain` (iff `!= 0`).
    pub scope_kind: u8,
    pub ring_slots_per_cpu: u64,
    pub active_unit_blake3: [u8; 32],
}

impl Htrace02SessionStart {
    /// Construct from a typed [`TraceScope`].
    #[inline]
    pub const fn from_scope(
        scope: TraceScope,
        provider_mask: u32,
        online_cpus: u16,
        ring_slots_per_cpu: u64,
        active_unit_blake3: [u8; 32],
    ) -> Self {
        let (scope_kind, scope_subject) = match scope {
            TraceScope::System => (0, 0),
            TraceScope::Process(pid) => (1, pid.get()),
            TraceScope::Domain(dom) => (2, dom.get()),
        };
        Self {
            scope_subject,
            provider_mask,
            online_cpus,
            scope_kind,
            ring_slots_per_cpu,
            active_unit_blake3,
        }
    }

    /// Reconstruct the validated [`TraceScope`], or `None` if malformed.
    #[inline]
    pub const fn to_scope(&self) -> Option<TraceScope> {
        match self.scope_kind {
            0 => {
                if self.scope_subject == 0 {
                    Some(TraceScope::System)
                } else {
                    None
                }
            }
            1 => match ProcessId::new(self.scope_subject) {
                Some(pid) => Some(TraceScope::Process(pid)),
                None => None,
            },
            2 => match DomainId::new(self.scope_subject) {
                Some(dom) => Some(TraceScope::Domain(dom)),
                None => None,
            },
            _ => None,
        }
    }

    /// Validate all `QA-031 §3c` field invariants.
    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.to_scope().is_some()
            && ProbeProvider::from_bits(self.provider_mask).is_some()
            && self.online_cpus >= 1
            && self.online_cpus <= HTRACE02_MAX_ONLINE_CPUS
            && matches!(self.ring_slots_per_cpu, 1024 | 2048 | 4096)
    }

    /// Encode into exact 56 little-endian bytes.
    pub fn encode_bytes(&self, dst: &mut [u8]) -> Result<usize, Htrace02Error> {
        if !self.is_valid() {
            return Err(Htrace02Error::InvalidPayload);
        }
        if dst.len() < HTRACE02_SESSION_START_SIZE {
            return Err(Htrace02Error::BufferTooSmall);
        }
        dst[0x00..0x08].copy_from_slice(&self.scope_subject.to_le_bytes());
        dst[0x08..0x0C].copy_from_slice(&self.provider_mask.to_le_bytes());
        dst[0x0C..0x0E].copy_from_slice(&self.online_cpus.to_le_bytes());
        dst[0x0E] = self.scope_kind;
        dst[0x0F] = 0; // reserved == 0
        dst[0x10..0x18].copy_from_slice(&self.ring_slots_per_cpu.to_le_bytes());
        dst[0x18..0x38].copy_from_slice(&self.active_unit_blake3);
        Ok(HTRACE02_SESSION_START_SIZE)
    }

    /// Decode exact 56-byte payload fail-closed.
    pub fn decode_exact(src: &[u8]) -> Result<Self, Htrace02Error> {
        if src.len() != HTRACE02_SESSION_START_SIZE {
            return Err(Htrace02Error::InvalidPayload);
        }
        if src[0x0F] != 0 {
            return Err(Htrace02Error::InvalidPayload);
        }
        let mut active_unit_blake3 = [0u8; 32];
        active_unit_blake3.copy_from_slice(&src[0x18..0x38]);
        let val = Self {
            scope_subject: read_u64_le(src, 0x00),
            provider_mask: read_u32_le(src, 0x08),
            online_cpus: u16::from_le_bytes([src[0x0C], src[0x0D]]),
            scope_kind: src[0x0E],
            ring_slots_per_cpu: read_u64_le(src, 0x10),
            active_unit_blake3,
        };
        if !val.is_valid() {
            return Err(Htrace02Error::InvalidPayload);
        }
        Ok(val)
    }
}

/// `0x03` `AggSnapshotBatch` 32-byte header prefix (`HTRACE-SPEC §6.2`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct Htrace02AggBatchHeader {
    pub window_start_tsc: u64,
    pub window_end_tsc: u64,
    pub dropped_keys: u64,
    pub scratch_drops: u64,
}

impl Htrace02AggBatchHeader {
    /// Encode into exact 32 little-endian bytes.
    pub fn encode_bytes(&self, dst: &mut [u8]) -> Result<usize, Htrace02Error> {
        if self.window_end_tsc < self.window_start_tsc {
            return Err(Htrace02Error::InvalidPayload);
        }
        if dst.len() < HTRACE02_AGG_BATCH_HEADER_SIZE {
            return Err(Htrace02Error::BufferTooSmall);
        }
        dst[0x00..0x08].copy_from_slice(&self.window_start_tsc.to_le_bytes());
        dst[0x08..0x10].copy_from_slice(&self.window_end_tsc.to_le_bytes());
        dst[0x10..0x18].copy_from_slice(&self.dropped_keys.to_le_bytes());
        dst[0x18..0x20].copy_from_slice(&self.scratch_drops.to_le_bytes());
        Ok(HTRACE02_AGG_BATCH_HEADER_SIZE)
    }

    /// Decode 32-byte prefix from `src`.
    pub fn decode_prefix(src: &[u8]) -> Result<Self, Htrace02Error> {
        if src.len() < HTRACE02_AGG_BATCH_HEADER_SIZE {
            return Err(Htrace02Error::InvalidPayload);
        }
        let window_start_tsc = read_u64_le(src, 0x00);
        let window_end_tsc = read_u64_le(src, 0x08);
        if window_end_tsc < window_start_tsc {
            return Err(Htrace02Error::InvalidPayload);
        }
        Ok(Self {
            window_start_tsc,
            window_end_tsc,
            dropped_keys: read_u64_le(src, 0x10),
            scratch_drops: read_u64_le(src, 0x18),
        })
    }
}

/// `0x04` `DropAudit` payload (`24` B exact; `HTRACE-SPEC §6.2`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct Htrace02DropAudit {
    pub ring_overwritten_missed: u64,
    pub agg_dropped_keys: u64,
    pub vm_trap_drops: u64,
}

impl Htrace02DropAudit {
    pub fn encode_bytes(&self, dst: &mut [u8]) -> Result<usize, Htrace02Error> {
        if dst.len() < HTRACE02_DROP_AUDIT_SIZE {
            return Err(Htrace02Error::BufferTooSmall);
        }
        dst[0x00..0x08].copy_from_slice(&self.ring_overwritten_missed.to_le_bytes());
        dst[0x08..0x10].copy_from_slice(&self.agg_dropped_keys.to_le_bytes());
        dst[0x10..0x18].copy_from_slice(&self.vm_trap_drops.to_le_bytes());
        Ok(HTRACE02_DROP_AUDIT_SIZE)
    }

    pub fn decode_exact(src: &[u8]) -> Result<Self, Htrace02Error> {
        if src.len() != HTRACE02_DROP_AUDIT_SIZE {
            return Err(Htrace02Error::InvalidPayload);
        }
        Ok(Self {
            ring_overwritten_missed: read_u64_le(src, 0x00),
            agg_dropped_keys: read_u64_le(src, 0x08),
            vm_trap_drops: read_u64_le(src, 0x10),
        })
    }
}

/// `0x06` `UnitHotSwap` payload (`72` B exact; `HTRACE-SPEC §6.2`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct Htrace02UnitHotSwap {
    pub old_unit_blake3: [u8; 32],
    pub new_unit_blake3: [u8; 32],
    pub swap_tsc: u64,
}

impl Htrace02UnitHotSwap {
    pub fn encode_bytes(&self, dst: &mut [u8]) -> Result<usize, Htrace02Error> {
        if dst.len() < HTRACE02_UNIT_HOT_SWAP_SIZE {
            return Err(Htrace02Error::BufferTooSmall);
        }
        dst[0x00..0x20].copy_from_slice(&self.old_unit_blake3);
        dst[0x20..0x40].copy_from_slice(&self.new_unit_blake3);
        dst[0x40..0x48].copy_from_slice(&self.swap_tsc.to_le_bytes());
        Ok(HTRACE02_UNIT_HOT_SWAP_SIZE)
    }

    pub fn decode_exact(src: &[u8]) -> Result<Self, Htrace02Error> {
        if src.len() != HTRACE02_UNIT_HOT_SWAP_SIZE {
            return Err(Htrace02Error::InvalidPayload);
        }
        let mut old_unit_blake3 = [0u8; 32];
        let mut new_unit_blake3 = [0u8; 32];
        old_unit_blake3.copy_from_slice(&src[0x00..0x20]);
        new_unit_blake3.copy_from_slice(&src[0x20..0x40]);
        Ok(Self {
            old_unit_blake3,
            new_unit_blake3,
            swap_tsc: read_u64_le(src, 0x40),
        })
    }
}

/// Zero-copy borrowed decoded payload returned by [`Htrace02StreamVerifier::verify_next_frame`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Htrace02PayloadRef<'a> {
    SessionStart(Htrace02SessionStart),
    ProbeEventBatch(&'a [u8]),
    AggSnapshotBatch {
        header: Htrace02AggBatchHeader,
        entries_wire: &'a [u8],
        entry_count: usize,
    },
    DropAudit(Htrace02DropAudit),
    TopologySymbolBatch(&'a [u8]),
    UnitHotSwap(Htrace02UnitHotSwap),
}

/// Zero-alloc iterator over validated 64-byte [`ProbeEvent`] records in a
/// `ProbeEventBatch (0x02)` payload.
#[derive(Clone, Debug)]
pub struct Htrace02ProbeEventIter<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Htrace02ProbeEventIter<'a> {
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self {
            bytes: payload,
            offset: 0,
        }
    }
}

impl Iterator for Htrace02ProbeEventIter<'_> {
    type Item = Result<ProbeEvent, Htrace02Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.bytes.len() {
            return None;
        }
        let end = self.offset + PROBE_EVENT_WIRE_SIZE;
        if end > self.bytes.len() {
            self.offset = self.bytes.len();
            return Some(Err(Htrace02Error::InvalidPayload));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        match ProbeEvent::decode_bytes(slice) {
            Some(ev) => Some(Ok(ev)),
            None => Some(Err(Htrace02Error::InvalidPayload)),
        }
    }
}

/// Zero-alloc iterator over self-describing [`AggEntryV2`] records inside an
/// `AggSnapshotBatch (0x03)` payload (`Count`/`ScalarStats` = `80` B summary,
/// `QuantizeLog2`/`LquantizeLinear` = `592` B full histogram; `QA-031 §3c`).
#[derive(Clone, Debug)]
pub struct Htrace02AggEntryIter<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Htrace02AggEntryIter<'a> {
    #[inline]
    pub const fn new(entries_wire: &'a [u8]) -> Self {
        Self {
            bytes: entries_wire,
            offset: 0,
        }
    }
}

impl Iterator for Htrace02AggEntryIter<'_> {
    type Item = Result<AggEntryV2, Htrace02Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.bytes.len() {
            return None;
        }
        let rem = &self.bytes[self.offset..];
        if rem.len() < AGG_V2_SUMMARY_WIRE_SIZE {
            self.offset = self.bytes.len();
            return Some(Err(Htrace02Error::InvalidPayload));
        }
        let Some(kind) = AggKind::from_u8(rem[0x02]) else {
            self.offset = self.bytes.len();
            return Some(Err(Htrace02Error::InvalidPayload));
        };
        let rec_len = agg_entry_v2_wire_size(kind);
        if rem.len() < rec_len {
            self.offset = self.bytes.len();
            return Some(Err(Htrace02Error::InvalidPayload));
        }
        let slice = &rem[..rec_len];
        self.offset += rec_len;
        let decoded = match kind {
            AggKind::Count | AggKind::ScalarStats => AggEntryV2::decode_summary(slice),
            AggKind::QuantizeLog2 | AggKind::LquantizeLinear => AggEntryV2::decode_full(slice),
        };
        match decoded {
            Some(entry) => Some(Ok(entry)),
            None => Some(Err(Htrace02Error::InvalidPayload)),
        }
    }
}

/// Zero-alloc iterator over validated 96-byte [`HtraceSymbolRecord`] entries in
/// a `TopologySymbolBatch (0x05)` payload.
#[derive(Clone, Debug)]
pub struct Htrace02SymbolIter<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Htrace02SymbolIter<'a> {
    #[inline]
    pub const fn new(payload: &'a [u8]) -> Self {
        Self {
            bytes: payload,
            offset: 0,
        }
    }
}

impl Iterator for Htrace02SymbolIter<'_> {
    type Item = Result<HtraceSymbolRecord, Htrace02Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.bytes.len() {
            return None;
        }
        let end = self.offset + HTRACE02_SYMBOL_RECORD_SIZE;
        if end > self.bytes.len() {
            self.offset = self.bytes.len();
            return Some(Err(Htrace02Error::InvalidPayload));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        match HtraceSymbolRecord::decode_exact(slice) {
            Ok(sym) => Some(Ok(sym)),
            Err(_) => Some(Err(Htrace02Error::InvalidPayload)),
        }
    }
}

/// Self-describing wire byte length of an [`AggEntryV2`] inside `AggSnapshotBatch`
/// (`QA-031 §3c`).
#[inline]
pub const fn agg_entry_v2_wire_size(kind: AggKind) -> usize {
    match kind {
        AggKind::Count | AggKind::ScalarStats => AGG_V2_SUMMARY_WIRE_SIZE,
        AggKind::QuantizeLog2 | AggKind::LquantizeLinear => AGG_V2_FULL_WIRE_SIZE,
    }
}

/// Seal a pre-encoded `payload` into a complete BLAKE3-authenticated `HTRACE02` frame
/// (`64 + payload.len()` bytes) inside `dst`.
pub fn encode_htrace02_frame(
    frame_kind: Htrace02FrameKind,
    session_epoch: NonZeroEpoch,
    frame_seq: u64,
    payload: &[u8],
    dst: &mut [u8],
) -> Result<usize, Htrace02Error> {
    if payload.len() > HTRACE02_MAX_PAYLOAD_LEN {
        return Err(Htrace02Error::PayloadTooLarge(
            u32::try_from(payload.len()).unwrap_or(u32::MAX),
        ));
    }
    let total = HTRACE02_HEADER_SIZE + payload.len();
    if dst.len() < total {
        return Err(Htrace02Error::BufferTooSmall);
    }
    // Validate payload before sealing so we never emit a malformed frame.
    let _ = validate_payload(frame_kind, payload)?;
    let payload_len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let prefix = Htrace02FrameHeader::prefix_bytes(
        frame_kind,
        payload_len_u32,
        session_epoch,
        frame_seq,
    );
    let digest = Htrace02FrameHeader::compute_digest(&prefix, payload);
    dst[0x00..0x20].copy_from_slice(&prefix);
    dst[0x20..0x40].copy_from_slice(&digest);
    dst[HTRACE02_HEADER_SIZE..total].copy_from_slice(payload);
    Ok(total)
}

/// Encode a `SessionStart (0x01)` frame directly into `dst`.
pub fn encode_session_start_frame(
    session_epoch: NonZeroEpoch,
    frame_seq: u64,
    payload: &Htrace02SessionStart,
    dst: &mut [u8],
) -> Result<usize, Htrace02Error> {
    let mut body = [0u8; HTRACE02_SESSION_START_SIZE];
    payload.encode_bytes(&mut body)?;
    encode_htrace02_frame(
        Htrace02FrameKind::SessionStart,
        session_epoch,
        frame_seq,
        &body,
        dst,
    )
}

/// Encode a `ProbeEventBatch (0x02)` frame directly into `dst` (zero intermediate copy).
pub fn encode_probe_event_batch_frame(
    session_epoch: NonZeroEpoch,
    frame_seq: u64,
    events: &[ProbeEvent],
    dst: &mut [u8],
) -> Result<usize, Htrace02Error> {
    let payload_len = events
        .len()
        .checked_mul(PROBE_EVENT_WIRE_SIZE)
        .ok_or(Htrace02Error::PayloadTooLarge(u32::MAX))?;
    if payload_len > HTRACE02_MAX_PAYLOAD_LEN {
        return Err(Htrace02Error::PayloadTooLarge(
            u32::try_from(payload_len).unwrap_or(u32::MAX),
        ));
    }
    let total = HTRACE02_HEADER_SIZE + payload_len;
    if dst.len() < total {
        return Err(Htrace02Error::BufferTooSmall);
    }
    let mut off = HTRACE02_HEADER_SIZE;
    for ev in events {
        if ProbeProvider::from_bits(u32::from(ev.provider)).is_none() {
            return Err(Htrace02Error::InvalidPayload);
        }
        ev.encode_bytes(&mut dst[off..off + PROBE_EVENT_WIRE_SIZE])
            .ok_or(Htrace02Error::BufferTooSmall)?;
        off += PROBE_EVENT_WIRE_SIZE;
    }
    Ok(seal_in_place(
        Htrace02FrameKind::ProbeEventBatch,
        session_epoch,
        frame_seq,
        payload_len,
        dst,
    ))
}

/// Encode an `AggSnapshotBatch (0x03)` frame from an [`AggregationTableV2`] directly into `dst`.
pub fn encode_agg_table_frame(
    session_epoch: NonZeroEpoch,
    frame_seq: u64,
    batch_header: &Htrace02AggBatchHeader,
    table: &AggregationTableV2,
    dst: &mut [u8],
) -> Result<usize, Htrace02Error> {
    if dst.len() < HTRACE02_HEADER_SIZE + HTRACE02_AGG_BATCH_HEADER_SIZE {
        return Err(Htrace02Error::BufferTooSmall);
    }
    batch_header.encode_bytes(
        &mut dst[HTRACE02_HEADER_SIZE..HTRACE02_HEADER_SIZE + HTRACE02_AGG_BATCH_HEADER_SIZE],
    )?;
    let mut off = HTRACE02_HEADER_SIZE + HTRACE02_AGG_BATCH_HEADER_SIZE;
    for entry in table.iter() {
        let need = agg_entry_v2_wire_size(entry.agg_kind);
        if off + need > dst.len() {
            return Err(Htrace02Error::BufferTooSmall);
        }
        let next_payload = (off - HTRACE02_HEADER_SIZE) + need;
        if next_payload > HTRACE02_MAX_PAYLOAD_LEN {
            return Err(Htrace02Error::PayloadTooLarge(
                u32::try_from(next_payload).unwrap_or(u32::MAX),
            ));
        }
        let wrote = match entry.agg_kind {
            AggKind::Count | AggKind::ScalarStats => entry.encode_summary(&mut dst[off..]),
            AggKind::QuantizeLog2 | AggKind::LquantizeLinear => entry.encode_full(&mut dst[off..]),
        }
        .ok_or(Htrace02Error::BufferTooSmall)?;
        off += wrote;
    }
    let payload_len = off - HTRACE02_HEADER_SIZE;
    let _ = validate_payload(
        Htrace02FrameKind::AggSnapshotBatch,
        &dst[HTRACE02_HEADER_SIZE..off],
    )?;
    Ok(seal_in_place(
        Htrace02FrameKind::AggSnapshotBatch,
        session_epoch,
        frame_seq,
        payload_len,
        dst,
    ))
}

/// Encode a `DropAudit (0x04)` frame directly into `dst`.
pub fn encode_drop_audit_frame(
    session_epoch: NonZeroEpoch,
    frame_seq: u64,
    audit: &Htrace02DropAudit,
    dst: &mut [u8],
) -> Result<usize, Htrace02Error> {
    let mut body = [0u8; HTRACE02_DROP_AUDIT_SIZE];
    audit.encode_bytes(&mut body)?;
    encode_htrace02_frame(
        Htrace02FrameKind::DropAudit,
        session_epoch,
        frame_seq,
        &body,
        dst,
    )
}

/// Encode a `TopologySymbolBatch (0x05)` frame directly into `dst`.
pub fn encode_topology_symbol_batch_frame(
    session_epoch: NonZeroEpoch,
    frame_seq: u64,
    symbols: &[HtraceSymbolRecord],
    dst: &mut [u8],
) -> Result<usize, Htrace02Error> {
    let payload_len = symbols
        .len()
        .checked_mul(HTRACE02_SYMBOL_RECORD_SIZE)
        .ok_or(Htrace02Error::PayloadTooLarge(u32::MAX))?;
    if payload_len > HTRACE02_MAX_PAYLOAD_LEN {
        return Err(Htrace02Error::PayloadTooLarge(
            u32::try_from(payload_len).unwrap_or(u32::MAX),
        ));
    }
    let total = HTRACE02_HEADER_SIZE + payload_len;
    if dst.len() < total {
        return Err(Htrace02Error::BufferTooSmall);
    }
    let mut off = HTRACE02_HEADER_SIZE;
    for sym in symbols {
        sym.encode_to_slice(&mut dst[off..off + HTRACE02_SYMBOL_RECORD_SIZE])
            .map_err(|_| Htrace02Error::InvalidPayload)?;
        off += HTRACE02_SYMBOL_RECORD_SIZE;
    }
    Ok(seal_in_place(
        Htrace02FrameKind::TopologySymbolBatch,
        session_epoch,
        frame_seq,
        payload_len,
        dst,
    ))
}

/// Encode a `UnitHotSwap (0x06)` frame directly into `dst`.
pub fn encode_unit_hot_swap_frame(
    session_epoch: NonZeroEpoch,
    frame_seq: u64,
    swap: &Htrace02UnitHotSwap,
    dst: &mut [u8],
) -> Result<usize, Htrace02Error> {
    let mut body = [0u8; HTRACE02_UNIT_HOT_SWAP_SIZE];
    swap.encode_bytes(&mut body)?;
    encode_htrace02_frame(
        Htrace02FrameKind::UnitHotSwap,
        session_epoch,
        frame_seq,
        &body,
        dst,
    )
}

/// Decode and fully authenticate one `HTRACE02` frame from the beginning of `src`,
/// returning `(header, payload_ref, total_bytes_consumed)`.
pub fn decode_htrace02_frame(
    src: &[u8],
) -> Result<(Htrace02FrameHeader, Htrace02PayloadRef<'_>, usize), Htrace02Error> {
    let header = Htrace02FrameHeader::decode_bytes(src)?;
    let total = HTRACE02_HEADER_SIZE
        .checked_add(header.payload_len as usize)
        .ok_or(Htrace02Error::UnexpectedEof)?;
    if src.len() < total {
        return Err(Htrace02Error::UnexpectedEof);
    }
    let payload = &src[HTRACE02_HEADER_SIZE..total];
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&src[0x00..0x20]);
    let computed = Htrace02FrameHeader::compute_digest(&prefix, payload);
    if !ct_eq_32(&computed, &header.frame_blake3) {
        return Err(Htrace02Error::IntegrityMismatch);
    }
    let decoded = validate_payload(header.frame_kind, payload)?;
    Ok((header, decoded, total))
}

/// Decode and fully authenticate one exact `HTRACE02` frame from `src`, rejecting
/// any trailing bytes with [`Htrace02Error::TrailingBytes`] (`N-3`).
pub fn decode_htrace02_frame_exact(
    src: &[u8],
) -> Result<(Htrace02FrameHeader, Htrace02PayloadRef<'_>), Htrace02Error> {
    let (header, payload, consumed) = decode_htrace02_frame(src)?;
    if consumed != src.len() {
        return Err(Htrace02Error::TrailingBytes(src.len() - consumed));
    }
    Ok((header, payload))
}

/// Zero-allocation streaming `HTRACE02` verifier enforcing:
/// - BLAKE3 derive-key (`"HALOS-HTRACE02-FRAME"`) constant-time frame authentication,
/// - strict gap-free monotonic `frame_seq` (`0, 1, 2, ...`),
/// - consistent `session_epoch` across the stream, and
/// - full semantic & histogram invariant verification of all 6 payload kinds.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct Htrace02StreamVerifier {
    expected_session_epoch: Option<Epoch>,
    next_frame_seq: u64,
    frames_verified: u64,
    saw_session_start: bool,
}

impl Default for Htrace02StreamVerifier {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Htrace02StreamVerifier {
    /// Create a fresh stream verifier expecting `frame_seq == 0`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            expected_session_epoch: None,
            next_frame_seq: 0,
            frames_verified: 0,
            saw_session_start: false,
        }
    }

    /// Create a stream verifier pinned to a known expected `session_epoch`.
    #[inline]
    pub const fn with_session_epoch(session_epoch: Epoch) -> Self {
        Self {
            expected_session_epoch: Some(session_epoch),
            next_frame_seq: 0,
            frames_verified: 0,
            saw_session_start: false,
        }
    }

    #[inline]
    pub const fn next_frame_seq(&self) -> u64 {
        self.next_frame_seq
    }

    #[inline]
    pub const fn frames_verified(&self) -> u64 {
        self.frames_verified
    }

    #[inline]
    pub const fn session_epoch(&self) -> Option<Epoch> {
        self.expected_session_epoch
    }

    #[inline]
    pub const fn saw_session_start(&self) -> bool {
        self.saw_session_start
    }

    /// Authenticate and advance over the next single `HTRACE02` frame at the start
    /// of `src`. On any error, verifier state is left **100% untouched**.
    pub fn verify_next_frame<'a>(
        &mut self,
        src: &'a [u8],
    ) -> Result<(Htrace02FrameHeader, Htrace02PayloadRef<'a>, usize), Htrace02Error> {
        let (header, payload, consumed) = decode_htrace02_frame(src)?;
        if let Some(expected_epoch) = self.expected_session_epoch
            && header.session_epoch != expected_epoch
        {
            return Err(Htrace02Error::SessionEpochMismatch {
                expected: expected_epoch,
                found: header.session_epoch,
            });
        }
        if header.frame_seq != self.next_frame_seq {
            return Err(Htrace02Error::SequenceGap {
                expected: self.next_frame_seq,
                found: header.frame_seq,
            });
        }
        let next_seq = self
            .next_frame_seq
            .checked_add(1)
            .ok_or(Htrace02Error::SequenceGap {
                expected: u64::MAX,
                found: header.frame_seq,
            })?;
        if self.expected_session_epoch.is_none() {
            self.expected_session_epoch = Some(header.session_epoch);
        }
        if matches!(header.frame_kind, Htrace02FrameKind::SessionStart) {
            self.saw_session_start = true;
        }
        self.next_frame_seq = next_seq;
        self.frames_verified += 1;
        Ok((header, payload, consumed))
    }

    /// Verify every back-to-back `HTRACE02` frame in `stream`, invoking `on_frame`
    /// for each authenticated frame. Rejects truncated trailing fragments fail-closed.
    pub fn verify_stream<'a>(
        &mut self,
        stream: &'a [u8],
        mut on_frame: impl FnMut(&Htrace02FrameHeader, &Htrace02PayloadRef<'a>),
    ) -> Result<usize, Htrace02Error> {
        let mut offset = 0usize;
        let mut count = 0usize;
        while offset < stream.len() {
            let (header, payload, consumed) = self.verify_next_frame(&stream[offset..])?;
            on_frame(&header, &payload);
            offset += consumed;
            count += 1;
        }
        Ok(count)
    }
}

fn seal_in_place(
    frame_kind: Htrace02FrameKind,
    session_epoch: NonZeroEpoch,
    frame_seq: u64,
    payload_len: usize,
    dst: &mut [u8],
) -> usize {
    let payload_len_u32 = u32::try_from(payload_len).unwrap_or(u32::MAX);
    let prefix = Htrace02FrameHeader::prefix_bytes(
        frame_kind,
        payload_len_u32,
        session_epoch,
        frame_seq,
    );
    let total = HTRACE02_HEADER_SIZE + payload_len;
    let digest = Htrace02FrameHeader::compute_digest(&prefix, &dst[HTRACE02_HEADER_SIZE..total]);
    dst[0x00..0x20].copy_from_slice(&prefix);
    dst[0x20..0x40].copy_from_slice(&digest);
    total
}

fn validate_payload(
    kind: Htrace02FrameKind,
    payload: &[u8],
) -> Result<Htrace02PayloadRef<'_>, Htrace02Error> {
    match kind {
        Htrace02FrameKind::SessionStart => Ok(Htrace02PayloadRef::SessionStart(
            Htrace02SessionStart::decode_exact(payload)?,
        )),
        Htrace02FrameKind::ProbeEventBatch => {
            if !payload.len().is_multiple_of(PROBE_EVENT_WIRE_SIZE) {
                return Err(Htrace02Error::InvalidPayload);
            }
            for item in Htrace02ProbeEventIter::new(payload) {
                let _ = item?;
            }
            Ok(Htrace02PayloadRef::ProbeEventBatch(payload))
        }
        Htrace02FrameKind::AggSnapshotBatch => {
            let header = Htrace02AggBatchHeader::decode_prefix(payload)?;
            let entries_wire = &payload[HTRACE02_AGG_BATCH_HEADER_SIZE..];
            let mut seen_keys = [(0u16, AggKey::default()); MAX_AGG_ENTRIES];
            let mut count = 0usize;
            for item in Htrace02AggEntryIter::new(entries_wire) {
                let entry = item?;
                if count >= MAX_AGG_ENTRIES {
                    return Err(Htrace02Error::TooManyAggEntries);
                }
                let pair = (entry.agg_id, entry.key);
                for prev in &seen_keys[..count] {
                    if *prev == pair {
                        return Err(Htrace02Error::DuplicateAggKey);
                    }
                }
                seen_keys[count] = pair;
                count += 1;
            }
            Ok(Htrace02PayloadRef::AggSnapshotBatch {
                header,
                entries_wire,
                entry_count: count,
            })
        }
        Htrace02FrameKind::DropAudit => Ok(Htrace02PayloadRef::DropAudit(
            Htrace02DropAudit::decode_exact(payload)?,
        )),
        Htrace02FrameKind::TopologySymbolBatch => {
            if !payload.len().is_multiple_of(HTRACE02_SYMBOL_RECORD_SIZE) {
                return Err(Htrace02Error::InvalidPayload);
            }
            for item in Htrace02SymbolIter::new(payload) {
                let _ = item?;
            }
            Ok(Htrace02PayloadRef::TopologySymbolBatch(payload))
        }
        Htrace02FrameKind::UnitHotSwap => Ok(Htrace02PayloadRef::UnitHotSwap(
            Htrace02UnitHotSwap::decode_exact(payload)?,
        )),
    }
}

#[inline]
const fn read_u32_le(src: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]])
}

#[inline]
const fn read_u64_le(src: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        src[off],
        src[off + 1],
        src[off + 2],
        src[off + 3],
        src[off + 4],
        src[off + 5],
        src[off + 6],
        src[off + 7],
    ])
}
