//! Cache-line-aligned 64-byte [`ProbeEvent`], wire encoding/decoding,
//! [`TraceScope`] confinement matching, and 40-byte [`TraceSessionStatus`] wire struct
//! (`HTRACE-SPEC-v0_6_0.md §4.2`, `ARCH-QA-LOG QA-009`).

use core::mem::{align_of, size_of};

use halos_abi::{DomainId, ProcessId, TraceScope};

use crate::provider::ProbeProvider;

/// Outcome returned by a `UnitKind::TraceProbe` (`on_probe(p: ProbeEvent) -> ProbeOutcome`)
/// unit (`SENTINELPROC-CONTRACT §3.5`, `HTRACE-SPEC §5.2`, `QA-019 §1`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum ProbeOutcome {
    /// Drop the raw [`ProbeEvent`] after committing any staged aggregations / scratch ops.
    #[default]
    FilterOut = 0,
    /// Record the raw [`ProbeEvent`] into the output `ProbeEventBatch` stream in addition
    /// to committing staged aggregations / scratch ops.
    RecordRawEvent = 1,
}

impl ProbeOutcome {
    /// `.rn` surface alias for [`ProbeOutcome::RecordRawEvent`].
    pub const KEEP: Self = Self::RecordRawEvent;

    /// Decode a `u8` discriminant (`0 | 1`) into a [`ProbeOutcome`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::FilterOut),
            1 => Some(Self::RecordRawEvent),
            _ => None,
        }
    }

    /// Decode an `i64` VM return value (`0 | 1`) into a [`ProbeOutcome`].
    #[inline]
    pub const fn from_i64(raw: i64) -> Option<Self> {
        match raw {
            0 => Some(Self::FilterOut),
            1 => Some(Self::RecordRawEvent),
            _ => None,
        }
    }
}

/// Exact little-endian wire size of one [`ProbeEvent`] record in bytes (one x86_64 cache line).
pub const PROBE_EVENT_WIRE_SIZE: usize = 64;

pub use halos_abi::{TRACE_SESSION_STATUS_WIRE_SIZE, TraceSessionStatus};

/// Cache-line-aligned 64-byte `HTrace` probe record emitted by Ring-0 SDT/USDT
/// probe points into per-CPU lock-free seqlock rings.
///
/// Zero padding bytes; maps bijectively onto `[u64; 8]` for wait-free atomic
/// seqlock publication and little-endian Ring-0 → Ring-3 wire transfer.
#[repr(C, align(64))]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct ProbeEvent {
    /// Hardware timestamp counter (`RDTSC`) captured at probe emission.
    pub timestamp_tsc: u64,
    /// Subject process identifier (`ProcessId.0`), or `0` for kernel-global events.
    pub pid: u64,
    /// Failure domain identifier (`DomainId.0`), or `0` when domain-unscoped.
    pub domain: u64,
    /// Stable probe identifier (see [`crate::provider::probe_id`]).
    pub probe_id: u16,
    /// Single-bit [`ProbeProvider`] mask (`u16` fits all providers).
    pub provider: u16,
    /// Logical CPU core ID (`0..MAX_CPUS`) on which the probe fired.
    pub cpu_id: u16,
    /// Provider-specific flags (e.g., `TraceLevel` for USDT or epoch low bits).
    pub flags: u16,
    /// Probe-specific argument 0.
    pub arg0: u64,
    /// Probe-specific argument 1.
    pub arg1: u64,
    /// Probe-specific argument 2.
    pub arg2: u64,
    /// Probe-specific argument 3.
    pub arg3: u64,
}

const _: () = {
    assert!(size_of::<ProbeEvent>() == PROBE_EVENT_WIRE_SIZE);
    assert!(align_of::<ProbeEvent>() == PROBE_EVENT_WIRE_SIZE);
};

impl ProbeEvent {
    /// Construct a new [`ProbeEvent`] with `timestamp_tsc = 0` and `cpu_id = 0`
    /// (stamped by Ring-0 `htrace::emit_probe` at emission time).
    #[inline]
    pub const fn new(
        provider: ProbeProvider,
        probe_id: u16,
        pid: ProcessId,
        domain: DomainId,
        args: [u64; 4],
    ) -> Self {
        let p_bytes = provider.bits().to_le_bytes();
        Self {
            timestamp_tsc: 0,
            pid: pid.get(),
            domain: domain.get(),
            probe_id,
            provider: u16::from_le_bytes([p_bytes[0], p_bytes[1]]),
            cpu_id: 0,
            flags: 0,
            arg0: args[0],
            arg1: args[1],
            arg2: args[2],
            arg3: args[3],
        }
    }

    /// Construct a new [`ProbeEvent`] allowing optional (unscoped / kernel-global)
    /// process and domain identifiers (`None` encodes as `0` on the wire).
    #[inline]
    pub const fn new_optional(
        provider: ProbeProvider,
        probe_id: u16,
        pid: Option<ProcessId>,
        domain: Option<DomainId>,
        args: [u64; 4],
    ) -> Self {
        let p_bytes = provider.bits().to_le_bytes();
        Self {
            timestamp_tsc: 0,
            pid: match pid {
                Some(p) => p.get(),
                None => 0,
            },
            domain: match domain {
                Some(d) => d.get(),
                None => 0,
            },
            probe_id,
            provider: u16::from_le_bytes([p_bytes[0], p_bytes[1]]),
            cpu_id: 0,
            flags: 0,
            arg0: args[0],
            arg1: args[1],
            arg2: args[2],
            arg3: args[3],
        }
    }

    /// Return this event's [`ProbeProvider`] bitmask.
    #[inline]
    pub const fn provider(&self) -> ProbeProvider {
        ProbeProvider::from_bits_truncate(self.provider as u32)
    }

    /// Return `true` iff this event is visible under `scope`.
    ///
    /// Unscoped events (`pid == 0` / `domain == 0`) match only `TraceScope::System`.
    #[inline]
    pub const fn matches_scope(&self, scope: TraceScope) -> bool {
        scope.matches(ProcessId::new(self.pid), DomainId::new(self.domain))
    }

    /// Pack into 8 `u64` words for atomic seqlock storage (pure safe Rust).
    #[inline]
    pub const fn to_words(&self) -> [u64; 8] {
        let meta = (self.probe_id as u64)
            | ((self.provider as u64) << 16)
            | ((self.cpu_id as u64) << 32)
            | ((self.flags as u64) << 48);
        [
            self.timestamp_tsc,
            self.pid,
            self.domain,
            meta,
            self.arg0,
            self.arg1,
            self.arg2,
            self.arg3,
        ]
    }

    /// Unpack from 8 `u64` words read consistently from a seqlock slot.
    #[inline]
    pub const fn from_words(words: [u64; 8]) -> Self {
        let mb = words[3].to_le_bytes();
        Self {
            timestamp_tsc: words[0],
            pid: words[1],
            domain: words[2],
            probe_id: u16::from_le_bytes([mb[0], mb[1]]),
            provider: u16::from_le_bytes([mb[2], mb[3]]),
            cpu_id: u16::from_le_bytes([mb[4], mb[5]]),
            flags: u16::from_le_bytes([mb[6], mb[7]]),
            arg0: words[4],
            arg1: words[5],
            arg2: words[6],
            arg3: words[7],
        }
    }

    /// Serialize into an exact 64-byte little-endian array.
    #[inline]
    pub fn to_bytes(&self) -> [u8; PROBE_EVENT_WIRE_SIZE] {
        let mut out = [0u8; PROBE_EVENT_WIRE_SIZE];
        let words = self.to_words();
        for (i, w) in words.iter().enumerate() {
            let off = i * 8;
            out[off..off + 8].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// Encode into `dst` (64 little-endian bytes), returning `Some(64)` on
    /// success or `None` if `dst.len() < PROBE_EVENT_WIRE_SIZE`.
    #[inline]
    pub fn encode_bytes(&self, dst: &mut [u8]) -> Option<usize> {
        if dst.len() < PROBE_EVENT_WIRE_SIZE {
            return None;
        }
        dst[..PROBE_EVENT_WIRE_SIZE].copy_from_slice(&self.to_bytes());
        Some(PROBE_EVENT_WIRE_SIZE)
    }

    /// Decode a 64-byte little-endian [`ProbeEvent`] from `src`, rejecting
    /// truncated slices or unknown provider bits.
    #[inline]
    pub fn decode_bytes(src: &[u8]) -> Option<Self> {
        if src.len() < PROBE_EVENT_WIRE_SIZE {
            return None;
        }
        let mut words = [0u64; 8];
        for (i, word) in words.iter_mut().enumerate() {
            let off = i * 8;
            *word = u64::from_le_bytes([
                src[off],
                src[off + 1],
                src[off + 2],
                src[off + 3],
                src[off + 4],
                src[off + 5],
                src[off + 6],
                src[off + 7],
            ]);
        }
        let evt = Self::from_words(words);
        ProbeProvider::from_bits(u32::from(evt.provider))?;
        Some(evt)
    }
}
