//! Cache-line-aligned 64-byte [`ProbeEvent`], wire encoding/decoding,
//! [`TraceScope`] confinement matching, and [`TraceStatus`] wire struct.

use core::mem::{align_of, size_of};

use halos_abi::syscall::cap_invoke::TRACE_STATUS_WIRE_SIZE;
use halos_abi::{DomainId, ProcessId, TraceScope};

use crate::provider::ProbeProvider;

/// Exact little-endian wire size of one [`ProbeEvent`] record in bytes (one x86_64 cache line).
pub const PROBE_EVENT_WIRE_SIZE: usize = 64;

/// Cache-line-aligned 64-byte HTrace probe record emitted by Ring-0 SDT/USDT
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
        Self {
            timestamp_tsc: 0,
            pid: pid.0,
            domain: domain.0,
            probe_id,
            provider: provider.bits() as u16,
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
    /// Sentinel `ProcessId(0)` and `DomainId(0)` targets never match.
    #[inline]
    pub const fn matches_scope(&self, scope: TraceScope) -> bool {
        scope.matches(ProcessId(self.pid), DomainId(self.domain))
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
        let meta = words[3];
        Self {
            timestamp_tsc: words[0],
            pid: words[1],
            domain: words[2],
            probe_id: meta as u16,
            provider: (meta >> 16) as u16,
            cpu_id: (meta >> 32) as u16,
            flags: (meta >> 48) as u16,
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
        ProbeProvider::from_bits(evt.provider as u32)?;
        Some(evt)
    }
}

/// Optional 24-byte status snapshot written by `cap_invoke::TRACE_CONFIGURE`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct TraceStatus {
    /// Currently active [`ProbeProvider`] bitmask.
    pub active_mask: u32,
    /// Number of online SMP CPU cores with active per-CPU trace rings.
    pub online_cpus: u32,
    /// Cumulative probe events emitted across all online CPUs since boot.
    pub total_emitted: u64,
    /// Fixed slot capacity of each per-CPU trace ring (e.g., `64`).
    pub ring_capacity_per_cpu: u64,
}

impl TraceStatus {
    /// Encode into 24 little-endian bytes (`TRACE_STATUS_WIRE_SIZE`).
    #[inline]
    pub fn encode_bytes(&self, dst: &mut [u8]) -> Option<usize> {
        if dst.len() < TRACE_STATUS_WIRE_SIZE {
            return None;
        }
        dst[0..4].copy_from_slice(&self.active_mask.to_le_bytes());
        dst[4..8].copy_from_slice(&self.online_cpus.to_le_bytes());
        dst[8..16].copy_from_slice(&self.total_emitted.to_le_bytes());
        dst[16..24].copy_from_slice(&self.ring_capacity_per_cpu.to_le_bytes());
        Some(TRACE_STATUS_WIRE_SIZE)
    }

    /// Decode a 24-byte little-endian [`TraceStatus`].
    #[inline]
    pub fn decode_bytes(src: &[u8]) -> Option<Self> {
        if src.len() < TRACE_STATUS_WIRE_SIZE {
            return None;
        }
        let active_mask = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
        ProbeProvider::from_bits(active_mask)?;
        let online_cpus = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
        let total_emitted = u64::from_le_bytes([
            src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
        ]);
        let ring_capacity_per_cpu = u64::from_le_bytes([
            src[16], src[17], src[18], src[19], src[20], src[21], src[22], src[23],
        ]);
        Some(Self {
            active_mask,
            online_cpus,
            total_emitted,
            ring_capacity_per_cpu,
        })
    }
}
