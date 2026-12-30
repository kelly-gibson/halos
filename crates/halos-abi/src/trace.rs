//! Shared `HTrace` observability capability ABI types (`TraceClass`, `TraceScope`,
//! `TraceScopeCeiling`), session configuration/notification packing
//! (`TraceSessionStatus`, `TraceNotifyBindOp`, `validate_trace_ring_pages`),
//! autonomous daemon control commands (`TraceCtrlCmd`, `TraceCtrlReply`,
//! `HtraceSymbolRecord`), and shared `u8` capability bitflags macro
//! (`HTRACE-SPEC-v0_6_0.md §3.1, §4.1–§4.2, §6.1–§6.2`, `SENTINEL-SPEC-v0_6_0.md §3.3`,
//! `ARCH-QA-LOG QA-031`).

use crate::types::{CAP_SLOT_HEAP, CapSlot, DomainId, Epoch, MAX_CSPACE_SLOTS, ProcessId};
use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

/// Minimum per-CPU trace ring size in 4 KiB pages (`64 KiB` = `1,024` `ProbeEvent` slots/CPU;
/// `HTRACE-SPEC §4.1`, `QA-031 §4b`).
pub const TRACE_RING_MIN_PAGES_PER_CPU: u16 = 16;

/// Maximum per-CPU trace ring size in 4 KiB pages (`256 KiB` = `4,096` `ProbeEvent` slots/CPU;
/// `HTRACE-SPEC §4.1`, `QA-031 §4b`).
pub const TRACE_RING_MAX_PAGES_PER_CPU: u16 = 64;

/// Default per-CPU trace ring size in 4 KiB pages selected when `ring_pages_per_cpu == 0`
/// (`HTRACE-SPEC §4.1`, `QA-031 §4b`).
pub const TRACE_RING_DEFAULT_PAGES_PER_CPU: u16 = 16;

/// Maximum valid notification watermark in `ProbeEvent` slots (`4,096` slots = `64` pages;
/// `HTRACE-SPEC §4.2`, `QA-031 §3b`).
pub const TRACE_NOTIFY_MAX_WATERMARK: u32 = 4096;

/// Bitmask of all 8 defined `ProbeProvider` bits (`0x00FF`; `HTRACE-SPEC §2`).
pub const TRACE_PROVIDER_ALL_MASK: u32 = 0x00FF;

/// Fixed little-endian byte size of canonical [`TraceSessionStatus`] (`40` B;
/// `HTRACE-SPEC §4.2`, `QA-009`).
pub const TRACE_SESSION_STATUS_WIRE_SIZE: usize = 40;

/// Maximum UTF-8 name byte length in [`HtraceSymbolRecord`] (`HTRACE-SPEC §6.2`).
pub const HTRACE_SYMBOL_MAX_NAME_LEN: usize = 39;

/// Fixed little-endian byte size of [`HtraceSymbolRecord`] (`96` B exact;
/// `HTRACE-SPEC §6.2`, `QA-031 §3b`).
pub const HTRACE_SYMBOL_RECORD_WIRE_SIZE: usize = 96;

/// IPC message tag: `Sentinel-Core` -> `services/trace-svc` control command
/// (`HTRACE-SPEC §6.1`, `QA-031 §3b`).
pub const TRACE_CTRL_TAG: u32 = 0x7A10;

/// IPC message tag: `services/trace-svc` -> `Sentinel-Core` control reply
/// (`HTRACE-SPEC §6.1`, `QA-031 §3b`).
pub const TRACE_CTRL_REPLY_TAG: u32 = 0x7A11;

/// Fixed little-endian byte size of [`TraceCtrlReply`] (`48` B exact; `QA-031 §3b`).
pub const TRACE_CTRL_REPLY_WIRE_SIZE: usize = 48;

/// Validate and normalize `ring_pages_per_cpu` (`HTRACE-SPEC §4.1`, `QA-031 §4b`):
/// - `0` => `Some(16)` (default `64 KiB` / `1,024` slots per CPU),
/// - `16 | 32 | 64` => `Some(raw)` (`64 KiB`, `128 KiB`, `256 KiB` per CPU),
/// - any other value => `None`.
#[inline]
pub const fn validate_trace_ring_pages(raw: u16) -> Option<u16> {
    match raw {
        0 => Some(TRACE_RING_DEFAULT_PAGES_PER_CPU),
        16 | 32 | 64 => Some(raw),
        _ => None,
    }
}

/// Notification binding update packed in `R9` for `cap_invoke::TRACE_SESSION_CONFIGURE (0x20)`
/// (`HTRACE-SPEC §4.2`, `QA-031 §3b`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum TraceNotifyBindOp {
    /// Leave the session's existing notification binding unchanged (`r9 == 0`).
    Keep,
    /// Clear any active notification binding (`bit 63 == 1, slot == u16::MAX, bit == 0, wm == 0`).
    Unbind,
    /// Bind watermark wakeups to `ep_slot` (`1..64`), `signal_bit` (`0..64`), and `watermark` (`1..=4096`).
    Bind {
        ep_slot: CapSlot,
        signal_bit: u8,
        watermark: u32,
    },
}

/// Pack a [`TraceNotifyBindOp`] into the canonical `R9` register word for
/// `cap_invoke::TRACE_SESSION_CONFIGURE (0x20)` (`QA-031 §3b`).
///
/// Returns `None` if `Bind` parameters violate `1 <= ep_slot < 64`, `signal_bit < 64`,
/// or `1 <= watermark <= 4096`.
#[inline]
pub const fn pack_trace_notify_bind(op: TraceNotifyBindOp) -> Option<u64> {
    match op {
        TraceNotifyBindOp::Keep => Some(0),
        TraceNotifyBindOp::Unbind => Some((1u64 << 63) | (u16::MAX as u64)),
        TraceNotifyBindOp::Bind {
            ep_slot,
            signal_bit,
            watermark,
        } => {
            if ep_slot.0 == 0
                || (ep_slot.0 as usize) >= MAX_CSPACE_SLOTS
                || signal_bit >= 64
                || watermark == 0
                || watermark > TRACE_NOTIFY_MAX_WATERMARK
            {
                return None;
            }
            Some(
                (1u64 << 63)
                    | (ep_slot.0 as u64)
                    | ((signal_bit as u64) << 16)
                    | ((watermark as u64) << 32),
            )
        }
    }
}

/// Unpack and fail-closed validate the `R9` register word for
/// `cap_invoke::TRACE_SESSION_CONFIGURE (0x20)` (`QA-031 §3b`).
#[inline]
pub const fn unpack_trace_notify_bind(r9: u64) -> Option<TraceNotifyBindOp> {
    if r9 == 0 {
        return Some(TraceNotifyBindOp::Keep);
    }
    if (r9 & (1u64 << 63)) == 0 {
        return None;
    }
    let slot_u16 = (r9 & 0xFFFF) as u16;
    let signal_bit = ((r9 >> 16) & 0xFF) as u8;
    let reserved = ((r9 >> 24) & 0xFF) as u8;
    let watermark = ((r9 >> 32) & 0x7FFF_FFFF) as u32;
    if reserved != 0 {
        return None;
    }
    if slot_u16 == u16::MAX {
        if signal_bit == 0 && watermark == 0 {
            Some(TraceNotifyBindOp::Unbind)
        } else {
            None
        }
    } else if slot_u16 >= 1
        && (slot_u16 as usize) < MAX_CSPACE_SLOTS
        && signal_bit < 64
        && watermark >= 1
        && watermark <= TRACE_NOTIFY_MAX_WATERMARK
    {
        Some(TraceNotifyBindOp::Bind {
            ep_slot: CapSlot(slot_u16 as u32),
            signal_bit,
            watermark,
        })
    } else {
        None
    }
}

/// Canonical 40-byte little-endian status snapshot written by
/// `cap_invoke::TRACE_SESSION_CONFIGURE (0x20)` (`HTRACE-SPEC-v0_6_0.md §4.2`, `QA-009`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct TraceSessionStatus {
    /// Currently active `ProbeProvider` bitmask for this session (`0x00..0x04`).
    pub session_provider_mask: u32,
    /// Number of online SMP CPU cores with active per-CPU trace rings (`0x04..0x08`).
    pub online_cpus: u32,
    /// Non-zero monotonic session epoch from `OwnedTraceSession` (`0x08..0x10`).
    pub session_epoch: u64,
    /// Fixed slot capacity of each per-CPU trace ring (`0x10..0x18`).
    pub ring_slots_per_cpu: u64,
    /// Cumulative probe events emitted into this session (`0x18..0x20`).
    pub total_emitted_session: u64,
    /// Cumulative overwrite drops observed by this session (`0x20..0x28`).
    pub total_missed_session: u64,
}

impl TraceSessionStatus {
    /// Encode into 40 little-endian bytes (`TRACE_SESSION_STATUS_WIRE_SIZE`).
    #[inline]
    pub fn encode_bytes(&self, dst: &mut [u8]) -> Option<usize> {
        if dst.len() < TRACE_SESSION_STATUS_WIRE_SIZE
            || (self.session_provider_mask & !TRACE_PROVIDER_ALL_MASK) != 0
        {
            return None;
        }
        dst[0..4].copy_from_slice(&self.session_provider_mask.to_le_bytes());
        dst[4..8].copy_from_slice(&self.online_cpus.to_le_bytes());
        dst[8..16].copy_from_slice(&self.session_epoch.to_le_bytes());
        dst[16..24].copy_from_slice(&self.ring_slots_per_cpu.to_le_bytes());
        dst[24..32].copy_from_slice(&self.total_emitted_session.to_le_bytes());
        dst[32..40].copy_from_slice(&self.total_missed_session.to_le_bytes());
        Some(TRACE_SESSION_STATUS_WIRE_SIZE)
    }

    /// Decode a 40-byte little-endian [`TraceSessionStatus`], rejecting unknown
    /// `ProbeProvider` bits outside `0x00FF`.
    #[inline]
    pub fn decode_bytes(src: &[u8]) -> Option<Self> {
        if src.len() < TRACE_SESSION_STATUS_WIRE_SIZE {
            return None;
        }
        let session_provider_mask = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
        if (session_provider_mask & !TRACE_PROVIDER_ALL_MASK) != 0 {
            return None;
        }
        let online_cpus = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
        let session_epoch = u64::from_le_bytes([
            src[8], src[9], src[10], src[11], src[12], src[13], src[14], src[15],
        ]);
        let ring_slots_per_cpu = u64::from_le_bytes([
            src[16], src[17], src[18], src[19], src[20], src[21], src[22], src[23],
        ]);
        let total_emitted_session = u64::from_le_bytes([
            src[24], src[25], src[26], src[27], src[28], src[29], src[30], src[31],
        ]);
        let total_missed_session = u64::from_le_bytes([
            src[32], src[33], src[34], src[35], src[36], src[37], src[38], src[39],
        ]);
        Some(Self {
            session_provider_mask,
            online_cpus,
            session_epoch,
            ring_slots_per_cpu,
            total_emitted_session,
            total_missed_session,
        })
    }
}

impl WireCodec for TraceSessionStatus {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if (self.session_provider_mask & !TRACE_PROVIDER_ALL_MASK) != 0 {
            return Err(WireError::InvalidFlags(self.session_provider_mask));
        }
        w.write_u32(self.session_provider_mask)?;
        w.write_u32(self.online_cpus)?;
        w.write_u64(self.session_epoch)?;
        w.write_u64(self.ring_slots_per_cpu)?;
        w.write_u64(self.total_emitted_session)?;
        w.write_u64(self.total_missed_session)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let session_provider_mask = r.read_u32()?;
        if (session_provider_mask & !TRACE_PROVIDER_ALL_MASK) != 0 {
            return Err(WireError::InvalidFlags(session_provider_mask));
        }
        Ok(Self {
            session_provider_mask,
            online_cpus: r.read_u32()?,
            session_epoch: r.read_u64()?,
            ring_slots_per_cpu: r.read_u64()?,
            total_emitted_session: r.read_u64()?,
            total_missed_session: r.read_u64()?,
        })
    }
}

/// Canonical 96-byte process/topology symbol record shared between
/// `TraceCtrlCmd::RegisterSymbol` and `HTRACE02` `TopologySymbolBatch (0x05)`
/// (`HTRACE-SPEC §6.2`, `QA-031 §3b`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct HtraceSymbolRecord {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainId,
    pub name_len: u8,
    pub name_utf8: [u8; HTRACE_SYMBOL_MAX_NAME_LEN],
    pub image_blake3: [u8; 32],
}

impl HtraceSymbolRecord {
    /// Construct a validated [`HtraceSymbolRecord`] from a UTF-8 service/process name.
    ///
    /// Returns `None` if `name.len() > HTRACE_SYMBOL_MAX_NAME_LEN`.
    pub fn new(
        pid: ProcessId,
        epoch: Epoch,
        domain: DomainId,
        name: &str,
        image_blake3: [u8; 32],
    ) -> Option<Self> {
        let bytes = name.as_bytes();
        if bytes.len() > HTRACE_SYMBOL_MAX_NAME_LEN {
            return None;
        }
        let Ok(name_len) = u8::try_from(bytes.len()) else {
            return None;
        };
        let mut name_utf8 = [0u8; HTRACE_SYMBOL_MAX_NAME_LEN];
        name_utf8[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            pid,
            epoch,
            domain,
            name_len,
            name_utf8,
            image_blake3,
        })
    }

    /// Return the active UTF-8 name slice if well-formed (length `<= 39`, valid UTF-8,
    /// zero-padded tail).
    #[inline]
    pub fn name_str(&self) -> Option<&str> {
        let len = usize::from(self.name_len);
        if len > HTRACE_SYMBOL_MAX_NAME_LEN {
            return None;
        }
        if self.name_utf8[len..].iter().any(|&b| b != 0) {
            return None;
        }
        core::str::from_utf8(&self.name_utf8[..len]).ok()
    }
}

impl WireCodec for HtraceSymbolRecord {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if self.name_str().is_none() {
            return Err(WireError::InvalidFlags(u32::from(self.name_len)));
        }
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        self.domain.encode(w)?;
        w.write_u8(self.name_len)?;
        w.write_bytes(&self.name_utf8)?;
        w.write_bytes(&self.image_blake3)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let pid = ProcessId::decode(r)?;
        let epoch = Epoch::decode(r)?;
        let domain = DomainId::decode(r)?;
        let name_len = r.read_u8()?;
        let name_utf8 = r.read_bytes::<HTRACE_SYMBOL_MAX_NAME_LEN>()?;
        let image_blake3 = r.read_bytes::<32>()?;
        let rec = Self {
            pid,
            epoch,
            domain,
            name_len,
            name_utf8,
            image_blake3,
        };
        if rec.name_str().is_none() {
            return Err(WireError::InvalidFlags(u32::from(name_len)));
        }
        Ok(rec)
    }
}

/// Authenticated control command sent over `ctrl_ep` (`CapSlot(4)`) to autonomous
/// `services/trace-svc` (`HTRACE-SPEC §6.1`, `QA-031 §3b`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum TraceCtrlCmd {
    /// Hot-swap active `UnitKind::TraceProbe` unit from `unit_cap_slot` (`ImageRead`).
    HotSwapUnit { unit_cap_slot: CapSlot },
    /// Immediately flush pending `ProbeEventBatch` and `AggSnapshotBatch` frames.
    FlushNow,
    /// Update `TraceSession` `provider_mask` via `TRACE_SESSION_CONFIGURE (0x20)`.
    SetProviderMask { provider_mask: u32 },
    /// Register a process/topology symbol for emission in `TopologySymbolBatch (0x05)`.
    RegisterSymbol(HtraceSymbolRecord),
}

impl WireCodec for TraceCtrlCmd {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::HotSwapUnit { unit_cap_slot } => {
                if unit_cap_slot == CAP_SLOT_HEAP || !unit_cap_slot.is_valid() {
                    return Err(WireError::InvalidFlags(unit_cap_slot.0));
                }
                w.write_u32(1)?;
                unit_cap_slot.encode(w)
            }
            Self::FlushNow => w.write_u32(2),
            Self::SetProviderMask { provider_mask } => {
                if (provider_mask & !TRACE_PROVIDER_ALL_MASK) != 0 {
                    return Err(WireError::InvalidFlags(provider_mask));
                }
                w.write_u32(3)?;
                w.write_u32(provider_mask)
            }
            Self::RegisterSymbol(rec) => {
                w.write_u32(4)?;
                rec.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            1 => {
                let unit_cap_slot = CapSlot::decode(r)?;
                if unit_cap_slot == CAP_SLOT_HEAP || !unit_cap_slot.is_valid() {
                    return Err(WireError::InvalidFlags(unit_cap_slot.0));
                }
                Ok(Self::HotSwapUnit { unit_cap_slot })
            }
            2 => Ok(Self::FlushNow),
            3 => {
                let provider_mask = r.read_u32()?;
                if (provider_mask & !TRACE_PROVIDER_ALL_MASK) != 0 {
                    return Err(WireError::InvalidFlags(provider_mask));
                }
                Ok(Self::SetProviderMask { provider_mask })
            }
            4 => Ok(Self::RegisterSymbol(HtraceSymbolRecord::decode(r)?)),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

/// Canonical 48-byte little-endian reply returned by `services/trace-svc` for
/// [`TraceCtrlCmd`] (`QA-031 §3b`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct TraceCtrlReply {
    pub status: u32,
    pub active_provider_mask: u32,
    pub frames_flushed: u64,
    pub active_unit_blake3: [u8; 32],
}

impl WireCodec for TraceCtrlReply {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if (self.active_provider_mask & !TRACE_PROVIDER_ALL_MASK) != 0 {
            return Err(WireError::InvalidFlags(self.active_provider_mask));
        }
        w.write_u32(self.status)?;
        w.write_u32(self.active_provider_mask)?;
        w.write_u64(self.frames_flushed)?;
        w.write_bytes(&self.active_unit_blake3)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let status = r.read_u32()?;
        let active_provider_mask = r.read_u32()?;
        if (active_provider_mask & !TRACE_PROVIDER_ALL_MASK) != 0 {
            return Err(WireError::InvalidFlags(active_provider_mask));
        }
        let frames_flushed = r.read_u64()?;
        let active_unit_blake3 = r.read_bytes::<32>()?;
        Ok(Self {
            status,
            active_provider_mask,
            frames_flushed,
            active_unit_blake3,
        })
    }
}

/// Generate the standard `const fn` bitflags helper methods (`bits`, `from_bits`,
/// `from_bits_truncate`, `contains`, `is_subset_of`, `union`, `intersection`,
/// `difference`, `is_empty`) for a `#[repr(transparent)] struct T(pub u8)` that
/// defines `pub const ALL: Self`.
#[doc(hidden)]
#[macro_export]
macro_rules! impl_u8_bitflags {
    ($ty:ty) => {
        impl $ty {
            /// Returns the raw underlying `u8` bitmask.
            #[inline]
            pub const fn bits(self) -> u8 {
                self.0
            }

            /// Construct from a raw `u8` bitmask, rejecting any undefined bits outside [`Self::ALL`].
            #[inline]
            pub const fn from_bits(bits: u8) -> Option<Self> {
                if (bits & Self::ALL.0) != bits {
                    None
                } else {
                    Some(Self(bits))
                }
            }

            /// Construct from a raw `u8` bitmask, truncating any undefined bits.
            #[inline]
            pub const fn from_bits_truncate(bits: u8) -> Self {
                Self(bits & Self::ALL.0)
            }

            /// Returns `true` if every flag bit in `other` is set in `self`.
            #[inline]
            pub const fn contains(self, other: Self) -> bool {
                (self.0 & other.0) == other.0
            }

            /// Returns `true` if `self` is a subset of `grant` (monotonic attenuation check).
            #[inline]
            pub const fn is_subset_of(self, grant: Self) -> bool {
                grant.contains(self)
            }

            /// Bitwise union of two rights sets.
            #[must_use]
            #[inline]
            pub const fn union(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }

            /// Bitwise intersection of two rights sets.
            #[must_use]
            #[inline]
            pub const fn intersection(self, other: Self) -> Self {
                Self(self.0 & other.0)
            }

            /// Bitwise set difference (`self \ other`).
            #[must_use]
            #[inline]
            pub const fn difference(self, other: Self) -> Self {
                Self(self.0 & !other.0)
            }

            /// Returns `true` if no rights bits are set.
            #[inline]
            pub const fn is_empty(self) -> bool {
                self.0 == 0
            }
        }
    };
}

/// Hand-rolled `const fn` capability rights bitflags for `HTrace` observability
/// (`READ_RING`, `CONFIGURE`; `HTRACE-SPEC-v0_6_0.md §4`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct TraceClass(pub u8);

impl TraceClass {
    /// Empty `HTrace` rights set (authorises nothing).
    pub const NONE: Self = Self(0);
    /// Drain scope-confined `ProbeEvent` records from the session's per-CPU trace rings.
    pub const READ_RING: Self = Self(1 << 0);
    /// Enable/disable providers on this session's `provider_mask`.
    pub const CONFIGURE: Self = Self(1 << 1);
    /// All defined `HTrace` capability rights (`READ_RING | CONFIGURE`).
    pub const ALL: Self = Self(0x03);
}

impl_u8_bitflags!(TraceClass);

/// Maximum `HTrace` observation scope ceiling permitted for a failure domain
/// (`SENTINEL-SPEC-v0_6_0.md §3.3`, `HTRACE-SPEC-v0_6_0.md §4.1`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub enum TraceScopeCeiling {
    #[default]
    None = 0,
    OwnDomain = 1,
    System = 2,
}

impl TraceScopeCeiling {
    /// Decode a raw `u8` discriminant into a [`TraceScopeCeiling`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::OwnDomain),
            2 => Some(Self::System),
            _ => None,
        }
    }

    /// Returns `true` if `self` does not exceed `parent`.
    #[inline]
    pub const fn is_subset_of(self, parent: Self) -> bool {
        (self as u8) <= (parent as u8)
    }
}

/// Confinement scope carried inside a `KernelCap::Trace` (`OwnedTraceSession`)
/// (`HTRACE-SPEC-v0_6_0.md §3.1`).
///
/// Sentinel `0` targets are structurally unrepresentable because `ProcessId`
/// and `DomainId` wrap `NonZeroU64`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum TraceScope {
    /// System-wide visibility across all processes, domains, and hardware IRQ/IOMMU events.
    System,
    /// Strictly confined to events where `event.pid == Some(target_pid)`.
    Process(ProcessId),
    /// Strictly confined to events where `event.domain == Some(target_domain)`.
    Domain(DomainId),
}

impl TraceScope {
    /// Returns `true` iff an event attributed to `(pid, domain)` is visible under this scope.
    ///
    /// Kernel-unscoped hardware events (`pid == None` / `domain == None`) match
    /// exclusively under [`TraceScope::System`].
    #[inline]
    pub const fn matches(self, pid: Option<ProcessId>, domain: Option<DomainId>) -> bool {
        match self {
            Self::System => true,
            Self::Process(target) => match pid {
                Some(p) => p.get() == target.get(),
                None => false,
            },
            Self::Domain(target) => match domain {
                Some(d) => d.get() == target.get(),
                None => false,
            },
        }
    }
}

// ── WireCodec implementations ──

impl WireCodec for TraceClass {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if Self::from_bits(self.0).is_none() {
            return Err(WireError::InvalidFlags(u32::from(self.0)));
        }
        w.write_u8(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let bits = r.read_u8()?;
        Self::from_bits(bits).ok_or(WireError::InvalidFlags(u32::from(bits)))
    }
}

impl WireCodec for TraceScopeCeiling {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u8(*self as u8)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw = r.read_u8()?;
        Self::from_u8(raw).ok_or(WireError::InvalidDiscriminant(u32::from(raw)))
    }
}

impl WireCodec for TraceScope {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Self::System => w.write_u32(0),
            Self::Process(pid) => {
                w.write_u32(1)?;
                pid.encode(w)
            }
            Self::Domain(dom) => {
                w.write_u32(2)?;
                dom.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::System),
            1 => Ok(Self::Process(ProcessId::decode(r)?)),
            2 => Ok(Self::Domain(DomainId::decode(r)?)),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}
