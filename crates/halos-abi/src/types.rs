//! Shared unprivileged ABI newtypes and system constants (`HALOS v0.6.0`).
//!
//! Implements `SENTINEL-SPEC-v0_6_0.md §3.2`, `HALOS-MEMORY-SPEC-v0_6_0.md §2`,
//! `VFS-SPEC-v0_6_0.md §5.1`, and `ARCH-QA-LOG QA-002`.
//!
//! Sentinel `0` is structurally unrepresentable for all temporal/global IDs
//! (`Epoch`, `ProcessId`, `DomainId`, `GroupId`, `EndpointId`, `VolumeId`,
//! `ModuleId`). `Capability(u128)` and `PhysFrame` do not exist in Ring 3 ABI.

use core::num::{NonZeroU32, NonZeroU64};

/// Architectural page / physical frame size in bytes (4 KiB).
pub const FRAME_SIZE: usize = 4096;

/// System upper bound on regions in a process's region table (`HALOS-MEMORY §4.4`).
pub const MAX_REGIONS: usize = 32;

/// System upper bound on inline handles in a [`crate::memory::StartRecord`]
/// (`HALOS-MEMORY §6.3`, `ARCH-QA-LOG QA-026`).
pub const MAX_START_HANDLES: usize = 32;

/// System upper bound on `CSpace` capability slots per process (`SENTINEL §3.2`).
pub const MAX_CSPACE_SLOTS: usize = 64;

/// Slot 0 is universally reserved for a process's synthesized `HEAP` grant and
/// is immutable across `RebindCapabilities` (`SENTINEL §3.2`, `HALOS-MEMORY §5.2`).
pub const CAP_SLOT_HEAP: CapSlot = CapSlot(0);

/// Alias for [`CAP_SLOT_HEAP`] (`HALOS-MEMORY §5.2`).
pub const SLOT_SELF_HEAP: CapSlot = CAP_SLOT_HEAP;

/// Magic header identifying a valid [`crate::memory::StartRecord`] (`"HALS"`).
pub const START_RECORD_MAGIC: u32 = 0x4841_4C53;

/// Schema version of [`crate::memory::StartRecord`] for HALOS v0.6.0.
pub const START_RECORD_VERSION: u16 = 2;

/// HALOS ELF `EI_OSABI` identifier (`0x53`, ASCII `'S'` for Sentinel/HALOS).
pub const HALOS_ELF_OSABI: u8 = 0x53;

/// Standard ELF `EI_OSABI` value for System V AMD64 compatibility binaries.
pub const ELFOSABI_SYSV: u8 = 0x00;

/// NUL-terminated owner name in `.note.halos` (`PT_NOTE` / `SHT_NOTE`) records.
pub const HALOS_NOTE_NAME: &[u8] = b"HALOS\0";

/// `.note.halos` v2 orthogonal `ProgramAbi` note type (`EXEC-MODEL §2.2`, `v0.6-M3`).
pub const HALOS_NOTE_TYPE_ABI_V2: u32 = 0x4841_0002;

/// `.note.halos` v2 ABI schema version (`EXEC-MODEL §2.2`).
pub const HALOS_NOTE_ABI_V2_VERSION: u32 = 2;

/// `.note.halos` v2 declarative `CSpaceLayout` note type (`SENTINEL §3.4`, `v0.6-M3`).
pub const HALOS_NOTE_TYPE_CSPACE_SCHEMA: u32 = 0x4841_0003;

/// Constant-time equality comparison for 32-byte cryptographic digests / schema
/// hashes (`SENTINEL-SPEC §5.3.2`, `QA-018`).
///
/// Accumulates XOR differences across all 32 bytes without data-dependent early
/// returns and passes the final accumulator through `core::hint::black_box`.
#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    core::hint::black_box(diff) == 0
}

/// Error returned when appending to a fixed-capacity ABI buffer that is full.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CapacityError;

/// Monotonically advancing 64-bit lifecycle generation (`>= 1`; `SENTINEL §3.2`).
///
/// Zero sentinel is structurally unrepresentable. Full 64-bit comparison is
/// mandatory everywhere; 32-bit epoch truncation (`low32()`) is permanently deleted.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct Epoch(pub NonZeroU64);

/// Authoritative boot `Epoch` minted for root `CORE_DOMAIN` (`DomainId(1)`) by
/// `DomainTable::new().create_root(...)` (`ARCH-QA-LOG QA-026 §2`).
///
/// `DomainTable::new()` seeds `next_epoch = Epoch::INITIAL (1)` and pre-increments
/// on the first `create_root`, yielding `Epoch(2)`. Because `CORE_DOMAIN` is never
/// revoked, its handle epoch remains permanently `Epoch(2)` across cold boot and
/// every `CoreRecovery`.
pub const ROOT_CORE_DOMAIN_EPOCH: Epoch = match Epoch::INITIAL.checked_next() {
    Some(e) => e,
    None => unreachable!(),
};

/// Normative alias matching `HALOS-MEMORY-SPEC §2` and `HTRACE-SPEC §3.1`.
pub type NonZeroEpoch = Epoch;

impl Epoch {
    /// Initial generation counter (`1`).
    pub const INITIAL: Self = Self(NonZeroU64::MIN);

    /// Construct an [`Epoch`] from a raw `u64`, returning `None` if `raw == 0`.
    #[inline]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Return the underlying non-zero `u64` value (`>= 1`).
    #[inline]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Advance to the next generation, returning `None` on `u64` overflow.
    #[inline]
    pub const fn checked_next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(next) => Some(Self(next)),
            None => None,
        }
    }
}

/// Stable 1-based process identifier (`>= 1`; `SENTINEL §3.2`, `HALOS-MEMORY §2`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct ProcessId(pub NonZeroU64);

/// Normative alias matching `HTRACE-SPEC §3.1`.
pub type NonZeroPid = ProcessId;

impl ProcessId {
    /// Construct a [`ProcessId`] from a raw `u64`, returning `None` if `raw == 0`.
    #[inline]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Return the underlying non-zero `u64` value (`>= 1`).
    #[inline]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Zero-based slot index `(self.get() - 1) as usize`.
    #[inline]
    pub const fn slot_index(self) -> usize {
        usize::from_le_bytes((self.0.get() - 1).to_le_bytes())
    }
}

/// Stable 1-based failure-domain identifier (`>= 1`; `SENTINEL §3.2`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct DomainId(pub NonZeroU64);

/// Normative alias matching `HTRACE-SPEC §3.1`.
pub type NonZeroDomainId = DomainId;

impl DomainId {
    /// Construct a [`DomainId`] from a raw `u64`, returning `None` if `raw == 0`.
    #[inline]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Return the underlying non-zero `u64` value (`>= 1`).
    #[inline]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Zero-based slot index `(self.get() - 1) as usize`.
    #[inline]
    pub const fn slot_index(self) -> usize {
        usize::from_le_bytes((self.0.get() - 1).to_le_bytes())
    }
}

/// Sentinel topology process-group identifier (`>= 1`; `SENTINEL §3.2`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct GroupId(pub NonZeroU64);

impl GroupId {
    /// Construct a [`GroupId`] from a raw `u64`, returning `None` if `raw == 0`.
    #[inline]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Return the underlying non-zero `u64` value (`>= 1`).
    #[inline]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// IPC endpoint identifier (`>= 1`; `SENTINEL §3.2`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct EndpointId(pub NonZeroU64);

impl EndpointId {
    /// Construct an [`EndpointId`] from a raw `u64`, returning `None` if `raw == 0`.
    #[inline]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Return the underlying non-zero `u64` value (`>= 1`).
    #[inline]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Persistent VFS volume identifier (`>= 1`; `VFS-SPEC §5.1`, `QA-002`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct VolumeId(pub NonZeroU64);

impl VolumeId {
    /// Construct a [`VolumeId`] from a raw `u64`, returning `None` if `raw == 0`.
    #[inline]
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Return the underlying non-zero `u64` value (`>= 1`).
    #[inline]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Boot-module identifier (`>= 1`; `SENTINEL §3.2`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct ModuleId(pub NonZeroU32);

impl ModuleId {
    /// Construct a [`ModuleId`] from a raw `u32`, returning `None` if `raw == 0`.
    #[inline]
    pub const fn new(raw: u32) -> Option<Self> {
        match NonZeroU32::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Return the underlying non-zero `u32` value (`>= 1`).
    #[inline]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

/// Dense 0-based memory region slot index (`0..MAX_REGIONS`) within a single
/// `ProcessMemory.regions` array (`HALOS-MEMORY §2`, `QA-002`).
///
/// Slot `0` is valid; temporal safety is enforced by `Region.epoch: NonZeroEpoch`.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct RegionId(pub u16);

impl RegionId {
    /// Construct a validated [`RegionId`] from a raw `u64` wire/register value,
    /// returning `None` if `raw >= MAX_REGIONS`.
    #[inline]
    pub const fn from_raw_u64(raw: u64) -> Option<Self> {
        if raw < MAX_REGIONS as u64 {
            let b = raw.to_le_bytes();
            Some(Self(u16::from_le_bytes([b[0], b[1]])))
        } else {
            None
        }
    }

    /// Construct a validated [`RegionId`] from a raw `u32` wire/register value,
    /// returning `None` if `raw >= MAX_REGIONS`.
    #[inline]
    pub const fn from_raw_u32(raw: u32) -> Option<Self> {
        const MAX_U32: u32 = 32;
        const _: () = assert!(MAX_U32 as usize == MAX_REGIONS);
        if raw < MAX_U32 {
            let b = raw.to_le_bytes();
            Some(Self(u16::from_le_bytes([b[0], b[1]])))
        } else {
            None
        }
    }

    /// Returns `true` if this region index lies within `0..MAX_REGIONS`.
    #[inline]
    pub const fn is_valid(self) -> bool {
        (self.0 as usize) < MAX_REGIONS
    }

    /// Zero-based array index into `ProcessMemory.regions`.
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Opaque index into a process's kernel-held capability space (`0..MAX_CSPACE_SLOTS`;
/// `SENTINEL §3.1–§3.2`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct CapSlot(pub u32);

impl CapSlot {
    /// Returns `true` if this slot index lies within [`MAX_CSPACE_SLOTS`].
    #[inline]
    pub const fn is_valid(self) -> bool {
        (self.0 as usize) < MAX_CSPACE_SLOTS
    }

    /// Zero-based index into `CSpace`.
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Platform virtual address newtype (`HALOS-MEMORY §4.3`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct VirtAddr(pub usize);

impl VirtAddr {
    /// Returns `true` if this address is aligned to [`FRAME_SIZE`].
    #[inline]
    pub const fn is_page_aligned(self) -> bool {
        self.0.is_multiple_of(FRAME_SIZE)
    }

    /// Returns the raw address as `usize`.
    #[inline]
    pub const fn as_usize(self) -> usize {
        self.0
    }
}
