//! Memory-subsystem ABI types, structural W^X protection, `RegionBacking`,
//! `StartRecord` v2 (`HandleKind` `0..=8`), and HALOS-private `AT_` auxv
//! constants (`HALOS-MEMORY-SPEC-v0_6_0.md §1, §4.4, §6.3`, `IOMMU-IO-SPEC §6.1`).

use crate::io::{DmaPerm, IoVa, PciBdf};
use crate::types::{
    CapacityError, Epoch, FRAME_SIZE, MAX_START_HANDLES, RegionId, START_RECORD_MAGIC,
    START_RECORD_VERSION, VirtAddr,
};

/// Minimum valid user-space virtual address (page 0 is an unmapped null guard).
pub const USER_VA_MIN: usize = FRAME_SIZE;

/// Exclusive upper bound of per-process persistent user virtual addresses
/// (`PML4[0..255]`, `0x0000_0000_0000_1000..0x0000_7F80_0000_0000`;
/// `HALOS-MEMORY-SPEC §1, §4.4`, `QA-005`).
///
/// Reserves `PML4[255]` (`0x0000_7F80_0000_0000..0x0000_7FFF_FFFF_F000`) for
/// Option B `CorePollStack` and leaves the top canonical page unmapped as a
/// structural CVE-2012-0217 `SYSRETQ` guard.
pub const USER_SPACE_VA_LIMIT: usize = 0x0000_7F80_0000_0000;

/// Alias for [`USER_SPACE_VA_LIMIT`] as `u64`.
pub const USER_VA_LIMIT: u64 = USER_SPACE_VA_LIMIT as u64;

/// Option B `CorePollStack` lower guard VA (`PML4[255]->PT[0][0]`: NOT PRESENT).
pub const CORE_POLL_GUARD_LOWER_VA: usize = 0x0000_7F80_0000_0000;

/// Option B `CorePollStack` base VA (`4 × 4 KiB` transient stack; `HALOS-MEMORY §4.7`).
pub const CORE_POLL_STACK_VA: usize = 0x0000_7F80_0000_1000;

/// Option B `CorePollStack` exclusive top VA (followed by upper guard page).
pub const CORE_POLL_STACK_TOP_VA: usize = 0x0000_7F80_0000_5000;

/// Number of 4 KiB pages in a per-CPU `CorePollStack`.
pub const CORE_POLL_STACK_PAGES: usize = 4;

// ── Halos-private System V auxiliary vector tags (`HALOS-MEMORY §6.2`) ──

/// Standard System V auxv terminator.
pub const AT_NULL: u64 = 0;

/// Standard System V system page size auxv entry.
pub const AT_PAGESZ: u64 = 6;

/// Halos-private auxv tag: base virtual address of the synthesized `HEAP` region.
pub const AT_HALOS_HEAP_START: u64 = 0x5800;

/// Halos-private auxv tag: usable byte length of the synthesized `HEAP` region.
pub const AT_HALOS_HEAP_LEN: u64 = 0x5801;

/// Halos-private auxv tag: number of initial handles installed at construction.
pub const AT_HALOS_HANDLE_COUNT: u64 = 0x5802;

/// Halos-private auxv tag base: initial handle `i` is carried at
/// `AT_HALOS_HANDLE_BASE + i` (encoding `(slot, kind)`).
pub const AT_HALOS_HANDLE_BASE: u64 = 0x5810;

/// Structural W^X hardware PTE protection (`HALOS-MEMORY §4.4`, `QA-005`).
///
/// `Protection::None` represents unmapped guard pages (`PRESENT = 0`).
/// There is intentionally no Read-Write-Execute variant.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum Protection {
    /// Unmapped guard reservation (`PRESENT = 0`). Any read, write, or fetch faults.
    None = 0,
    /// `PRESENT | USER_ACCESSIBLE | NO_EXECUTE`
    ReadOnly = 1,
    /// `PRESENT | WRITABLE | USER_ACCESSIBLE | NO_EXECUTE`
    ReadWrite = 2,
    /// `PRESENT | USER_ACCESSIBLE` (`WRITABLE = 0`, `NO_EXECUTE = 0`)
    ReadExecute = 3,
}

impl Protection {
    /// Convert a raw byte discriminant into a [`Protection`] value.
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::ReadOnly),
            2 => Some(Self::ReadWrite),
            3 => Some(Self::ReadExecute),
            _ => None,
        }
    }

    /// Returns `true` if read access is permitted (`false` for [`Self::None`]).
    #[inline]
    pub const fn permits_read(self) -> bool {
        !matches!(self, Self::None)
    }

    /// Returns `true` if write access is permitted.
    #[inline]
    pub const fn permits_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    /// Returns `true` if instruction fetch / execution is permitted.
    #[inline]
    pub const fn permits_exec(self) -> bool {
        matches!(self, Self::ReadExecute)
    }

    /// Returns `true` if the access rights represented by `self` are a subset
    /// of the rights granted by `grant` (`HALOS-MEMORY §4.4`).
    #[inline]
    pub const fn is_subset_of(self, grant: Self) -> bool {
        matches!(
            (self, grant),
            (Self::None, _)
                | (
                    Self::ReadOnly,
                    Self::ReadOnly | Self::ReadWrite | Self::ReadExecute
                )
                | (Self::ReadWrite, Self::ReadWrite)
                | (Self::ReadExecute, Self::ReadExecute)
        )
    }
}

/// Authoritative ABI classification of a `ProcessMemory` region's physical
/// backing (`IOMMU-IO-SPEC §6.1`, `HALOS-MEMORY-SPEC §4.4`, `QA-000`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RegionBacking {
    /// Normal anonymous / ELF segment RAM (eligible for `ValidatedUserSlice` copy).
    Ram,
    /// Unmapped guard reservation (`prot` MUST equal `Protection::None`).
    Guard,
    /// PCIe MMIO BAR (`UC + NX`; structurally excluded from `ValidatedUserSlice`).
    MmioBar { bdf: PciBdf, bar_index: u8 },
    /// Hardware-IOMMU-isolated DMA buffer (`FrameState::DmaPinned`, `IoVa`-bound).
    DmaPinned {
        bdf: PciBdf,
        iova_base: IoVa,
        perm: DmaPerm,
    },
    /// Kernel-mediated `IoQueue` zero-copy pool (`FrameState::IoQueuePool`).
    IoQueuePool { bdf: PciBdf },
    /// Kernel-preserved `TopologyStateRegion` (`FrameState::KernelStatic`);
    /// PTEs unmapped on Core fault without freeing its 33 physical frames.
    TopologyState,
}

/// Hand-rolled orthogonal region attributes bitflags (`HALOS-MEMORY §4.4`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct RegionAttrs(u32);

impl RegionAttrs {
    pub const NONE: Self = Self(0);
    pub const SHARED: Self = Self(1 << 0);
    pub const STACK: Self = Self(1 << 1);
    pub const IPC: Self = Self(1 << 2);
    pub const GUARD: Self = Self(1 << 3);
    pub const TLS: Self = Self(1 << 4);
    pub const HEAP: Self = Self(1 << 5);

    const ALL_BITS: u32 =
        Self::SHARED.0 | Self::STACK.0 | Self::IPC.0 | Self::GUARD.0 | Self::TLS.0 | Self::HEAP.0;

    /// Bitwise union of every defined [`RegionAttrs`] flag.
    pub const ALL_KNOWN: Self = Self(Self::ALL_BITS);

    /// Returns `true` if all bits in `other` are present in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Bitwise union of two attribute sets.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection of two attribute sets.
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns `true` if no attribute flags are set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns the raw underlying `u32` bit representation.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Construct from raw bits, silently discarding any unknown bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL_BITS)
    }

    /// Construct from raw bits, returning `None` if any unknown bits are set.
    #[inline]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL_BITS) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }
}

/// A page-aligned, contiguous run of virtual memory (`HALOS-MEMORY §4.3`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct PageRange {
    pub start: VirtAddr,
    pub len: usize,
}

impl PageRange {
    /// Construct a validated [`PageRange`], verifying that both `start` and
    /// `len` are page-aligned and that `start + len` does not wrap.
    #[inline]
    pub const fn new(start: VirtAddr, len: usize) -> Option<Self> {
        if !start.is_page_aligned() || !len.is_multiple_of(FRAME_SIZE) {
            return None;
        }
        if start.0.checked_add(len).is_none() {
            return None;
        }
        Some(Self { start, len })
    }

    /// Exclusive end address of this range (`start + len`, saturating).
    #[inline]
    pub const fn end(self) -> VirtAddr {
        VirtAddr(self.start.0.saturating_add(self.len))
    }

    /// Number of [`FRAME_SIZE`] pages covered by this range.
    #[inline]
    pub const fn page_count(self) -> usize {
        self.len / FRAME_SIZE
    }

    /// Returns `true` if `[self.start, self.end)` and `[other.start, other.end)`
    /// share at least one byte. Empty ranges never overlap.
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        if self.len == 0 || other.len == 0 {
            return false;
        }
        let self_end = self.start.0.saturating_add(self.len);
        let other_end = other.start.0.saturating_add(other.len);
        self.start.0 < other_end && other.start.0 < self_end
    }
}

/// Position-independent reference into an arena region (retained through `v0.6-M2`;
/// retired in `v0.6-M3` under `QA-005` when `exec::FrameMeta` & `PodContinuation` land).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct FrameRef {
    pub region: RegionId,
    pub offset: usize,
}

/// Fixed-layout header of a stackless state-machine frame (retained through
/// `v0.6-M2`; retired into Ring-0 `exec::FrameMeta` in `v0.6-M3` per `QA-005`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct FrameHeader {
    pub state: u32,
    pub size: u32,
    pub poll_entry: usize,
}

/// Execution-model discriminant at the memory layer (retained through `v0.6-M2`;
/// upgraded to `ExecState` in `v0.6-M3` per `QA-005`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ExecModel {
    Stackful { stack: RegionId },
    Stackless { frame: FrameRef },
}

/// Schedulable context of a suspended process (retained through `v0.6-M2`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ResumeContext {
    Stackful {
        stack: RegionId,
        entry_ip: usize,
        entry_sp: usize,
    },
    Stackless {
        frame: FrameRef,
    },
}

/// Kernel-internal decoded view of a memory-bearing capability (`HALOS-MEMORY §5.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MemoryGrant {
    pub region: RegionId,
    pub rights: Protection,
    pub epoch: Epoch,
}

/// Kind of initial handle granted to a process in a [`StartRecord`] v2
/// (`HALOS-MEMORY §6.3`, `QA-000`, `QA-005`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum HandleKind {
    #[default]
    RegionGrant = 0,
    Endpoint = 1,
    ImageRead = 2,
    Authority = 3,
    DeviceIo = 4,
    IoQueue = 5,
    TraceSession = 6,
    VfsMount = 7,
    SystemShutdown = 8,
}

impl HandleKind {
    /// Convert a raw `u32` discriminant (`0..=8`) into a [`HandleKind`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::RegionGrant),
            1 => Some(Self::Endpoint),
            2 => Some(Self::ImageRead),
            3 => Some(Self::Authority),
            4 => Some(Self::DeviceIo),
            5 => Some(Self::IoQueue),
            6 => Some(Self::TraceSession),
            7 => Some(Self::VfsMount),
            8 => Some(Self::SystemShutdown),
            _ => None,
        }
    }
}

/// One initial handle in a [`StartRecord`], named by CSpace slot index
/// (`HALOS-MEMORY §6.3`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct StartHandle {
    pub slot: u32,
    pub kind: HandleKind,
}

impl StartHandle {
    /// Zero-initialized placeholder handle for unused inline array slots.
    pub const EMPTY: Self = Self {
        slot: 0,
        kind: HandleKind::RegionGrant,
    };
}

/// Fixed-layout, pointer-free `StartRecord` v2 (`160` bytes) written by the
/// constructor at the base of the `HEAP` region for stackless processes
/// (`HALOS-MEMORY §6.3`, `QA-005`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct StartRecord {
    pub magic: u32,
    pub version: u16,
    pub handle_count: u16,
    pub heap_start: u64,
    pub heap_len: u64,
    /// `0` on cold start; `prior_epoch.get()` (`>= 1`) on rehydration.
    pub rehydrated_from_epoch: u64,
    pub handles: [StartHandle; MAX_START_HANDLES],
}

const _: () = assert!(core::mem::size_of::<StartRecord>() == 32 + MAX_START_HANDLES * 8);
const _: () = assert!(core::mem::size_of::<StartRecord>() == 160);

impl StartRecord {
    /// Create a fresh v0.6.0 (`version = 2`) [`StartRecord`] with zero initial
    /// handles and cold-start `rehydrated_from_epoch = 0`.
    #[inline]
    pub const fn new(heap_start: u64, heap_len: u64) -> Self {
        Self {
            magic: START_RECORD_MAGIC,
            version: START_RECORD_VERSION,
            handle_count: 0,
            heap_start,
            heap_len,
            rehydrated_from_epoch: 0,
            handles: [StartHandle::EMPTY; MAX_START_HANDLES],
        }
    }

    /// Returns `true` if `magic`, `version`, and `handle_count` satisfy the
    /// v0.6.0 `StartRecord` v2 contract.
    #[inline]
    pub const fn is_valid_header(&self) -> bool {
        self.magic == START_RECORD_MAGIC
            && self.version == START_RECORD_VERSION
            && (self.handle_count as usize) <= MAX_START_HANDLES
    }

    /// Return the prior epoch if this record represents a rehydration (`>= 1`),
    /// or `None` on cold start (`0`).
    #[inline]
    pub const fn rehydrated_epoch(&self) -> Option<Epoch> {
        Epoch::new(self.rehydrated_from_epoch)
    }

    /// Append a handle to the inline handle table.
    pub fn push_handle(&mut self, handle: StartHandle) -> Result<(), CapacityError> {
        let idx = self.handle_count as usize;
        if idx >= MAX_START_HANDLES {
            return Err(CapacityError);
        }
        self.handles[idx] = handle;
        self.handle_count += 1;
        Ok(())
    }

    /// Active handle slice, clamped to [`MAX_START_HANDLES`].
    #[inline]
    pub fn handles(&self) -> &[StartHandle] {
        let n = (self.handle_count as usize).min(MAX_START_HANDLES);
        &self.handles[..n]
    }

    /// Strictly checked active handle slice; returns `None` if `handle_count`
    /// exceeds [`MAX_START_HANDLES`].
    #[inline]
    pub fn try_handles(&self) -> Option<&[StartHandle]> {
        let n = self.handle_count as usize;
        if n <= MAX_START_HANDLES {
            Some(&self.handles[..n])
        } else {
            None
        }
    }
}

impl PartialEq for StartRecord {
    fn eq(&self, other: &Self) -> bool {
        self.magic == other.magic
            && self.version == other.version
            && self.handle_count == other.handle_count
            && self.heap_start == other.heap_start
            && self.heap_len == other.heap_len
            && self.rehydrated_from_epoch == other.rehydrated_from_epoch
            && self.handles() == other.handles()
    }
}

impl Eq for StartRecord {}
