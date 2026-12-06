//! Memory-subsystem ABI types, structural W^X protection, regions, frames,
//! startup handoff records, and halos-private `AT_` auxv constants.
//!
//! Implements HALOS-MEMORY-SPEC v0.5.0 §4.3–§4.8, §6, §7 and EXEC-MODEL-SPEC
//! v0.5.0 §4.2–§4.3, §6.

use crate::types::{
    CapacityError, Epoch, FRAME_SIZE, MAX_START_HANDLES, RegionId, START_RECORD_MAGIC,
    START_RECORD_VERSION, VirtAddr,
};

/// Exclusive upper bound of mappable canonical x86-64 user-space virtual
/// addresses (`0x0000_0000_0000_1000..0x0000_7FFF_FFFF_F000`).
///
/// Leaves the top canonical lower-half page (`0x0000_7FFF_FFFF_F000..0x0000_8000_0000_0000`)
/// permanently unmapped as a structural CVE-2012-0217 `SYSRETQ` guard.
pub const USER_VA_LIMIT: u64 = 0x0000_7FFF_FFFF_F000;

// ── Halos-private System V auxiliary vector tags (EXEC-MODEL §6, HALOS-MEMORY §7) ──

/// Standard System V auxv terminator.
pub const AT_NULL: u64 = 0;

/// Standard System V system page size auxv entry.
pub const AT_PAGESZ: u64 = 6;

/// Halos-private auxv tag: base virtual address of the synthesized `HEAP` region.
/// Placed in `0x5800..` outside System V / Linux / illumos standard ranges.
pub const AT_HALOS_HEAP_START: u64 = 0x5800;

/// Halos-private auxv tag: usable byte length of the synthesized `HEAP` region.
pub const AT_HALOS_HEAP_LEN: u64 = 0x5801;

/// Halos-private auxv tag: number of initial handles installed at construction.
pub const AT_HALOS_HANDLE_COUNT: u64 = 0x5802;

/// Halos-private auxv tag base: initial handle `i` is carried at
/// `AT_HALOS_HANDLE_BASE + i` (encoding `(slot, kind)`).
pub const AT_HALOS_HANDLE_BASE: u64 = 0x5810;

/// Structural W^X memory protection (HALOS-MEMORY §4.4).
///
/// There is intentionally no Read-Write-Execute variant.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum Protection {
    ReadOnly = 0,
    ReadWrite = 1,
    ReadExecute = 2,
}

impl Protection {
    /// Convert a raw byte discriminant into a [`Protection`] value.
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::ReadOnly),
            1 => Some(Self::ReadWrite),
            2 => Some(Self::ReadExecute),
            _ => None,
        }
    }

    /// Returns `true` if read access is permitted (true for all variants).
    #[inline]
    pub const fn permits_read(self) -> bool {
        true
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
    /// of the rights granted by `grant` (HALOS-MEMORY §6).
    #[inline]
    pub const fn is_subset_of(self, grant: Self) -> bool {
        (!self.permits_read() || grant.permits_read())
            && (!self.permits_write() || grant.permits_write())
            && (!self.permits_exec() || grant.permits_exec())
    }
}

/// Hand-rolled orthogonal region attributes bitflags (HALOS-MEMORY §4.4).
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

/// A page-aligned, contiguous run of virtual memory (HALOS-MEMORY §4.3).
///
/// Invariant: `start` and `len` are multiples of [`FRAME_SIZE`] and
/// `start + len` does not overflow `usize`.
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

    /// Exclusive end address of this range (`start + len`, saturating if
    /// constructed bypassing [`PageRange::new`]).
    #[inline]
    pub const fn end(self) -> VirtAddr {
        VirtAddr(self.start.0.saturating_add(self.len))
    }

    /// Number of [`FRAME_SIZE`] pages covered by this range.
    #[inline]
    pub const fn page_count(self) -> usize {
        self.len / FRAME_SIZE
    }

    /// Returns `true` if the half-open intervals `[self.start, self.end)` and
    /// `[other.start, other.end)` share at least one byte.
    ///
    /// Empty ranges (`len == 0`) never overlap anything.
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

/// Position-independent reference into an arena region (HALOS-MEMORY §4.6).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct FrameRef {
    pub region: RegionId,
    pub offset: usize,
}

/// Fixed-layout header of a stackless state-machine frame (HALOS-MEMORY §4.6).
///
/// The body immediately following this header is producer-defined and opaque to
/// the kernel and runtime.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct FrameHeader {
    /// Suspension state discriminant.
    pub state: u32,
    /// Full frame size (header + body) in bytes, statically bounded.
    pub size: u32,
    /// Entry point of the state machine's poll/resume routine.
    pub poll_entry: usize,
}

/// Execution-model discriminant at the memory layer (HALOS-MEMORY §4.8).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ExecModel {
    /// Owns a persistent, guard-bounded per-process stack.
    Stackful { stack: RegionId },
    /// Live-across-suspension state is a position-independent Frame in the arena.
    Stackless { frame: FrameRef },
}

/// Schedulable context of a suspended process (HALOS-MEMORY §4.7).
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

/// Kernel-internal decoded view of a memory-bearing capability (HALOS-MEMORY §6).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MemoryGrant {
    pub region: RegionId,
    pub rights: Protection,
    pub epoch: Epoch,
}

/// Kind of initial handle granted to a process in a [`StartRecord`] (HALOS-MEMORY §7).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum HandleKind {
    /// A `MemoryGrant` over one of this process's regions.
    #[default]
    RegionGrant = 0,
    /// An IPC endpoint wired in at construction.
    Endpoint = 1,
}

impl HandleKind {
    /// Convert a raw `u32` discriminant into a [`HandleKind`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::RegionGrant),
            1 => Some(Self::Endpoint),
            _ => None,
        }
    }
}

/// One initial handle in a [`StartRecord`], named by CSpace slot index
/// (HALOS-MEMORY §7).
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

/// Fixed-layout, pointer-free startup handoff record written by the constructor
/// at the base of the `HEAP` region for stackless processes (HALOS-MEMORY §7,
/// EXEC-MODEL §4.3).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct StartRecord {
    pub magic: u32,
    pub version: u16,
    pub handle_count: u16,
    pub heap_start: u64,
    pub heap_len: u64,
    pub handles: [StartHandle; MAX_START_HANDLES],
}

impl StartRecord {
    /// Create a fresh v0.5.0 [`StartRecord`] with zero initial handles.
    #[inline]
    pub const fn new(heap_start: u64, heap_len: u64) -> Self {
        Self {
            magic: START_RECORD_MAGIC,
            version: START_RECORD_VERSION,
            handle_count: 0,
            heap_start,
            heap_len,
            handles: [StartHandle::EMPTY; MAX_START_HANDLES],
        }
    }

    /// Returns `true` if `magic`, `version`, and `handle_count` satisfy the
    /// v0.5.0 `StartRecord` contract.
    #[inline]
    pub const fn is_valid_header(&self) -> bool {
        self.magic == START_RECORD_MAGIC
            && self.version == START_RECORD_VERSION
            && (self.handle_count as usize) <= MAX_START_HANDLES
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
            && self.handles() == other.handles()
    }
}

impl Eq for StartRecord {}
