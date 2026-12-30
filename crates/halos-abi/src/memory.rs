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

/// Top-level PML4 index reserved exclusively for Option B `CorePollStack`
/// (`HALOS-MEMORY §1, §4.7`). Always `0` when a process is not `StacklessPolling`.
pub const CORE_POLL_STACK_PML4_IDX: usize = 255;

/// Hard upper bound on stackless `PodContinuation` / `HRNEUNIT` continuation
/// payload bytes (`HALOS-MEMORY §4.8`, `SENTINEL-SPEC §5.3.1`, `QA-018`).
pub const MAX_FRAME_BYTES: usize = 4096;

/// Alias for [`MAX_FRAME_BYTES`] (`HALOS-MEMORY §4.8`).
pub const MAX_CAPTURED_FRAME_BYTES: usize = MAX_FRAME_BYTES;

/// Magic header identifying a canonical [`CapturedFrameHeader`] (`"HFRM"`).
pub const CAPTURED_FRAME_MAGIC: [u8; 4] = *b"HFRM";

/// Schema version of [`CapturedFrameHeader`] for HALOS v0.6.0 (`QA-018`).
pub const CAPTURED_FRAME_VERSION: u32 = 2;

/// Exact little-endian byte size of [`CapturedFrameHeader`] (`56` bytes; `QA-018`).
pub const CAPTURED_FRAME_HEADER_SIZE: usize = 56;

/// Maximum total wire size of a captured frame (`56 + 4096 = 4152` bytes; `QA-018`).
pub const CAPTURED_FRAME_MAX_WIRE_SIZE: usize = CAPTURED_FRAME_HEADER_SIZE + MAX_FRAME_BYTES;

/// Exact byte length of [`HalosAbiDescV2`] inside `.note.halos`
/// (`HALOS_NOTE_TYPE_ABI_V2 = 0x4841_0002`, `EXEC-MODEL-SPEC §2.2`).
pub const HALOS_ABI_DESC_V2_SIZE: usize = 44;

/// Orthogonal execution substrate axis of [`ProgramAbi`] (`EXEC-MODEL-SPEC §2.1`,
/// `SENTINEL-SPEC §5.3.1`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RuntimeSubstrate {
    /// Native `#![no_std]` Rust / HALOS ABI image (`EI_OSABI == HALOS_ELF_OSABI`).
    HalosNative = 0,
    /// Clean-room transactional `halos-rune-vm` hosting an AOT `HRNEUNIT` v2 unit.
    HalosRune = 1,
    /// Far-forward third-party static System V AMD64 ELF (`EI_OSABI == ELFOSABI_SYSV`).
    SystemVAmd64 = 2,
}

impl RuntimeSubstrate {
    /// Decode a raw `u8` discriminant (`0..=2`) into a [`RuntimeSubstrate`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::HalosNative),
            1 => Some(Self::HalosRune),
            2 => Some(Self::SystemVAmd64),
            _ => None,
        }
    }
}

/// Orthogonal stack/continuation flavour axis of [`ProgramAbi`]
/// (`EXEC-MODEL-SPEC §2.1`, `SENTINEL-SPEC §5.3.1`, `QA-018`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ExecFlavour {
    /// Borrows per-CPU `CorePollStack` during bounded `poll_step`; surviving
    /// cross-await state is a flat `PodContinuation` of `frame_bytes` verified
    /// by `schema_hash` (`0` per-process stack pages).
    Stackless {
        frame_bytes: u32,
        initial_state: u32,
        schema_hash: [u8; 32],
    },
    /// Owns a persistent guard-bounded per-process `STACK` of `stack_pages * 4096` bytes.
    Stackful { stack_pages: u32 },
}

/// Orthogonal HALOS v0.6.0 program ABI (`RuntimeSubstrate × ExecFlavour`;
/// `EXEC-MODEL-SPEC §2.1`, `SENTINEL-SPEC §5.3.1`, `QA-018`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProgramAbi {
    pub substrate: RuntimeSubstrate,
    pub flavour: ExecFlavour,
}

impl ProgramAbi {
    /// Construct a `HalosNative + Stackless` ABI descriptor.
    #[inline]
    pub const fn halos_native_stackless(
        frame_bytes: u32,
        initial_state: u32,
        schema_hash: [u8; 32],
    ) -> Self {
        Self {
            substrate: RuntimeSubstrate::HalosNative,
            flavour: ExecFlavour::Stackless {
                frame_bytes,
                initial_state,
                schema_hash,
            },
        }
    }

    /// Construct a `HalosNative + Stackful` ABI descriptor.
    #[inline]
    pub const fn halos_native_stackful(stack_pages: u32) -> Self {
        Self {
            substrate: RuntimeSubstrate::HalosNative,
            flavour: ExecFlavour::Stackful { stack_pages },
        }
    }

    /// Construct a `HalosRune + Stackless` ABI descriptor.
    #[inline]
    pub const fn halos_rune_stackless(
        frame_bytes: u32,
        initial_state: u32,
        schema_hash: [u8; 32],
    ) -> Self {
        Self {
            substrate: RuntimeSubstrate::HalosRune,
            flavour: ExecFlavour::Stackless {
                frame_bytes,
                initial_state,
                schema_hash,
            },
        }
    }

    /// Construct a `HalosRune + Stackful` ABI descriptor.
    #[inline]
    pub const fn halos_rune_stackful(stack_pages: u32) -> Self {
        Self {
            substrate: RuntimeSubstrate::HalosRune,
            flavour: ExecFlavour::Stackful { stack_pages },
        }
    }

    /// Construct a `SystemVAmd64 + Stackful` ABI descriptor.
    #[inline]
    pub const fn systemv_amd64(stack_pages: u32) -> Self {
        Self {
            substrate: RuntimeSubstrate::SystemVAmd64,
            flavour: ExecFlavour::Stackful { stack_pages },
        }
    }

    /// Returns `true` iff this ABI uses the stackless `CorePollStack` model.
    #[inline]
    pub const fn is_stackless(&self) -> bool {
        matches!(self.flavour, ExecFlavour::Stackless { .. })
    }

    /// Returns `true` iff this ABI uses a persistent per-process stack.
    #[inline]
    pub const fn is_stackful(&self) -> bool {
        matches!(self.flavour, ExecFlavour::Stackful { .. })
    }

    /// Returns `true` iff this ABI is the forbidden `(SystemVAmd64, Stackless)` combination
    /// (`EXEC-MODEL-SPEC §2.1`).
    #[inline]
    pub const fn is_forbidden_combination(&self) -> bool {
        matches!(
            (self.substrate, self.flavour),
            (RuntimeSubstrate::SystemVAmd64, ExecFlavour::Stackless { .. })
        )
    }

    /// Returns `true` iff `self` uses the policy-gated `SystemVAmd64` substrate.
    #[inline]
    pub const fn is_systemv_amd64(&self) -> bool {
        matches!(self.substrate, RuntimeSubstrate::SystemVAmd64)
    }

    /// Returns `Some((frame_bytes, initial_state, schema_hash))` for stackless ABIs.
    #[inline]
    pub const fn stackless_descriptor(&self) -> Option<(u32, u32, [u8; 32])> {
        match self.flavour {
            ExecFlavour::Stackless {
                frame_bytes,
                initial_state,
                schema_hash,
            } => Some((frame_bytes, initial_state, schema_hash)),
            ExecFlavour::Stackful { .. } => None,
        }
    }

    /// Returns `Some(stack_pages)` for stackful ABIs.
    #[inline]
    pub const fn stackful_pages(&self) -> Option<u32> {
        match self.flavour {
            ExecFlavour::Stackful { stack_pages } => Some(stack_pages),
            ExecFlavour::Stackless { .. } => None,
        }
    }

    /// Number of constructor-synthesized regions required beyond manifest
    /// `PT_LOAD` segments (`1` for stackless `HEAP`; `3 + has_tls` for stackful).
    #[inline]
    pub const fn synthesized_region_count(self, has_tls: bool) -> usize {
        if self.is_stackless() {
            1
        } else {
            3 + has_tls as usize
        }
    }

    /// Validate structural ABI invariants (`QA-018` §2):
    /// - Rejects `(SystemVAmd64, Stackless)`.
    /// - Stackless requires `frame_bytes > 0`, `<= 4096`, 8-byte aligned, non-zero `schema_hash`.
    /// - Stackful requires `stack_pages > 0`.
    pub const fn is_well_formed(&self) -> bool {
        if self.is_forbidden_combination() {
            return false;
        }
        match self.flavour {
            ExecFlavour::Stackless {
                frame_bytes,
                schema_hash,
                ..
            } => {
                if frame_bytes == 0
                    || (frame_bytes as usize) > MAX_FRAME_BYTES
                    || !(frame_bytes as usize).is_multiple_of(8)
                {
                    return false;
                }
                let mut non_zero = false;
                let mut i = 0usize;
                while i < 32 {
                    if schema_hash[i] != 0 {
                        non_zero = true;
                    }
                    i += 1;
                }
                non_zero
            }
            ExecFlavour::Stackful { stack_pages } => stack_pages > 0,
        }
    }
}

/// Frozen 44-byte `.note.halos` v2 ABI descriptor (`HALOS_NOTE_TYPE_ABI_V2 = 0x4841_0002`,
/// `EXEC-MODEL-SPEC §2.2`, `ARCH-QA-LOG QA-018`).
#[repr(C, align(4))]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct HalosAbiDescV2 {
    pub substrate: u8,
    pub flavour: u8,
    pub flags: u16,
    pub size_param: u32,
    pub initial_state: u32,
    pub schema_hash: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HalosAbiDescV2>() == HALOS_ABI_DESC_V2_SIZE);
const _: () = assert!(core::mem::align_of::<HalosAbiDescV2>() == 4);

impl HalosAbiDescV2 {
    /// Flavour discriminant for [`ExecFlavour::Stackless`].
    pub const FLAVOUR_STACKLESS: u8 = 0;
    /// Flavour discriminant for [`ExecFlavour::Stackful`].
    pub const FLAVOUR_STACKFUL: u8 = 1;

    /// Construct a `HalosAbiDescV2` for a stackless binary.
    #[inline]
    pub const fn stackless(
        substrate: RuntimeSubstrate,
        frame_bytes: u32,
        initial_state: u32,
        schema_hash: [u8; 32],
    ) -> Self {
        Self {
            substrate: substrate as u8,
            flavour: Self::FLAVOUR_STACKLESS,
            flags: 0,
            size_param: frame_bytes,
            initial_state,
            schema_hash,
        }
    }

    /// Construct a `HalosAbiDescV2` for a stackful binary.
    #[inline]
    pub const fn stackful(substrate: RuntimeSubstrate, stack_pages: u32) -> Self {
        Self {
            substrate: substrate as u8,
            flavour: Self::FLAVOUR_STACKFUL,
            flags: 0,
            size_param: stack_pages,
            initial_state: 0,
            schema_hash: [0u8; 32],
        }
    }

    /// Convert a [`ProgramAbi`] into its canonical 44-byte [`HalosAbiDescV2`].
    #[inline]
    pub const fn from_program_abi(abi: ProgramAbi) -> Self {
        match abi.flavour {
            ExecFlavour::Stackless {
                frame_bytes,
                initial_state,
                schema_hash,
            } => Self::stackless(abi.substrate, frame_bytes, initial_state, schema_hash),
            ExecFlavour::Stackful { stack_pages } => Self::stackful(abi.substrate, stack_pages),
        }
    }

    /// Encode this 44-byte descriptor into canonical little-endian bytes.
    pub fn to_le_bytes(&self) -> [u8; HALOS_ABI_DESC_V2_SIZE] {
        let mut out = [0u8; HALOS_ABI_DESC_V2_SIZE];
        out[0] = self.substrate;
        out[1] = self.flavour;
        out[2..4].copy_from_slice(&self.flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.size_param.to_le_bytes());
        out[8..12].copy_from_slice(&self.initial_state.to_le_bytes());
        out[12..44].copy_from_slice(&self.schema_hash);
        out
    }

    /// Decode a 44-byte little-endian descriptor without validating semantics.
    pub fn from_le_bytes(bytes: &[u8; HALOS_ABI_DESC_V2_SIZE]) -> Self {
        let substrate = bytes[0];
        let flavour = bytes[1];
        let flags = u16::from_le_bytes([bytes[2], bytes[3]]);
        let size_param = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let initial_state = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let mut schema_hash = [0u8; 32];
        schema_hash.copy_from_slice(&bytes[12..44]);
        Self {
            substrate,
            flavour,
            flags,
            size_param,
            initial_state,
            schema_hash,
        }
    }
}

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
    /// `PCIe` MMIO BAR (`UC + NX`; structurally excluded from `ValidatedUserSlice`).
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
    #[must_use]
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection of two attribute sets.
    #[must_use]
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

/// Canonical 56-byte header prepended to captured stackless continuation bytes
/// by `OpSelector::CaptureFrame` and verified by `ConstructAddressSpace`
/// rehydration (`EXEC-MODEL-SPEC §4.5`, `SENTINEL-SPEC §5.3.2`, `QA-018`).
///
/// Followed immediately on wire by `frame_bytes` payload bytes (`1..=4096`,
/// 8-byte aligned).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct CapturedFrameHeader {
    pub magic: [u8; 4],
    pub version: u32,
    pub prior_epoch: Epoch,
    pub resume_state: u32,
    pub frame_bytes: u32,
    pub schema_hash: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<CapturedFrameHeader>() == CAPTURED_FRAME_HEADER_SIZE);

impl CapturedFrameHeader {
    /// Construct a valid v2 [`CapturedFrameHeader`].
    #[inline]
    pub const fn new(
        prior_epoch: Epoch,
        resume_state: u32,
        frame_bytes: u32,
        schema_hash: [u8; 32],
    ) -> Self {
        Self {
            magic: CAPTURED_FRAME_MAGIC,
            version: CAPTURED_FRAME_VERSION,
            prior_epoch,
            resume_state,
            frame_bytes,
            schema_hash,
        }
    }

    /// Returns `true` iff `magic`, `version`, `frame_bytes` (`1..=4096`, 8-byte
    /// aligned), and non-zero `schema_hash` satisfy the v0.6.0 contract (`QA-018`).
    #[inline]
    pub const fn is_valid(&self) -> bool {
        let mut non_zero_hash = false;
        let mut i = 0usize;
        while i < 32 {
            if self.schema_hash[i] != 0 {
                non_zero_hash = true;
            }
            i += 1;
        }
        self.magic[0] == CAPTURED_FRAME_MAGIC[0]
            && self.magic[1] == CAPTURED_FRAME_MAGIC[1]
            && self.magic[2] == CAPTURED_FRAME_MAGIC[2]
            && self.magic[3] == CAPTURED_FRAME_MAGIC[3]
            && self.version == CAPTURED_FRAME_VERSION
            && self.frame_bytes > 0
            && (self.frame_bytes as usize) <= MAX_FRAME_BYTES
            && (self.frame_bytes as usize).is_multiple_of(8)
            && non_zero_hash
    }

    /// Total wire byte length (`CAPTURED_FRAME_HEADER_SIZE + frame_bytes`).
    #[inline]
    pub const fn total_wire_len(&self) -> usize {
        CAPTURED_FRAME_HEADER_SIZE + (self.frame_bytes as usize)
    }

    /// Encode this 56-byte header directly into canonical little-endian bytes.
    #[inline]
    pub fn to_le_bytes(&self) -> [u8; CAPTURED_FRAME_HEADER_SIZE] {
        let mut out = [0u8; CAPTURED_FRAME_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.magic);
        out[4..8].copy_from_slice(&self.version.to_le_bytes());
        out[8..16].copy_from_slice(&self.prior_epoch.get().to_le_bytes());
        out[16..20].copy_from_slice(&self.resume_state.to_le_bytes());
        out[20..24].copy_from_slice(&self.frame_bytes.to_le_bytes());
        out[24..56].copy_from_slice(&self.schema_hash);
        out
    }

    /// Decode a 56-byte little-endian header fail-closed (validating magic,
    /// version, non-zero `prior_epoch`, `frame_bytes`, and non-zero `schema_hash`).
    pub fn from_le_bytes(bytes: &[u8; CAPTURED_FRAME_HEADER_SIZE]) -> Option<Self> {
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let prior_epoch_raw = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let prior_epoch = Epoch::new(prior_epoch_raw)?;
        let resume_state = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let frame_bytes = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mut schema_hash = [0u8; 32];
        schema_hash.copy_from_slice(&bytes[24..56]);
        let hdr = Self {
            magic,
            version,
            prior_epoch,
            resume_state,
            frame_bytes,
            schema_hash,
        };
        if hdr.is_valid() { Some(hdr) } else { None }
    }
}

/// Stackless poll entry dispatch kind carried in the high 32 bits of `RDX` on
/// every `_halos_poll_entry` invocation (`EXEC-MODEL-SPEC §4.2`, `QA-018`).
///
/// Register packing: `RDX = ((poll_kind as u64) << 32) | (resume_state as u64)`.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum PollKind {
    /// First proactive state-0 poll of a cold-started process.
    Initial = 0,
    /// Wakeup from `QuiescentAwait` because `(wait_ep_mask & ready_ep_mask) != 0`.
    Ready = 1,
    /// First poll in a fresh `NonZeroEpoch` after `ConstructAddressSpace` rehydration.
    Rehydrated = 2,
}

impl PollKind {
    /// Decode a raw `u32` discriminant (`0..=2`) into a [`PollKind`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Initial),
            1 => Some(Self::Ready),
            2 => Some(Self::Rehydrated),
            _ => None,
        }
    }

    /// Pack `(self, resume_state)` into the canonical `RDX` register word.
    #[inline]
    pub const fn pack_rdx(self, resume_state: u32) -> u64 {
        ((self as u32 as u64) << 32) | (resume_state as u64)
    }

    /// Unpack `(PollKind, resume_state)` from the canonical `RDX` register word.
    #[inline]
    pub const fn unpack_rdx(rdx: u64) -> Option<(Self, u32)> {
        let b = rdx.to_le_bytes();
        let resume_state = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let kind_raw = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        match Self::from_u32(kind_raw) {
            Some(kind) => Some((kind, resume_state)),
            None => None,
        }
    }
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

/// One initial handle in a [`StartRecord`], named by `CSpace` slot index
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
const _: () = assert!(core::mem::size_of::<StartRecord>() == 288);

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
