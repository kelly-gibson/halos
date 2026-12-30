//! Structured error types for the HALOS v0.6.0 kernel memory subsystem and
//! zero-writable-instant W^X atomic constructor primitive.

use halos_abi::{Epoch, ProcessId, RegionId, SyscallStatus, VirtAddr};
use halos_cap::CapError;
use halos_kmem::PhysFrameId;

/// Errors returned by [`crate::PageMapper`], [`crate::AddressSpace`],
/// [`crate::ProcessMemory`], and [`crate::construct_address_space`].
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum MemError {
    /// Physical frame allocator returned `None` (physical memory exhaustion).
    OutOfFrames,
    /// Virtual address space monotonic cursor could not satisfy a reservation.
    VirtualSpaceExhausted,
    /// Page-mapper backing table reached its fixed mapping capacity.
    MapperCapacityExceeded,
    /// Page-mapper received an invalid or out-of-range physical frame coordinate.
    InvalidFrame(PhysFrameId),
    /// Frame read/write `(offset, len)` exceeded `FRAME_SIZE`.
    FrameOffsetOutOfBounds,
    /// Attempted to map a page with `Protection::None` (guard pages must stay unmapped).
    InvalidProtection,
    /// Expected a `FRAME_SIZE`-aligned virtual address.
    UnalignedAddress(VirtAddr),
    /// Attempted to map a virtual page that is already mapped.
    AlreadyMapped(VirtAddr),
    /// Referenced a virtual address that is not mapped in the address space.
    UnmappedAddress(VirtAddr),
    /// Attempted to write to a mapped page whose protection does not permit writes.
    WriteToNonWritablePage(VirtAddr),
    /// Arithmetic overflow computing a virtual address, byte length, or page ceiling.
    AddressOverflow,
    /// Virtual address lies outside canonical user-space bounds (`[USER_VA_MIN, USER_SPACE_VA_LIMIT)`).
    InvalidVirtualAddress(u64),
    /// Manifest `(pid, epoch)` does not match the `ConstructRequest` identity.
    ManifestIdentityMismatch,
    /// `ResourceBudget` violates system constraints (`max_regions` or `arena_bytes`).
    InvalidBudget,
    /// Manifest `segment_count` exceeds `MAX_SEGMENTS`.
    SegmentCountOverflow,
    /// Manifest `relocation_count` exceeds `MAX_RELOCATIONS`.
    RelocationCountOverflow,
    /// Manifest declares zero loadable segments.
    EmptySegments,
    /// Manifest segment count plus synthesized regions exceeds `min(MAX_REGIONS, budget.max_regions)`.
    RegionLimitExceeded,
    /// Manifest segment at `index` violates `mem_size > 0 && file_size <= mem_size` or overflows.
    InvalidSegment { index: usize },
    /// Manifest segment `source_offset + file_size` exceeds `image_bytes.len()`.
    SourceOutOfBounds { index: usize },
    /// Two loadable segments overlap after page alignment.
    OverlappingSegments { first: usize, second: usize },
    /// Manifest `entry_point` does not lie inside any `ReadExecute` segment's `file_size` range.
    InvalidEntryPoint(u64),
    /// Manifest targets a dormant or unsupported `ProgramAbi` (e.g. `SystemVAmd64` when disabled).
    UnsupportedAbi,
    /// `PT_TLS` template present on a stackless image (`SENTINEL-SPEC §5.4`, `HALOS-MEMORY §6.1`).
    TlsForbiddenInStackless,
    /// Stackless `frame_bytes` or captured frame header is malformed/invalid.
    InvalidRootFrame,
    /// Rehydration `CapturedFrameHeader` `schema_hash` or `frame_bytes` does not
    /// match the target manifest's `.note.halos` v2 descriptor (`QA-018` §2).
    FrameSchemaMismatch,
    /// Manifest `CSpace` schema note is missing (for `HalosNative`/`HalosRune`) or malformed.
    InvalidCSpaceLayout,
    /// Attempted to park a `ValidatedUserSliceMut` backed by the core-local
    /// `CorePollStack` (`PML4[255]`, `QA-018` §4).
    CorePollStackCannotPark,
    /// Caller-supplied output buffer for stackless `Frame` capture is smaller than
    /// `CAPTURED_FRAME_HEADER_SIZE + frame_bytes`.
    FrameBufferTooSmall,
    /// Synthesized `HEAP` arena is too small for `StartRecord` v2 + root `Frame` + positive heap tail.
    ArenaTooSmall,
    /// Stackful `stack.size` is zero, exceeds `budget.stack_bytes`, or cannot fit initial stack image.
    InvalidStackSize,
    /// TLS template violates `mem_size > 0`, `file_size <= mem_size`, alignment, or image bounds.
    InvalidTls,
    /// Relocation arithmetic overflowed or underflowed `u64`.
    RelocationOverflow { index: usize },
    /// Relocation target `[at_virt_addr, at_virt_addr + 8)` does not lie wholly
    /// within a single `SegmentPerms::ReadWrite` or `SegmentPerms::RelRo` segment
    /// (`NO-TEXT-RELOC-EVER`, `SENTINEL-SPEC §5.4`, `HALOS-MEMORY §6.1`).
    TextRelocationForbidden { index: usize },
    /// Initial handle count exceeded `MAX_START_HANDLES`.
    TooManyHandles,
    /// Capability validation or `CSpace` binding failed.
    Cap(CapError),
    /// Referenced `RegionId` does not exist in the process's region table.
    RegionNotFound(RegionId),
    /// Attempted to access or grant a `GUARD` region.
    GuardRegionAccess(RegionId),
    /// Process memory table has reached `MAX_PROCS` capacity.
    ProcessTableFull,
    /// A live process with this `ProcessId` is already committed in the table.
    ProcessAlreadyExists(ProcessId),
    /// No live process exists with this `ProcessId`.
    ProcessNotFound(ProcessId),
    /// Supplied `Epoch` does not match the live process's current `Epoch`.
    EpochMismatch { expected: Epoch, found: Epoch },
    /// Attempted to construct a process with a retired epoch below the slot's next generation.
    StaleEpoch { expected_min: Epoch, found: Epoch },
    /// Monotonic `Epoch` counter reached `u64::MAX`.
    EpochExhausted,
    /// Provided address-space bounds (`next_base`, `limit`) are invalid.
    InvalidAddressSpaceBounds,
    /// Fixed or synthesized region table in `AddressSpace` is full.
    AddressSpaceRegionsFull,
    /// User slice length spans more than `MAX_VALIDATED_SLICE_PAGES` 4 KiB pages.
    SliceTooLarge,
    /// User slice targets non-RAM backing (`Guard`, `MmioBar`, `DmaPinned`,
    /// `IoQueuePool`, or `TopologyState`), or straddles outside a single RAM region.
    NonRamSliceAccess,
    /// Two mutable user output slices passed to a multi-output syscall overlap.
    OverlappingUserSlices,
    /// `TopologyStateRegion` header or bank BLAKE3 digest failed verification (`SyscallStatus::IntegrityError`).
    TopologyIntegrityError,
    /// `CommitTopologyRegion` targeted the active bank or a non-monotonic `commit_seq`.
    InvalidTopologyCommit,
}

impl From<CapError> for MemError {
    #[inline]
    fn from(err: CapError) -> Self {
        Self::Cap(err)
    }
}

impl MemError {
    /// Map a kernel-internal [`MemError`] onto the ABI [`SyscallStatus`] code.
    #[inline]
    pub const fn to_syscall_status(self) -> SyscallStatus {
        match self {
            Self::OutOfFrames | Self::VirtualSpaceExhausted => SyscallStatus::OutOfMemory,
            Self::MapperCapacityExceeded
            | Self::SegmentCountOverflow
            | Self::RelocationCountOverflow
            | Self::RegionLimitExceeded
            | Self::TooManyHandles
            | Self::ProcessTableFull
            | Self::EpochExhausted
            | Self::AddressSpaceRegionsFull
            | Self::FrameBufferTooSmall => SyscallStatus::CapacityExceeded,
            Self::ProcessAlreadyExists(_) | Self::AlreadyMapped(_) => SyscallStatus::AlreadyExists,
            Self::ProcessNotFound(_) | Self::RegionNotFound(_) => SyscallStatus::NotFound,
            Self::EpochMismatch { .. } | Self::StaleEpoch { .. } => SyscallStatus::StaleEpoch,
            Self::GuardRegionAccess(_)
            | Self::WriteToNonWritablePage(_)
            | Self::TextRelocationForbidden { .. } => SyscallStatus::PermissionDenied,
            Self::FrameSchemaMismatch | Self::InvalidCSpaceLayout => SyscallStatus::SchemaMismatch,
            Self::TopologyIntegrityError => SyscallStatus::IntegrityError,
            Self::Cap(cap_err) => cap_err.to_syscall_status(),
            Self::InvalidFrame(_)
            | Self::FrameOffsetOutOfBounds
            | Self::InvalidProtection
            | Self::UnalignedAddress(_)
            | Self::UnmappedAddress(_)
            | Self::AddressOverflow
            | Self::InvalidVirtualAddress(_)
            | Self::ManifestIdentityMismatch
            | Self::InvalidBudget
            | Self::EmptySegments
            | Self::InvalidSegment { .. }
            | Self::SourceOutOfBounds { .. }
            | Self::OverlappingSegments { .. }
            | Self::InvalidEntryPoint(_)
            | Self::UnsupportedAbi
            | Self::TlsForbiddenInStackless
            | Self::InvalidRootFrame
            | Self::CorePollStackCannotPark
            | Self::ArenaTooSmall
            | Self::InvalidStackSize
            | Self::InvalidTls
            | Self::RelocationOverflow { .. }
            | Self::InvalidAddressSpaceBounds
            | Self::SliceTooLarge
            | Self::NonRamSliceAccess
            | Self::OverlappingUserSlices
            | Self::InvalidTopologyCommit => SyscallStatus::InvalidArgument,
        }
    }
}
