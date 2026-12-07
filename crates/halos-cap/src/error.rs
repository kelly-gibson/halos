//! Structured error types for the HALOS v0.6.0 pure slot-capability,
//! `CSpace`, and `DomainTable` layers.

use halos_abi::SyscallStatus;

/// Errors returned by kernel capability validation, atomic `CSpace`
/// transactions, `CapTransfer`, and `DomainTable` operations.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum CapError {
    /// Attenuation or rights mask does not denote valid rights for this capability kind.
    InvalidRights,
    /// Capability targets a different `ProcessId`, `RegionId`, or `VolumeId` than expected.
    TargetMismatch,
    /// Full 64-bit capability epoch does not match the live object's generation.
    StaleEpoch,
    /// Held capability rights do not cover the requested operation.
    InsufficientRights,
    /// Attempted to widen rights or policy during attenuation or child-domain derivation.
    RightsEscalation,
    /// Target domain's `DomainPolicy` ceiling forbids installing this capability
    /// (e.g., `DomainPolicy::BERTH_ZERO_PRIVILEGE` blocking `CONSTRUCT`/`DeviceIo`).
    DomainCeilingExceeded,
    /// Attempted to copy a linear (move-only) capability (`DeviceIo`, `IoQueue`,
    /// `Trace`, `SystemShutdown`).
    LinearCapCannotCopy,
    /// Attempted to re-delegate a temporary `LeaseUntilReply` capability.
    LeaseCannotDelegate,
    /// Attempted to revoke or overwrite immutable `CapSlot(0)` (`HEAP`).
    HeapSlotImmutable,
    /// `CapSlot` index lies outside `0..MAX_CSPACE_SLOTS`.
    InvalidSlot,
    /// Referenced `CapSlot` is unoccupied.
    SlotEmpty,
    /// Referenced `CapSlot` (or `LeaseUntilReply` target slot) is already occupied.
    SlotOccupied,
    /// Per-process `CSpace` has no remaining free slots.
    CSpaceFull,
    /// `CapSlot` holds a capability of a different kind than requested.
    KindMismatch,
    /// Domain is not active in [`crate::DomainTable`].
    DomainNotFound,
    /// Domain identifier is already registered as an active domain.
    DomainAlreadyExists,
    /// [`crate::DomainTable`] has reached `MAX_DOMAINS`.
    DomainTableFull,
    /// Originating or target domain (or an ancestor) has been revoked.
    DomainRevoked,
    /// Monotonic 64-bit `Epoch` counter reached `u64::MAX`.
    EpochExhausted,
    /// Bounded BFS revocation queue capacity was exceeded.
    QueueOverflow,
    /// One atomic `SlotMutation` batch targeted the same `CapSlot` more than once.
    DuplicateMutationSlot,
    /// Grant specification was malformed or inconsistent.
    InvalidGrantSpec,
    /// Target domain's `DomainPolicy.max_memory_frames` ceiling was exceeded.
    MemoryBudgetExceeded,
    /// Capability kind, rights, or lease flag violates the process's bound
    /// [`halos_abi::CSpaceLayout`] (`SENTINEL-SPEC §5.3.2`, `QA-018`).
    SchemaMismatch,
}

impl CapError {
    /// Translate a kernel-internal [`CapError`] into the corresponding ABI
    /// [`SyscallStatus`] code for crossing the syscall return boundary.
    #[inline]
    pub const fn to_syscall_status(self) -> SyscallStatus {
        match self {
            Self::InvalidRights
            | Self::TargetMismatch
            | Self::InvalidSlot
            | Self::SlotEmpty
            | Self::KindMismatch
            | Self::DomainRevoked => SyscallStatus::InvalidCapability,
            Self::StaleEpoch => SyscallStatus::StaleEpoch,
            Self::InsufficientRights
            | Self::RightsEscalation
            | Self::DomainCeilingExceeded
            | Self::LinearCapCannotCopy
            | Self::LeaseCannotDelegate
            | Self::HeapSlotImmutable => SyscallStatus::PermissionDenied,
            Self::SlotOccupied | Self::DomainAlreadyExists => SyscallStatus::AlreadyExists,
            Self::CSpaceFull
            | Self::DomainTableFull
            | Self::EpochExhausted
            | Self::QueueOverflow => SyscallStatus::CapacityExceeded,
            Self::DomainNotFound => SyscallStatus::NotFound,
            Self::DuplicateMutationSlot | Self::InvalidGrantSpec => SyscallStatus::InvalidArgument,
            Self::MemoryBudgetExceeded => SyscallStatus::OutOfMemory,
            Self::SchemaMismatch => SyscallStatus::SchemaMismatch,
        }
    }
}
