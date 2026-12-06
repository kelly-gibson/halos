//! Structured error types for the HALOS capability, CSpace, and domain layers.

use halos_abi::SyscallStatus;

/// Errors returned by kernel capability validation, CSpace management, and
/// delegation-tree operations.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum CapError {
    /// Integrity MAC verification failed (forged, corrupted, or wrong token kind).
    InvalidMac,
    /// Encoded rights byte does not denote a legal `Protection` or `CapClass`.
    InvalidRights,
    /// Capability targets a different `RegionId` or subject ID than expected.
    TargetMismatch,
    /// Capability epoch does not match the live object's generation (stale/revoked).
    StaleEpoch,
    /// Granted rights do not cover the requested operation.
    InsufficientRights,
    /// Attempted to widen rights during attenuation or child-domain derivation.
    RightsEscalation,
    /// CSpace slot index lies outside `0..MAX_CSPACE_SLOTS`.
    InvalidSlot,
    /// Referenced CSpace slot is unoccupied.
    SlotEmpty,
    /// Referenced CSpace slot is already occupied.
    SlotOccupied,
    /// Per-process CSpace has no remaining free slots.
    CSpaceFull,
    /// CSpace slot holds a capability of a different kind than requested.
    KindMismatch,
    /// Delegation domain is not active in the domain table.
    DomainNotFound,
    /// Delegation domain identifier is already registered as an active domain.
    DomainAlreadyExists,
    /// Delegation domain table has reached `MAX_CAP_DOMAINS`.
    DomainTableFull,
    /// Delegation domain (or an ancestor) has been revoked.
    DomainRevoked,
    /// Monotonic `Epoch` counter reached `u64::MAX` (`checked_next()` returned `None`).
    EpochExhausted,
    /// Bounded BFS revocation queue capacity was exceeded.
    QueueOverflow,
}

impl CapError {
    /// Translate a kernel-internal [`CapError`] into the corresponding ABI
    /// [`SyscallStatus`] code for crossing the syscall return boundary.
    #[inline]
    pub const fn to_syscall_status(self) -> SyscallStatus {
        match self {
            Self::InvalidMac
            | Self::InvalidRights
            | Self::TargetMismatch
            | Self::InvalidSlot
            | Self::SlotEmpty
            | Self::KindMismatch
            | Self::DomainRevoked => SyscallStatus::InvalidCapability,
            Self::StaleEpoch => SyscallStatus::StaleEpoch,
            Self::InsufficientRights | Self::RightsEscalation => SyscallStatus::PermissionDenied,
            Self::SlotOccupied | Self::DomainAlreadyExists => SyscallStatus::AlreadyExists,
            Self::CSpaceFull
            | Self::DomainTableFull
            | Self::EpochExhausted
            | Self::QueueOverflow => SyscallStatus::CapacityExceeded,
            Self::DomainNotFound => SyscallStatus::NotFound,
        }
    }
}
