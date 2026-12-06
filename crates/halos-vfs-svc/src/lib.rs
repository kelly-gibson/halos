//! HALOS v0.5.0 unprivileged capability-scoped CoW Merkle storage service (`halos-vfs-svc`).
//!
//! Strictly `#![no_std]` and `#![forbid(unsafe_code)]`, with zero heap allocation
//! and unprivileged dependencies on `halos-abi` and `halos-hash` (storage is a
//! user-space service in HALOS v0.5.0, never part of the kernel TCB).
//!
//! # Architecture
//! - [`crypto`]: Branchless Castagnoli CRC-32C and shared pure-Rust BLAKE3 (`halos-hash`).
//! - [`merkle`]: Fixed-depth domain-separated binary Merkle tree with `leaf_count`-bound roots.
//! - [`cap`]: Structural [`MountRights`] and service-internal [`MountGrantTable`] keyed by
//!   unforgeable opaque `(ProcessId, CapSlot)` handles.
//! - [`store`]: Domain-scoped fixed-capacity CoW extent & snapshot store ([`DomainVolume`])
//!   with zero cross-domain deduplication, checked refcounting, retain-before-release rollback,
//!   immediate zeroing on `refcount == 0`, O(table) bulk expiry, scrubbing, and invariant auditing.
//! - [`wal`]: Zero-alloc CRC-32C framed Write-Ahead Log ([`WalLog`]) using SENTINEL §5.6.1
//!   canonical wire encoding and two-pass torn-tail recovery.
//! - [`service`]: Fixed-capacity [`VfsService`] orchestrating isolated domains, capability
//!   grants, and copy-only wire-codable IPC requests/responses ([`VfsRequest`] / [`VfsResponse`]).

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::wire::{WireCodec, WireError, WireReader, WireWriter};

pub mod cap;
pub mod crypto;
pub mod merkle;
pub mod service;
pub mod store;
pub mod wal;

pub use cap::{DEFAULT_MAX_GRANTS, MountGrant, MountGrantTable, MountRights};
pub use crypto::{Digest, Hasher, ZERO_DIGEST, crc32c, hash, hash_domain};
pub use merkle::{
    MAX_MERKLE_DEPTH, MAX_MERKLE_LEAVES, MerkleProof, ProofStep, build_proof, commit_root,
    compute_root, empty_root, verify_proof,
};
pub use service::{DEFAULT_MAX_DOMAINS, VfsRequest, VfsResponse, VfsService};
pub use store::{
    DEFAULT_BLOCK_SIZE, DEFAULT_MAX_EXTENTS, DEFAULT_MAX_FILES, DEFAULT_MAX_SNAPSHOTS,
    DomainVolume, ExtentId, FileId, InvariantError, ScrubReport, SnapshotId, file_leaf_digest,
};
pub use wal::{
    RecoveryReport, WAL_FRAME_HEADER_LEN, WAL_MAGIC, WalError, WalLog, WalOp, WalRecord,
    decode_frame, encode_frame, recover_domain, replay_committed,
};

/// Canonical error type returned by `halos-vfs-svc` operations.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum StorageError {
    /// No capability grant exists for `(ProcessId, CapSlot)`.
    InvalidCapability = 0,
    /// `CapSlot` exceeds `halos_abi::MAX_CSPACE_SLOTS`.
    InvalidSlot = 1,
    /// Target `CapSlot` already holds a grant.
    SlotOccupied = 2,
    /// Service-internal grant table is at capacity.
    GrantTableFull = 3,
    /// Target `RegionId` does not correspond to an active storage domain.
    InvalidRegion = 4,
    /// A storage domain with this `RegionId` already exists.
    DuplicateRegion = 5,
    /// Service domain table is at capacity.
    DomainTableFull = 6,
    /// Capability grant epoch does not match the domain's live epoch.
    StaleEpoch = 7,
    /// Capability rights are insufficient for the requested operation or attenuation.
    InsufficientRights = 8,
    /// Advancing the domain epoch would overflow `u64::MAX`.
    EpochOverflow = 9,
    /// Retaining an extent would overflow `u32::MAX`.
    RefcountOverflow = 10,
    /// Domain extent pool has no free slots for a novel block.
    OutOfSpace = 11,
    /// Domain live file table is at capacity.
    FileTableFull = 12,
    /// File identifier does not exist in the target live table or snapshot.
    FileNotFound = 13,
    /// Domain snapshot table is at capacity.
    SnapshotTableFull = 14,
    /// Snapshot identifier does not exist in this domain.
    SnapshotNotFound = 15,
    /// A snapshot with this identifier already exists in this domain.
    DuplicateSnapshot = 16,
    /// Caller-supplied WAL buffer cannot fit the transaction or tx_id overflowed.
    WalFull = 17,
    /// WAL frame header, checksum, or canonical payload failed validation.
    WalCorrupt = 18,
    /// Attempted to rebind a grant to an epoch older than its current epoch.
    EpochRegression = 19,
}

impl StorageError {
    /// Converts a canonical wire discriminant into [`StorageError`].
    #[inline]
    pub const fn from_u32(disc: u32) -> Option<Self> {
        match disc {
            0 => Some(Self::InvalidCapability),
            1 => Some(Self::InvalidSlot),
            2 => Some(Self::SlotOccupied),
            3 => Some(Self::GrantTableFull),
            4 => Some(Self::InvalidRegion),
            5 => Some(Self::DuplicateRegion),
            6 => Some(Self::DomainTableFull),
            7 => Some(Self::StaleEpoch),
            8 => Some(Self::InsufficientRights),
            9 => Some(Self::EpochOverflow),
            10 => Some(Self::RefcountOverflow),
            11 => Some(Self::OutOfSpace),
            12 => Some(Self::FileTableFull),
            13 => Some(Self::FileNotFound),
            14 => Some(Self::SnapshotTableFull),
            15 => Some(Self::SnapshotNotFound),
            16 => Some(Self::DuplicateSnapshot),
            17 => Some(Self::WalFull),
            18 => Some(Self::WalCorrupt),
            19 => Some(Self::EpochRegression),
            _ => None,
        }
    }
}

impl WireCodec for StorageError {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        Self::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}
