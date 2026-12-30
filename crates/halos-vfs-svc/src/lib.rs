//! HALOS v0.6.0 Production 4 `KiB` `CoW` Merkle Storage Engine (`halos-vfs-svc`,
//! `VFS-SPEC-v0_6_0.md`, `ARCH-QA-LOG QA-031`).
//!
//! Strictly `#![no_std]` and `#![forbid(unsafe_code)]`, with zero heap allocation
//! and unprivileged dependencies on `halos-abi` and `halos-hash`.
//!
//! # Architecture
//! - [`crypto`]: Table-driven Castagnoli CRC-32C (`0x82F6_3B78`) and canonical
//!   `Hasher::new_derive_key` BLAKE3 contexts (`QA-031 §2`) + constant-time `ct_eq_32`.
//! - [`merkle`]: Fixed-depth domain-separated binary Merkle tree & inclusion proofs.
//! - [`format`]: Exact 4,096-byte on-disk layouts for `SuperblockV2` (`blocks 0..=1`),
//!   `CatalogRootBlock`, `InodeLeafBlock`, `InodeInternalBlock`, `ExtentIndexBlock`
//!   (direct + depth-1 + depth-2 up to `40,976,384` B), `SnapTableBlock`, `AllocTree*`,
//!   and chained `FreedListBlock`.
//! - [`wal`]: Bounded 64-block circular append-only metadata WAL (`WalBlockV2`,
//!   `blocks 2..=65`) and metadata-only `WalDeltaOp` codecs.
//! - [`alloc`]: Two-generation shadow-safe block allocator (`checkpoint_allocated`
//!   vs `live_allocated`) enforcing zero cross-domain deduplication and
//!   zero-fill-before-release.
//! - [`device`]: Synchronous `#![forbid(unsafe_code)]` [`BlockDevice`] trait.
//! - [`engine`]: [`VfsEngine`] implementing strict 4-phase write-ahead commit,
//!   O(1) WAL tail-reclaim checkpointing, cold-boot recovery, and cryptographic scrub.
//! - [`cap`] & [`service`]: [`MountGrantTable`], pluggable [`MountCapVerifier`]
//!   (`0x25`), and [`VfsService`] authenticated over kernel-stamped 40-byte `RecvMeta`.

#![no_std]
#![forbid(unsafe_code)]

pub mod alloc;
pub mod cap;
pub mod crypto;
pub mod device;
pub mod engine;
pub mod format;
pub mod merkle;
pub mod service;
pub mod wal;

pub use halos_abi::cap::MountRights;
pub use halos_abi::storage::{
    BLK_BLOCK_SIZE, FileId, MAX_VFS_VOLUMES, SnapshotId, StorageError, VFS_MAX_INLINE_DATA,
    VFS_WRITE_TRUNCATE, VfsAdminCmd, VfsAdminReply, VfsBootMode, VfsFileStat, VfsProofStep,
    VfsRequest, VfsRequestHeader, VfsResponse, VfsResponseHeader, VfsScrubReport,
};
pub use halos_abi::types::VolumeId;

pub use alloc::{DEFAULT_MAX_BLOCKS, ShadowAllocator, ZERO_BLOCK};
pub use cap::{
    DEFAULT_MAX_GRANTS, MountCapVerifier, MountGrant, MountGrantRegistration, MountGrantTable,
};
pub use crypto::{
    CTX_ALLOC_V2, CTX_CATALOG_V2, CTX_DATA_V2, CTX_DOMAIN_V2, CTX_EXTENT_IDX_V2, CTX_FILE_V2,
    CTX_FREED_V2, CTX_INODE_INT_V2, CTX_INODE_LEAF_V2, CTX_SB_V2, CTX_SNAP_TBL_V2, CTX_WAL_V2,
    Digest, Hasher, ZERO_DIGEST, crc32c, crc32c_parts, ct_eq_32, derive_digest, hash,
    hash_data_block, hash_domain, hash_meta_block,
};
pub use device::BlockDevice;
pub use engine::{DEFAULT_MAX_FILES_PER_VOL, EngineStatus, MountReport, VfsEngine};
pub use format::{
    ALLOC_LEAF_ENTRIES, ALLOC_ROOT_MAX_LEAVES, AllocEntry, DIRECT_EXTENTS, DomainDescriptor,
    EXTENT_IDX_MAX_PTRS, EXTENT_START_BLOCK, ExtentPtr, FREED_LIST_MAX_ADDRS,
    INODE_INT_MAX_ENTRIES, INODE_LEAF_MAX_ENTRIES, InodeIntEntry, InodeRecordV2,
    LEVEL1_MAX_EXTENTS, MAX_FILE_BYTES, MAX_FILE_EXTENTS, MAX_SNAPSHOTS_PER_VOL, MIN_VOLUME_BLOCKS,
    SB_BLOCK_0, SB_BLOCK_1, SB_MAGIC, SB_VERSION, SnapshotRecordV2, SuperblockV2, WAL_BLOCK_COUNT,
    WAL_START_BLOCK, WAL_WATERMARK,
};
pub use merkle::{
    MAX_MERKLE_DEPTH, MAX_MERKLE_LEAVES, MerkleProof, ProofStep, build_proof, commit_root,
    compute_root, empty_root, verify_proof,
};
pub use service::VfsService;
pub use wal::{
    FreedExtentRef, WAL_HEADER_SIZE, WAL_INLINE_FREED_MAX, WAL_MAGIC, WAL_MAX_OPS_PER_BLOCK,
    WAL_PAYLOAD_CAP, WAL_VERSION, WalBlockHeaderV2, WalDeltaOp, decode_wal_block_v2,
    encode_wal_block_v2, wal_phys_block,
};
