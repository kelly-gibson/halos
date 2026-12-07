//! Domain-scoped fixed-capacity CoW extent & snapshot store.
//!
//! Each [`DomainVolume`] belongs to exactly ONE `(RegionId, Epoch)` failure
//! domain with its own isolated extent pool, live file table, and snapshot
//! table — there is ZERO cross-domain deduplication or shared physical pool.

use halos_abi::types::{Epoch, RegionId};
use halos_abi::wire::{WireCodec, WireError, WireReader, WireWriter};

use crate::StorageError;
use crate::crypto::{Digest, ZERO_DIGEST, hash, hash_domain};
use crate::merkle::{MerkleProof, build_proof, compute_root};

/// Default block payload size in bytes.
pub const DEFAULT_BLOCK_SIZE: usize = 64;
/// Default per-domain extent pool capacity.
pub const DEFAULT_MAX_EXTENTS: usize = 64;
/// Default per-domain live file table capacity.
pub const DEFAULT_MAX_FILES: usize = 16;
/// Default per-domain snapshot table capacity.
pub const DEFAULT_MAX_SNAPSHOTS: usize = 4;

/// Domain-separation tag binding a `FileId` and extent digest into a Merkle leaf.
pub const TAG_FILE_LEAF: u8 = 0x10;

/// Logical file identifier within a domain.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct FileId(pub u32);

/// Extent slot index within a single [`DomainVolume`].
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct ExtentId(pub u16);

/// Snapshot identifier within a single [`DomainVolume`].
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct SnapshotId(pub u16);

impl WireCodec for FileId {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self(r.read_u32()?))
    }
}

impl WireCodec for ExtentId {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u16(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self(r.read_u16()?))
    }
}

impl WireCodec for SnapshotId {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u16(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self(r.read_u16()?))
    }
}

/// Computes the canonical Merkle leaf digest for a `(FileId, extent_digest)` mapping.
#[must_use]
pub const fn file_leaf_digest(file_id: FileId, extent_digest: &Digest) -> Digest {
    let id_bytes = file_id.0.to_le_bytes();
    hash_domain(TAG_FILE_LEAF, &[&id_bytes, extent_digest])
}

/// Integrity audit summary produced by [`DomainVolume::scrub`].
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct ScrubReport {
    /// Total live extents (`refcount > 0`) checked.
    pub checked_extents: u32,
    /// Number of live extents whose payload BLAKE3 diverged from its stored digest.
    pub corrupt_extents: u32,
    /// Lowest-index corrupt extent observed, if any.
    pub first_corrupt: Option<ExtentId>,
    /// `true` iff the live file tree's recomputed data-hash Merkle root matches its digest root.
    pub live_root_ok: bool,
    /// Number of snapshots whose recomputed data-hash Merkle root diverged from its stored root.
    pub corrupt_snapshots: u32,
}

impl ScrubReport {
    /// Returns `true` iff zero corruption was detected across live extents, live root, and snapshots.
    #[inline]
    pub const fn is_clean(&self) -> bool {
        self.corrupt_extents == 0 && self.live_root_ok && self.corrupt_snapshots == 0
    }
}

impl WireCodec for ScrubReport {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.checked_extents)?;
        w.write_u32(self.corrupt_extents)?;
        w.write_option(&self.first_corrupt)?;
        w.write_u8(u8::from(self.live_root_ok))?;
        w.write_u32(self.corrupt_snapshots)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let checked_extents = r.read_u32()?;
        let corrupt_extents = r.read_u32()?;
        let first_corrupt = r.read_option()?;
        let live_root_ok = match r.read_u8()? {
            0 => false,
            1 => true,
            other => return Err(WireError::InvalidDiscriminant(u32::from(other))),
        };
        let corrupt_snapshots = r.read_u32()?;
        Ok(Self {
            checked_extents,
            corrupt_extents,
            first_corrupt,
            live_root_ok,
            corrupt_snapshots,
        })
    }
}

/// Failure modes reported by [`DomainVolume::verify_invariants`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum InvariantError {
    /// `file_count` does not match the number of occupied live file slots.
    FileCountMismatch { expected: usize, recorded: usize },
    /// Duplicate `FileId` found in the live table or a snapshot.
    DuplicateFileId(FileId),
    /// `snap_count` does not match the number of occupied snapshot slots.
    SnapshotCountMismatch { expected: usize, recorded: usize },
    /// Duplicate `SnapshotId` found in the snapshot table.
    DuplicateSnapshotId(SnapshotId),
    /// A snapshot's `count` does not match its occupied file entries.
    SnapshotFileCountMismatch {
        snap_id: SnapshotId,
        expected: usize,
        recorded: usize,
    },
    /// A file entry points to an out-of-range or zero-refcount extent slot.
    DanglingExtentRef(ExtentId),
    /// Exact refcount conservation failed for an extent slot.
    RefcountMismatch {
        extent: ExtentId,
        expected: u32,
        actual: u32,
    },
    /// A freed extent (`refcount == 0`) still contained non-zero payload or digest bytes.
    NonZeroFreeExtent(ExtentId),
    /// A live extent's stored BLAKE3 digest does not match its payload bytes.
    CorruptExtentDigest(ExtentId),
    /// A snapshot's stored Merkle root does not match its referenced extents.
    SnapshotRootMismatch(SnapshotId),
}

#[derive(Copy, Clone)]
struct ExtentSlot<const BLOCK_SIZE: usize> {
    digest: Digest,
    data: [u8; BLOCK_SIZE],
    refcount: u32,
}

impl<const BLOCK_SIZE: usize> ExtentSlot<BLOCK_SIZE> {
    const EMPTY: Self = Self {
        digest: ZERO_DIGEST,
        data: [0u8; BLOCK_SIZE],
        refcount: 0,
    };
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct FileEntry {
    file_id: FileId,
    extent: ExtentId,
}

#[derive(Copy, Clone)]
struct Snapshot<const MAX_FILES: usize> {
    snap_id: SnapshotId,
    files: [Option<FileEntry>; MAX_FILES],
    count: usize,
    merkle_root: Digest,
}

/// Domain-scoped fixed-capacity CoW extent & snapshot store.
///
/// Bound to a single `(RegionId, Epoch)` failure domain. Deliberately NOT `Copy`
/// to prevent accidental deep-clone rollbacks.
pub struct DomainVolume<
    const BLOCK_SIZE: usize = DEFAULT_BLOCK_SIZE,
    const MAX_EXTENTS: usize = DEFAULT_MAX_EXTENTS,
    const MAX_FILES: usize = DEFAULT_MAX_FILES,
    const MAX_SNAPSHOTS: usize = DEFAULT_MAX_SNAPSHOTS,
> {
    region: RegionId,
    epoch: Epoch,
    extents: [ExtentSlot<BLOCK_SIZE>; MAX_EXTENTS],
    files: [Option<FileEntry>; MAX_FILES],
    file_count: usize,
    snapshots: [Option<Snapshot<MAX_FILES>>; MAX_SNAPSHOTS],
    snap_count: usize,
}

impl<
    const BLOCK_SIZE: usize,
    const MAX_EXTENTS: usize,
    const MAX_FILES: usize,
    const MAX_SNAPSHOTS: usize,
> DomainVolume<BLOCK_SIZE, MAX_EXTENTS, MAX_FILES, MAX_SNAPSHOTS>
{
    /// Creates an empty storage domain bound to `(region, initial_epoch)`.
    #[must_use]
    pub const fn new(region: RegionId, initial_epoch: Epoch) -> Self {
        const {
            assert!(MAX_EXTENTS <= u16::MAX as usize);
        }
        Self {
            region,
            epoch: initial_epoch,
            extents: [ExtentSlot::EMPTY; MAX_EXTENTS],
            files: [None; MAX_FILES],
            file_count: 0,
            snapshots: [None; MAX_SNAPSHOTS],
            snap_count: 0,
        }
    }

    /// Region identifier owning this domain.
    #[inline]
    pub const fn region(&self) -> RegionId {
        self.region
    }

    /// Current live generation epoch of this domain.
    #[inline]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Number of live files currently stored in this domain.
    #[inline]
    pub const fn file_count(&self) -> usize {
        self.file_count
    }

    /// Number of active snapshots currently stored in this domain.
    #[inline]
    pub const fn snapshot_count(&self) -> usize {
        self.snap_count
    }

    /// Number of extents with `refcount > 0` in this domain.
    #[must_use]
    pub fn live_extents(&self) -> usize {
        self.extents.iter().filter(|e| e.refcount > 0).count()
    }

    /// Sum of all active extent reference counts in this domain.
    #[must_use]
    pub fn total_extent_refs(&self) -> u64 {
        let mut total = 0u64;
        for ext in &self.extents {
            total += u64::from(ext.refcount);
        }
        total
    }

    /// Returns the reference count of a single extent slot in this domain.
    #[must_use]
    pub fn extent_refcount(&self, id: ExtentId) -> u32 {
        let idx = usize::from(id.0);
        if idx < MAX_EXTENTS {
            self.extents[idx].refcount
        } else {
            0
        }
    }

    /// Returns the stored BLAKE3 digest of a live extent, or `None` if free or out of range.
    #[must_use]
    pub fn extent_digest(&self, id: ExtentId) -> Option<Digest> {
        let idx = usize::from(id.0);
        if idx < MAX_EXTENTS && self.extents[idx].refcount > 0 {
            Some(self.extents[idx].digest)
        } else {
            None
        }
    }

    /// Advances the domain epoch without wiping stored files/snapshots.
    ///
    /// Uses checked arithmetic — never saturates at `u64::MAX`.
    pub fn bump_epoch(&mut self) -> Result<Epoch, StorageError> {
        let next = self
            .epoch
            .checked_next()
            .ok_or(StorageError::EpochOverflow)?;
        self.epoch = next;
        Ok(next)
    }

    /// Bulk region expiry: O(table) wipe zeroing all live files, snapshots, and
    /// extent payloads, then advancing `Epoch` via `Epoch::checked_next()`.
    ///
    /// Rejects atomically if the epoch would overflow `u64::MAX`.
    pub fn expire(&mut self) -> Result<Epoch, StorageError> {
        let next = self
            .epoch
            .checked_next()
            .ok_or(StorageError::EpochOverflow)?;

        self.files.fill(None);
        self.file_count = 0;

        self.snapshots.fill(None);
        self.snap_count = 0;

        for slot in &mut self.extents {
            slot.refcount = 0;
            slot.digest = ZERO_DIGEST;
            slot.data = [0u8; BLOCK_SIZE];
        }

        self.epoch = next;
        Ok(next)
    }

    /// Checked refcount increment (`checked_add(1)` — NEVER saturating).
    fn retain_extent(
        extents: &mut [ExtentSlot<BLOCK_SIZE>; MAX_EXTENTS],
        id: ExtentId,
    ) -> Result<(), StorageError> {
        let idx = usize::from(id.0);
        let slot = extents.get_mut(idx).ok_or(StorageError::OutOfSpace)?;
        slot.refcount = slot
            .refcount
            .checked_add(1)
            .ok_or(StorageError::RefcountOverflow)?;
        Ok(())
    }

    /// Decrements an extent's refcount, immediately zeroing its payload and
    /// digest when `refcount` reaches `0`.
    fn release_extent(extents: &mut [ExtentSlot<BLOCK_SIZE>; MAX_EXTENTS], id: ExtentId) {
        let idx = usize::from(id.0);
        if let Some(slot) = extents.get_mut(idx)
            && slot.refcount > 0
        {
            slot.refcount -= 1;
            if slot.refcount == 0 {
                slot.data = [0u8; BLOCK_SIZE];
                slot.digest = ZERO_DIGEST;
            }
        }
    }

    /// Retains every extent referenced by `entries`, unwinding in reverse order
    /// if any single retention fails with [`StorageError::RefcountOverflow`].
    fn retain_all_or_unwind(
        extents: &mut [ExtentSlot<BLOCK_SIZE>; MAX_EXTENTS],
        entries: &[Option<FileEntry>; MAX_FILES],
    ) -> Result<(), StorageError> {
        for (k, entry) in entries.iter().enumerate() {
            if let Some(f) = entry
                && let Err(err) = Self::retain_extent(extents, f.extent)
            {
                for pf in entries[..k].iter().rev().flatten() {
                    Self::release_extent(extents, pf.extent);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    /// Domain-local content-addressed deduplication: checks for an existing live
    /// extent with matching BLAKE3 digest and byte payload **before** checking
    /// physical free capacity, so deduplicated writes succeed at 100% capacity
    /// while novel writes fail atomically with [`StorageError::OutOfSpace`].
    fn find_or_alloc(
        extents: &mut [ExtentSlot<BLOCK_SIZE>; MAX_EXTENTS],
        data: &[u8; BLOCK_SIZE],
    ) -> Result<ExtentId, StorageError> {
        let digest = hash(data);

        // Pass 1: domain-local dedup hit BEFORE checking free capacity.
        for (i, slot) in extents.iter_mut().enumerate() {
            if slot.refcount > 0 && slot.digest == digest && slot.data == *data {
                slot.refcount = slot
                    .refcount
                    .checked_add(1)
                    .ok_or(StorageError::RefcountOverflow)?;
                return Ok(ExtentId(i as u16));
            }
        }

        // Pass 2: allocate a fresh zeroed slot.
        for (i, slot) in extents.iter_mut().enumerate() {
            if slot.refcount == 0 {
                slot.digest = digest;
                slot.data = *data;
                slot.refcount = 1;
                return Ok(ExtentId(i as u16));
            }
        }

        Err(StorageError::OutOfSpace)
    }

    /// Writes `data` to `file_id` using retain-before-release CoW semantics.
    ///
    /// On any error (`FileTableFull`, `OutOfSpace`, `RefcountOverflow`), the
    /// volume state is completely unchanged.
    pub fn write_file(
        &mut self,
        file_id: FileId,
        data: &[u8; BLOCK_SIZE],
    ) -> Result<ExtentId, StorageError> {
        let mut existing: Option<usize> = None;
        let mut free: Option<usize> = None;
        for (i, entry) in self.files.iter().enumerate() {
            match entry {
                Some(f) if f.file_id == file_id => {
                    existing = Some(i);
                    break;
                }
                None if free.is_none() => {
                    free = Some(i);
                }
                _ => {}
            }
        }

        if existing.is_none() && free.is_none() {
            return Err(StorageError::FileTableFull);
        }

        // Retain/allocate the new extent BEFORE releasing any old extent.
        let new_extent = Self::find_or_alloc(&mut self.extents, data)?;

        match existing {
            Some(idx) => {
                let old_extent = self.files[idx].map(|f| f.extent);
                self.files[idx] = Some(FileEntry {
                    file_id,
                    extent: new_extent,
                });
                if let Some(old) = old_extent {
                    Self::release_extent(&mut self.extents, old);
                }
            }
            None => {
                // `free` was validated as `Some` above.
                if let Some(idx) = free {
                    self.files[idx] = Some(FileEntry {
                        file_id,
                        extent: new_extent,
                    });
                    self.file_count += 1;
                }
            }
        }

        Ok(new_extent)
    }

    /// Reads the payload of live file `file_id`.
    pub fn read_file(&self, file_id: FileId) -> Result<[u8; BLOCK_SIZE], StorageError> {
        for entry in self.files.iter().flatten() {
            if entry.file_id == file_id {
                return Ok(self.extents[usize::from(entry.extent.0)].data);
            }
        }
        Err(StorageError::FileNotFound)
    }

    /// Deletes live file `file_id`, releasing its extent (and zeroing the extent
    /// payload immediately if its refcount drops to `0`).
    pub fn delete_file(&mut self, file_id: FileId) -> Result<(), StorageError> {
        for entry in &mut self.files {
            if let Some(f) = *entry
                && f.file_id == file_id
            {
                Self::release_extent(&mut self.extents, f.extent);
                *entry = None;
                self.file_count -= 1;
                return Ok(());
            }
        }
        Err(StorageError::FileNotFound)
    }

    fn find_snapshot_slot(&self, snap_id: SnapshotId) -> Option<usize> {
        for (i, snap) in self.snapshots.iter().enumerate() {
            if let Some(s) = snap
                && s.snap_id == snap_id
            {
                return Some(i);
            }
        }
        None
    }

    fn find_free_snapshot_slot(&self) -> Option<usize> {
        for (i, snap) in self.snapshots.iter().enumerate() {
            if snap.is_none() {
                return Some(i);
            }
        }
        None
    }

    /// Creates a CoW snapshot `snap_id` of the current live file table.
    ///
    /// Retains all live extents using checked refcounting with reverse-unwind
    /// on partial failure. Returns the snapshot's canonical Merkle root.
    pub fn create_snapshot(&mut self, snap_id: SnapshotId) -> Result<Digest, StorageError> {
        if self.find_snapshot_slot(snap_id).is_some() {
            return Err(StorageError::DuplicateSnapshot);
        }
        let slot = self
            .find_free_snapshot_slot()
            .ok_or(StorageError::SnapshotTableFull)?;

        let root = self.merkle_root();
        let live_copy = self.files;
        Self::retain_all_or_unwind(&mut self.extents, &live_copy)?;

        self.snapshots[slot] = Some(Snapshot {
            snap_id,
            files: live_copy,
            count: self.file_count,
            merkle_root: root,
        });
        self.snap_count += 1;
        Ok(root)
    }

    /// Reads file `file_id` as captured in snapshot `snap_id`.
    pub fn read_snapshot_file(
        &self,
        snap_id: SnapshotId,
        file_id: FileId,
    ) -> Result<[u8; BLOCK_SIZE], StorageError> {
        let slot = self
            .find_snapshot_slot(snap_id)
            .ok_or(StorageError::SnapshotNotFound)?;
        let snap = self.snapshots[slot]
            .as_ref()
            .ok_or(StorageError::SnapshotNotFound)?;
        for entry in snap.files.iter().flatten() {
            if entry.file_id == file_id {
                return Ok(self.extents[usize::from(entry.extent.0)].data);
            }
        }
        Err(StorageError::FileNotFound)
    }

    /// Returns the stored canonical Merkle root of snapshot `snap_id`.
    pub fn snapshot_merkle_root(&self, snap_id: SnapshotId) -> Result<Digest, StorageError> {
        let slot = self
            .find_snapshot_slot(snap_id)
            .ok_or(StorageError::SnapshotNotFound)?;
        let snap = self.snapshots[slot]
            .as_ref()
            .ok_or(StorageError::SnapshotNotFound)?;
        Ok(snap.merkle_root)
    }

    /// Atomically restores the live file table from snapshot `snap_id` using
    /// retain-before-release with partial-retain reverse-unwind.
    ///
    /// Preserves the snapshot itself so it can be restored multiple times.
    /// Returns the restored canonical Merkle root.
    pub fn restore_snapshot(&mut self, snap_id: SnapshotId) -> Result<Digest, StorageError> {
        let slot = self
            .find_snapshot_slot(snap_id)
            .ok_or(StorageError::SnapshotNotFound)?;
        let (snap_files, snap_count, snap_root) = match self.snapshots[slot] {
            Some(ref s) => (s.files, s.count, s.merkle_root),
            None => return Err(StorageError::SnapshotNotFound),
        };

        // 1) Retain every snapshot extent first (with reverse-unwind on overflow).
        Self::retain_all_or_unwind(&mut self.extents, &snap_files)?;

        // 2) Install snapshot copy as the new live table.
        let old_live = self.files;
        self.files = snap_files;
        self.file_count = snap_count;

        // 3) Release previous live extents (zeroing any that reach refcount == 0).
        for entry in old_live.iter().flatten() {
            Self::release_extent(&mut self.extents, entry.extent);
        }

        Ok(snap_root)
    }

    /// Deletes snapshot `snap_id`, releasing all of its extent references.
    pub fn delete_snapshot(&mut self, snap_id: SnapshotId) -> Result<(), StorageError> {
        let slot = self
            .find_snapshot_slot(snap_id)
            .ok_or(StorageError::SnapshotNotFound)?;
        if let Some(snap) = self.snapshots[slot].take() {
            for entry in snap.files.iter().flatten() {
                Self::release_extent(&mut self.extents, entry.extent);
            }
            self.snap_count -= 1;
            Ok(())
        } else {
            Err(StorageError::SnapshotNotFound)
        }
    }

    /// Collects and sorts `(FileId, leaf_digest)` pairs for a file table.
    fn sorted_file_leaves(
        &self,
        table: &[Option<FileEntry>; MAX_FILES],
        recompute_data_hash: bool,
    ) -> ([(FileId, Digest); MAX_FILES], usize) {
        let mut items = [(FileId(0), ZERO_DIGEST); MAX_FILES];
        let mut len = 0usize;

        for entry in table.iter().flatten() {
            let slot = &self.extents[usize::from(entry.extent.0)];
            let ext_digest = if recompute_data_hash {
                hash(&slot.data)
            } else {
                slot.digest
            };
            items[len] = (entry.file_id, file_leaf_digest(entry.file_id, &ext_digest));
            len += 1;
        }

        // Insertion sort by ascending FileId for deterministic slot-independent roots.
        for i in 1..len {
            let key = items[i];
            let mut j = i;
            while j > 0 && items[j - 1].0 > key.0 {
                items[j] = items[j - 1];
                j -= 1;
            }
            items[j] = key;
        }

        (items, len)
    }

    fn root_for_table(
        &self,
        table: &[Option<FileEntry>; MAX_FILES],
        recompute_data_hash: bool,
    ) -> Digest {
        let (items, len) = self.sorted_file_leaves(table, recompute_data_hash);
        let mut leaves = [ZERO_DIGEST; MAX_FILES];
        for i in 0..len {
            leaves[i] = items[i].1;
        }
        compute_root(&leaves[..len]).unwrap_or_else(crate::merkle::empty_root)
    }

    /// Computes the canonical `leaf_count`-bound Merkle root over all live files,
    /// ordered deterministically by ascending [`FileId`].
    #[must_use]
    pub fn merkle_root(&self) -> Digest {
        self.root_for_table(&self.files, false)
    }

    /// Produces a verifiable Merkle inclusion proof for live file `file_id`
    /// against [`Self::merkle_root`].
    pub fn prove_file(&self, file_id: FileId) -> Result<(Digest, MerkleProof), StorageError> {
        let (items, len) = self.sorted_file_leaves(&self.files, false);
        let mut leaves = [ZERO_DIGEST; MAX_FILES];
        let mut target_idx: Option<usize> = None;

        for i in 0..len {
            leaves[i] = items[i].1;
            if items[i].0 == file_id {
                target_idx = Some(i);
            }
        }

        let idx = target_idx.ok_or(StorageError::FileNotFound)?;
        let proof = build_proof(&leaves[..len], idx).ok_or(StorageError::FileNotFound)?;
        Ok((leaves[idx], proof))
    }

    /// Scrubs every live extent in this domain by recomputing BLAKE3 over raw
    /// payload bytes and comparing against the stored digest, as well as checking
    /// live and snapshot Merkle roots.
    #[must_use]
    pub fn scrub(&self) -> ScrubReport {
        let mut checked_extents = 0u32;
        let mut corrupt_extents = 0u32;
        let mut first_corrupt = None;

        for (i, slot) in self.extents.iter().enumerate() {
            if slot.refcount > 0 {
                checked_extents += 1;
                if hash(&slot.data) != slot.digest {
                    corrupt_extents += 1;
                    if first_corrupt.is_none() {
                        first_corrupt = Some(ExtentId(i as u16));
                    }
                }
            }
        }

        let stored_live_root = self.root_for_table(&self.files, false);
        let actual_live_root = self.root_for_table(&self.files, true);
        let live_root_ok = stored_live_root == actual_live_root;

        let mut corrupt_snapshots = 0u32;
        for snap in self.snapshots.iter().flatten() {
            let actual_snap_root = self.root_for_table(&snap.files, true);
            if actual_snap_root != snap.merkle_root {
                corrupt_snapshots += 1;
            }
        }

        ScrubReport {
            checked_extents,
            corrupt_extents,
            first_corrupt,
            live_root_ok,
            corrupt_snapshots,
        }
    }

    /// Exhaustively audits domain invariants:
    /// - exact refcount conservation (`sum(extents.refcount) == live_refs + snapshot_refs`),
    /// - zero-filled free extent slots (`refcount == 0 => data == 0 && digest == 0`),
    /// - no dangling extent refs or duplicate `FileId`/`SnapshotId` entries,
    /// - BLAKE3 digest integrity for all live extents and snapshot roots.
    pub fn verify_invariants(&self) -> Result<(), InvariantError> {
        let mut expected_refs = [0u32; MAX_EXTENTS];

        // 1) Audit live file table.
        let mut live_count = 0usize;
        for (i, entry) in self.files.iter().enumerate() {
            if let Some(f) = entry {
                live_count += 1;
                for other in self.files[i + 1..].iter().flatten() {
                    if other.file_id == f.file_id {
                        return Err(InvariantError::DuplicateFileId(f.file_id));
                    }
                }
                let idx = usize::from(f.extent.0);
                if idx >= MAX_EXTENTS || self.extents[idx].refcount == 0 {
                    return Err(InvariantError::DanglingExtentRef(f.extent));
                }
                expected_refs[idx] = expected_refs[idx]
                    .checked_add(1)
                    .ok_or(InvariantError::RefcountMismatch {
                        extent: f.extent,
                        expected: u32::MAX,
                        actual: self.extents[idx].refcount,
                    })?;
            }
        }
        if live_count != self.file_count {
            return Err(InvariantError::FileCountMismatch {
                expected: live_count,
                recorded: self.file_count,
            });
        }

        // 2) Audit snapshot table.
        let mut snap_count = 0usize;
        for (si, snap_opt) in self.snapshots.iter().enumerate() {
            if let Some(snap) = snap_opt {
                snap_count += 1;
                for other in self.snapshots[si + 1..].iter().flatten() {
                    if other.snap_id == snap.snap_id {
                        return Err(InvariantError::DuplicateSnapshotId(snap.snap_id));
                    }
                }

                let mut s_files = 0usize;
                for (fi, entry) in snap.files.iter().enumerate() {
                    if let Some(f) = entry {
                        s_files += 1;
                        for other in snap.files[fi + 1..].iter().flatten() {
                            if other.file_id == f.file_id {
                                return Err(InvariantError::DuplicateFileId(f.file_id));
                            }
                        }
                        let idx = usize::from(f.extent.0);
                        if idx >= MAX_EXTENTS || self.extents[idx].refcount == 0 {
                            return Err(InvariantError::DanglingExtentRef(f.extent));
                        }
                        expected_refs[idx] = expected_refs[idx].checked_add(1).ok_or(
                            InvariantError::RefcountMismatch {
                                extent: f.extent,
                                expected: u32::MAX,
                                actual: self.extents[idx].refcount,
                            },
                        )?;
                    }
                }
                if s_files != snap.count {
                    return Err(InvariantError::SnapshotFileCountMismatch {
                        snap_id: snap.snap_id,
                        expected: s_files,
                        recorded: snap.count,
                    });
                }
                if self.root_for_table(&snap.files, false) != snap.merkle_root {
                    return Err(InvariantError::SnapshotRootMismatch(snap.snap_id));
                }
            }
        }
        if snap_count != self.snap_count {
            return Err(InvariantError::SnapshotCountMismatch {
                expected: snap_count,
                recorded: self.snap_count,
            });
        }

        // 3) Audit exact per-extent refcounts, free-slot zeroing, and live digests.
        for (idx, slot) in self.extents.iter().enumerate() {
            let ext_id = ExtentId(idx as u16);
            if slot.refcount != expected_refs[idx] {
                return Err(InvariantError::RefcountMismatch {
                    extent: ext_id,
                    expected: expected_refs[idx],
                    actual: slot.refcount,
                });
            }
            if slot.refcount == 0 {
                if slot.digest != ZERO_DIGEST || slot.data.iter().any(|&b| b != 0) {
                    return Err(InvariantError::NonZeroFreeExtent(ext_id));
                }
            } else if hash(&slot.data) != slot.digest {
                return Err(InvariantError::CorruptExtentDigest(ext_id));
            }
        }

        Ok(())
    }

    /// Test-only helper to simulate silent storage bit-rot in unit tests without
    /// exposing fault injection in production builds.
    #[cfg(test)]
    pub(crate) fn corrupt_extent_byte_for_test(&mut self, id: ExtentId, byte_idx: usize, mask: u8) {
        let idx = usize::from(id.0);
        self.extents[idx].data[byte_idx] ^= mask;
    }

    /// Test-only helper to inspect raw extent bytes (e.g. verifying zeroing on `refcount == 0`).
    #[cfg(test)]
    pub(crate) fn raw_extent_bytes_for_test(&self, id: ExtentId) -> &[u8; BLOCK_SIZE] {
        &self.extents[usize::from(id.0)].data
    }

    /// Test-only helper to set an extent's refcount to `u32::MAX` to exercise
    /// checked refcount overflow and partial-retain reverse-unwind.
    #[cfg(test)]
    pub(crate) fn set_refcount_for_test(&mut self, id: ExtentId, rc: u32) {
        self.extents[usize::from(id.0)].refcount = rc;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::verify_proof;

    #[test]
    fn silent_bit_rot_detected_by_scrub_and_invariants() {
        let mut vol: DomainVolume<32, 8, 8, 4> = DomainVolume::new(RegionId(7), Epoch::INITIAL);
        let e0 = vol.write_file(FileId(1), &[0x11; 32]).unwrap();
        let e1 = vol.write_file(FileId(2), &[0x22; 32]).unwrap();
        vol.create_snapshot(SnapshotId(1)).unwrap();
        assert!(vol.scrub().is_clean());
        assert_eq!(vol.verify_invariants(), Ok(()));

        // Flip a single bit in extent e0 (simulating silent storage media rot).
        vol.corrupt_extent_byte_for_test(e0, 13, 0x80);
        let rep = vol.scrub();
        assert!(!rep.is_clean());
        assert_eq!(rep.checked_extents, 2);
        assert_eq!(rep.corrupt_extents, 1);
        assert_eq!(rep.first_corrupt, Some(e0));
        assert!(!rep.live_root_ok);
        assert_eq!(rep.corrupt_snapshots, 1);
        assert_eq!(
            vol.verify_invariants(),
            Err(InvariantError::CorruptExtentDigest(e0))
        );

        // Uncorrupted extent still hashes cleanly when e0 is repaired.
        vol.corrupt_extent_byte_for_test(e0, 13, 0x80);
        let _ = e1;
        assert!(vol.scrub().is_clean());
        assert_eq!(vol.verify_invariants(), Ok(()));
    }

    #[test]
    fn partial_retain_reverse_unwind_on_snapshot_create_and_restore() {
        let mut vol: DomainVolume<32, 8, 8, 4> = DomainVolume::new(RegionId(9), Epoch::INITIAL);
        let e0 = vol.write_file(FileId(1), &[0xAA; 32]).unwrap();
        let e1 = vol.write_file(FileId(2), &[0xBB; 32]).unwrap();
        let e2 = vol.write_file(FileId(3), &[0xCC; 32]).unwrap();
        vol.create_snapshot(SnapshotId(1)).unwrap();

        // Force e2 to u32::MAX so retaining [e0, e1, e2] fails on e2 and must
        // reverse-unwind e1 and e0 back to their exact pre-call refcounts.
        vol.set_refcount_for_test(e2, u32::MAX);
        assert_eq!(
            vol.create_snapshot(SnapshotId(2)),
            Err(StorageError::RefcountOverflow)
        );
        assert_eq!(vol.extent_refcount(e0), 2);
        assert_eq!(vol.extent_refcount(e1), 2);
        assert_eq!(vol.extent_refcount(e2), u32::MAX);
        assert_eq!(vol.snapshot_count(), 1);

        // Restore must ALSO fail atomically with reverse-unwind without touching live files.
        vol.write_file(FileId(4), &[0xDD; 32]).unwrap();
        assert_eq!(
            vol.restore_snapshot(SnapshotId(1)),
            Err(StorageError::RefcountOverflow)
        );
        assert_eq!(vol.extent_refcount(e0), 2);
        assert_eq!(vol.extent_refcount(e1), 2);
        assert_eq!(vol.extent_refcount(e2), u32::MAX);
        assert_eq!(vol.file_count(), 4);
        assert_eq!(vol.read_file(FileId(4)), Ok([0xDD; 32]));
    }

    #[test]
    fn zero_payload_on_refcount_zero_and_epoch_overflow() {
        let mut vol: DomainVolume<32, 4, 4, 2> =
            DomainVolume::new(RegionId(3), Epoch::new(u64::MAX).unwrap());
        let ext = vol.write_file(FileId(1), &[0xFE; 32]).unwrap();
        assert_eq!(vol.raw_extent_bytes_for_test(ext), &[0xFE; 32]);

        // Epoch overflow must fail atomically WITHOUT wiping live data!
        assert_eq!(vol.bump_epoch(), Err(StorageError::EpochOverflow));
        assert_eq!(vol.expire(), Err(StorageError::EpochOverflow));
        assert_eq!(vol.read_file(FileId(1)), Ok([0xFE; 32]));

        // Deleting the last reference immediately zeroes the raw extent buffer.
        vol.delete_file(FileId(1)).unwrap();
        assert_eq!(vol.extent_refcount(ext), 0);
        assert_eq!(vol.raw_extent_bytes_for_test(ext), &[0u8; 32]);
        assert_eq!(vol.verify_invariants(), Ok(()));

        // Prove/verify on a live file works end-to-end.
        vol.write_file(FileId(10), &[0x42; 32]).unwrap();
        let root = vol.merkle_root();
        let (leaf, proof) = vol.prove_file(FileId(10)).unwrap();
        assert!(verify_proof(&leaf, &proof, &root));
    }
}
