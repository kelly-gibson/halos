//! Two-generation shadow-safe 4 KiB block allocator (`VFS-SPEC-v0_6_0.md §3.1`,
//! `QA-031 §5`).
//!
//! Enforces three structural invariants:
//! 1. **Shadow safety:** A block `b in 66..total_blocks` is eligible for new `CoW`
//!    allocation iff `states[b] == 0` (`!CKPT && !LIVE && !STAGED && !NEEDS_ZERO`).
//! 2. **Zero cross-domain deduplication:** Every live block is tagged by its
//!    exact owning `owner_vol_slot` (`1..=28`) or `ALLOC_OWNER_SHARED_META (0xFF)`.
//!    Retaining a block for a different volume fails closed with `VolumeCorrupt`.
//! 3. **Zero-fill-before-release:** Any block whose refcount drops to `0` gets
//!    `STATE_NEEDS_ZERO` set and cannot be reused by any domain until overwritten
//!    with `[0u8; 4096]` and durably flushed (`VIRTIO_BLK_T_FLUSH`).

use halos_abi::storage::{BLK_BLOCK_SIZE, StorageError};

use crate::device::BlockDevice;
use crate::format::{
    ALLOC_OWNER_FREE, ALLOC_OWNER_SHARED_META, AllocEntry, EXTENT_START_BLOCK, MIN_VOLUME_BLOCKS,
};

pub const DEFAULT_MAX_BLOCKS: usize = 16_384;

pub(crate) const STATE_CKPT: u8 = 1 << 0;
pub(crate) const STATE_LIVE: u8 = 1 << 1;
pub(crate) const STATE_STAGED: u8 = 1 << 2;
pub(crate) const STATE_NEEDS_ZERO: u8 = 1 << 3;
pub(crate) const STATE_WAL_PINNED: u8 = 1 << 4;

pub const ZERO_BLOCK: [u8; BLK_BLOCK_SIZE] = [0u8; BLK_BLOCK_SIZE];

/// Fixed-capacity two-generation shadow-safe `CoW` block allocator (`#![no_std]`, zero alloc).
pub struct ShadowAllocator<const MAX_BLOCKS: usize = DEFAULT_MAX_BLOCKS> {
    total_blocks: usize,
    live_count: u64,
    cursor: usize,
    states: [u8; MAX_BLOCKS],
    entries: [AllocEntry; MAX_BLOCKS],
}

impl<const MAX_BLOCKS: usize> Default for ShadowAllocator<MAX_BLOCKS> {
    fn default() -> Self {
        Self::new()
    }
}

const EXTENT_START_BLOCK_USIZE: usize = 66;
const _: () = assert!(EXTENT_START_BLOCK_USIZE as u64 == EXTENT_START_BLOCK);

impl<const MAX_BLOCKS: usize> ShadowAllocator<MAX_BLOCKS> {
    /// Construct an empty allocator suitable for `ClaimOnceStatic` `.bss` placement.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            total_blocks: 0,
            live_count: 0,
            cursor: 0,
            states: [0u8; MAX_BLOCKS],
            entries: [AllocEntry::FREE; MAX_BLOCKS],
        }
    }

    /// Reset in-place for a volume of `total_blocks` (`128..=MAX_BLOCKS`).
    pub fn reset(&mut self, total_blocks: u64) -> Result<(), StorageError> {
        let Ok(n) = usize::try_from(total_blocks) else {
            return Err(StorageError::InvalidArgument);
        };
        if total_blocks < MIN_VOLUME_BLOCKS || n > MAX_BLOCKS {
            return Err(StorageError::InvalidArgument);
        }
        self.total_blocks = n;
        self.live_count = 0;
        self.cursor = EXTENT_START_BLOCK_USIZE;
        self.states[..n].fill(0);
        self.entries[..n].fill(AllocEntry::FREE);
        Ok(())
    }

    #[inline]
    pub const fn total_blocks(&self) -> u64 {
        self.total_blocks as u64
    }

    #[inline]
    pub const fn live_allocated_blocks(&self) -> u64 {
        self.live_count
    }

    #[inline]
    pub fn entry(&self, block: u64) -> Option<AllocEntry> {
        let idx = usize::try_from(block).ok()?;
        if idx < self.total_blocks {
            Some(self.entries[idx])
        } else {
            None
        }
    }

    #[inline]
    pub fn entries_slice(&self) -> &[AllocEntry] {
        &self.entries[..self.total_blocks]
    }

    #[inline]
    pub fn is_live(&self, block: u64) -> bool {
        let Ok(idx) = usize::try_from(block) else {
            return false;
        };
        idx < self.total_blocks && (self.states[idx] & STATE_LIVE) != 0
    }

    #[inline]
    pub fn is_checkpointed(&self, block: u64) -> bool {
        let Ok(idx) = usize::try_from(block) else {
            return false;
        };
        idx < self.total_blocks && (self.states[idx] & STATE_CKPT) != 0
    }

    /// Stream one recovered `AllocTreeLeafBlock`'s entries directly into this allocator
    /// at `base_block` (zero `O(MAX_BLOCKS)` stack allocation during cold-boot recovery).
    pub fn load_checkpoint_leaf_entries(
        &mut self,
        base_block: usize,
        leaf_entries: &[AllocEntry],
    ) -> Result<(), StorageError> {
        let end = base_block
            .checked_add(leaf_entries.len())
            .ok_or(StorageError::VolumeCorrupt)?;
        if end > self.total_blocks {
            return Err(StorageError::VolumeCorrupt);
        }
        for (i, &e) in leaf_entries.iter().enumerate() {
            let b = base_block + i;
            if !e.is_valid() {
                return Err(StorageError::VolumeCorrupt);
            }
            if b < EXTENT_START_BLOCK_USIZE {
                if !e.is_free() {
                    return Err(StorageError::VolumeCorrupt);
                }
                continue;
            }
            self.entries[b] = e;
            if !e.is_free() {
                self.states[b] = STATE_CKPT | STATE_LIVE;
                self.live_count += 1;
            }
        }
        Ok(())
    }

    /// Reserve one shadow-free physical block (`states[b] == 0`) by setting `STATE_STAGED`.
    /// Does NOT touch `live_allocated`, `checkpoint_allocated`, or `entries`.
    pub fn stage_alloc(&mut self) -> Result<u64, StorageError> {
        let start = EXTENT_START_BLOCK_USIZE;
        if self.total_blocks <= start {
            return Err(StorageError::OutOfSpace);
        }
        let span = self.total_blocks - start;
        let mut off = self.cursor.saturating_sub(start) % span;
        for _ in 0..span {
            let b = start + off;
            if self.states[b] == 0 {
                self.states[b] = STATE_STAGED;
                self.cursor = start + ((off + 1) % span);
                return Ok(b as u64);
            }
            off = (off + 1) % span;
        }
        Err(StorageError::OutOfSpace)
    }

    /// Release all transient `STATE_STAGED` reservations in O(N) on transaction abort/rollback.
    pub fn abort_all_staged(&mut self) {
        let start = EXTENT_START_BLOCK_USIZE;
        for s in &mut self.states[start..self.total_blocks] {
            *s &= !STATE_STAGED;
        }
    }

    /// Release one transient `STATE_STAGED` reservation.
    #[inline]
    pub fn unstage(&mut self, block: u64) {
        if let Ok(idx) = usize::try_from(block)
            && idx < self.total_blocks
        {
            self.states[idx] &= !STATE_STAGED;
        }
    }

    /// Commit a newly allocated staged block into live state (`refcount = 1`).
    pub fn commit_new_block(
        &mut self,
        block: u64,
        owner_vol_slot: u8,
        flags: u8,
    ) -> Result<(), StorageError> {
        let idx = usize::try_from(block).map_err(|_| StorageError::VolumeCorrupt)?;
        if idx < EXTENT_START_BLOCK_USIZE || idx >= self.total_blocks {
            return Err(StorageError::VolumeCorrupt);
        }
        if (self.states[idx] & STATE_LIVE) != 0 || !self.entries[idx].is_free() {
            return Err(StorageError::VolumeCorrupt);
        }
        let entry = AllocEntry {
            owner_vol_slot,
            flags,
            refcount: 1,
        };
        if !entry.is_valid() {
            return Err(StorageError::InvalidArgument);
        }
        self.states[idx] = (self.states[idx] & !STATE_STAGED) | STATE_LIVE;
        self.entries[idx] = entry;
        self.live_count += 1;
        Ok(())
    }

    /// Retain (increment refcount of) an already-live block belonging to the exact
    /// same `owner_vol_slot` (enforcing zero cross-domain deduplication!).
    pub fn retain_block(&mut self, block: u64, expected_owner: u8) -> Result<(), StorageError> {
        let idx = usize::try_from(block).map_err(|_| StorageError::VolumeCorrupt)?;
        if idx < EXTENT_START_BLOCK_USIZE || idx >= self.total_blocks {
            return Err(StorageError::VolumeCorrupt);
        }
        if (self.states[idx] & STATE_LIVE) == 0 {
            return Err(StorageError::VolumeCorrupt);
        }
        let e = &mut self.entries[idx];
        if e.owner_vol_slot != expected_owner {
            return Err(StorageError::VolumeCorrupt);
        }
        e.refcount = e.refcount.checked_add(1).ok_or(StorageError::RefcountOverflow)?;
        Ok(())
    }

    /// Retain a block during recovery or live commit: if not yet live, allocate with
    /// `refcount = 1`; if already live for the same owner, increment refcount.
    pub fn retain_or_activate_block(
        &mut self,
        block: u64,
        owner_vol_slot: u8,
        flags: u8,
    ) -> Result<(), StorageError> {
        let idx = usize::try_from(block).map_err(|_| StorageError::VolumeCorrupt)?;
        if idx < EXTENT_START_BLOCK_USIZE || idx >= self.total_blocks {
            return Err(StorageError::VolumeCorrupt);
        }
        if (self.states[idx] & STATE_LIVE) == 0 {
            self.commit_new_block(block, owner_vol_slot, flags)
        } else {
            self.retain_block(block, owner_vol_slot)
        }
    }

    /// Decrement refcount of a live block; when `refcount` reaches `0`, clears
    /// `STATE_LIVE`, marks `STATE_NEEDS_ZERO | STATE_WAL_PINNED`, and clears
    /// `entries[idx]` while preserving `STATE_CKPT` so BOTH checkpoint shadow
    /// safety AND WAL-epoch immutability hold until the next `SuperblockV2` Flush 2.
    pub fn release_block(&mut self, block: u64, expected_owner: u8) -> Result<bool, StorageError> {
        let idx = usize::try_from(block).map_err(|_| StorageError::VolumeCorrupt)?;
        if idx < EXTENT_START_BLOCK_USIZE || idx >= self.total_blocks {
            return Err(StorageError::VolumeCorrupt);
        }
        if (self.states[idx] & STATE_LIVE) == 0 {
            return Err(StorageError::VolumeCorrupt);
        }
        let e = &mut self.entries[idx];
        if e.owner_vol_slot != expected_owner || e.refcount == 0 {
            return Err(StorageError::VolumeCorrupt);
        }
        e.refcount -= 1;
        if e.refcount == 0 {
            *e = AllocEntry::FREE;
            self.states[idx] =
                (self.states[idx] & !STATE_LIVE) | STATE_NEEDS_ZERO | STATE_WAL_PINNED;
            self.live_count -= 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Bulk-release all live non-`ALLOC_FLAG_CHECKPOINT_META` blocks owned by
    /// `owner_vol_slot` (`1..=MAX_VFS_VOLUMES`) in zero allocations (used by
    /// `ExpireDomain` live commit and WAL replay).
    pub fn release_all_volume_blocks(&mut self, owner_vol_slot: u8) -> u64 {
        let start = EXTENT_START_BLOCK_USIZE;
        let mut released = 0u64;
        for idx in start..self.total_blocks {
            if (self.states[idx] & STATE_LIVE) != 0
                && self.entries[idx].owner_vol_slot == owner_vol_slot
                && (self.entries[idx].flags & crate::format::ALLOC_FLAG_CHECKPOINT_META) == 0
            {
                self.entries[idx] = AllocEntry::FREE;
                self.states[idx] =
                    (self.states[idx] & !STATE_LIVE) | STATE_NEEDS_ZERO | STATE_WAL_PINNED;
                self.live_count -= 1;
                released += 1;
            }
        }
        released
    }

    /// Force-release a live block regardless of owner check (used for checkpoint metadata
    /// reclamation where `flags == ALLOC_FLAG_CHECKPOINT_META`).
    pub fn release_checkpoint_meta_blocks(&mut self) {
        let start = EXTENT_START_BLOCK_USIZE;
        for idx in start..self.total_blocks {
            if (self.states[idx] & STATE_LIVE) != 0
                && (self.entries[idx].flags & crate::format::ALLOC_FLAG_CHECKPOINT_META) != 0
            {
                self.entries[idx] = AllocEntry::FREE;
                self.states[idx] =
                    (self.states[idx] & !STATE_LIVE) | STATE_NEEDS_ZERO | STATE_WAL_PINNED;
                self.live_count -= 1;
            }
        }
    }

    /// Infallibly advance `STATE_CKPT` immediately after `SuperblockV2` Flush 2
    /// commits on disk (BEFORE zero-fill I/O).
    ///
    /// Live blocks become `STATE_CKPT | STATE_LIVE`; all previously checkpointed
    /// or WAL-freed non-live blocks transition to `STATE_NEEDS_ZERO` (unpinned from
    /// the now-reclaimed WAL epoch, yet still quarantined from `stage_alloc()` until
    /// `zero_and_unlock_freed_blocks` finishes writing `[0u8; 4096]` + `Flush`).
    pub fn advance_checkpoint_state(&mut self) {
        let start = EXTENT_START_BLOCK_USIZE;
        for idx in start..self.total_blocks {
            let st = self.states[idx];
            self.states[idx] = if (st & STATE_LIVE) != 0 {
                STATE_CKPT | STATE_LIVE
            } else if (st & (STATE_CKPT | STATE_NEEDS_ZERO | STATE_WAL_PINNED)) != 0 {
                STATE_NEEDS_ZERO
            } else {
                0
            };
        }
    }

    /// Zero-fill every post-checkpoint quarantined `states[idx] == STATE_NEEDS_ZERO`
    /// block with `[0u8; 4096]`, call `dev.flush()?`, and clear `states[idx] = 0`
    /// ONLY after `dev.flush()` returns `Ok(())` (`VFS-SPEC §2.3, §3.3`).
    ///
    /// Never touches live blocks, checkpoint-pinned blocks, or WAL-epoch-pinned
    /// blocks (`STATE_WAL_PINNED`).
    pub fn zero_and_unlock_freed_blocks(
        &mut self,
        dev: &mut impl BlockDevice,
    ) -> Result<u64, StorageError> {
        let start = EXTENT_START_BLOCK_USIZE;
        let mut zeroed = 0u64;
        for (idx, &st) in self
            .states
            .iter()
            .enumerate()
            .take(self.total_blocks)
            .skip(start)
        {
            if st == STATE_NEEDS_ZERO {
                dev.write_block(idx as u64, &ZERO_BLOCK)?;
                zeroed += 1;
            }
        }
        if zeroed > 0 {
            dev.flush()?;
            for idx in start..self.total_blocks {
                if self.states[idx] == STATE_NEEDS_ZERO {
                    self.states[idx] = 0;
                }
            }
        }
        Ok(zeroed)
    }

    /// Count how many blocks are currently clean and free (`states[b] == 0`).
    pub fn clean_free_blocks(&self) -> usize {
        self.states[EXTENT_START_BLOCK_USIZE..self.total_blocks]
            .iter()
            .fold(0usize, |acc, &s| acc + usize::from(s == 0))
    }

    /// Count post-checkpoint quarantined blocks awaiting zero-fill + flush (`states[b] == STATE_NEEDS_ZERO`).
    pub fn pending_zero_blocks(&self) -> usize {
        self.states[EXTENT_START_BLOCK_USIZE..self.total_blocks]
            .iter()
            .fold(0usize, |acc, &s| acc + usize::from(s == STATE_NEEDS_ZERO))
    }

    /// Returns `true` if any post-checkpoint blocks are awaiting zero-fill + flush.
    #[inline]
    pub fn has_pending_zero_blocks(&self) -> bool {
        let start = EXTENT_START_BLOCK_USIZE;
        self.states[start..self.total_blocks].contains(&STATE_NEEDS_ZERO)
    }

    /// Returns `true` if any non-live blocks are held in checkpoint/WAL quarantine
    /// and can be reclaimed by checkpointing + zero-filling.
    pub fn has_reclaimable_blocks(&self) -> bool {
        let start = EXTENT_START_BLOCK_USIZE;
        self.states[start..self.total_blocks].iter().any(|&st| {
            (st & STATE_LIVE) == 0 && (st & (STATE_CKPT | STATE_NEEDS_ZERO | STATE_WAL_PINNED)) != 0
        })
    }

    /// Helper used during checkpoint serialization: compute the post-checkpoint
    /// `AllocEntry` value for block `idx` without mutating committed allocator state.
    #[inline]
    pub fn staged_checkpoint_entry(
        &self,
        idx: usize,
        new_meta_blocks: &[u64],
        new_meta_owners: &[u8],
    ) -> AllocEntry {
        for (i, &b) in new_meta_blocks.iter().enumerate() {
            if usize::try_from(b) == Ok(idx) {
                return AllocEntry {
                    owner_vol_slot: new_meta_owners[i],
                    flags: crate::format::ALLOC_FLAG_CHECKPOINT_META,
                    refcount: 1,
                };
            }
        }
        let e = self.entries[idx];
        if (self.states[idx] & STATE_LIVE) == 0
            || (e.flags & crate::format::ALLOC_FLAG_CHECKPOINT_META) != 0
        {
            AllocEntry::FREE
        } else {
            e
        }
    }

    /// Infallibly commit newly written checkpoint metadata blocks into live
    /// allocator state right after `SuperblockV2` Flush 2 has succeeded.
    pub fn apply_checkpoint_meta_swap(
        &mut self,
        new_meta_blocks: &[u64],
        new_meta_owners: &[u8],
    ) {
        self.release_checkpoint_meta_blocks();
        for (i, &b) in new_meta_blocks.iter().enumerate() {
            let owner = if new_meta_owners[i] == ALLOC_OWNER_FREE {
                ALLOC_OWNER_SHARED_META
            } else {
                new_meta_owners[i]
            };
            let Ok(idx) = usize::try_from(b) else {
                panic!("checkpoint metadata block index out of range");
            };
            assert!(
                idx >= EXTENT_START_BLOCK_USIZE
                    && idx < self.total_blocks
                    && (self.states[idx] & STATE_LIVE) == 0
                    && self.entries[idx].is_free(),
                "staged checkpoint metadata block invariant violated"
            );
            self.states[idx] = (self.states[idx] & !STATE_STAGED) | STATE_LIVE;
            self.entries[idx] = AllocEntry {
                owner_vol_slot: owner,
                flags: crate::format::ALLOC_FLAG_CHECKPOINT_META,
                refcount: 1,
            };
            self.live_count += 1;
        }
    }
}
