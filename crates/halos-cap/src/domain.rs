//! Live authoritative Ring-0 [`DomainTable`], `DomainPolicy` ceiling
//! enforcement, monotonic child derivation, and bounded iterative BFS
//! `revoke_subtree` (`HALOS-MEMORY-SPEC-v0_6_0.md §5.4`, `SENTINEL-SPEC §3.3`,
//! `ARCH-QA-LOG QA-003`).
//!
//! Permanently retires v0.5.0's dead `CapDomainTable` sidecar.

use halos_abi::{DomainId, DomainPolicy, NonZeroEpoch, RightsAttenuation};

use crate::error::CapError;
use crate::grant::KernelCap;
use crate::handle::{DomainHandle, GenHandle};

/// Maximum number of concurrently active failure domains in [`DomainTable`].
pub const MAX_DOMAINS: usize = 64;

/// One generational slot in [`DomainTable`] (`HALOS-MEMORY-SPEC §5.4`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DomainSlot {
    pub id: Option<DomainId>,
    pub epoch: NonZeroEpoch,
    pub active: bool,
    pub parent: Option<DomainHandle>,
    pub policy: DomainPolicy,
    /// Active physical memory frames (`UserRam` + `PageTable` + `DmaPinned`) currently
    /// charged against `policy.max_memory_frames`.
    pub used_memory_frames: u32,
}

impl DomainSlot {
    const EMPTY: Self = Self {
        id: None,
        epoch: NonZeroEpoch::INITIAL,
        active: false,
        parent: None,
        policy: DomainPolicy::NONE,
        used_memory_frames: 0,
    };
}

impl Default for DomainSlot {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Authoritative Ring-0 failure-domain hierarchy and privilege ceiling table
/// (`MAX_DOMAINS = 64`).
///
/// Sole minter of [`DomainHandle`] across the entire OS (`QA-003`).
#[derive(Clone, Debug)]
pub struct DomainTable {
    slots: [DomainSlot; MAX_DOMAINS],
    count: usize,
    next_epoch: NonZeroEpoch,
}

impl Default for DomainTable {
    fn default() -> Self {
        Self::new()
    }
}

impl DomainTable {
    /// Construct an empty [`DomainTable`] starting at `Epoch::INITIAL` (`1`).
    #[inline]
    pub const fn new() -> Self {
        Self::with_initial_epoch(NonZeroEpoch::INITIAL)
    }

    /// Construct an empty [`DomainTable`] seeded with an explicit starting
    /// monotonic 64-bit `NonZeroEpoch` (useful for testing `2^32` boundary
    /// crossings with zero 32-bit truncation).
    #[inline]
    pub const fn with_initial_epoch(initial_epoch: NonZeroEpoch) -> Self {
        Self {
            slots: [DomainSlot::EMPTY; MAX_DOMAINS],
            count: 0,
            next_epoch: initial_epoch,
        }
    }

    /// Reset all domain slots to empty in-place (zero stack allocation; for test resets).
    pub fn reset_in_place(&mut self) {
        self.reset_with_initial_epoch(NonZeroEpoch::INITIAL);
    }

    /// Reset all domain slots to empty in-place with an explicit starting monotonic
    /// 64-bit `NonZeroEpoch` (zero stack allocation).
    pub fn reset_with_initial_epoch(&mut self, initial_epoch: NonZeroEpoch) {
        self.slots.fill(DomainSlot::EMPTY);
        self.count = 0;
        self.next_epoch = initial_epoch;
    }

    /// Static domain slot capacity (`MAX_DOMAINS = 64`).
    #[inline]
    pub const fn capacity() -> usize {
        MAX_DOMAINS
    }

    /// Number of currently active domains.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no domains are active.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Current monotonic 64-bit epoch high-water mark.
    #[inline]
    pub const fn current_epoch(&self) -> NonZeroEpoch {
        self.next_epoch
    }

    /// $O(1)$ liveness check called on EVERY capability use (`HALOS-MEMORY §5.4`).
    ///
    /// Performs full 64-bit `NonZeroEpoch` comparison (`slot.active &&
    /// slot.epoch == handle.epoch()`).
    #[inline]
    pub fn is_live(&self, handle: DomainHandle) -> bool {
        let idx = handle.slot_index();
        if idx >= MAX_DOMAINS {
            return false;
        }
        let slot = &self.slots[idx];
        slot.active && slot.epoch == handle.epoch()
    }

    /// Look up an active [`DomainHandle`] by its [`DomainId`].
    pub fn lookup_by_id(&self, id: DomainId) -> Option<DomainHandle> {
        for (idx, slot) in self.slots.iter().enumerate() {
            if slot.active && slot.id == Some(id) {
                let slot_u16 = u16::try_from(idx).ok()?;
                return Some(GenHandle::mint_internal(slot_u16, slot.epoch));
            }
        }
        None
    }

    /// Read the immutable [`DomainPolicy`] of a live [`DomainHandle`].
    #[inline]
    pub fn policy_of(&self, handle: DomainHandle) -> Result<DomainPolicy, CapError> {
        if !self.is_live(handle) {
            return Err(CapError::DomainRevoked);
        }
        Ok(self.slots[handle.slot_index()].policy)
    }

    /// Read the [`DomainId`] of a live [`DomainHandle`].
    #[inline]
    pub fn domain_id_of(&self, handle: DomainHandle) -> Result<DomainId, CapError> {
        if !self.is_live(handle) {
            return Err(CapError::DomainRevoked);
        }
        self.slots[handle.slot_index()]
            .id
            .ok_or(CapError::DomainNotFound)
    }

    /// Inspect a live [`DomainSlot`] by [`DomainHandle`].
    #[inline]
    pub fn get(&self, handle: DomainHandle) -> Option<&DomainSlot> {
        if self.is_live(handle) {
            Some(&self.slots[handle.slot_index()])
        } else {
            None
        }
    }

    /// Read the active physical frame count currently charged to a live domain.
    #[inline]
    pub fn used_memory_frames(&self, handle: DomainHandle) -> Result<u32, CapError> {
        if !self.is_live(handle) {
            return Err(CapError::DomainRevoked);
        }
        Ok(self.slots[handle.slot_index()].used_memory_frames)
    }

    /// Charge `count` physical frames (`UserRam`, `PageTable`, or `DmaPinned`) against
    /// `handle`'s `DomainPolicy.max_memory_frames` ceiling, failing closed with
    /// [`CapError::MemoryBudgetExceeded`] (`SyscallStatus::OutOfMemory`) if
    /// `used + count > policy.max_memory_frames` or on `u32` overflow.
    #[inline]
    pub fn charge_frames(&mut self, handle: DomainHandle, count: u32) -> Result<(), CapError> {
        if !self.is_live(handle) {
            return Err(CapError::DomainRevoked);
        }
        if count == 0 {
            return Ok(());
        }
        let slot = &mut self.slots[handle.slot_index()];
        let next = slot
            .used_memory_frames
            .checked_add(count)
            .ok_or(CapError::MemoryBudgetExceeded)?;
        if next > slot.policy.max_memory_frames {
            return Err(CapError::MemoryBudgetExceeded);
        }
        slot.used_memory_frames = next;
        Ok(())
    }

    /// Credit `count` reclaimed physical frames back to `handle`.
    ///
    /// Safely a no-op if `handle` has already been revoked (since `revoke_subtree`
    /// resets `used_memory_frames` to `0` upon teardown).
    #[inline]
    pub fn credit_frames(&mut self, handle: DomainHandle, count: u32) {
        if count == 0 || !self.is_live(handle) {
            return;
        }
        let slot = &mut self.slots[handle.slot_index()];
        slot.used_memory_frames = slot.used_memory_frames.saturating_sub(count);
    }

    /// Create a top-level root domain with the given [`DomainPolicy`] ceiling.
    pub fn create_root(
        &mut self,
        id: DomainId,
        policy: DomainPolicy,
    ) -> Result<DomainHandle, CapError> {
        if !policy.is_well_formed() {
            return Err(CapError::InvalidRights);
        }
        if self.lookup_by_id(id).is_some() {
            return Err(CapError::DomainAlreadyExists);
        }
        let idx = self
            .slots
            .iter()
            .position(|slot| !slot.active)
            .ok_or(CapError::DomainTableFull)?;

        let new_epoch = self
            .next_epoch
            .checked_next()
            .ok_or(CapError::EpochExhausted)?;

        self.next_epoch = new_epoch;
        self.slots[idx] = DomainSlot {
            id: Some(id),
            epoch: new_epoch,
            active: true,
            parent: None,
            policy,
            used_memory_frames: 0,
        };
        self.count += 1;
        let slot_u16 = u16::try_from(idx).map_err(|_| CapError::DomainTableFull)?;
        Ok(GenHandle::mint_internal(slot_u16, new_epoch))
    }

    /// Derive a child domain from a live `parent` handle with strictly
    /// monotonic policy attenuation (`requested_policy.is_subset_of(&parent.policy)`).
    pub fn create_child(
        &mut self,
        parent: DomainHandle,
        child_id: DomainId,
        requested_policy: DomainPolicy,
    ) -> Result<DomainHandle, CapError> {
        if !requested_policy.is_well_formed() {
            return Err(CapError::InvalidRights);
        }
        let parent_policy = self.policy_of(parent)?;
        if self.lookup_by_id(child_id).is_some() {
            return Err(CapError::DomainAlreadyExists);
        }
        if !requested_policy.is_subset_of(&parent_policy) {
            return Err(CapError::RightsEscalation);
        }
        let idx = self
            .slots
            .iter()
            .position(|slot| !slot.active)
            .ok_or(CapError::DomainTableFull)?;

        let new_epoch = self
            .next_epoch
            .checked_next()
            .ok_or(CapError::EpochExhausted)?;

        self.next_epoch = new_epoch;
        self.slots[idx] = DomainSlot {
            id: Some(child_id),
            epoch: new_epoch,
            active: true,
            parent: Some(parent),
            policy: requested_policy,
            used_memory_frames: 0,
        };
        self.count += 1;
        let slot_u16 = u16::try_from(idx).map_err(|_| CapError::DomainTableFull)?;
        Ok(GenHandle::mint_internal(slot_u16, new_epoch))
    }

    /// Enforce point (a) of the Two-Point Domain Ceiling Contract: verify that
    /// `target_domain` is live AND its [`DomainPolicy`] ceiling allows holding
    /// `cap` (`HALOS-MEMORY-SPEC §5.4`, `SENTINEL-SPEC §3.3`).
    ///
    /// Blocks even a Byzantine `sentinel-core` attempting to install
    /// `CONSTRUCT`, `PROC_LIFECYCLE`, `DeviceIo`, `IoQueue`, `Trace`,
    /// `VfsMount`, or `SystemShutdown` into `DomainPolicy::BERTH_ZERO_PRIVILEGE`.
    #[inline]
    pub fn check_install_allowed(
        &self,
        target_domain: DomainHandle,
        cap: &KernelCap,
    ) -> Result<(), CapError> {
        if !self.is_live(target_domain) {
            return Err(CapError::DomainRevoked);
        }
        let slot = &self.slots[target_domain.slot_index()];
        let target_id = slot.id.ok_or(CapError::DomainNotFound)?;
        cap.check_domain_ceiling(target_id, &slot.policy)
    }

    /// Validate a move-with-attenuation against `target_domain`'s ceiling
    /// without mutating `cap`.
    #[inline]
    pub(crate) fn check_move_allowed(
        &self,
        target_domain: DomainHandle,
        cap: &KernelCap,
        attenuate_rights: RightsAttenuation,
    ) -> Result<(), CapError> {
        if !self.is_live(target_domain) {
            return Err(CapError::DomainRevoked);
        }
        let slot = &self.slots[target_domain.slot_index()];
        let target_id = slot.id.ok_or(CapError::DomainNotFound)?;
        cap.check_domain_ceiling_after_move_attenuation(target_id, &slot.policy, attenuate_rights)
    }

    /// Atomically revoke `root` and its entire descendant subtree using a
    /// bounded zero-allocation iterative BFS over `[u16; MAX_DOMAINS]`.
    ///
    /// Advances `epoch` via `checked_next()` and sets `active = false` across
    /// `root` and all descendants while preserving parent and sibling domains
    /// untouched. Because every capability in every `CSpace` checks
    /// `domain_table.is_live(entry.grant_domain)`, any capability originated by
    /// a revoked domain — even if delegated into a surviving domain — becomes
    /// unusable in $O(1)$ immediately (`RevokedImpliesUnusable`).
    ///
    /// Writes the revoked [`DomainHandle`]s into `revoked_out[..count]` in BFS
    /// discovery order and returns `Ok(count)`.
    pub fn revoke_subtree(
        &mut self,
        root: DomainHandle,
        revoked_out: &mut [Option<DomainHandle>; MAX_DOMAINS],
    ) -> Result<usize, CapError> {
        if !self.is_live(root) {
            return Err(CapError::DomainNotFound);
        }
        let root_idx = root.slot();

        // Phase 1: Read-only bounded iterative BFS discovery.
        let mut queue = [0u16; MAX_DOMAINS];
        let mut visited = [false; MAX_DOMAINS];
        let mut head = 0usize;
        let mut tail = 0usize;

        queue[tail] = root_idx;
        visited[root_idx as usize] = true;
        tail += 1;

        while head < tail {
            let curr_idx = queue[head];
            head += 1;
            let curr_handle = GenHandle::mint_internal(curr_idx, self.slots[curr_idx as usize].epoch);

            for (idx, slot) in self.slots.iter().enumerate() {
                if slot.active && !visited[idx] && slot.parent == Some(curr_handle) {
                    if tail >= MAX_DOMAINS {
                        return Err(CapError::QueueOverflow);
                    }
                    visited[idx] = true;
                    queue[tail] = u16::try_from(idx).map_err(|_| CapError::QueueOverflow)?;
                    tail += 1;
                }
            }
        }

        // Phase 2: Pre-check monotonic epoch budget via checked_next() so
        // revocation is strictly all-or-nothing on u64::MAX exhaustion.
        let mut probe_epoch = self.next_epoch;
        for _ in 0..tail {
            probe_epoch = probe_epoch.checked_next().ok_or(CapError::EpochExhausted)?;
        }

        // Phase 3: Commit revocation and immediately release slots for
        // generational reuse under strictly higher epochs.
        for (out_pos, &slot_u16) in queue[..tail].iter().enumerate() {
            let idx = slot_u16 as usize;
            let old_handle = GenHandle::mint_internal(slot_u16, self.slots[idx].epoch);
            self.next_epoch = self
                .next_epoch
                .checked_next()
                .ok_or(CapError::EpochExhausted)?;
            self.slots[idx].epoch = self.next_epoch;
            self.slots[idx].active = false;
            self.slots[idx].id = None;
            self.slots[idx].parent = None;
            self.slots[idx].policy = DomainPolicy::NONE;
            self.slots[idx].used_memory_frames = 0;
            self.count -= 1;
            revoked_out[out_pos] = Some(old_handle);
        }
        revoked_out[tail..].fill(None);

        Ok(tail)
    }
}
