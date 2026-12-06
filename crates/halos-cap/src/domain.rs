//! Hardened zero-allocation delegation & iterative BFS subtree revocation tree.
//!
//! Manages a fixed-capacity (`MAX_CAP_DOMAINS = 64`) hierarchy of capability
//! domains (`SENTINEL-SPEC §4.1, §7`) with:
//! - **Generational slot reuse:** revoked slots are reclaimed immediately while
//!   advancing monotonic generation epochs via [`Epoch::checked_next()`] (never
//!   `saturating_add` or unchecked addition), eliminating permanent slot leaks
//!   while rejecting stale handles even after slot recycling.
//! - **Strict monotonic rights attenuation:** child domains may only hold a
//!   subset (`requested.is_subset_of(parent)`) of their parent's [`CapClass`].
//! - **Atomic bounded iterative BFS revocation:** uses a fixed stack buffer
//!   `[usize; MAX_CAP_DOMAINS]` with visited tracking and explicit overflow
//!   protection to revoke a domain and all descendants in one bounded pass
//!   while preserving parent and sibling domains untouched.

use halos_abi::{Capability, DomainId, Epoch};

use crate::error::CapError;
use crate::token::{AuthorityGrant, CapAuthority, CapClass};

/// Maximum number of concurrently active delegation domains in a
/// [`CapDomainTable`].
pub const MAX_CAP_DOMAINS: usize = 64;

/// One slot in a [`CapDomainTable`].
///
/// `epoch` persists across revocation and slot reuse so stale generation
/// references never alias a newly allocated domain.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DomainSlot {
    pub id: DomainId,
    pub parent: Option<DomainId>,
    pub parent_epoch: Option<Epoch>,
    pub rights: CapClass,
    pub epoch: Epoch,
    pub active: bool,
}

impl DomainSlot {
    const EMPTY: Self = Self {
        id: DomainId(0),
        parent: None,
        parent_epoch: None,
        rights: CapClass::NONE,
        epoch: Epoch::INITIAL,
        active: false,
    };
}

impl Default for DomainSlot {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Fixed-capacity, zero-allocation capability delegation and revocation table.
#[derive(Clone, Debug)]
pub struct CapDomainTable {
    slots: [DomainSlot; MAX_CAP_DOMAINS],
    count: usize,
    next_epoch: Epoch,
}

impl Default for CapDomainTable {
    fn default() -> Self {
        Self::new()
    }
}

impl CapDomainTable {
    /// Construct an empty [`CapDomainTable`] starting at [`Epoch::INITIAL`].
    #[inline]
    pub const fn new() -> Self {
        Self::with_initial_epoch(Epoch::INITIAL)
    }

    /// Construct an empty [`CapDomainTable`] seeded with an explicit starting
    /// monotonic epoch counter.
    #[inline]
    pub const fn with_initial_epoch(initial_epoch: Epoch) -> Self {
        Self {
            slots: [DomainSlot::EMPTY; MAX_CAP_DOMAINS],
            count: 0,
            next_epoch: initial_epoch,
        }
    }

    /// Maximum number of active domains supported concurrently.
    #[inline]
    pub const fn capacity() -> usize {
        MAX_CAP_DOMAINS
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

    /// Current monotonic table epoch high-water mark.
    #[inline]
    pub const fn current_epoch(&self) -> Epoch {
        self.next_epoch
    }

    /// Look up an active domain slot by [`DomainId`].
    pub fn find(&self, id: DomainId) -> Option<&DomainSlot> {
        self.slots.iter().find(|slot| slot.active && slot.id == id)
    }

    /// Register a new root delegation domain with the given initial `rights`.
    ///
    /// Allocates a free (or previously recycled) slot and issues a strictly
    /// fresh [`Epoch`] via [`Epoch::checked_next()`].
    pub fn register_root(&mut self, id: DomainId, rights: CapClass) -> Result<Epoch, CapError> {
        if self.find(id).is_some() {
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
        // Also ensure the slot's own generation never wraps.
        if self.slots[idx].epoch.checked_next().is_none() {
            return Err(CapError::EpochExhausted);
        }

        self.next_epoch = new_epoch;
        self.slots[idx] = DomainSlot {
            id,
            parent: None,
            parent_epoch: None,
            rights,
            epoch: new_epoch,
            active: true,
        };
        self.count += 1;
        Ok(new_epoch)
    }

    /// Derive a child domain from an active `parent_id` with strictly
    /// monotonic rights attenuation (`requested_rights.is_subset_of(parent.rights)`).
    ///
    /// Fails with:
    /// - [`CapError::DomainNotFound`] if `parent_id` is not active.
    /// - [`CapError::DomainAlreadyExists`] if `child_id` is already active (including `child_id == parent_id`).
    /// - [`CapError::RightsEscalation`] if `requested_rights` is not a subset of the parent's rights.
    /// - [`CapError::DomainTableFull`] if all `MAX_CAP_DOMAINS` slots are active.
    /// - [`CapError::EpochExhausted`] if `checked_next()` overflows `u64::MAX`.
    pub fn derive_child(
        &mut self,
        parent_id: DomainId,
        child_id: DomainId,
        requested_rights: CapClass,
    ) -> Result<Epoch, CapError> {
        let parent = self.find(parent_id).ok_or(CapError::DomainNotFound)?;
        let parent_rights = parent.rights;
        let parent_epoch = parent.epoch;

        if self.find(child_id).is_some() {
            return Err(CapError::DomainAlreadyExists);
        }
        if !requested_rights.is_subset_of(parent_rights) {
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
        if self.slots[idx].epoch.checked_next().is_none() {
            return Err(CapError::EpochExhausted);
        }

        self.next_epoch = new_epoch;
        self.slots[idx] = DomainSlot {
            id: child_id,
            parent: Some(parent_id),
            parent_epoch: Some(parent_epoch),
            rights: requested_rights,
            epoch: new_epoch,
            active: true,
        };
        self.count += 1;
        Ok(new_epoch)
    }

    /// Verify that `domain_id` is active at `cap_epoch` and grants `required_rights`.
    pub fn check_access(
        &self,
        domain_id: DomainId,
        required_rights: CapClass,
        cap_epoch: Epoch,
    ) -> Result<(), CapError> {
        let domain = self.find(domain_id).ok_or(CapError::DomainNotFound)?;
        if domain.epoch != cap_epoch {
            return Err(CapError::StaleEpoch);
        }
        if !required_rights.is_subset_of(domain.rights) {
            return Err(CapError::InsufficientRights);
        }
        Ok(())
    }

    /// Validate a [`Capability`] authority token against both [`CapAuthority`]
    /// and an active delegation domain in this table.
    ///
    /// Enforces that the token is authentic, matches `domain_id` and its live
    /// epoch, covers `required_rights`, and does not exceed the domain's ceiling.
    pub fn validate_domain_cap(
        &self,
        authority: &CapAuthority,
        cap: Capability,
        domain_id: DomainId,
        required_rights: CapClass,
    ) -> Result<AuthorityGrant, CapError> {
        let domain = self.find(domain_id).ok_or(CapError::DomainNotFound)?;
        let grant =
            authority.validate_authority(cap, domain_id.0, domain.epoch, required_rights)?;
        if !grant.class.is_subset_of(domain.rights) {
            return Err(CapError::InsufficientRights);
        }
        Ok(grant)
    }

    /// Atomically revoke `root_id` and its entire descendant subtree using a
    /// zero-allocation iterative BFS over a fixed stack buffer
    /// `[usize; MAX_CAP_DOMAINS]`.
    ///
    /// Revoked slots are reclaimed immediately for generational reuse while
    /// advancing their epochs via [`Epoch::checked_next()`]. Parent and sibling
    /// domains are preserved untouched.
    ///
    /// Writes the revoked [`DomainId`]s into `revoked_out[..count]` in BFS
    /// discovery order and returns `Ok(count)`.
    pub fn revoke_subtree(
        &mut self,
        root_id: DomainId,
        revoked_out: &mut [DomainId; MAX_CAP_DOMAINS],
    ) -> Result<usize, CapError> {
        let root_idx = self
            .slots
            .iter()
            .position(|slot| slot.active && slot.id == root_id)
            .ok_or(CapError::DomainNotFound)?;

        // Phase 1: Read-only bounded BFS discovery into a fixed stack buffer.
        let mut queue = [0usize; MAX_CAP_DOMAINS];
        let mut visited = [false; MAX_CAP_DOMAINS];
        let mut head = 0usize;
        let mut tail = 0usize;

        queue[tail] = root_idx;
        visited[root_idx] = true;
        tail += 1;

        while head < tail {
            let curr_idx = queue[head];
            head += 1;
            let curr_id = self.slots[curr_idx].id;
            let curr_epoch = self.slots[curr_idx].epoch;

            for (idx, slot) in self.slots.iter().enumerate() {
                if slot.active
                    && !visited[idx]
                    && slot.parent == Some(curr_id)
                    && slot.parent_epoch == Some(curr_epoch)
                {
                    if tail >= MAX_CAP_DOMAINS {
                        return Err(CapError::QueueOverflow);
                    }
                    visited[idx] = true;
                    queue[tail] = idx;
                    tail += 1;
                }
            }
        }

        // Phase 2: Pre-check epoch budget via checked_next() so revocation is
        // all-or-nothing and never partially mutates on overflow.
        let mut probe_epoch = self.next_epoch;
        for &idx in &queue[..tail] {
            probe_epoch = probe_epoch.checked_next().ok_or(CapError::EpochExhausted)?;
            if self.slots[idx].epoch.checked_next().is_none() {
                return Err(CapError::EpochExhausted);
            }
        }

        // Phase 3: Commit revocation and immediately reclaim each slot for
        // generational reuse.
        for (out_pos, &idx) in queue[..tail].iter().enumerate() {
            let id = self.slots[idx].id;
            self.next_epoch = self
                .next_epoch
                .checked_next()
                .ok_or(CapError::EpochExhausted)?;
            self.slots[idx].epoch = self.next_epoch;
            self.slots[idx].active = false;
            self.slots[idx].parent = None;
            self.slots[idx].parent_epoch = None;
            self.slots[idx].rights = CapClass::NONE;
            self.count -= 1;
            revoked_out[out_pos] = id;
        }

        Ok(tail)
    }
}
