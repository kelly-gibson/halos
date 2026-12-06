//! Capability rights and service-internal mount grant table.
//!
//! Per HALOS v0.5.0 (SENTINEL-SPEC §2.2, §5.2), user-space clients never hold
//! forgeable bearer capability structs. Instead, clients pass opaque
//! `(ProcessId, CapSlot)` handles, which the storage service resolves against
//! its private [`MountGrantTable`].

use halos_abi::types::{CapSlot, Epoch, ProcessId, RegionId};
use halos_abi::wire::{WireCodec, WireError, WireReader, WireWriter};

use crate::StorageError;

/// Default maximum number of capability grants held in [`MountGrantTable`].
pub const DEFAULT_MAX_GRANTS: usize = 64;

/// Structural mount rights ordered strictly as `ReadOnly < ReadWrite < SnapshotAdmin`.
///
/// Using an ordered enum instead of raw bitmasks guarantees that rights
/// attenuation is monotonic and cannot accidentally combine incompatible flags.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub enum MountRights {
    /// Read live files, read snapshots, query Merkle roots/proofs, and scrub.
    ReadOnly = 0,
    /// `ReadOnly` plus writing and deleting live files.
    ReadWrite = 1,
    /// `ReadWrite` plus snapshot management and bulk domain expiry.
    SnapshotAdmin = 2,
}

impl MountRights {
    /// Numeric privilege rank (`0 = ReadOnly`, `1 = ReadWrite`, `2 = SnapshotAdmin`).
    #[inline]
    pub const fn rank(self) -> u32 {
        self as u32
    }

    /// Converts a canonical wire discriminant into [`MountRights`].
    #[inline]
    pub const fn from_u32(disc: u32) -> Option<Self> {
        match disc {
            0 => Some(Self::ReadOnly),
            1 => Some(Self::ReadWrite),
            2 => Some(Self::SnapshotAdmin),
            _ => None,
        }
    }

    /// Returns `true` iff `self` satisfies the `required` access level.
    #[inline]
    pub const fn permits(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }

    /// Returns `true` iff `self` can be monotonically attenuated to `target`
    /// (`target <= self`).
    #[inline]
    pub const fn can_attenuate_to(self, target: Self) -> bool {
        target.rank() <= self.rank()
    }
}

impl WireCodec for MountRights {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.rank())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        Self::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

/// Service-internal capability grant bound to a `(RegionId, Epoch)` domain.
///
/// Fields are crate-private so external callers can inspect a resolved grant
/// via read-only accessors without being able to forge or mutate a grant.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MountGrant {
    pub(crate) region: RegionId,
    pub(crate) epoch: Epoch,
    pub(crate) rights: MountRights,
}

impl MountGrant {
    /// Target storage domain region.
    #[inline]
    pub const fn region(self) -> RegionId {
        self.region
    }

    /// Epoch in which this grant is valid.
    #[inline]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }

    /// Structural rights conferred by this grant.
    #[inline]
    pub const fn rights(self) -> MountRights {
        self.rights
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct GrantEntry {
    owner: ProcessId,
    slot: CapSlot,
    grant: MountGrant,
}

/// Fixed-capacity service-internal table mapping `(ProcessId, CapSlot)` to
/// unforgeable [`MountGrant`] records.
pub struct MountGrantTable<const MAX_GRANTS: usize = DEFAULT_MAX_GRANTS> {
    entries: [Option<GrantEntry>; MAX_GRANTS],
    count: usize,
}

impl<const MAX_GRANTS: usize> Default for MountGrantTable<MAX_GRANTS> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_GRANTS: usize> MountGrantTable<MAX_GRANTS> {
    /// Creates an empty grant table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_GRANTS],
            count: 0,
        }
    }

    /// Number of active grant slots currently installed.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no grants are currently installed.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn find_index(&self, owner: ProcessId, slot: CapSlot) -> Option<usize> {
        for (i, entry) in self.entries.iter().enumerate() {
            if let Some(e) = entry
                && e.owner == owner
                && e.slot == slot
            {
                return Some(i);
            }
        }
        None
    }

    fn find_free(&self) -> Option<usize> {
        for (i, entry) in self.entries.iter().enumerate() {
            if entry.is_none() {
                return Some(i);
            }
        }
        None
    }

    /// Looks up the raw grant stored at `(owner, slot)` without epoch validation.
    #[must_use]
    pub fn lookup(&self, owner: ProcessId, slot: CapSlot) -> Option<MountGrant> {
        if !slot.is_valid() {
            return None;
        }
        let idx = self.find_index(owner, slot)?;
        self.entries[idx].map(|e| e.grant)
    }

    /// Installs a new capability grant for `(owner, slot)`.
    ///
    /// Rejects invalid CSpace slots, already-occupied slots, and full tables.
    pub fn grant(
        &mut self,
        owner: ProcessId,
        slot: CapSlot,
        region: RegionId,
        epoch: Epoch,
        rights: MountRights,
    ) -> Result<(), StorageError> {
        if !slot.is_valid() {
            return Err(StorageError::InvalidSlot);
        }
        if self.find_index(owner, slot).is_some() {
            return Err(StorageError::SlotOccupied);
        }
        let free = self.find_free().ok_or(StorageError::GrantTableFull)?;
        self.entries[free] = Some(GrantEntry {
            owner,
            slot,
            grant: MountGrant {
                region,
                epoch,
                rights,
            },
        });
        self.count += 1;
        Ok(())
    }

    /// Validates `(owner, slot)` against `live_epoch_of(region)` and `required` rights.
    pub fn validate<F>(
        &self,
        owner: ProcessId,
        slot: CapSlot,
        required: MountRights,
        live_epoch_of: F,
    ) -> Result<MountGrant, StorageError>
    where
        F: FnOnce(RegionId) -> Option<Epoch>,
    {
        if !slot.is_valid() {
            return Err(StorageError::InvalidSlot);
        }
        let idx = self
            .find_index(owner, slot)
            .ok_or(StorageError::InvalidCapability)?;
        let grant = self.entries[idx]
            .ok_or(StorageError::InvalidCapability)?
            .grant;

        let live_epoch = live_epoch_of(grant.region).ok_or(StorageError::InvalidRegion)?;
        if grant.epoch != live_epoch {
            return Err(StorageError::StaleEpoch);
        }
        if !grant.rights.permits(required) {
            return Err(StorageError::InsufficientRights);
        }
        Ok(grant)
    }

    /// Monotonically attenuates `(owner, from_slot)` into `(owner, to_slot)`.
    ///
    /// Validates:
    /// 1. Both slots lie within `MAX_CSPACE_SLOTS`.
    /// 2. Source grant exists, targets a live region, and matches its live epoch.
    /// 3. `new_rights <= source.rights` (strictly monotonic attenuation).
    /// 4. If `to_slot != from_slot`, `to_slot` must be free and table must have capacity.
    pub fn attenuate<F>(
        &mut self,
        owner: ProcessId,
        from_slot: CapSlot,
        to_slot: CapSlot,
        new_rights: MountRights,
        live_epoch_of: F,
    ) -> Result<(), StorageError>
    where
        F: FnOnce(RegionId) -> Option<Epoch>,
    {
        if !from_slot.is_valid() || !to_slot.is_valid() {
            return Err(StorageError::InvalidSlot);
        }
        let src_idx = self
            .find_index(owner, from_slot)
            .ok_or(StorageError::InvalidCapability)?;
        let src_grant = self.entries[src_idx]
            .ok_or(StorageError::InvalidCapability)?
            .grant;

        let live_epoch = live_epoch_of(src_grant.region).ok_or(StorageError::InvalidRegion)?;
        if src_grant.epoch != live_epoch {
            return Err(StorageError::StaleEpoch);
        }
        if !src_grant.rights.can_attenuate_to(new_rights) {
            return Err(StorageError::InsufficientRights);
        }

        let derived = MountGrant {
            region: src_grant.region,
            epoch: src_grant.epoch,
            rights: new_rights,
        };

        if from_slot == to_slot {
            self.entries[src_idx] = Some(GrantEntry {
                owner,
                slot: to_slot,
                grant: derived,
            });
            return Ok(());
        }

        if self.find_index(owner, to_slot).is_some() {
            return Err(StorageError::SlotOccupied);
        }
        let free = self.find_free().ok_or(StorageError::GrantTableFull)?;
        self.entries[free] = Some(GrantEntry {
            owner,
            slot: to_slot,
            grant: derived,
        });
        self.count += 1;
        Ok(())
    }

    /// Rebinds all capability grants held by `owner` for `region` to `new_epoch`,
    /// enabling process restart / epoch recovery without any client-memory fix-up
    /// (SENTINEL-SPEC §5.2, §5.3).
    ///
    /// Rejects any epoch regression (`new_epoch < existing.epoch`) atomically
    /// before mutating any grant. Returns the number of rebound slots.
    pub fn rebind_epoch(
        &mut self,
        owner: ProcessId,
        region: RegionId,
        new_epoch: Epoch,
    ) -> Result<usize, StorageError> {
        // Pre-validate monotonic epoch progression across all matching slots.
        for entry in self.entries.iter().flatten() {
            if entry.owner == owner && entry.grant.region == region && new_epoch < entry.grant.epoch
            {
                return Err(StorageError::EpochRegression);
            }
        }

        let mut rebound = 0usize;
        for entry in self.entries.iter_mut().flatten() {
            if entry.owner == owner && entry.grant.region == region {
                entry.grant.epoch = new_epoch;
                rebound += 1;
            }
        }
        Ok(rebound)
    }

    /// Revokes a single capability slot belonging to `owner`.
    pub fn revoke_slot(&mut self, owner: ProcessId, slot: CapSlot) -> Result<(), StorageError> {
        if !slot.is_valid() {
            return Err(StorageError::InvalidSlot);
        }
        let idx = self
            .find_index(owner, slot)
            .ok_or(StorageError::InvalidCapability)?;
        self.entries[idx] = None;
        self.count -= 1;
        Ok(())
    }

    /// Revokes all capability slots held by `owner` (e.g., on process teardown).
    /// Returns the number of revoked slots.
    pub fn revoke_process(&mut self, owner: ProcessId) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.entries {
            if let Some(e) = slot
                && e.owner == owner
            {
                *slot = None;
                self.count -= 1;
                removed += 1;
            }
        }
        removed
    }
}
