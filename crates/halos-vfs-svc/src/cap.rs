//! Service-internal [`MountGrantTable`] and pluggable Ring-0 [`MountCapVerifier`]
//! trait (`VFS-SPEC-v0_6_0.md §5.1`, `ARCH-QA-LOG QA-031 §1, §3a`).
//!
//! Uses single-source `halos_abi::{MountRights, VolumeId, StorageError}` with
//! ZERO duplicate rights enums and ZERO spoofable `caller: ProcessId` trust.

use halos_abi::cap::MountRights;
use halos_abi::storage::StorageError;
use halos_abi::syscall::RecvMeta;
use halos_abi::types::{CAP_SLOT_HEAP, CapSlot, DomainId, Epoch, ProcessId, VolumeId};

/// Default maximum number of active mount grants cached in [`MountGrantTable`].
pub const DEFAULT_MAX_GRANTS: usize = 64;

/// Pluggable Ring-0 `KernelCap::VfsMount` possession verifier (`VFS-SPEC §5.1`,
/// `QA-031 §1`).
///
/// In Ring-3 `services/vfs-svc` (Wave 2b), this trait delegates directly to
/// `halos_rt::syscall_vfs_verify_client_mount` (`cap_invoke::VFS_VERIFY_CLIENT_MOUNT = 0x25`).
/// On host unit tests, a mock verifier can simulate live, attenuated, revoked,
/// or stale `CSpace` mount slots deterministically.
pub trait MountCapVerifier {
    /// Verify that `(sender_pid, sender_epoch, cap_slot)` currently holds a live,
    /// unrevoked Ring-0 `KernelCap::VfsMount` matching `(volume_id, >= required_rights)`
    /// and return its authoritative `volume_epoch`.
    fn verify_client_mount(
        &mut self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        cap_slot: CapSlot,
        volume_id: VolumeId,
        required_rights: MountRights,
    ) -> Result<Epoch, StorageError>;
}

/// Resolved capability grant bound to a persistent `(VolumeId, Epoch)` volume.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MountGrant {
    volume_id: VolumeId,
    volume_epoch: Epoch,
    rights: MountRights,
}

impl MountGrant {
    #[inline]
    pub const fn volume_id(self) -> VolumeId {
        self.volume_id
    }

    #[inline]
    pub const fn volume_epoch(self) -> Epoch {
        self.volume_epoch
    }

    #[inline]
    pub const fn rights(self) -> MountRights {
        self.rights
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct GrantEntry {
    client_pid: ProcessId,
    client_domain: DomainId,
    client_epoch: Epoch,
    cap_slot: CapSlot,
    grant: MountGrant,
}

/// All-zero-initialized storage slot for [`MountGrantTable`] so static
/// `VfsService` instances land cleanly in `.bss` (`FileSiz == 0`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct GrantSlot {
    occupied: bool,
    rights_raw: u8,
    cap_slot_raw: u32,
    client_pid_raw: u64,
    client_domain_raw: u64,
    client_epoch_raw: u64,
    volume_id_raw: u64,
    volume_epoch_raw: u64,
}

impl GrantSlot {
    const EMPTY: Self = Self {
        occupied: false,
        rights_raw: 0,
        cap_slot_raw: 0,
        client_pid_raw: 0,
        client_domain_raw: 0,
        client_epoch_raw: 0,
        volume_id_raw: 0,
        volume_epoch_raw: 0,
    };

    #[inline]
    const fn from_entry(e: GrantEntry) -> Self {
        Self {
            occupied: true,
            rights_raw: e.grant.rights as u8,
            cap_slot_raw: e.cap_slot.0,
            client_pid_raw: e.client_pid.get(),
            client_domain_raw: e.client_domain.get(),
            client_epoch_raw: e.client_epoch.get(),
            volume_id_raw: e.grant.volume_id.get(),
            volume_epoch_raw: e.grant.volume_epoch.get(),
        }
    }

    #[inline]
    fn to_entry(self) -> Option<GrantEntry> {
        if !self.occupied {
            return None;
        }
        Some(GrantEntry {
            client_pid: ProcessId::new(self.client_pid_raw)?,
            client_domain: DomainId::new(self.client_domain_raw)?,
            client_epoch: Epoch::new(self.client_epoch_raw)?,
            cap_slot: CapSlot(self.cap_slot_raw),
            grant: MountGrant {
                volume_id: VolumeId::new(self.volume_id_raw)?,
                volume_epoch: Epoch::new(self.volume_epoch_raw)?,
                rights: MountRights::from_u8(self.rights_raw)?,
            },
        })
    }
}

/// Fixed-capacity service-internal table authenticating Ring-0-stamped
/// `(RecvMeta.sender_pid, sender_domain, sender_epoch, cap_slot)` tuples
/// (`VFS-SPEC §5.1`).
pub struct MountGrantTable<const MAX_GRANTS: usize = DEFAULT_MAX_GRANTS> {
    entries: [GrantSlot; MAX_GRANTS],
    count: usize,
}

impl<const MAX_GRANTS: usize> Default for MountGrantTable<MAX_GRANTS> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// Parameters for registering a client mount grant in [`MountGrantTable`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MountGrantRegistration {
    pub client_pid: ProcessId,
    pub client_domain: DomainId,
    pub client_epoch: Epoch,
    pub cap_slot: CapSlot,
    pub volume_id: VolumeId,
    pub volume_epoch: Epoch,
    pub rights: MountRights,
}

impl<const MAX_GRANTS: usize> MountGrantTable<MAX_GRANTS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [GrantSlot::EMPTY; MAX_GRANTS],
            count: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn find_index(
        &self,
        client_pid: ProcessId,
        client_domain: DomainId,
        client_epoch: Epoch,
        cap_slot: CapSlot,
    ) -> Option<usize> {
        for (i, slot) in self.entries.iter().enumerate() {
            if let Some(e) = slot.to_entry()
                && e.client_pid == client_pid
                && e.client_domain == client_domain
                && e.client_epoch == client_epoch
                && e.cap_slot == cap_slot
            {
                return Some(i);
            }
        }
        None
    }

    fn find_free(&self) -> Option<usize> {
        self.entries.iter().position(|s| !s.occupied)
    }

    /// Evict all cached mount grants whose `volume_id` no longer exists or whose
    /// bound `volume_epoch` is strictly older than the volume's current `live_epoch`.
    pub fn evict_stale<F>(&mut self, mut live_epoch_of: F) -> usize
    where
        F: FnMut(VolumeId) -> Option<Epoch>,
    {
        let mut evicted = 0usize;
        for slot in &mut self.entries {
            if let Some(e) = slot.to_entry() {
                let is_stale = match live_epoch_of(e.grant.volume_id) {
                    Some(live_ep) => e.grant.volume_epoch < live_ep,
                    None => true,
                };
                if is_stale {
                    *slot = GrantSlot::EMPTY;
                    self.count -= 1;
                    evicted += 1;
                }
            }
        }
        evicted
    }

    /// Install a new mount grant for `(client_pid, client_domain, client_epoch, cap_slot)`.
    ///
    /// Rejects `CapSlot(0)` (`CAP_SLOT_HEAP`) with `StorageError::InvalidSlot`.
    /// Permits in-place replacement of an existing entry for the same
    /// `(client_pid, client_domain, client_epoch, cap_slot)` when
    /// `existing.grant.volume_epoch < reg.volume_epoch` (post-`ExpireDomain` rebind).
    pub fn register(&mut self, reg: MountGrantRegistration) -> Result<(), StorageError> {
        if reg.cap_slot == CAP_SLOT_HEAP || !reg.cap_slot.is_valid() {
            return Err(StorageError::InvalidSlot);
        }
        let new_entry = GrantEntry {
            client_pid: reg.client_pid,
            client_domain: reg.client_domain,
            client_epoch: reg.client_epoch,
            cap_slot: reg.cap_slot,
            grant: MountGrant {
                volume_id: reg.volume_id,
                volume_epoch: reg.volume_epoch,
                rights: reg.rights,
            },
        };
        if let Some(idx) = self.find_index(
            reg.client_pid,
            reg.client_domain,
            reg.client_epoch,
            reg.cap_slot,
        ) {
            let existing = self.entries[idx]
                .to_entry()
                .expect("found index must be occupied");
            if existing.grant.volume_epoch < reg.volume_epoch {
                self.entries[idx] = GrantSlot::from_entry(new_entry);
                return Ok(());
            }
            return Err(StorageError::SlotOccupied);
        }
        let free = self.find_free().ok_or(StorageError::GrantTableFull)?;
        self.entries[free] = GrantSlot::from_entry(new_entry);
        self.count += 1;
        Ok(())
    }

    /// Install a mount grant like [`Self::register`], evicting any stale entries
    /// (`grant.volume_epoch < live_epoch`) before failing with `GrantTableFull`
    /// and permitting in-place replacement of stale existing entries (`MF-4`).
    pub fn register_with_eviction<F>(
        &mut self,
        reg: MountGrantRegistration,
        mut live_epoch_of: F,
    ) -> Result<(), StorageError>
    where
        F: FnMut(VolumeId) -> Option<Epoch>,
    {
        if reg.cap_slot == CAP_SLOT_HEAP || !reg.cap_slot.is_valid() {
            return Err(StorageError::InvalidSlot);
        }
        let new_entry = GrantEntry {
            client_pid: reg.client_pid,
            client_domain: reg.client_domain,
            client_epoch: reg.client_epoch,
            cap_slot: reg.cap_slot,
            grant: MountGrant {
                volume_id: reg.volume_id,
                volume_epoch: reg.volume_epoch,
                rights: reg.rights,
            },
        };
        if let Some(idx) = self.find_index(
            reg.client_pid,
            reg.client_domain,
            reg.client_epoch,
            reg.cap_slot,
        ) {
            let existing = self.entries[idx]
                .to_entry()
                .expect("found index must be occupied");
            let existing_is_stale = live_epoch_of(existing.grant.volume_id)
                .is_none_or(|live_ep| existing.grant.volume_epoch < live_ep);
            if existing.grant.volume_epoch < reg.volume_epoch || existing_is_stale {
                self.entries[idx] = GrantSlot::from_entry(new_entry);
                return Ok(());
            }
            return Err(StorageError::SlotOccupied);
        }
        let free = match self.find_free() {
            Some(idx) => idx,
            None => {
                let _ = self.evict_stale(live_epoch_of);
                self.find_free().ok_or(StorageError::GrantTableFull)?
            }
        };
        self.entries[free] = GrantSlot::from_entry(new_entry);
        self.count += 1;
        Ok(())
    }

    /// Revoke all grants held by `(client_pid, client_epoch)`. Returns count revoked.
    pub fn revoke_process(&mut self, client_pid: ProcessId, client_epoch: Epoch) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.entries {
            if let Some(e) = slot.to_entry()
                && e.client_pid == client_pid
                && e.client_epoch == client_epoch
            {
                *slot = GrantSlot::EMPTY;
                self.count -= 1;
                removed += 1;
            }
        }
        removed
    }

    /// Revoke one specific `(client_pid, client_domain, client_epoch, cap_slot)` grant.
    pub fn revoke_slot(
        &mut self,
        client_pid: ProcessId,
        client_domain: DomainId,
        client_epoch: Epoch,
        cap_slot: CapSlot,
    ) -> Result<(), StorageError> {
        if cap_slot == CAP_SLOT_HEAP || !cap_slot.is_valid() {
            return Err(StorageError::InvalidSlot);
        }
        let idx = self
            .find_index(client_pid, client_domain, client_epoch, cap_slot)
            .ok_or(StorageError::InvalidCapability)?;
        self.entries[idx] = GrantSlot::EMPTY;
        self.count -= 1;
        Ok(())
    }

    /// Update the bound `volume_epoch` for all grants targeting `volume_id`
    /// (`new_epoch` must not regress below any existing grant's epoch).
    pub fn rebind_volume_epoch(
        &mut self,
        volume_id: VolumeId,
        new_epoch: Epoch,
    ) -> Result<usize, StorageError> {
        for slot in &self.entries {
            if let Some(entry) = slot.to_entry()
                && entry.grant.volume_id == volume_id
                && new_epoch < entry.grant.volume_epoch
            {
                return Err(StorageError::EpochRegression);
            }
        }
        let mut updated = 0usize;
        for slot in &mut self.entries {
            if let Some(entry) = slot.to_entry()
                && entry.grant.volume_id == volume_id
            {
                slot.volume_epoch_raw = new_epoch.get();
                updated += 1;
            }
        }
        Ok(updated)
    }

    /// Authenticate a Ring-0-stamped `RecvMeta` + `cap_slot` against this table,
    /// the volume's live `(owner_domain, live_epoch)`, and `required_rights`.
    pub fn validate<F>(
        &self,
        recv_meta: RecvMeta,
        cap_slot: CapSlot,
        required_rights: MountRights,
        volume_info: F,
    ) -> Result<MountGrant, StorageError>
    where
        F: FnOnce(VolumeId) -> Option<(DomainId, Epoch)>,
    {
        if cap_slot == CAP_SLOT_HEAP || !cap_slot.is_valid() {
            return Err(StorageError::InvalidSlot);
        }
        let idx = self
            .find_index(
                recv_meta.sender_pid,
                recv_meta.sender_domain,
                recv_meta.sender_epoch,
                cap_slot,
            )
            .ok_or(StorageError::InvalidCapability)?;
        let grant = self.entries[idx]
            .to_entry()
            .ok_or(StorageError::InvalidCapability)?
            .grant;
        let (owner_domain, live_epoch) =
            volume_info(grant.volume_id).ok_or(StorageError::InvalidVolume)?;
        if owner_domain != recv_meta.sender_domain {
            return Err(StorageError::InvalidCapability);
        }
        if grant.volume_epoch != live_epoch {
            return Err(StorageError::StaleEpoch);
        }
        if !required_rights.is_subset_of(grant.rights) {
            return Err(StorageError::InsufficientRights);
        }
        Ok(grant)
    }
}
