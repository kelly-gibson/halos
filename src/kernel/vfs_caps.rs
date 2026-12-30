//! Ring-0 persistent VFS mount capability registry (`VfsMountRegistry`,
//! `VFS-SPEC-v0_6_0.md §5.1`, `ARCH-QA-LOG QA-031 §1, QA-032 §4`).
//!
//! Owned inline inside [`crate::kernel::pcb::KernelCoordinator`] under
//! `KERNEL_STATE` (zero extra spinlock). Backs:
//! - `CapGrantSpec::MintVfsMount { volume_id, volume_epoch, rights }` (minting
//!   an armed [`OwnedVfsMount`] carrying an unforgeable [`VfsMountHandle`]),
//! - `CapReclaimer::clone_vfs_mount` (ref-counted copy/attenuation across
//!   `CapTransferMode::Copy` / `DelegateFromCaller`),
//! - `CapReclaimer::reclaim_vfs_mount` (O(1) refcount decrement; invalidates
//!   the slot and bumps its 64-bit `NonZeroEpoch` when `refcount` hits `0`),
//! - `cap_invoke::VFS_VERIFY_CLIENT_MOUNT (0x25)` (O(1) liveness check).

use halos_abi::{Epoch, MountRights, NonZeroEpoch, VolumeId};
use halos_cap::{CapError, OwnedVfsMount, TableMinter, VfsMountHandle, VfsMountTag};

/// Maximum concurrently live distinct VFS mount grants in [`VfsMountRegistry`] (`QA-032 §4a`).
pub const MAX_VFS_MOUNTS: usize = 128;

const PLACEHOLDER_VOL_ID: VolumeId = match VolumeId::new(1) {
    Some(v) => v,
    None => unreachable!(),
};

#[derive(Copy, Clone, Debug)]
struct VfsMountSlot {
    active: bool,
    epoch: NonZeroEpoch,
    volume_id: VolumeId,
    volume_epoch: Epoch,
    refcount: u32,
}

impl VfsMountSlot {
    const EMPTY: Self = Self {
        active: false,
        epoch: NonZeroEpoch::INITIAL,
        volume_id: PLACEHOLDER_VOL_ID,
        volume_epoch: Epoch::INITIAL,
        refcount: 0,
    };
}

/// Authoritative Ring-0 generational registry for `KernelCap::VfsMount` grants.
///
/// Sole minter of [`VfsMountHandle`] via its private move-only [`TableMinter<VfsMountTag>`].
pub struct VfsMountRegistry {
    slots: [VfsMountSlot; MAX_VFS_MOUNTS],
    minter: TableMinter<VfsMountTag>,
    next_epoch: NonZeroEpoch,
    active_count: usize,
}

impl Default for VfsMountRegistry {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl VfsMountRegistry {
    /// Construct an empty [`VfsMountRegistry`] (const-evaluable for `.bss` `KERNEL_STATE`).
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: [VfsMountSlot::EMPTY; MAX_VFS_MOUNTS],
            minter: TableMinter::new(),
            next_epoch: NonZeroEpoch::INITIAL,
            active_count: 0,
        }
    }

    /// Reset all registry slots in place between bare-metal `#[test_case]` runs.
    pub fn reset_in_place(&mut self) {
        self.slots.fill(VfsMountSlot::EMPTY);
        self.next_epoch = NonZeroEpoch::INITIAL;
        self.active_count = 0;
    }

    /// Number of currently live registry slots (`refcount > 0`).
    #[inline]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    /// Mint a fresh registry slot (`refcount = 1`) and return an armed [`OwnedVfsMount`].
    pub fn mint(
        &mut self,
        volume_id: VolumeId,
        volume_epoch: Epoch,
        rights: MountRights,
    ) -> Result<OwnedVfsMount, CapError> {
        let Some(idx) = self.slots.iter().position(|s| !s.active) else {
            return Err(CapError::CSpaceFull);
        };
        let epoch = self.next_epoch;
        self.next_epoch = self
            .next_epoch
            .checked_next()
            .ok_or(CapError::EpochExhausted)?;
        self.slots[idx] = VfsMountSlot {
            active: true,
            epoch,
            volume_id,
            volume_epoch,
            refcount: 1,
        };
        self.active_count += 1;
        let idx_u16 = u16::try_from(idx).map_err(|_| CapError::CSpaceFull)?;
        let handle = self.minter.mint(idx_u16, epoch);
        Ok(OwnedVfsMount::new(handle, volume_id, volume_epoch, rights))
    }

    /// Increment `refcount` for an existing live [`VfsMountHandle`] on `CapTransferMode::Copy`
    /// or `DelegateFromCaller { move_from_caller: false }` and return a fresh armed
    /// [`OwnedVfsMount`] carrying `new_rights`.
    pub fn clone_grant(
        &mut self,
        handle: VfsMountHandle,
        volume_id: VolumeId,
        volume_epoch: Epoch,
        new_rights: MountRights,
    ) -> Result<OwnedVfsMount, CapError> {
        let idx = handle.slot_index();
        let Some(slot) = self.slots.get_mut(idx) else {
            return Err(CapError::InvalidGrantSpec);
        };
        if !slot.active
            || slot.epoch != handle.epoch()
            || slot.volume_id != volume_id
            || slot.volume_epoch != volume_epoch
            || slot.refcount == 0
        {
            return Err(CapError::DomainRevoked);
        }
        slot.refcount = slot
            .refcount
            .checked_add(1)
            .ok_or(CapError::CSpaceFull)?;
        Ok(OwnedVfsMount::new(handle, volume_id, volume_epoch, new_rights))
    }

    /// Decrement `refcount` for `handle` on `CapReclaimer::reclaim_vfs_mount`.
    /// When `refcount` hits `0`, immediately marks the slot inactive and bumps
    /// its 64-bit `NonZeroEpoch` so stale handles fail closed with `StaleEpoch` in O(1).
    pub fn release(&mut self, handle: VfsMountHandle) {
        let idx = handle.slot_index();
        let Some(slot) = self.slots.get_mut(idx) else {
            return;
        };
        if !slot.active || slot.epoch != handle.epoch() || slot.refcount == 0 {
            return;
        }
        slot.refcount -= 1;
        if slot.refcount == 0 {
            slot.active = false;
            if let Some(bumped) = self.next_epoch.checked_next() {
                slot.epoch = self.next_epoch;
                self.next_epoch = bumped;
            }
            self.active_count = self.active_count.saturating_sub(1);
        }
    }

    /// O(1) liveness check used by `cap_invoke::VFS_VERIFY_CLIENT_MOUNT (0x25)`.
    #[inline]
    pub fn verify_live(
        &self,
        handle: VfsMountHandle,
        volume_id: VolumeId,
        volume_epoch: Epoch,
    ) -> bool {
        let idx = handle.slot_index();
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        slot.active
            && slot.refcount > 0
            && slot.epoch == handle.epoch()
            && slot.volume_id == volume_id
            && slot.volume_epoch == volume_epoch
    }

    /// Inspect current `refcount` for a live handle (diagnostic/test helper).
    #[cfg(test)]
    #[inline]
    pub fn refcount_of(&self, handle: VfsMountHandle) -> u32 {
        let idx = handle.slot_index();
        match self.slots.get(idx) {
            Some(slot) if slot.active && slot.epoch == handle.epoch() => slot.refcount,
            _ => 0,
        }
    }
}
