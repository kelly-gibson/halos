//! Fixed-capacity per-process kernel capability space (`CSpace`).
//!
//! Implements `SENTINEL-SPEC v0.5.0 §4.4, §5.2–§5.3`:
//! - User space never holds raw `Capability(u128)` bits; it names capabilities
//!   exclusively by opaque [`CapSlot`] (`u32`) indices into this kernel-owned
//!   table (`MAX_CSPACE_SLOTS = 64`).
//! - On restart or reconfiguration (`RebindCapabilities`), the kernel re-mints
//!   held capability entries in-place under the fresh [`Epoch`] by slot index
//!   with zero user-memory fix-up.

use halos_abi::{CapSlot, Capability, Epoch, MAX_CSPACE_SLOTS, MemoryGrant, Protection, RegionId};

use crate::error::CapError;
use crate::token::{AuthorityGrant, CapAuthority, CapClass, DeviceIoGrant, IoClass};

/// Discriminant distinguishing memory-region capabilities, non-memory kernel
/// authority capabilities, and hardware device I/O capabilities stored inside
/// a [`CSpace`].
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum CSpaceKind {
    /// Memory-region grant validated via [`CapAuthority::validate_memory`].
    Memory,
    /// Non-memory authority grant validated via [`CapAuthority::validate_authority`].
    Authority,
    /// Hardware device I/O grant validated via [`CapAuthority::validate_device_io`].
    DeviceIo,
}

/// Single kernel-held capability slot entry inside a process's [`CSpace`].
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct CSpaceEntry {
    pub cap: Capability,
    pub kind: CSpaceKind,
}

impl CSpaceEntry {
    /// Construct a [`CSpaceEntry`] holding a memory capability.
    #[inline]
    pub const fn memory(cap: Capability) -> Self {
        Self {
            cap,
            kind: CSpaceKind::Memory,
        }
    }

    /// Construct a [`CSpaceEntry`] holding a non-memory authority capability.
    #[inline]
    pub const fn authority(cap: Capability) -> Self {
        Self {
            cap,
            kind: CSpaceKind::Authority,
        }
    }

    /// Construct a [`CSpaceEntry`] holding a hardware device I/O capability.
    #[inline]
    pub const fn device_io(cap: Capability) -> Self {
        Self {
            cap,
            kind: CSpaceKind::DeviceIo,
        }
    }
}

/// Fixed-capacity per-process capability table (`MAX_CSPACE_SLOTS = 64`).
///
/// Zero-allocation and kernel-private: user space only ever observes [`CapSlot`]
/// handles.
#[derive(Clone, Debug)]
pub struct CSpace {
    slots: [Option<CSpaceEntry>; MAX_CSPACE_SLOTS],
    count: usize,
}

impl Default for CSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl CSpace {
    /// Create an empty [`CSpace`] with all `MAX_CSPACE_SLOTS` unoccupied.
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_CSPACE_SLOTS],
            count: 0,
        }
    }

    /// Static slot capacity of every process's [`CSpace`].
    #[inline]
    pub const fn capacity() -> usize {
        MAX_CSPACE_SLOTS
    }

    /// Number of currently occupied slots.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no capabilities are installed.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Insert `entry` into the lowest-numbered free [`CapSlot`].
    pub fn insert(&mut self, entry: CSpaceEntry) -> Result<CapSlot, CapError> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(entry);
                self.count += 1;
                return Ok(CapSlot(idx as u32));
            }
        }
        Err(CapError::CSpaceFull)
    }

    /// Insert `entry` at an explicit [`CapSlot`] index.
    ///
    /// Fails with [`CapError::InvalidSlot`] if `slot` is out of range or
    /// [`CapError::SlotOccupied`] if the slot already holds a capability.
    pub fn insert_at(&mut self, slot: CapSlot, entry: CSpaceEntry) -> Result<(), CapError> {
        if !slot.is_valid() {
            return Err(CapError::InvalidSlot);
        }
        let idx = slot.0 as usize;
        if self.slots[idx].is_some() {
            return Err(CapError::SlotOccupied);
        }
        self.slots[idx] = Some(entry);
        self.count += 1;
        Ok(())
    }

    /// Look up the [`CSpaceEntry`] installed at `slot`.
    pub fn get(&self, slot: CapSlot) -> Result<&CSpaceEntry, CapError> {
        if !slot.is_valid() {
            return Err(CapError::InvalidSlot);
        }
        self.slots[slot.0 as usize]
            .as_ref()
            .ok_or(CapError::SlotEmpty)
    }

    /// Remove and return the [`CSpaceEntry`] installed at `slot`.
    pub fn remove(&mut self, slot: CapSlot) -> Result<CSpaceEntry, CapError> {
        if !slot.is_valid() {
            return Err(CapError::InvalidSlot);
        }
        let entry = self.slots[slot.0 as usize]
            .take()
            .ok_or(CapError::SlotEmpty)?;
        self.count -= 1;
        Ok(entry)
    }

    /// Clear all slots in this [`CSpace`].
    pub fn clear(&mut self) {
        self.slots = [None; MAX_CSPACE_SLOTS];
        self.count = 0;
    }

    /// Iterate over all occupied `(CapSlot, &CSpaceEntry)` pairs in slot order.
    pub fn iter(&self) -> impl Iterator<Item = (CapSlot, &CSpaceEntry)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| entry.as_ref().map(|e| (CapSlot(idx as u32), e)))
    }

    #[inline]
    fn entry_of_kind(&self, slot: CapSlot, kind: CSpaceKind) -> Result<CSpaceEntry, CapError> {
        let entry = *self.get(slot)?;
        if entry.kind != kind {
            return Err(CapError::KindMismatch);
        }
        Ok(entry)
    }

    /// Validate a memory capability held at `slot` against
    /// `(expected_region, live_epoch, required)`.
    pub fn validate_slot_memory(
        &self,
        authority: &CapAuthority,
        slot: CapSlot,
        expected_region: RegionId,
        live_epoch: Epoch,
        required: Protection,
    ) -> Result<MemoryGrant, CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::Memory)?;
        authority.validate_memory(entry.cap, expected_region, live_epoch, required)
    }

    /// Validate a non-memory authority capability held at `slot` against
    /// `(expected_subject, live_epoch, required)`.
    pub fn validate_slot_authority(
        &self,
        authority: &CapAuthority,
        slot: CapSlot,
        expected_subject: u64,
        live_epoch: Epoch,
        required: CapClass,
    ) -> Result<AuthorityGrant, CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::Authority)?;
        authority.validate_authority(entry.cap, expected_subject, live_epoch, required)
    }

    /// Validate a hardware device I/O capability held at `slot` against
    /// `(expected_device, live_epoch, required)`.
    pub fn validate_slot_device_io(
        &self,
        authority: &CapAuthority,
        slot: CapSlot,
        expected_device: u64,
        live_epoch: Epoch,
        required: IoClass,
    ) -> Result<DeviceIoGrant, CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::DeviceIo)?;
        authority.validate_device_io(entry.cap, expected_device, live_epoch, required)
    }

    /// Attenuate a memory capability in-place at `slot`, strictly forbidding
    /// rights widening.
    pub fn attenuate_slot_memory(
        &mut self,
        authority: &CapAuthority,
        slot: CapSlot,
        live_epoch: Epoch,
        new_rights: Protection,
    ) -> Result<(), CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::Memory)?;
        let attenuated = authority.attenuate_memory(entry.cap, live_epoch, new_rights)?;
        self.slots[slot.0 as usize] = Some(CSpaceEntry::memory(attenuated));
        Ok(())
    }

    /// Attenuate a non-memory authority capability in-place at `slot`, strictly
    /// forbidding rights widening.
    pub fn attenuate_slot_authority(
        &mut self,
        authority: &CapAuthority,
        slot: CapSlot,
        live_epoch: Epoch,
        new_class: CapClass,
    ) -> Result<(), CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::Authority)?;
        let attenuated = authority.attenuate_authority(entry.cap, live_epoch, new_class)?;
        self.slots[slot.0 as usize] = Some(CSpaceEntry::authority(attenuated));
        Ok(())
    }

    /// Attenuate a hardware device I/O capability in-place at `slot`, strictly
    /// forbidding rights widening.
    pub fn attenuate_slot_device_io(
        &mut self,
        authority: &CapAuthority,
        slot: CapSlot,
        live_epoch: Epoch,
        new_rights: IoClass,
    ) -> Result<(), CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::DeviceIo)?;
        let attenuated = authority.attenuate_device_io(entry.cap, live_epoch, new_rights)?;
        self.slots[slot.0 as usize] = Some(CSpaceEntry::device_io(attenuated));
        Ok(())
    }

    /// Re-mint every valid memory capability targeting `region` in-place under
    /// `new_epoch`, preserving each entry's [`CapSlot`] index and [`Protection`]
    /// with zero user-memory fix-up (`SENTINEL §5.2–§5.3`).
    ///
    /// Returns the number of slots rebound.
    pub fn rebind_memory_epoch(
        &mut self,
        authority: &CapAuthority,
        region: RegionId,
        new_epoch: Epoch,
    ) -> usize {
        let mut rebound = 0usize;
        for entry in self.slots.iter_mut().flatten() {
            if entry.kind != CSpaceKind::Memory {
                continue;
            }
            if let Ok(grant) = authority.decode_memory(entry.cap)
                && grant.region == region
            {
                entry.cap = authority.mint_memory(grant.region, new_epoch, grant.rights);
                rebound += 1;
            }
        }
        rebound
    }

    /// Re-mint every valid authority capability targeting `subject` in-place
    /// under `new_epoch`, preserving each entry's [`CapSlot`] and [`CapClass`].
    ///
    /// Returns the number of slots rebound.
    pub fn rebind_authority_epoch(
        &mut self,
        authority: &CapAuthority,
        subject: u64,
        new_epoch: Epoch,
    ) -> usize {
        let mut rebound = 0usize;
        for entry in self.slots.iter_mut().flatten() {
            if entry.kind != CSpaceKind::Authority {
                continue;
            }
            if let Ok(grant) = authority.decode_authority(entry.cap)
                && grant.subject == subject
            {
                entry.cap = authority.mint_authority(grant.subject, new_epoch, grant.class);
                rebound += 1;
            }
        }
        rebound
    }

    /// Re-mint every valid authority capability targeting `(subject, class)`
    /// in-place under `new_epoch`, preserving each entry's [`CapSlot`] without
    /// touching unrelated capability classes sharing the same numeric `subject`.
    ///
    /// Returns the number of slots rebound.
    pub fn rebind_authority_class_epoch(
        &mut self,
        authority: &CapAuthority,
        subject: u64,
        class: CapClass,
        new_epoch: Epoch,
    ) -> usize {
        let mut rebound = 0usize;
        for entry in self.slots.iter_mut().flatten() {
            if entry.kind != CSpaceKind::Authority {
                continue;
            }
            if let Ok(grant) = authority.decode_authority(entry.cap)
                && grant.subject == subject
                && grant.class == class
            {
                entry.cap = authority.mint_authority(grant.subject, new_epoch, grant.class);
                rebound += 1;
            }
        }
        rebound
    }

    /// Atomically re-mint ALL held capabilities in this [`CSpace`] in-place
    /// under `new_epoch` for a process restart (`SENTINEL §5.2–§5.3`
    /// `RebindCapabilities`).
    ///
    /// Every [`CapSlot`] index, target (`RegionId` / `subject`), and rights mask
    /// is preserved with zero user-memory fix-up. If any occupied slot contains
    /// a corrupted or unauthenticated token, the entire rebind fails cleanly
    /// without mutating any slot.
    pub fn rebind_all_for_restart(
        &mut self,
        authority: &CapAuthority,
        new_epoch: Epoch,
    ) -> Result<usize, CapError> {
        let mut staged = [None; MAX_CSPACE_SLOTS];
        let mut rebound = 0usize;

        for (idx, slot) in self.slots.iter().enumerate() {
            if let Some(entry) = *slot {
                let reminted = match entry.kind {
                    CSpaceKind::Memory => {
                        CSpaceEntry::memory(authority.remint_memory(entry.cap, new_epoch)?)
                    }
                    CSpaceKind::Authority => {
                        CSpaceEntry::authority(authority.remint_authority(entry.cap, new_epoch)?)
                    }
                    CSpaceKind::DeviceIo => {
                        CSpaceEntry::device_io(authority.remint_device_io(entry.cap, new_epoch)?)
                    }
                };
                staged[idx] = Some(reminted);
                rebound += 1;
            }
        }

        self.slots = staged;
        Ok(rebound)
    }
}
