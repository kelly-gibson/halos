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
use crate::token::{
    AuthorityGrant, CapAuthority, CapClass, DeviceIoGrant, EPOCH_SHIFT, IoClass, TraceClass,
    TraceGrant, TraceScope, ct_eq_u32, ct_eq_u64,
};

const _: () = {
    assert!(MAX_CSPACE_SLOTS.is_power_of_two());
};

/// Discriminant distinguishing memory-region capabilities, non-memory kernel
/// authority capabilities, hardware device I/O capabilities, and HTrace
/// observability capabilities stored inside a [`CSpace`].
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum CSpaceKind {
    /// Memory-region grant validated via [`CapAuthority::validate_memory`].
    Memory,
    /// Non-memory authority grant validated via [`CapAuthority::validate_authority`].
    Authority,
    /// Hardware device I/O grant validated via [`CapAuthority::validate_device_io`].
    DeviceIo,
    /// HTrace observability grant validated via [`CapAuthority::validate_trace`].
    Trace,
}

/// Single kernel-held capability slot entry inside a process's [`CSpace`].
///
/// Widened internally with the full 64-bit `full_epoch` alongside the
/// unchanged 128-bit ABI [`Capability`] wire token (`HALOS Roadmap R8 & M5`),
/// eliminating 32-bit epoch wraparound aliasing with zero ABI break.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct CSpaceEntry {
    pub cap: Capability,
    pub kind: CSpaceKind,
    /// Full 64-bit kernel-internal epoch unconditionally bound to this capability slot.
    pub full_epoch: Epoch,
}

impl CSpaceEntry {
    #[inline]
    const fn cap_epoch_lo32(cap: Capability) -> Epoch {
        Epoch(((cap.0 >> EPOCH_SHIFT) as u32) as u64)
    }

    /// Construct a [`CSpaceEntry`] holding a memory capability (low-32 epoch extracted from token).
    #[inline]
    pub const fn memory(cap: Capability) -> Self {
        Self::memory_with_epoch(cap, Self::cap_epoch_lo32(cap))
    }

    /// Construct a [`CSpaceEntry`] holding a memory capability with an authoritative full 64-bit [`Epoch`].
    #[inline]
    pub const fn memory_with_epoch(cap: Capability, epoch: Epoch) -> Self {
        Self {
            cap,
            kind: CSpaceKind::Memory,
            full_epoch: epoch,
        }
    }

    /// Construct a [`CSpaceEntry`] holding a non-memory authority capability (low-32 epoch extracted from token).
    #[inline]
    pub const fn authority(cap: Capability) -> Self {
        Self::authority_with_epoch(cap, Self::cap_epoch_lo32(cap))
    }

    /// Construct a [`CSpaceEntry`] holding a non-memory authority capability with an authoritative full 64-bit [`Epoch`].
    #[inline]
    pub const fn authority_with_epoch(cap: Capability, epoch: Epoch) -> Self {
        Self {
            cap,
            kind: CSpaceKind::Authority,
            full_epoch: epoch,
        }
    }

    /// Construct a [`CSpaceEntry`] holding a hardware device I/O capability (low-32 epoch extracted from token).
    #[inline]
    pub const fn device_io(cap: Capability) -> Self {
        Self::device_io_with_epoch(cap, Self::cap_epoch_lo32(cap))
    }

    /// Construct a [`CSpaceEntry`] holding a hardware device I/O capability with an authoritative full 64-bit [`Epoch`].
    #[inline]
    pub const fn device_io_with_epoch(cap: Capability, epoch: Epoch) -> Self {
        Self {
            cap,
            kind: CSpaceKind::DeviceIo,
            full_epoch: epoch,
        }
    }

    /// Construct a [`CSpaceEntry`] holding an HTrace observability capability (low-32 epoch extracted from token).
    #[inline]
    pub const fn trace(cap: Capability) -> Self {
        Self::trace_with_epoch(cap, Self::cap_epoch_lo32(cap))
    }

    /// Construct a [`CSpaceEntry`] holding an HTrace observability capability with an authoritative full 64-bit [`Epoch`].
    #[inline]
    pub const fn trace_with_epoch(cap: Capability, epoch: Epoch) -> Self {
        Self {
            cap,
            kind: CSpaceKind::Trace,
            full_epoch: epoch,
        }
    }

    /// Unconditional constant-time verification of the kernel-internal 64-bit epoch.
    ///
    /// Prevents 32-bit epoch wraparound aliasing (`Epoch(1)` vs `Epoch(1 + (1u64 << 32))`).
    #[inline]
    pub fn check_full_epoch(&self, live_epoch: Epoch) -> Result<(), CapError> {
        if !ct_eq_u64(self.full_epoch.0, live_epoch.0) {
            return Err(CapError::StaleEpoch);
        }
        Ok(())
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

    #[inline]
    fn clamped_index(slot: CapSlot) -> Result<usize, CapError> {
        if !slot.is_valid() {
            return Err(CapError::InvalidSlot);
        }
        Ok(core::hint::black_box((slot.0 as usize) & (MAX_CSPACE_SLOTS - 1)))
    }

    #[inline]
    fn set_clamped_slot(&mut self, slot: CapSlot, entry: CSpaceEntry) {
        let idx = core::hint::black_box((slot.0 as usize) & (MAX_CSPACE_SLOTS - 1));
        self.slots[idx] = Some(entry);
    }

    /// Insert `entry` at an explicit [`CapSlot`] index.
    ///
    /// Fails with [`CapError::InvalidSlot`] if `slot` is out of range or
    /// [`CapError::SlotOccupied`] if the slot already holds a capability.
    pub fn insert_at(&mut self, slot: CapSlot, entry: CSpaceEntry) -> Result<(), CapError> {
        let idx = Self::clamped_index(slot)?;
        if self.slots[idx].is_some() {
            return Err(CapError::SlotOccupied);
        }
        self.slots[idx] = Some(entry);
        self.count += 1;
        Ok(())
    }

    /// Look up the [`CSpaceEntry`] installed at `slot`.
    ///
    /// Applies a Spectre v1 index-clamping optimization barrier (`black_box`)
    /// after the bounds check so speculative execution cannot index past `MAX_CSPACE_SLOTS`.
    pub fn get(&self, slot: CapSlot) -> Result<&CSpaceEntry, CapError> {
        let idx = Self::clamped_index(slot)?;
        self.slots[idx].as_ref().ok_or(CapError::SlotEmpty)
    }

    /// Remove and return the [`CSpaceEntry`] installed at `slot`.
    pub fn remove(&mut self, slot: CapSlot) -> Result<CSpaceEntry, CapError> {
        let idx = Self::clamped_index(slot)?;
        let entry = self.slots[idx].take().ok_or(CapError::SlotEmpty)?;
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
    /// `(expected_region, live_epoch, required)`, enforcing both the 24-bit
    /// keyed MAC + low-32 epoch and the full 64-bit internal `CSpaceEntry` epoch
    /// in constant time.
    pub fn validate_slot_memory(
        &self,
        authority: &CapAuthority,
        slot: CapSlot,
        expected_region: RegionId,
        live_epoch: Epoch,
        required: Protection,
    ) -> Result<MemoryGrant, CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::Memory)?;
        let grant = authority.decode_memory(entry.cap)?;
        if !ct_eq_u64(grant.region.0, expected_region.0) {
            return Err(CapError::TargetMismatch);
        }
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        entry.check_full_epoch(live_epoch)?;
        if !required.is_subset_of(grant.rights) {
            return Err(CapError::InsufficientRights);
        }
        Ok(MemoryGrant {
            epoch: live_epoch,
            ..grant
        })
    }

    /// Validate a non-memory authority capability held at `slot` against
    /// `(expected_subject, live_epoch, required)`, enforcing both the 24-bit
    /// keyed MAC + low-32 epoch and the full 64-bit internal `CSpaceEntry` epoch
    /// in constant time.
    pub fn validate_slot_authority(
        &self,
        authority: &CapAuthority,
        slot: CapSlot,
        expected_subject: u64,
        live_epoch: Epoch,
        required: CapClass,
    ) -> Result<AuthorityGrant, CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::Authority)?;
        let grant = authority.decode_authority(entry.cap)?;
        if !ct_eq_u64(grant.subject, expected_subject) {
            return Err(CapError::TargetMismatch);
        }
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        entry.check_full_epoch(live_epoch)?;
        if !required.is_subset_of(grant.class) {
            return Err(CapError::InsufficientRights);
        }
        Ok(AuthorityGrant {
            epoch: live_epoch,
            ..grant
        })
    }

    /// Validate a hardware device I/O capability held at `slot` against
    /// `(expected_device, live_epoch, required)`, enforcing both the 24-bit
    /// keyed MAC + low-32 epoch and the full 64-bit internal `CSpaceEntry` epoch
    /// in constant time.
    pub fn validate_slot_device_io(
        &self,
        authority: &CapAuthority,
        slot: CapSlot,
        expected_device: u64,
        live_epoch: Epoch,
        required: IoClass,
    ) -> Result<DeviceIoGrant, CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::DeviceIo)?;
        let grant = authority.decode_device_io(entry.cap)?;
        if !ct_eq_u64(grant.device_id, expected_device) {
            return Err(CapError::TargetMismatch);
        }
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        entry.check_full_epoch(live_epoch)?;
        if !required.is_subset_of(grant.rights) {
            return Err(CapError::InsufficientRights);
        }
        Ok(DeviceIoGrant {
            epoch: live_epoch,
            ..grant
        })
    }

    /// Validate an HTrace capability held at `slot` against
    /// `(expected_scope, live_epoch, required)`, enforcing both the 24-bit
    /// keyed MAC + low-32 epoch and the full 64-bit internal `CSpaceEntry` epoch
    /// in constant time.
    pub fn validate_slot_trace(
        &self,
        authority: &CapAuthority,
        slot: CapSlot,
        expected_scope: TraceScope,
        live_epoch: Epoch,
        required: TraceClass,
    ) -> Result<TraceGrant, CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::Trace)?;
        let grant = authority.decode_trace(entry.cap)?;
        let grant_subject = grant
            .scope
            .checked_to_subject()
            .ok_or(CapError::TargetMismatch)?;
        let expected_subject = expected_scope
            .checked_to_subject()
            .ok_or(CapError::TargetMismatch)?;
        if !ct_eq_u64(grant_subject, expected_subject) {
            return Err(CapError::TargetMismatch);
        }
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        entry.check_full_epoch(live_epoch)?;
        if !required.is_subset_of(grant.rights) {
            return Err(CapError::InsufficientRights);
        }
        Ok(TraceGrant {
            epoch: live_epoch,
            ..grant
        })
    }

    /// Decode and authenticate an HTrace capability held at `slot` against
    /// `(live_epoch, required)` without restricting to a single expected scope,
    /// returning the authenticated [`TraceGrant`] so the kernel can enforce
    /// `grant.scope` directly (e.g., `TRACE_DRAIN`).
    pub fn decode_slot_trace(
        &self,
        authority: &CapAuthority,
        slot: CapSlot,
        live_epoch: Epoch,
        required: TraceClass,
    ) -> Result<TraceGrant, CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::Trace)?;
        let grant = authority.decode_trace(entry.cap)?;
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        entry.check_full_epoch(live_epoch)?;
        if !required.is_subset_of(grant.rights) {
            return Err(CapError::InsufficientRights);
        }
        Ok(TraceGrant {
            epoch: live_epoch,
            ..grant
        })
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
        let grant = authority.decode_memory(entry.cap)?;
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        entry.check_full_epoch(live_epoch)?;
        if !new_rights.is_subset_of(grant.rights) {
            return Err(CapError::RightsEscalation);
        }
        let attenuated = authority.mint_memory(grant.region, live_epoch, new_rights);
        self.set_clamped_slot(slot, CSpaceEntry::memory_with_epoch(attenuated, live_epoch));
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
        let grant = authority.decode_authority(entry.cap)?;
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        entry.check_full_epoch(live_epoch)?;
        if !new_class.is_subset_of(grant.class) {
            return Err(CapError::RightsEscalation);
        }
        let attenuated = authority.mint_authority(grant.subject, live_epoch, new_class);
        self.set_clamped_slot(
            slot,
            CSpaceEntry::authority_with_epoch(attenuated, live_epoch),
        );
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
        let grant = authority.decode_device_io(entry.cap)?;
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        entry.check_full_epoch(live_epoch)?;
        if !new_rights.is_subset_of(grant.rights) {
            return Err(CapError::RightsEscalation);
        }
        let attenuated = authority.mint_device_io(grant.device_id, live_epoch, new_rights);
        self.set_clamped_slot(
            slot,
            CSpaceEntry::device_io_with_epoch(attenuated, live_epoch),
        );
        Ok(())
    }

    /// Attenuate an HTrace observability capability in-place at `slot`, strictly
    /// forbidding rights widening.
    pub fn attenuate_slot_trace(
        &mut self,
        authority: &CapAuthority,
        slot: CapSlot,
        live_epoch: Epoch,
        new_rights: TraceClass,
    ) -> Result<(), CapError> {
        let entry = self.entry_of_kind(slot, CSpaceKind::Trace)?;
        let grant = authority.decode_trace(entry.cap)?;
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        entry.check_full_epoch(live_epoch)?;
        if !new_rights.is_subset_of(grant.rights) {
            return Err(CapError::RightsEscalation);
        }
        let attenuated = authority.mint_trace(grant.scope, live_epoch, new_rights);
        self.set_clamped_slot(slot, CSpaceEntry::trace_with_epoch(attenuated, live_epoch));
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
                entry.full_epoch = new_epoch;
                rebound += 1;
            }
        }
        rebound
    }

    fn rebind_authority_matching(
        &mut self,
        authority: &CapAuthority,
        subject: u64,
        class_filter: Option<CapClass>,
        new_epoch: Epoch,
    ) -> usize {
        let mut rebound = 0usize;
        for entry in self.slots.iter_mut().flatten() {
            if entry.kind != CSpaceKind::Authority {
                continue;
            }
            if let Ok(grant) = authority.decode_authority(entry.cap)
                && grant.subject == subject
                && class_filter.is_none_or(|c| grant.class == c)
            {
                entry.cap = authority.mint_authority(grant.subject, new_epoch, grant.class);
                entry.full_epoch = new_epoch;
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
        self.rebind_authority_matching(authority, subject, None, new_epoch)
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
        self.rebind_authority_matching(authority, subject, Some(class), new_epoch)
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
                    CSpaceKind::Memory => CSpaceEntry::memory_with_epoch(
                        authority.remint_memory(entry.cap, new_epoch)?,
                        new_epoch,
                    ),
                    CSpaceKind::Authority => CSpaceEntry::authority_with_epoch(
                        authority.remint_authority(entry.cap, new_epoch)?,
                        new_epoch,
                    ),
                    CSpaceKind::DeviceIo => CSpaceEntry::device_io_with_epoch(
                        authority.remint_device_io(entry.cap, new_epoch)?,
                        new_epoch,
                    ),
                    CSpaceKind::Trace => CSpaceEntry::trace_with_epoch(
                        authority.remint_trace(entry.cap, new_epoch)?,
                        new_epoch,
                    ),
                };
                staged[idx] = Some(reminted);
                rebound += 1;
            }
        }

        self.slots = staged;
        Ok(rebound)
    }
}
