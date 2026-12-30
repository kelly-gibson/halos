//! Fixed-capacity per-process kernel capability space (`CSpace`) with atomic
//! transactional `apply_slot_mutations`, `CapSlot(0)` `HEAP` immutability,
//! `CapTransfer` (`Copy` / `Move` / `LeaseUntilReply`), and $O(1)$
//! `DomainTable::is_live(grant_domain)` enforcement
//! (`HALOS-MEMORY-SPEC-v0_6_0.md §5.2–§5.4`, `SENTINEL-SPEC §3.5`, `QA-004`).

use halos_abi::{
    CAP_SLOT_HEAP, CSpaceLayout, CapClass, CapGrantSpec, CapSlot, CapTransfer, CapTransferMode,
    EpRights, Epoch, IoClass, MAX_CSPACE_SLOTS, MAX_SLOT_MUTATIONS, MemoryGrant, ModuleId,
    MountRights, ProcessId, Protection, RegionId, RightsAttenuation, SlotMutation, SlotOp,
    TraceClass, VolumeId,
};

use crate::domain::DomainTable;
use crate::error::CapError;
use crate::grant::{
    AuthorityScope, CSpaceSlotEntry, CapReclaimer, KernelCap, OwnedDeviceGrant, OwnedIoQueueGrant,
    OwnedShutdownGrant, OwnedTraceSession, OwnedVfsMount,
};
use crate::handle::{BootImageHandle, DomainHandle, EndpointHandle};

const _: () = {
    assert!(MAX_CSPACE_SLOTS.is_power_of_two());
    assert!(MAX_SLOT_MUTATIONS <= MAX_CSPACE_SLOTS);
};

/// Atomic address-space construction capability commit parameters (`QA-018` §3).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ConstructCSpaceSpec {
    pub target_domain: DomainHandle,
    pub grant_domain: DomainHandle,
    pub owner_pid: ProcessId,
    pub heap_region: RegionId,
    pub epoch: Epoch,
    pub layout: Option<CSpaceLayout>,
}

/// Fixed-capacity per-process MAC-free capability table (`MAX_CSPACE_SLOTS = 64`).
///
/// Deliberately non-`Clone` because slots may contain armed linear RAII grants.
/// Always drain occupied slots via [`CSpace::drain_all`] with a [`CapReclaimer`]
/// before dropping a live `CSpace`.
#[derive(Debug)]
pub struct CSpace {
    slots: [Option<CSpaceSlotEntry>; MAX_CSPACE_SLOTS],
    count: usize,
    layout: Option<CSpaceLayout>,
}

impl Default for CSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl CSpace {
    /// Create an empty [`CSpace`] with all `MAX_CSPACE_SLOTS` unoccupied and no
    /// bound [`CSpaceLayout`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_CSPACE_SLOTS],
            count: 0,
            layout: None,
        }
    }

    /// Return the bound [`CSpaceLayout`] for this process (`None` prior to
    /// `ConstructAddressSpace` or for `SystemVAmd64` binaries without a schema note).
    #[inline]
    pub const fn layout(&self) -> Option<&CSpaceLayout> {
        self.layout.as_ref()
    }

    /// Verify that `cap` is permitted at `slot` under the currently bound
    /// [`CSpaceLayout`] (`Ok(())` when no layout is bound).
    #[inline]
    pub fn check_slot_against_layout(
        &self,
        slot: CapSlot,
        cap: &KernelCap,
    ) -> Result<(), CapError> {
        let Some(ref layout) = self.layout else {
            return Ok(());
        };
        if !slot.is_valid() {
            return Err(CapError::InvalidSlot);
        }
        let Some(spec) = layout.find_slot(slot) else {
            return Err(CapError::SchemaMismatch);
        };
        if !cap.matches_slot_spec(spec) {
            return Err(CapError::SchemaMismatch);
        }
        Ok(())
    }

    /// Verify that moving `cap` with `attenuate_rights` into `slot` satisfies
    /// the currently bound [`CSpaceLayout`] without mutating `cap`.
    #[inline]
    pub(crate) fn check_move_against_layout(
        &self,
        slot: CapSlot,
        cap: &KernelCap,
        attenuate_rights: RightsAttenuation,
    ) -> Result<(), CapError> {
        let Some(ref layout) = self.layout else {
            return Ok(());
        };
        if !slot.is_valid() {
            return Err(CapError::InvalidSlot);
        }
        let Some(spec) = layout.find_slot(slot) else {
            return Err(CapError::SchemaMismatch);
        };
        if !cap.matches_slot_spec_after_move_attenuation(attenuate_rights, *spec) {
            return Err(CapError::SchemaMismatch);
        }
        Ok(())
    }

    /// Atomically verify and bind a [`CSpaceLayout`] onto this [`CSpace`]
    /// during `ConstructAddressSpace` (`SENTINEL-SPEC §5.3.2`, `QA-018` §3).
    ///
    /// Succeeds iff:
    /// 1. `layout.is_valid()` holds (sorted, unique slots `< 64`, `slots[0] == SELF_HEAP`).
    /// 2. Every currently occupied slot in `self` is declared in `layout` and its
    ///    live [`KernelCap`] satisfies [`KernelCap::matches_slot_spec`].
    /// 3. Every non-optional (`!spec.is_optional()`) slot in `layout` is currently
    ///    occupied in `self`.
    ///
    /// On error, leaves `self.layout` unchanged and returns [`CapError::SchemaMismatch`].
    pub fn bind_and_verify_layout(&mut self, layout: CSpaceLayout) -> Result<(), CapError> {
        if !layout.is_valid() {
            return Err(CapError::SchemaMismatch);
        }
        for (idx, entry) in self.slots.iter().enumerate() {
            if let Some(e) = entry {
                let Ok(slot_u32) = u32::try_from(idx) else {
                    return Err(CapError::SchemaMismatch);
                };
                let Some(spec) = layout.find_slot(CapSlot(slot_u32)) else {
                    return Err(CapError::SchemaMismatch);
                };
                if !e.cap.matches_slot_spec(spec) {
                    return Err(CapError::SchemaMismatch);
                }
            }
        }
        for spec in layout.slots() {
            if !spec.is_optional() && self.slots[spec.slot as usize].is_none() {
                return Err(CapError::SchemaMismatch);
            }
        }
        self.layout = Some(layout);
        Ok(())
    }

    /// Static slot capacity (`MAX_CSPACE_SLOTS = 64`).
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

    #[inline]
    fn clamped_index(slot: CapSlot) -> Result<usize, CapError> {
        if !slot.is_valid() {
            return Err(CapError::InvalidSlot);
        }
        // Spectre v1 speculative index clamp barrier.
        Ok(core::hint::black_box((slot.0 as usize) & (MAX_CSPACE_SLOTS - 1)))
    }

    /// Look up the [`CSpaceSlotEntry`] at `slot` AND enforce point (b) of the
    /// Two-Point Domain Contract: `domains.is_live(entry.grant_domain)` in $O(1)$.
    pub fn get_live(
        &self,
        domains: &DomainTable,
        slot: CapSlot,
    ) -> Result<&CSpaceSlotEntry, CapError> {
        let idx = Self::clamped_index(slot)?;
        let entry = self.slots[idx].as_ref().ok_or(CapError::SlotEmpty)?;
        if !domains.is_live(entry.grant_domain) {
            return Err(CapError::DomainRevoked);
        }
        Ok(entry)
    }

    /// Raw slot inspection without liveness check (for diagnostics/teardown).
    pub fn get_raw(&self, slot: CapSlot) -> Result<&CSpaceSlotEntry, CapError> {
        let idx = Self::clamped_index(slot)?;
        self.slots[idx].as_ref().ok_or(CapError::SlotEmpty)
    }

    /// Iterate over all occupied `(CapSlot, &CSpaceSlotEntry)` pairs in slot order.
    pub fn iter(&self) -> impl Iterator<Item = (CapSlot, &CSpaceSlotEntry)> {
        self.slots.iter().enumerate().filter_map(|(idx, entry)| {
            let slot_u32 = u32::try_from(idx).ok()?;
            entry.as_ref().map(|e| (CapSlot(slot_u32), e))
        })
    }

    /// Install a verified entry at an explicit empty [`CapSlot`] (`slot != CapSlot(0)`),
    /// checking `domains.is_live(entry.grant_domain)` AND
    /// `domains.check_install_allowed(target_domain, &entry.cap)`.
    ///
    /// Rejects `CapSlot(0)` (`HEAP`) unconditionally with `CapError::HeapSlotImmutable`
    /// (use [`Self::install_self_heap`] to populate slot 0 during address-space construction).
    /// On error, cleanly disarms/reclaims `entry.cap` via `reclaimer` so armed
    /// linear grants never panic on failed installation!
    pub fn install_at(
        &mut self,
        domains: &DomainTable,
        target_domain: DomainHandle,
        slot: CapSlot,
        entry: CSpaceSlotEntry,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<(), CapError> {
        if slot == CAP_SLOT_HEAP {
            entry.cap.disarm_and_reclaim(reclaimer);
            return Err(CapError::HeapSlotImmutable);
        }
        let idx = match Self::clamped_index(slot) {
            Ok(i) => i,
            Err(e) => {
                entry.cap.disarm_and_reclaim(reclaimer);
                return Err(e);
            }
        };
        if !domains.is_live(entry.grant_domain) {
            entry.cap.disarm_and_reclaim(reclaimer);
            return Err(CapError::DomainRevoked);
        }
        if let Err(e) = domains.check_install_allowed(target_domain, &entry.cap) {
            entry.cap.disarm_and_reclaim(reclaimer);
            return Err(e);
        }
        if let Err(e) = self.check_slot_against_layout(slot, &entry.cap) {
            entry.cap.disarm_and_reclaim(reclaimer);
            return Err(e);
        }
        if self.slots[idx].is_some() {
            entry.cap.disarm_and_reclaim(reclaimer);
            return Err(CapError::SlotOccupied);
        }
        self.slots[idx] = Some(entry);
        self.count += 1;
        Ok(())
    }

    /// Install the mandatory immutable `CapSlot(0)` (`HEAP`) memory grant during
    /// `ConstructAddressSpace`.
    pub fn install_self_heap(
        &mut self,
        domains: &DomainTable,
        target_domain: DomainHandle,
        grant_domain: DomainHandle,
        owner_pid: ProcessId,
        region: RegionId,
        epoch: Epoch,
    ) -> Result<(), CapError> {
        let idx = Self::clamped_index(CAP_SLOT_HEAP)?;
        if self.slots[idx].is_some() {
            return Err(CapError::SlotOccupied);
        }
        if !domains.is_live(grant_domain) {
            return Err(CapError::DomainRevoked);
        }
        let cap = KernelCap::Memory {
            owner_pid,
            region,
            epoch,
            rights: Protection::ReadWrite,
        };
        domains.check_install_allowed(target_domain, &cap)?;
        self.slots[idx] = Some(CSpaceSlotEntry::new(grant_domain, cap));
        self.count += 1;
        Ok(())
    }

    /// Revoke and disarm/reclaim the capability at `slot`.
    ///
    /// Unconditionally rejects `CapSlot(0)` (`HEAP`) with `CapError::HeapSlotImmutable`.
    pub fn revoke_slot(
        &mut self,
        slot: CapSlot,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<(), CapError> {
        if slot == CAP_SLOT_HEAP {
            return Err(CapError::HeapSlotImmutable);
        }
        let idx = Self::clamped_index(slot)?;
        let old = self.slots[idx].take().ok_or(CapError::SlotEmpty)?;
        self.count -= 1;
        old.cap.disarm_and_reclaim(reclaimer);
        Ok(())
    }

    /// Atomically clear every temporary `LeaseUntilReply` `ImageRead` slot bound
    /// to `reply_ep` (`SENTINEL-SPEC §3.5`), returning the number of revoked leases.
    pub fn revoke_leases_for_endpoint(
        &mut self,
        reply_ep: EndpointHandle,
        reclaimer: &mut impl CapReclaimer,
    ) -> usize {
        let mut revoked = 0usize;
        for slot in &mut self.slots {
            let matches_ep = matches!(
                slot,
                Some(CSpaceSlotEntry {
                    cap: KernelCap::ImageRead {
                        lease_reply_ep: Some(ep),
                        ..
                    },
                    ..
                }) if *ep == reply_ep
            );
            if matches_ep && let Some(old) = slot.take() {
                self.count -= 1;
                old.cap.disarm_and_reclaim(reclaimer);
                revoked += 1;
            }
        }
        revoked
    }

    /// Drain and disarm/reclaim EVERY capability in this `CSpace` (called on
    /// process fault, exit, or `DestroyProcess`), returning the count drained.
    pub fn drain_all(&mut self, reclaimer: &mut impl CapReclaimer) -> usize {
        let mut drained = 0usize;
        for slot in &mut self.slots {
            if let Some(old) = slot.take() {
                old.cap.disarm_and_reclaim(reclaimer);
                drained += 1;
            }
        }
        self.count = 0;
        self.layout = None;
        drained
    }

    /// Atomically apply a batch of [`SlotMutation`]s (`RebindCapabilities`,
    /// `CreateProcess`, `ConstructAddressSpace`; `HALOS-MEMORY §5.3`,
    /// `SENTINEL-SPEC §3.5`, `QA-004`).
    ///
    /// # Transactional Semantics
    /// 1. Validates **every** mutation upfront (Phase 1):
    ///    - `target_domain` must be live in `domains`.
    ///    - Rejects duplicate `target_slot` within the batch (`DuplicateMutationSlot`).
    ///    - Rejects out-of-range slots (`InvalidSlot`).
    ///    - Unconditionally rejects ANY `Revoke` or `Replace` targeting
    ///      `CapSlot(0)` (`HEAP`) with `CapError::HeapSlotImmutable` (`PermissionDenied`).
    ///    - Handles [`CapGrantSpec::DelegateFromCaller`] directly inside `halos-cap`:
    ///      - `move_from_caller: true` validates non-destructively (`caller_slot != CAP_SLOT_HEAP`,
    ///        deduplicates moved `caller_slot`s via a `u64` bitmask, checks `caller.get_live(...)`
    ///        and `domains.check_move_allowed(...)`) **without** removing or mutating
    ///        `caller_cspace[caller_slot]`.
    ///      - `move_from_caller: false` duplicates copyable entries with monotonic attenuation
    ///        and validates `domains.check_install_allowed(...)`.
    ///    - Resolves every minting `SlotOp::Replace(spec)` via `resolve_grant`, verifying
    ///      `domains.is_live(entry.grant_domain)` AND
    ///      `domains.check_install_allowed(target_domain, &entry.cap)`.
    /// 2. If **any** step fails, unwinds and disarms/reclaims only newly staged grants
    ///    via `reclaimer` and returns `Err` leaving BOTH `self` and `caller_cspace`
    ///    **100% untouched** (never reclaiming moved caller grants on rollback!).
    /// 3. On infallible commit (Phase 2): preserves untouched (`Keep`) slots at their exact
    ///    indices, `take()`s and attenuates moved caller capabilities, installs staged
    ///    replacements, clears `Revoke`d slots, and disarms/reclaims every overwritten/revoked
    ///    old capability via `reclaimer`.
    ///
    /// Returns the number of mutated slots (`Revoke` + `Replace`).
    pub fn apply_slot_mutations<R: CapReclaimer>(
        &mut self,
        domains: &DomainTable,
        target_domain: DomainHandle,
        mutations: &[SlotMutation],
        caller_cspace: Option<&mut CSpace>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<usize, CapError> {
        let mut staged = StagedCSpaceOps::new();
        self.apply_slot_mutations_with_scratch(
            domains,
            target_domain,
            mutations,
            caller_cspace,
            resolve_grant,
            (reclaimer, &mut staged),
        )
    }

    /// Stack-lean variant of [`Self::apply_slot_mutations`] using caller-provided
    /// `.bss` scratch storage (`StagedCSpaceOps`) instead of allocating `~5.6 KiB`
    /// on the Ring-0 kernel stack.
    #[inline(never)]
    pub fn apply_slot_mutations_with_scratch<R: CapReclaimer>(
        &mut self,
        domains: &DomainTable,
        target_domain: DomainHandle,
        mutations: &[SlotMutation],
        caller_cspace: Option<&mut CSpace>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        scratch: (&mut R, &mut StagedCSpaceOps),
    ) -> Result<usize, CapError> {
        let (reclaimer, staged) = scratch;
        assert!(
            staged.is_empty(),
            "halos-cap: StagedCSpaceOps scratch must be empty on entry"
        );
        if !domains.is_live(target_domain) {
            return Err(CapError::DomainRevoked);
        }
        if mutations.len() > MAX_SLOT_MUTATIONS {
            return Err(CapError::CSpaceFull);
        }

        self.stage_slot_mutations(
            &StageMutationCtx {
                domains,
                target_domain,
                mutations,
                caller_cspace: caller_cspace.as_deref(),
                check_bound_layout: true,
            },
            staged,
            resolve_grant,
            reclaimer,
        )?;
        let mutated_count = staged.len;
        self.commit_staged_ops(staged, caller_cspace, reclaimer);
        Ok(mutated_count)
    }

    fn verify_staged_against_layout(
        &self,
        layout: &CSpaceLayout,
        staged: &StagedCSpaceOps,
        caller_cspace: Option<&CSpace>,
    ) -> Result<(), CapError> {
        let mut post_occupied_mask = 1u64; // slot 0 (HEAP) will be occupied
        let mut staged_mask = 0u64;
        for (idx_u8, op) in &staged.entries[..staged.len] {
            let idx = usize::from(*idx_u8);
            staged_mask |= 1u64 << idx;
            let slot = CapSlot(u32::from(*idx_u8));
            match op {
                StagedSlotOp::Revoke | StagedSlotOp::None => {}
                StagedSlotOp::Replace(entry) => {
                    post_occupied_mask |= 1u64 << idx;
                    let slot_spec = layout.find_slot(slot).ok_or(CapError::SchemaMismatch)?;
                    if !entry.cap.matches_slot_spec(slot_spec) {
                        return Err(CapError::SchemaMismatch);
                    }
                }
                StagedSlotOp::MoveFromCaller {
                    caller_idx,
                    attenuate_rights,
                } => {
                    post_occupied_mask |= 1u64 << idx;
                    let slot_spec = layout.find_slot(slot).ok_or(CapError::SchemaMismatch)?;
                    let Some(caller) = caller_cspace else {
                        panic!("validated MoveFromCaller missing caller_cspace");
                    };
                    let Some(src_entry) = caller.slots[*caller_idx].as_ref() else {
                        panic!("validated MoveFromCaller slot empty");
                    };
                    if !src_entry
                        .cap
                        .matches_slot_spec_after_move_attenuation(*attenuate_rights, *slot_spec)
                    {
                        return Err(CapError::SchemaMismatch);
                    }
                }
            }
        }
        for (idx, existing_opt) in self.slots.iter().enumerate().skip(1) {
            if (staged_mask & (1u64 << idx)) != 0 {
                continue;
            }
            if let Some(existing) = existing_opt {
                let slot_u32 = u32::try_from(idx).map_err(|_| CapError::SchemaMismatch)?;
                let slot = CapSlot(slot_u32);
                post_occupied_mask |= 1u64 << idx;
                let slot_spec = layout.find_slot(slot).ok_or(CapError::SchemaMismatch)?;
                if !existing.cap.matches_slot_spec(slot_spec) {
                    return Err(CapError::SchemaMismatch);
                }
            }
        }
        for slot_spec in layout.slots() {
            if !slot_spec.is_optional() && (post_occupied_mask & (1u64 << slot_spec.slot)) == 0 {
                return Err(CapError::SchemaMismatch);
            }
        }
        Ok(())
    }

    /// Atomically apply construction `install_mutations`, install immutable
    /// `CapSlot(0)` (`HEAP`), and verify + bind `spec.layout` in a single
    /// two-phase transaction (`SENTINEL-SPEC §5.3.2`, `QA-018` §3).
    ///
    /// On ANY error (including `CapError::SchemaMismatch`, `SlotOccupied`, or
    /// `DomainCeilingExceeded`), leaves BOTH `self` and `caller_cspace` 100%
    /// untouched (zero partial mutations, zero displaced moved linear caps).
    pub fn commit_construct<R: CapReclaimer>(
        &mut self,
        domains: &DomainTable,
        spec: &ConstructCSpaceSpec,
        mutations: &[SlotMutation],
        caller_cspace: Option<&mut CSpace>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<usize, CapError> {
        let mut staged = StagedCSpaceOps::new();
        self.commit_construct_with_scratch(
            domains,
            spec,
            mutations,
            caller_cspace,
            resolve_grant,
            (reclaimer, &mut staged),
        )
    }

    /// Stack-lean variant of [`Self::commit_construct`] using caller-provided
    /// `.bss` scratch storage (`StagedCSpaceOps`) instead of allocating `~5.6 KiB`
    /// on the Ring-0 kernel stack.
    #[inline(never)]
    pub fn commit_construct_with_scratch<R: CapReclaimer>(
        &mut self,
        domains: &DomainTable,
        spec: &ConstructCSpaceSpec,
        mutations: &[SlotMutation],
        caller_cspace: Option<&mut CSpace>,
        resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        scratch: (&mut R, &mut StagedCSpaceOps),
    ) -> Result<usize, CapError> {
        let (reclaimer, staged) = scratch;
        assert!(
            staged.is_empty(),
            "halos-cap: StagedCSpaceOps scratch must be empty on entry"
        );
        if !domains.is_live(spec.target_domain) || !domains.is_live(spec.grant_domain) {
            return Err(CapError::DomainRevoked);
        }
        if self.slots[CAP_SLOT_HEAP.index()].is_some() {
            return Err(CapError::SlotOccupied);
        }
        if mutations.len() > MAX_SLOT_MUTATIONS {
            return Err(CapError::CSpaceFull);
        }
        if let Some(ref layout) = spec.layout
            && !layout.is_valid()
        {
            return Err(CapError::SchemaMismatch);
        }

        let heap_cap = KernelCap::Memory {
            owner_pid: spec.owner_pid,
            region: spec.heap_region,
            epoch: spec.epoch,
            rights: Protection::ReadWrite,
        };
        domains.check_install_allowed(spec.target_domain, &heap_cap)?;

        // Phase 1a: Stage & validate all install_mutations without mutating `self` or `caller_cspace`.
        self.stage_slot_mutations(
            &StageMutationCtx {
                domains,
                target_domain: spec.target_domain,
                mutations,
                caller_cspace: caller_cspace.as_deref(),
                check_bound_layout: false,
            },
            staged,
            resolve_grant,
            reclaimer,
        )?;
        let mutated_count = staged.len;

        // Phase 1b: Verify post-commit CSpace occupancy & types against `spec.layout` BEFORE commit!
        if let Some(ref layout) = spec.layout
            && let Err(err) =
                self.verify_staged_against_layout(layout, staged, caller_cspace.as_deref())
        {
            unwind_staged_ops(staged, reclaimer);
            return Err(err);
        }

        // Phase 2: Infallible atomic commit (mutations + self-HEAP + bind layout).
        self.commit_staged_ops(staged, caller_cspace, reclaimer);
        self.slots[CAP_SLOT_HEAP.index()] =
            Some(CSpaceSlotEntry::new(spec.grant_domain, heap_cap));
        self.count += 1;
        self.layout = spec.layout;
        Ok(mutated_count)
    }

    fn stage_delegate_from_caller<R: CapReclaimer>(
        &self,
        ctx: &StageMutationCtx<'_>,
        target_slot: CapSlot,
        spec: &CapGrantSpec,
        moved_caller_mask: &mut u64,
        reclaimer: &mut R,
    ) -> Result<StagedSlotOp, CapError> {
        let CapGrantSpec::DelegateFromCaller {
            caller_slot,
            move_from_caller,
            attenuate_rights,
        } = *spec
        else {
            return Err(CapError::InvalidGrantSpec);
        };
        if target_slot == CAP_SLOT_HEAP {
            return Err(CapError::HeapSlotImmutable);
        }
        let caller = ctx.caller_cspace.ok_or(CapError::InvalidGrantSpec)?;
        if move_from_caller && caller_slot == CAP_SLOT_HEAP {
            return Err(CapError::HeapSlotImmutable);
        }
        let caller_idx = Self::clamped_index(caller_slot)?;
        let caller_bit = 1u64 << caller_idx;
        if (*moved_caller_mask & caller_bit) != 0 {
            return Err(CapError::DuplicateMutationSlot);
        }
        let src_entry = caller.get_live(ctx.domains, caller_slot)?;
        if move_from_caller {
            ctx.domains
                .check_move_allowed(ctx.target_domain, &src_entry.cap, attenuate_rights)?;
            if ctx.check_bound_layout {
                self.check_move_against_layout(target_slot, &src_entry.cap, attenuate_rights)?;
            }
            *moved_caller_mask |= caller_bit;
            Ok(StagedSlotOp::MoveFromCaller {
                caller_idx,
                attenuate_rights,
            })
        } else {
            let grant_domain = src_entry.grant_domain;
            let new_cap = src_entry
                .cap
                .try_copy_attenuated(attenuate_rights, reclaimer)?;
            if let Err(err) = ctx.domains.check_install_allowed(ctx.target_domain, &new_cap) {
                new_cap.disarm_and_reclaim(reclaimer);
                return Err(err);
            }
            if ctx.check_bound_layout
                && let Err(err) = self.check_slot_against_layout(target_slot, &new_cap)
            {
                new_cap.disarm_and_reclaim(reclaimer);
                return Err(err);
            }
            Ok(StagedSlotOp::Replace(CSpaceSlotEntry::new(
                grant_domain,
                new_cap,
            )))
        }
    }

    fn stage_replace_grant<R: CapReclaimer>(
        &self,
        ctx: &StageMutationCtx<'_>,
        target_slot: CapSlot,
        spec: &CapGrantSpec,
        resolve_grant: &mut impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<StagedSlotOp, CapError> {
        if target_slot == CAP_SLOT_HEAP {
            return Err(CapError::HeapSlotImmutable);
        }
        let entry = resolve_grant(spec, reclaimer)?;
        if !ctx.domains.is_live(entry.grant_domain) {
            entry.cap.disarm_and_reclaim(reclaimer);
            return Err(CapError::DomainRevoked);
        }
        if let Err(err) = ctx
            .domains
            .check_install_allowed(ctx.target_domain, &entry.cap)
        {
            entry.cap.disarm_and_reclaim(reclaimer);
            return Err(err);
        }
        if ctx.check_bound_layout
            && let Err(err) = self.check_slot_against_layout(target_slot, &entry.cap)
        {
            entry.cap.disarm_and_reclaim(reclaimer);
            return Err(err);
        }
        Ok(StagedSlotOp::Replace(entry))
    }

    /// Shared Phase 1 validator & stager for [`Self::apply_slot_mutations`] and
    /// [`Self::commit_construct`]. Writes directly into `staged` (zero by-value
    /// stack return copy) and leaves `self` and `caller_cspace` untouched on any
    /// error while reclaiming all newly minted linear capabilities.
    #[inline(never)]
    fn stage_slot_mutations<R: CapReclaimer>(
        &self,
        ctx: &StageMutationCtx<'_>,
        staged: &mut StagedCSpaceOps,
        mut resolve_grant: impl FnMut(&CapGrantSpec, &mut R) -> Result<CSpaceSlotEntry, CapError>,
        reclaimer: &mut R,
    ) -> Result<(), CapError> {
        let mut seen_mask = 0u64;
        let mut moved_caller_mask = 0u64;

        for m in ctx.mutations {
            let idx = match Self::clamped_index(m.target_slot) {
                Ok(i) => i,
                Err(e) => {
                    unwind_staged_ops(staged, reclaimer);
                    return Err(e);
                }
            };
            let bit = 1u64 << idx;
            if (seen_mask & bit) != 0 {
                unwind_staged_ops(staged, reclaimer);
                return Err(CapError::DuplicateMutationSlot);
            }
            seen_mask |= bit;

            let op_res = match &m.op {
                SlotOp::Keep => continue,
                SlotOp::Revoke => {
                    if m.target_slot == CAP_SLOT_HEAP {
                        Err(CapError::HeapSlotImmutable)
                    } else {
                        Ok(StagedSlotOp::Revoke)
                    }
                }
                SlotOp::Replace(spec @ CapGrantSpec::DelegateFromCaller { .. }) => self
                    .stage_delegate_from_caller(
                        ctx,
                        m.target_slot,
                        spec,
                        &mut moved_caller_mask,
                        reclaimer,
                    ),
                SlotOp::Replace(spec) => self.stage_replace_grant(
                    ctx,
                    m.target_slot,
                    spec,
                    &mut resolve_grant,
                    reclaimer,
                ),
            };
            match op_res {
                Ok(op) => {
                    let Ok(idx_u8) = u8::try_from(idx) else {
                        unwind_staged_ops(staged, reclaimer);
                        return Err(CapError::InvalidSlot);
                    };
                    if staged.len >= MAX_SLOT_MUTATIONS {
                        if let StagedSlotOp::Replace(entry) = op {
                            entry.cap.disarm_and_reclaim(reclaimer);
                        }
                        unwind_staged_ops(staged, reclaimer);
                        return Err(CapError::CSpaceFull);
                    }
                    staged.entries[staged.len] = (idx_u8, op);
                    staged.len += 1;
                }
                Err(err) => {
                    unwind_staged_ops(staged, reclaimer);
                    return Err(err);
                }
            }
        }

        Ok(())
    }

    /// Shared Phase 2 infallible commit for [`Self::apply_slot_mutations`] and
    /// [`Self::commit_construct`].
    #[inline(never)]
    fn commit_staged_ops<R: CapReclaimer>(
        &mut self,
        staged: &mut StagedCSpaceOps,
        mut caller_cspace: Option<&mut CSpace>,
        reclaimer: &mut R,
    ) {
        let len = staged.len;
        staged.len = 0;
        for (idx_u8, op) in &mut staged.entries[..len] {
            let idx = usize::from(*idx_u8);
            match core::mem::replace(op, StagedSlotOp::None) {
                StagedSlotOp::None => {}
                StagedSlotOp::Revoke => {
                    if let Some(old) = self.slots[idx].take() {
                        self.count -= 1;
                        old.cap.disarm_and_reclaim(reclaimer);
                    }
                }
                StagedSlotOp::Replace(new_entry) => match self.slots[idx].replace(new_entry) {
                    Some(old) => old.cap.disarm_and_reclaim(reclaimer),
                    None => self.count += 1,
                },
                StagedSlotOp::MoveFromCaller {
                    caller_idx,
                    attenuate_rights,
                } => {
                    let Some(caller) = caller_cspace.as_deref_mut() else {
                        panic!("halos-cap: validated MoveFromCaller missing caller_cspace");
                    };
                    let Some(mut moved) = caller.slots[caller_idx].take() else {
                        panic!("halos-cap: validated MoveFromCaller slot became empty");
                    };
                    caller.count -= 1;
                    moved.cap.apply_validated_move_attenuation(attenuate_rights);
                    match self.slots[idx].replace(moved) {
                        Some(old) => old.cap.disarm_and_reclaim(reclaimer),
                        None => self.count += 1,
                    }
                }
            }
        }
    }

    // ── Typed Capability Validation Lookups (Full 64-Bit Epoch + O(1) Domain Liveness) ──

    /// Validate a [`KernelCap::Memory`] capability at `slot` against
    /// `(expected_pid, expected_region, live_epoch, required)` with full 64-bit
    /// epoch equality and `domains.is_live(entry.grant_domain)`.
    pub fn validate_memory(
        &self,
        domains: &DomainTable,
        slot: CapSlot,
        expected_pid: ProcessId,
        expected_region: RegionId,
        live_epoch: Epoch,
        required: Protection,
    ) -> Result<MemoryGrant, CapError> {
        let entry = self.get_live(domains, slot)?;
        match entry.cap {
            KernelCap::Memory {
                owner_pid,
                region,
                epoch,
                rights,
            } => {
                if owner_pid != expected_pid || region != expected_region {
                    return Err(CapError::TargetMismatch);
                }
                if epoch != live_epoch {
                    return Err(CapError::StaleEpoch);
                }
                if !required.is_subset_of(rights) {
                    return Err(CapError::InsufficientRights);
                }
                Ok(MemoryGrant {
                    region,
                    rights,
                    epoch,
                })
            }
            _ => Err(CapError::KindMismatch),
        }
    }

    /// Validate a [`KernelCap::Endpoint`] capability at `slot`.
    pub fn validate_endpoint(
        &self,
        domains: &DomainTable,
        slot: CapSlot,
        required: EpRights,
    ) -> Result<(EndpointHandle, EpRights), CapError> {
        let entry = self.get_live(domains, slot)?;
        match entry.cap {
            KernelCap::Endpoint { ep, rights } => {
                if !required.is_subset_of(rights) {
                    return Err(CapError::InsufficientRights);
                }
                Ok((ep, rights))
            }
            _ => Err(CapError::KindMismatch),
        }
    }

    /// Validate a [`KernelCap::ImageRead`] capability at `slot`.
    pub fn validate_image_read(
        &self,
        domains: &DomainTable,
        slot: CapSlot,
    ) -> Result<(BootImageHandle, ModuleId, Option<EndpointHandle>), CapError> {
        let entry = self.get_live(domains, slot)?;
        match entry.cap {
            KernelCap::ImageRead {
                image,
                module_id,
                lease_reply_ep,
            } => Ok((image, module_id, lease_reply_ep)),
            _ => Err(CapError::KindMismatch),
        }
    }

    /// Validate a [`KernelCap::Authority`] capability at `slot`.
    pub fn validate_authority(
        &self,
        domains: &DomainTable,
        slot: CapSlot,
        required: CapClass,
    ) -> Result<(AuthorityScope, CapClass), CapError> {
        let entry = self.get_live(domains, slot)?;
        match entry.cap {
            KernelCap::Authority { scope, rights } => {
                if !required.is_subset_of(rights) {
                    return Err(CapError::InsufficientRights);
                }
                Ok((scope, rights))
            }
            _ => Err(CapError::KindMismatch),
        }
    }

    /// Validate a [`KernelCap::DeviceIo`] capability at `slot`.
    pub fn validate_device_io(
        &self,
        domains: &DomainTable,
        slot: CapSlot,
        required: IoClass,
    ) -> Result<(&OwnedDeviceGrant, IoClass), CapError> {
        let entry = self.get_live(domains, slot)?;
        match &entry.cap {
            KernelCap::DeviceIo { grant, rights } => {
                if !required.is_subset_of(*rights) {
                    return Err(CapError::InsufficientRights);
                }
                Ok((grant, *rights))
            }
            _ => Err(CapError::KindMismatch),
        }
    }

    /// Validate a [`KernelCap::IoQueue`] capability at `slot`.
    pub fn validate_io_queue(
        &self,
        domains: &DomainTable,
        slot: CapSlot,
    ) -> Result<&OwnedIoQueueGrant, CapError> {
        let entry = self.get_live(domains, slot)?;
        match &entry.cap {
            KernelCap::IoQueue { grant } => Ok(grant),
            _ => Err(CapError::KindMismatch),
        }
    }

    /// Validate a [`KernelCap::Trace`] capability at `slot`.
    pub fn validate_trace(
        &self,
        domains: &DomainTable,
        slot: CapSlot,
        required: TraceClass,
    ) -> Result<(&OwnedTraceSession, TraceClass), CapError> {
        let entry = self.get_live(domains, slot)?;
        match &entry.cap {
            KernelCap::Trace { session, rights } => {
                if !required.is_subset_of(*rights) {
                    return Err(CapError::InsufficientRights);
                }
                Ok((session, *rights))
            }
            _ => Err(CapError::KindMismatch),
        }
    }

    /// Validate a [`KernelCap::VfsMount`] capability at `slot`.
    pub fn validate_vfs_mount(
        &self,
        domains: &DomainTable,
        slot: CapSlot,
        expected_volume: VolumeId,
        required: MountRights,
    ) -> Result<&OwnedVfsMount, CapError> {
        let entry = self.get_live(domains, slot)?;
        match &entry.cap {
            KernelCap::VfsMount { mount } => {
                if mount.volume_id() != expected_volume {
                    return Err(CapError::TargetMismatch);
                }
                if !required.is_subset_of(mount.rights()) {
                    return Err(CapError::InsufficientRights);
                }
                Ok(mount)
            }
            _ => Err(CapError::KindMismatch),
        }
    }

    /// Validate a [`KernelCap::SystemShutdown`] capability at `slot`.
    pub fn validate_shutdown(
        &self,
        domains: &DomainTable,
        slot: CapSlot,
    ) -> Result<&OwnedShutdownGrant, CapError> {
        let entry = self.get_live(domains, slot)?;
        match &entry.cap {
            KernelCap::SystemShutdown { grant } => Ok(grant),
            _ => Err(CapError::KindMismatch),
        }
    }
}

/// Execute an IPC [`CapTransfer`] (`Copy`, `Move`, or `LeaseUntilReply`) from
/// `src` to `dst`, enforcing:
/// 1. `domains.is_live(src_entry.grant_domain)`,
/// 2. `dst_slot != CapSlot(0)` (`HEAP`) and `dst_slot` currently empty (`SlotOccupied` -> `AlreadyExists`),
/// 3. Non-delegability of leased `ImageRead` capabilities (`LeaseCannotDelegate` -> `PermissionDenied`),
/// 4. Non-copyability of linear capabilities (`LinearCapCannotCopy` -> `PermissionDenied`),
/// 5. Monotonic rights attenuation (`RightsEscalation` -> `PermissionDenied`), and
/// 6. Receiver `DomainPolicy` ceiling (`domains.check_install_allowed(dst_domain, ...)`) —
///    blocking even a Byzantine sender targeting `DomainPolicy::BERTH_ZERO_PRIVILEGE`.
///
/// Preserves the originating `grant_domain` on the installed entry so revoking
/// the originating domain subtree invalidates delegated capabilities in
/// surviving domains (`RevokedImpliesUnusable`).
///
/// Returns the installed destination [`CapSlot`] on success.
pub fn transfer_cap(
    src: &mut CSpace,
    dst: &mut CSpace,
    domains: &DomainTable,
    dst_domain: DomainHandle,
    xfer: CapTransfer,
    reclaimer: &mut impl CapReclaimer,
) -> Result<CapSlot, CapError> {
    if !domains.is_live(dst_domain) {
        return Err(CapError::DomainRevoked);
    }

    match xfer.mode {
        CapTransferMode::Copy { dst_slot } => {
            if dst_slot == CAP_SLOT_HEAP {
                return Err(CapError::HeapSlotImmutable);
            }
            let dst_idx = CSpace::clamped_index(dst_slot)?;
            let src_entry = src.get_live(domains, xfer.src_slot)?;
            let grant_domain = src_entry.grant_domain;
            let new_cap = src_entry
                .cap
                .try_copy_attenuated(xfer.attenuate_rights, reclaimer)?;
            if let Err(err) = domains.check_install_allowed(dst_domain, &new_cap) {
                new_cap.disarm_and_reclaim(reclaimer);
                return Err(err);
            }
            if let Err(err) = dst.check_slot_against_layout(dst_slot, &new_cap) {
                new_cap.disarm_and_reclaim(reclaimer);
                return Err(err);
            }
            if dst.slots[dst_idx].is_some() {
                new_cap.disarm_and_reclaim(reclaimer);
                return Err(CapError::SlotOccupied);
            }
            dst.slots[dst_idx] = Some(CSpaceSlotEntry::new(grant_domain, new_cap));
            dst.count += 1;
            Ok(dst_slot)
        }
        CapTransferMode::Move { dst_slot } => {
            if dst_slot == CAP_SLOT_HEAP || xfer.src_slot == CAP_SLOT_HEAP {
                return Err(CapError::HeapSlotImmutable);
            }
            let dst_idx = CSpace::clamped_index(dst_slot)?;
            let src_idx = CSpace::clamped_index(xfer.src_slot)?;
            let src_entry = src.get_live(domains, xfer.src_slot)?;
            // Pre-validate attenuation, receiver domain ceiling, AND receiver CSpaceLayout
            // BEFORE checking SlotOccupied or mutating `src`.
            domains.check_move_allowed(dst_domain, &src_entry.cap, xfer.attenuate_rights)?;
            dst.check_move_against_layout(dst_slot, &src_entry.cap, xfer.attenuate_rights)?;
            if dst.slots[dst_idx].is_some() {
                return Err(CapError::SlotOccupied);
            }

            let mut moved = src.slots[src_idx].take().ok_or(CapError::SlotEmpty)?;
            src.count -= 1;
            moved
                .cap
                .apply_validated_move_attenuation(xfer.attenuate_rights);
            dst.slots[dst_idx] = Some(moved);
            dst.count += 1;
            Ok(dst_slot)
        }
        CapTransferMode::LeaseUntilReply {
            reply_ep_slot,
            dst_lease_slot,
        } => {
            if dst_lease_slot == CAP_SLOT_HEAP {
                return Err(CapError::HeapSlotImmutable);
            }
            let dst_idx = CSpace::clamped_index(dst_lease_slot)?;

            // 1. Validate caller's `reply_ep_slot` holds a live Endpoint capability.
            let KernelCap::Endpoint { ep: reply_ep, .. } = src.get_live(domains, reply_ep_slot)?.cap
            else {
                return Err(CapError::KindMismatch);
            };

            // 2. Validate caller's `src_slot` holds an UNLEASED live `ImageRead` capability.
            let src_entry = src.get_live(domains, xfer.src_slot)?;
            let grant_domain = src_entry.grant_domain;
            let (image, module_id) = match src_entry.cap {
                KernelCap::ImageRead {
                    image,
                    module_id,
                    lease_reply_ep: None,
                } => (image, module_id),
                KernelCap::ImageRead {
                    lease_reply_ep: Some(_),
                    ..
                } => return Err(CapError::LeaseCannotDelegate),
                _ => return Err(CapError::KindMismatch),
            };
            if !matches!(
                xfer.attenuate_rights,
                RightsAttenuation::Keep | RightsAttenuation::ImageRead
            ) {
                return Err(CapError::KindMismatch);
            }

            // 3. Construct leased capability, check DomainPolicy AND CSpaceLayout before SlotOccupied.
            let leased_cap = KernelCap::ImageRead {
                image,
                module_id,
                lease_reply_ep: Some(reply_ep),
            };
            domains.check_install_allowed(dst_domain, &leased_cap)?;
            dst.check_slot_against_layout(dst_lease_slot, &leased_cap)?;
            if dst.slots[dst_idx].is_some() {
                return Err(CapError::SlotOccupied);
            }

            dst.slots[dst_idx] = Some(CSpaceSlotEntry::new(grant_domain, leased_cap));
            dst.count += 1;
            Ok(dst_lease_slot)
        }
    }
}

/// Failure outcome of [`InFlightCapTransfer::install_into`] (`ARCH-QA-LOG QA-007`).
///
/// Separates non-retryable security/liveness rejections (where the staged
/// capability has already been disarmed and reclaimed so the caller can pop and
/// discard the poisoned mailbox entry) from transient receiver slot contention
/// (where `InFlightCapTransfer` is returned intact so the message stays at the
/// head of the mailbox without losing linear grants).
#[derive(Eq, PartialEq, Debug)]
pub enum InstallTransferError {
    /// Non-retryable security or liveness failure (`DomainRevoked`,
    /// `DomainCeilingExceeded`, `HeapSlotImmutable`, `InvalidSlot`).
    /// The staged capability has already been disarmed/reclaimed.
    Rejected(CapError),
    /// Target slot in the receiver's `CSpace` is currently occupied
    /// (`SyscallStatus::AlreadyExists`). All security/liveness checks passed;
    /// the intact [`InFlightCapTransfer`] is returned so the mailbox entry can
    /// remain queued for retry.
    SlotOccupied(InFlightCapTransfer),
}

/// Linear, non-`Copy`, non-`Clone` staged IPC capability transfer held inside a
/// kernel endpoint ring mailbox between `EndpointSend` (`Enqueued`) and
/// `EndpointRecv` (`ARCH-QA-LOG QA-007`).
///
/// Always consume via [`Self::install_into`] or [`Self::disarm_and_reclaim`] so
/// any armed linear RAII grant is deterministically reclaimed on endpoint close
/// or domain teardown.
#[derive(Eq, PartialEq, Debug)]
pub struct InFlightCapTransfer {
    dst_slot: CapSlot,
    is_lease: bool,
    entry: CSpaceSlotEntry,
}

impl InFlightCapTransfer {
    /// Target destination [`CapSlot`] in the receiver's [`CSpace`].
    #[inline]
    pub const fn dst_slot(&self) -> CapSlot {
        self.dst_slot
    }

    /// Returns `true` iff this transfer was created via
    /// [`CapTransferMode::LeaseUntilReply`].
    #[inline]
    pub const fn is_lease(&self) -> bool {
        self.is_lease
    }

    /// Stage an IPC [`CapTransfer`] out of `src` for queuing in an endpoint
    /// mailbox (`ARCH-QA-LOG QA-007`).
    ///
    /// When `expected_dst_domain` is `Some(dst_dom)`, enforces `dst_dom`'s
    /// [`halos_abi::DomainPolicy`] ceiling synchronously at `EndpointSend` time
    /// BEFORE mutating `src`, so a Byzantine sender attempting to queue a
    /// forbidden capability toward a restricted domain (such as
    /// `DomainPolicy::BERTH_ZERO_PRIVILEGE`) fails immediately with
    /// `CapError::DomainCeilingExceeded` (`SyscallStatus::PermissionDenied`).
    pub fn stage(
        src: &mut CSpace,
        domains: &DomainTable,
        expected_dst_domain: Option<DomainHandle>,
        xfer: CapTransfer,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<Self, CapError> {
        if let Some(dst_dom) = expected_dst_domain
            && !domains.is_live(dst_dom)
        {
            return Err(CapError::DomainRevoked);
        }

        match xfer.mode {
            CapTransferMode::Copy { dst_slot } => {
                if dst_slot == CAP_SLOT_HEAP {
                    return Err(CapError::HeapSlotImmutable);
                }
                let _ = CSpace::clamped_index(dst_slot)?;
                let src_entry = src.get_live(domains, xfer.src_slot)?;
                let grant_domain = src_entry.grant_domain;
                let new_cap = src_entry
                    .cap
                    .try_copy_attenuated(xfer.attenuate_rights, reclaimer)?;
                if let Some(dst_dom) = expected_dst_domain
                    && let Err(err) = domains.check_install_allowed(dst_dom, &new_cap)
                {
                    new_cap.disarm_and_reclaim(reclaimer);
                    return Err(err);
                }
                Ok(Self {
                    dst_slot,
                    is_lease: false,
                    entry: CSpaceSlotEntry::new(grant_domain, new_cap),
                })
            }
            CapTransferMode::Move { dst_slot } => {
                if dst_slot == CAP_SLOT_HEAP || xfer.src_slot == CAP_SLOT_HEAP {
                    return Err(CapError::HeapSlotImmutable);
                }
                let _ = CSpace::clamped_index(dst_slot)?;
                let src_idx = CSpace::clamped_index(xfer.src_slot)?;
                let src_entry = src.get_live(domains, xfer.src_slot)?;
                // Pre-validate attenuation AND expected destination domain ceiling
                // BEFORE taking the capability out of `src`.
                if let Some(dst_dom) = expected_dst_domain {
                    domains.check_move_allowed(dst_dom, &src_entry.cap, xfer.attenuate_rights)?;
                } else {
                    src_entry
                        .cap
                        .validate_move_attenuation(xfer.attenuate_rights)?;
                }

                let mut moved = src.slots[src_idx].take().ok_or(CapError::SlotEmpty)?;
                src.count -= 1;
                moved
                    .cap
                    .apply_validated_move_attenuation(xfer.attenuate_rights);
                Ok(Self {
                    dst_slot,
                    is_lease: false,
                    entry: moved,
                })
            }
            CapTransferMode::LeaseUntilReply {
                reply_ep_slot,
                dst_lease_slot,
            } => Self::stage_lease_until_reply(
                src,
                domains,
                expected_dst_domain,
                xfer,
                reply_ep_slot,
                dst_lease_slot,
            ),
        }
    }

    fn stage_lease_until_reply(
        src: &CSpace,
        domains: &DomainTable,
        expected_dst_domain: Option<DomainHandle>,
        xfer: CapTransfer,
        reply_ep_slot: CapSlot,
        dst_lease_slot: CapSlot,
    ) -> Result<Self, CapError> {
        if dst_lease_slot == CAP_SLOT_HEAP {
            return Err(CapError::HeapSlotImmutable);
        }
        let _ = CSpace::clamped_index(dst_lease_slot)?;
        let KernelCap::Endpoint { ep: reply_ep, .. } = src.get_live(domains, reply_ep_slot)?.cap
        else {
            return Err(CapError::KindMismatch);
        };
        let src_entry = src.get_live(domains, xfer.src_slot)?;
        let grant_domain = src_entry.grant_domain;
        let (image, module_id) = match src_entry.cap {
            KernelCap::ImageRead {
                image,
                module_id,
                lease_reply_ep: None,
            } => (image, module_id),
            KernelCap::ImageRead {
                lease_reply_ep: Some(_),
                ..
            } => return Err(CapError::LeaseCannotDelegate),
            _ => return Err(CapError::KindMismatch),
        };
        if !matches!(
            xfer.attenuate_rights,
            RightsAttenuation::Keep | RightsAttenuation::ImageRead
        ) {
            return Err(CapError::KindMismatch);
        }
        let leased_cap = KernelCap::ImageRead {
            image,
            module_id,
            lease_reply_ep: Some(reply_ep),
        };
        if let Some(dst_dom) = expected_dst_domain {
            domains.check_install_allowed(dst_dom, &leased_cap)?;
        }
        Ok(Self {
            dst_slot: dst_lease_slot,
            is_lease: true,
            entry: CSpaceSlotEntry::new(grant_domain, leased_cap),
        })
    }

    /// Install this staged transfer into `dst` at `EndpointRecv` time
    /// (`ARCH-QA-LOG QA-007`).
    ///
    /// Evaluates non-retryable security and liveness invariants **before**
    /// checking receiver slot occupancy:
    /// - On security/liveness failure (`DomainRevoked`, `DomainCeilingExceeded`,
    ///   `HeapSlotImmutable`, `InvalidSlot`): disarms/reclaims immediately and
    ///   returns `Err(InstallTransferError::Rejected(err))` so the mailbox entry
    ///   can be popped and discarded (preventing Head-of-Line `DoS`).
    /// - On receiver slot contention: returns
    ///   `Err(InstallTransferError::SlotOccupied(self))` intact so the message
    ///   remains at the head of the mailbox for retry.
    pub fn install_into(
        self,
        dst: &mut CSpace,
        domains: &DomainTable,
        dst_domain: DomainHandle,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<(CapSlot, bool), InstallTransferError> {
        if !domains.is_live(dst_domain) || !domains.is_live(self.entry.grant_domain) {
            self.entry.cap.disarm_and_reclaim(reclaimer);
            return Err(InstallTransferError::Rejected(CapError::DomainRevoked));
        }
        if self.dst_slot == CAP_SLOT_HEAP {
            self.entry.cap.disarm_and_reclaim(reclaimer);
            return Err(InstallTransferError::Rejected(CapError::HeapSlotImmutable));
        }
        let dst_idx = match CSpace::clamped_index(self.dst_slot) {
            Ok(i) => i,
            Err(err) => {
                self.entry.cap.disarm_and_reclaim(reclaimer);
                return Err(InstallTransferError::Rejected(err));
            }
        };
        if let Err(err) = domains.check_install_allowed(dst_domain, &self.entry.cap) {
            self.entry.cap.disarm_and_reclaim(reclaimer);
            return Err(InstallTransferError::Rejected(err));
        }
        // Enforce bound CSpaceLayout as a non-retryable security check BEFORE SlotOccupied
        // (`QA-018` §3, `QA-007` rule 2) so mismatched transfers never HoL-block the mailbox.
        if let Err(err) = dst.check_slot_against_layout(self.dst_slot, &self.entry.cap) {
            self.entry.cap.disarm_and_reclaim(reclaimer);
            return Err(InstallTransferError::Rejected(err));
        }
        if dst.slots[dst_idx].is_some() {
            return Err(InstallTransferError::SlotOccupied(self));
        }
        dst.slots[dst_idx] = Some(self.entry);
        dst.count += 1;
        Ok((self.dst_slot, self.is_lease))
    }

    /// Disarm and reclaim any armed linear grant inside this staged transfer
    /// (called on endpoint close or domain teardown; `ARCH-QA-LOG QA-007`).
    #[inline]
    pub fn disarm_and_reclaim(self, reclaimer: &mut impl CapReclaimer) {
        self.entry.cap.disarm_and_reclaim(reclaimer);
    }
}

#[derive(Debug)]
enum StagedSlotOp {
    None,
    Revoke,
    Replace(CSpaceSlotEntry),
    MoveFromCaller {
        caller_idx: usize,
        attenuate_rights: RightsAttenuation,
    },
}

/// Reusable `.bss`-friendly transactional staging buffer for
/// [`CSpace::apply_slot_mutations_with_scratch`] and
/// [`CSpace::commit_construct_with_scratch`], keeping `~5.6 KiB` of staged
/// mutation slots off Ring-0 kernel stacks.
#[derive(Debug)]
pub struct StagedCSpaceOps {
    entries: [(u8, StagedSlotOp); MAX_SLOT_MUTATIONS],
    len: usize,
}

impl StagedCSpaceOps {
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: [const { (0, StagedSlotOp::None) }; MAX_SLOT_MUTATIONS],
            len: 0,
        }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for StagedCSpaceOps {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

struct StageMutationCtx<'a> {
    domains: &'a DomainTable,
    target_domain: DomainHandle,
    mutations: &'a [SlotMutation],
    caller_cspace: Option<&'a CSpace>,
    check_bound_layout: bool,
}

fn unwind_staged_ops<R: CapReclaimer>(staged: &mut StagedCSpaceOps, reclaimer: &mut R) {
    let len = staged.len;
    staged.len = 0;
    for (_, op) in &mut staged.entries[..len] {
        let prev = core::mem::replace(op, StagedSlotOp::None);
        if let StagedSlotOp::Replace(entry) = prev {
            entry.cap.disarm_and_reclaim(reclaimer);
        }
    }
}
