//! BLAKE3-measured Sentinel-Core recovery primitive (`SENTINEL-SPEC-v0_6_0.md §4.3`,
//! `ARCH-QA-LOG QA-022 §3, QA-024 §3`).
//!
//! Pins the immutable boot Sentinel-Core image, manifest template, resource budget,
//! and optional `"system.topology"` `ModuleId` under a domain-separated 256-bit BLAKE3
//! digest. On a `SlotRole::SupervisorCore` fault:
//! 1. Re-verifies the pinned digest in constant time (failing closed before mutating
//!    any kernel state if tampered).
//! 2. Tears down the faulted Core instance via [`KernelCoordinator::destroy_process`],
//!    draining all linear grants via `CapReclaimer`, reclaiming 100% of its `UserRam`/
//!    `PageTable` frames while leaving the 33 permanent `KernelStatic`
//!    `TopologyStateFrames` intact, and advancing its full 64-bit monotonic [`Epoch`]
//!    (zero `low32() == 0` wraparound ceiling).
//! 3. Rotates `core_entry_ep` to `next_epoch` and atomically installs fresh
//!    `SupervisorCore` (`CapSlot(1)`), `Endpoint(SendRecv)` (`CapSlot(2)`), and
//!    `ImageRead("system.topology")` (`CapSlot(3)`, when present) via `SlotMutation`
//!    during address-space construction — symmetric with `launch_initial_core`.
//! 4. Reserves `core_pid` with `SlotRole::SupervisorCore`, maps the 33-frame
//!    `TopologyStateFrames` at `TOPOLOGY_REGION_VA` (`0x0000_7000_0000_0000`) during
//!    staging (**0 IPIs!**), and activates Core without touching any sibling worker
//!    process or worker `KernelEvent` FIFO entry.

use halos_abi::privileged::{ExecFlavour, ManifestBuf};
use halos_abi::{
    CapClass, CapGrantSpec, CapSlot, DomainId, EndpointId, EpRights, Epoch, ModuleId, ProcessId,
    ResourceBudget, SlotMutation, SlotOp, USER_SPACE_VA_LIMIT,
};
use halos_cap::DomainHandle;
use halos_hash::Hasher;
use halos_ipc::{
    CreateProcessShellSpec, EvictedWaiters, IpcError, Priority, ProcessState, SlotRole,
    WokenWaiters,
};
use halos_kmem::FrameAllocator;
use halos_mem::{ConstructRequest, DEFAULT_SYNTH_VA_BASE, MemError, TopologyStateFrames};

use crate::arch::paging::X86PageMapper;
use crate::boot::modules::BootModuleRegistry;
use crate::kernel::pcb::{DeferredMemSlot, ResolvedGrantTable};
use crate::kernel::{KernelCoordinator, KernelError};

/// Domain-separation prefix for Sentinel-Core BLAKE3 boot-image measurements.
const CORE_MEASURE_DOMAIN: &str = "HALOS v0.6.0 measured Sentinel-Core image";

/// Error returned by [`MeasuredCoreImage::verify_integrity`] or [`recover_sentinel_core`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CoreRecoveryError {
    /// BLAKE3 digest mismatch (image bytes, manifest template, or metadata tampered).
    DigestMismatch,
    /// Faulted process identity, role, or epoch did not match the pinned Core record.
    IdentityMismatch,
    /// Core process epoch counter overflowed (`u64::MAX`).
    EpochExhausted,
    /// Underlying kernel coordinator failure during teardown or reconstruction.
    Kernel(KernelError),
}

impl From<KernelError> for CoreRecoveryError {
    #[inline]
    fn from(err: KernelError) -> Self {
        Self::Kernel(err)
    }
}

/// Parameters for pinning an immutable [`MeasuredCoreImage`] at boot.
#[derive(Copy, Clone, Debug)]
pub struct MeasuredCoreSpec<'a> {
    pub image_bytes: &'a [u8],
    pub manifest: &'a ManifestBuf,
    pub budget: ResourceBudget,
    pub core_pid: ProcessId,
    pub core_domain: DomainId,
    pub core_domain_handle: DomainHandle,
    pub core_entry_ep: EndpointId,
    pub system_topology_mod: Option<ModuleId>,
    pub modules: Option<&'a BootModuleRegistry>,
}

/// Boot-pinned Sentinel-Core image, manifest template, resource budget, and 256-bit BLAKE3 digest.
#[derive(Copy, Clone, Debug)]
pub struct MeasuredCoreImage<'a> {
    pub image_bytes: &'a [u8],
    pub manifest: &'a ManifestBuf,
    pub budget: ResourceBudget,
    pub blake3_digest: [u8; 32],
    pub core_pid: ProcessId,
    pub core_domain: DomainId,
    pub core_domain_handle: DomainHandle,
    pub core_entry_ep: EndpointId,
    pub system_topology_mod: Option<ModuleId>,
    pub modules: Option<&'a BootModuleRegistry>,
}

/// Summary of a successfully recovered Sentinel-Core instance at `new_epoch`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RecoveredCore {
    pub pid: ProcessId,
    pub new_epoch: Epoch,
    pub cr3_phys: u64,
}

/// Mutable kernel memory scratch resources required by [`recover_sentinel_core`].
pub struct CoreRecoveryContext<'a> {
    pub mapper: &'a mut X86PageMapper,
    pub frame_alloc: &'a FrameAllocator,
    pub manifest_scratch: &'a mut ManifestBuf,
    pub topology_frames: Option<&'a TopologyStateFrames>,
    pub deferred: &'a mut DeferredMemSlot,
}

/// Build the canonical initial `SlotMutation` array for `SentinelCore` (`CapSlot(1..=3)`),
/// shared identically between `launch_initial_core` and `recover_sentinel_core` (`QA-024 §3`).
pub fn build_core_initial_mutations(
    core_domain: DomainId,
    core_entry_ep: EndpointId,
    system_topology_mod: Option<ModuleId>,
) -> ([SlotMutation; 3], usize) {
    let slot1 = SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
            target_domain: core_domain,
            rights: CapClass::SENTINEL_CORE,
        }),
    };
    let slot2 = SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: core_entry_ep,
            rights: EpRights::SendRecv,
        }),
    };
    if let Some(module_id) = system_topology_mod {
        let slot3 = SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintImageRead { module_id }),
        };
        ([slot1, slot2, slot3], 3)
    } else {
        let keep = SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Keep,
        };
        ([slot1, slot2, keep], 2)
    }
}

/// Compute the canonical domain-separated BLAKE3 digest over the immutable Core image,
/// budget, identity, `system_topology_mod`, and manifest template fields (deliberately
/// excluding `manifest.epoch` so one boot measurement verifies across arbitrary recovery
/// epochs `1 -> 2 -> 3`).
#[inline(never)]
fn compute_core_digest(spec: &MeasuredCoreSpec<'_>) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(CORE_MEASURE_DOMAIN);
    h.update(&spec.core_pid.get().to_le_bytes());
    h.update(&spec.core_domain.get().to_le_bytes());
    h.update(&spec.core_entry_ep.get().to_le_bytes());
    h.update(&spec.system_topology_mod.map_or(0u32, ModuleId::get).to_le_bytes());
    h.update(&spec.budget.arena_bytes.to_le_bytes());
    h.update(&spec.budget.stack_bytes.to_le_bytes());
    h.update(&spec.budget.max_regions.to_le_bytes());
    h.update(&spec.budget.poll_quota_tsc.to_le_bytes());

    // Immutable manifest template fields (excluding `manifest.epoch`).
    let manifest = spec.manifest;
    h.update(&manifest.pid.get().to_le_bytes());
    h.update(&[manifest.abi.substrate as u8]);
    match manifest.abi.flavour {
        ExecFlavour::Stackless {
            frame_bytes,
            initial_state,
            schema_hash,
        } => {
            h.update(&[0u8]);
            h.update(&frame_bytes.to_le_bytes());
            h.update(&initial_state.to_le_bytes());
            h.update(&schema_hash);
        }
        ExecFlavour::Stackful { stack_pages } => {
            h.update(&[1u8]);
            h.update(&stack_pages.to_le_bytes());
        }
    }
    h.update(&manifest.cspace_slot_count.to_le_bytes());
    for slot_spec in manifest.cspace_slots() {
        h.update(&[
            slot_spec.slot,
            slot_spec.expected_kind as u8,
            slot_spec.rights_mask,
            slot_spec.flags,
        ]);
    }
    h.update(&manifest.entry_point.to_le_bytes());
    h.update(&manifest.load_bias.to_le_bytes());

    h.update(&manifest.segment_count.to_le_bytes());
    for seg in manifest.segments() {
        h.update(&seg.virt_addr.to_le_bytes());
        h.update(&seg.file_size.to_le_bytes());
        h.update(&seg.mem_size.to_le_bytes());
        h.update(&seg.source_offset.to_le_bytes());
        h.update(&[seg.perms as u8]);
    }

    h.update(&manifest.relocation_count.to_le_bytes());
    for rel in manifest.relocations() {
        h.update(&rel.at_virt_addr.to_le_bytes());
        h.update(&(rel.kind as u32).to_le_bytes());
        h.update(&rel.addend.to_le_bytes());
    }

    h.update(&manifest.stack.size.to_le_bytes());
    match manifest.tls {
        None => h.update(&[0u8]),
        Some(tls) => {
            h.update(&[1u8]);
            h.update(&tls.source_offset.to_le_bytes());
            h.update(&tls.file_size.to_le_bytes());
            h.update(&tls.mem_size.to_le_bytes());
            h.update(&tls.align.to_le_bytes());
        }
    }

    h.update(&(spec.image_bytes.len() as u64).to_le_bytes());
    h.update(spec.image_bytes);
    h.finalize()
}

impl<'a> MeasuredCoreImage<'a> {
    /// Pin a Sentinel-Core image and manifest template under a freshly computed BLAKE3 digest.
    pub fn measure(spec: MeasuredCoreSpec<'a>) -> Self {
        let blake3_digest = compute_core_digest(&spec);
        Self {
            image_bytes: spec.image_bytes,
            manifest: spec.manifest,
            budget: spec.budget,
            blake3_digest,
            core_pid: spec.core_pid,
            core_domain: spec.core_domain,
            core_domain_handle: spec.core_domain_handle,
            core_entry_ep: spec.core_entry_ep,
            system_topology_mod: spec.system_topology_mod,
            modules: spec.modules,
        }
    }

    /// Re-hash the pinned Core image + manifest template and compare in constant time
    /// against `self.blake3_digest`.
    pub fn verify_integrity(&self) -> Result<(), CoreRecoveryError> {
        let actual = compute_core_digest(&MeasuredCoreSpec {
            image_bytes: self.image_bytes,
            manifest: self.manifest,
            budget: self.budget,
            core_pid: self.core_pid,
            core_domain: self.core_domain,
            core_domain_handle: self.core_domain_handle,
            core_entry_ep: self.core_entry_ep,
            system_topology_mod: self.system_topology_mod,
            modules: self.modules,
        });
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= actual[i] ^ self.blake3_digest[i];
        }
        if diff != 0 {
            return Err(CoreRecoveryError::DigestMismatch);
        }
        Ok(())
    }
}

/// Recover a faulted `SlotRole::SupervisorCore` process from its BLAKE3-measured boot
/// image (`SENTINEL-SPEC §4.3`, `QA-024 §3`), mapping the preserved 33-frame
/// `TopologyStateFrames` at `TOPOLOGY_REGION_VA` (**0 IPIs**) and reinstalling
/// `CapSlot(1..=3)` symmetrically with `launch_initial_core`.
///
/// Defers any live-process DMA/MMIO unpins into `ctx.deferred_io` and returns
/// `#[must_use] WokenWaiters` so callers enqueue every woken waiter onto
/// `PerCpu.local_runq` under `KERNEL_STATE` (`QA-017`, `QA-022 §3`).
#[inline(never)]
pub fn recover_sentinel_core(
    coord: &mut KernelCoordinator,
    measured: &MeasuredCoreImage<'_>,
    faulted_pid: ProcessId,
    faulted_epoch: Epoch,
    priority: Priority,
    ctx: &mut CoreRecoveryContext<'_>,
) -> Result<(RecoveredCore, WokenWaiters), CoreRecoveryError> {
    let mut woken = WokenWaiters::new();
    let recovered = recover_sentinel_core_into(
        coord,
        measured,
        faulted_pid,
        faulted_epoch,
        priority,
        ctx,
        &mut woken,
    )?;
    Ok((recovered, woken))
}

#[inline(never)]
fn close_core_entry_ep_into(
    coord: &mut KernelCoordinator,
    ep: EndpointId,
    ctx: &mut CoreRecoveryContext<'_>,
    evicted_scratch: &mut EvictedWaiters,
    woken_out: &mut WokenWaiters,
) -> Result<(), CoreRecoveryError> {
    let _evicted = coord
        .close_endpoint_deferred_into(
            ep,
            (ctx.mapper, ctx.frame_alloc),
            &mut ctx.deferred.io,
            evicted_scratch,
            woken_out,
        )
        .map_err(|e| CoreRecoveryError::Kernel(KernelError::Ipc(e)))?;
    Ok(())
}

#[inline(never)]
fn construct_and_activate_core(
    coord: &mut KernelCoordinator,
    measured: &MeasuredCoreImage<'_>,
    next_epoch: Epoch,
    priority: Priority,
    ctx: &mut CoreRecoveryContext<'_>,
    resolved: &mut ResolvedGrantTable,
) -> Result<u64, CoreRecoveryError> {
    let (mutations_buf, mut_count) = build_core_initial_mutations(
        measured.core_domain,
        measured.core_entry_ep,
        measured.system_topology_mod,
    );
    let install_mutations = &mutations_buf[..mut_count];
    resolved
        .prepare_into(
            coord.runtime_mut(),
            measured.modules,
            (measured.core_domain_handle, measured.core_domain_handle),
            None,
            install_mutations,
        )
        .map_err(|e| CoreRecoveryError::Kernel(KernelError::Ipc(IpcError::Cap(e))))?;

    let req = ConstructRequest {
        pid: measured.core_pid,
        epoch: next_epoch,
        target_domain: measured.core_domain_handle,
        grant_domain: measured.core_domain_handle,
        manifest: ctx.manifest_scratch,
        budget: measured.budget,
        image_bytes: measured.image_bytes,
        install_mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: crate::arch::core_id(),
        rehydrated_from_epoch: None,
    };
    let construct_res = coord.construct_supervisor_process_deferred(
        &req,
        ctx.topology_frames,
        (ctx.mapper, ctx.frame_alloc),
        |spec, rec| resolved.resolve(spec, rec),
        ctx.deferred,
    );
    resolved.refund_unclaimed_trace_frames(coord.runtime_mut().domains_mut());
    if let Err(err) = construct_res {
        let _destroyed = coord.destroy_process_deferred(
            measured.core_pid,
            next_epoch,
            (ctx.mapper, ctx.frame_alloc),
            ctx.deferred,
        );
        return Err(err.into());
    }
    if let Err(err) = coord.activate_process(
        measured.core_pid,
        next_epoch,
        measured.core_entry_ep,
        priority,
    ) {
        let _destroyed = coord.destroy_process_deferred(
            measured.core_pid,
            next_epoch,
            (ctx.mapper, ctx.frame_alloc),
            ctx.deferred,
        );
        return Err(err.into());
    }

    let Ok(mem) = coord.runtime().proc_mem(measured.core_pid, next_epoch) else {
        return Err(CoreRecoveryError::IdentityMismatch);
    };
    Ok(mem.space.root.pml4_phys())
}

fn validate_recovery_preconditions(
    coord: &KernelCoordinator,
    measured: &MeasuredCoreImage<'_>,
    faulted_pid: ProcessId,
    faulted_epoch: Epoch,
) -> Result<(Epoch, Option<DomainHandle>), CoreRecoveryError> {
    measured.verify_integrity()?;
    if faulted_pid != measured.core_pid || measured.manifest.pid != measured.core_pid {
        return Err(CoreRecoveryError::IdentityMismatch);
    }

    let live = coord
        .runtime()
        .processes()
        .get(measured.core_pid)
        .ok_or(CoreRecoveryError::IdentityMismatch)?;
    if live.role() != Some(SlotRole::SupervisorCore)
        || live.epoch() != Some(faulted_epoch)
        || live.domain() != Some(measured.core_domain)
        || live.domain_handle() != Some(measured.core_domain_handle)
    {
        return Err(CoreRecoveryError::IdentityMismatch);
    }
    if live.summary_state() != ProcessState::Faulted {
        return Err(CoreRecoveryError::Kernel(KernelError::Ipc(
            IpcError::InvalidStateTransition,
        )));
    }

    let next_epoch = faulted_epoch
        .checked_next()
        .ok_or(CoreRecoveryError::EpochExhausted)?;

    if measured.manifest.try_segments().is_none() {
        return Err(CoreRecoveryError::Kernel(KernelError::Mem(
            MemError::SegmentCountOverflow,
        )));
    }
    if measured.manifest.try_relocations().is_none() {
        return Err(CoreRecoveryError::Kernel(KernelError::Mem(
            MemError::RelocationCountOverflow,
        )));
    }

    let ep = coord
        .runtime()
        .endpoints()
        .get(measured.core_entry_ep)
        .ok_or(CoreRecoveryError::Kernel(KernelError::Ipc(
            IpcError::EndpointNotFound,
        )))?;
    if !ep.open {
        return Err(CoreRecoveryError::Kernel(KernelError::Ipc(
            IpcError::EndpointClosed,
        )));
    }
    if ep.domain != measured.core_domain || ep.domain_handle != measured.core_domain_handle {
        return Err(CoreRecoveryError::IdentityMismatch);
    }
    Ok((next_epoch, ep.peer_domain_handle))
}

/// Stack-lean inner implementation borrowing `.bss` `resolved_grants` and
/// `evicted_scratch` from `PerCpu.scratch` and writing woken waiters directly
/// into `woken_out` so Ring-0 recovery stays well below 16 KiB (`QA-017`).
#[inline(never)]
pub fn recover_sentinel_core_with_scratch(
    coord: &mut KernelCoordinator,
    measured: &MeasuredCoreImage<'_>,
    faulted: (ProcessId, Epoch, Priority),
    ctx: &mut CoreRecoveryContext<'_>,
    scratch_tables: (&mut ResolvedGrantTable, &mut EvictedWaiters),
    woken_out: &mut WokenWaiters,
) -> Result<RecoveredCore, CoreRecoveryError> {
    let (faulted_pid, faulted_epoch, priority) = faulted;
    let (resolved_grants, evicted_scratch) = scratch_tables;
    woken_out.clear();

    // 1..5. Validate integrity, live Core Faulted record, manifest bounds, and entry endpoint.
    let (next_epoch, peer_domain_handle) =
        validate_recovery_preconditions(coord, measured, faulted_pid, faulted_epoch)?;

    // 6. Tear down faulted Core instance and rotate its entry endpoint to `next_epoch`.
    let destroyed_next = coord.destroy_process_deferred(
        measured.core_pid,
        faulted_epoch,
        (ctx.mapper, ctx.frame_alloc),
        ctx.deferred,
    )?;
    assert_eq!(destroyed_next, next_epoch);

    close_core_entry_ep_into(
        coord,
        measured.core_entry_ep,
        ctx,
        evicted_scratch,
        woken_out,
    )?;
    match peer_domain_handle {
        Some(peer) => {
            let _ = coord.create_bridged_endpoint(
                measured.core_entry_ep,
                measured.core_domain_handle,
                peer,
                next_epoch,
            )?;
        }
        None => {
            let _ = coord.create_endpoint(
                measured.core_entry_ep,
                measured.core_domain_handle,
                next_epoch,
            )?;
        }
    }

    // 7. Patch epoch into caller-owned scratch ManifestBuf (boot template stays untouched).
    ctx.manifest_scratch.copy_from(measured.manifest);
    ctx.manifest_scratch.epoch = next_epoch;

    // 8. Reserve Core shell as `SlotRole::SupervisorCore`, then install Slot 1 (`SupervisorCore`),
    //    Slot 2 (`core_entry_ep`), and Slot 3 (`ImageRead("system.topology")`, when present)
    //    atomically alongside `TopologyStateRegion` (`TOPOLOGY_REGION_VA`, 0 IPIs).
    coord.create_process_shell_with_role_deferred(
        CreateProcessShellSpec {
            pid: measured.core_pid,
            epoch: next_epoch,
            domain: measured.core_domain_handle,
            priority,
            caller: None,
            initial_mutations: &[],
        },
        SlotRole::SupervisorCore,
        |_, _| Err(halos_cap::CapError::InvalidGrantSpec),
        (ctx.mapper, ctx.frame_alloc),
        &mut ctx.deferred.io,
    )?;

    let cr3_phys = construct_and_activate_core(
        coord,
        measured,
        next_epoch,
        priority,
        ctx,
        resolved_grants,
    )?;

    Ok(RecoveredCore {
        pid: measured.core_pid,
        new_epoch: next_epoch,
        cr3_phys,
    })
}

/// Convenience wrapper for tests without caller-provided scratch tables (`QA-017`).
#[inline(never)]
pub fn recover_sentinel_core_into(
    coord: &mut KernelCoordinator,
    measured: &MeasuredCoreImage<'_>,
    faulted_pid: ProcessId,
    faulted_epoch: Epoch,
    priority: Priority,
    ctx: &mut CoreRecoveryContext<'_>,
    woken_out: &mut WokenWaiters,
) -> Result<RecoveredCore, CoreRecoveryError> {
    let mut resolved = ResolvedGrantTable::empty();
    let mut evicted = EvictedWaiters::new();
    recover_sentinel_core_with_scratch(
        coord,
        measured,
        (faulted_pid, faulted_epoch, priority),
        ctx,
        (&mut resolved, &mut evicted),
        woken_out,
    )
}
