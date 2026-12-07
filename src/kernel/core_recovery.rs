//! BLAKE3-measured Sentinel-Core recovery primitive (`SENTINEL-SPEC-v0_6_0.md §6.3`).
//!
//! Pins the immutable boot Sentinel-Core image + manifest template + resource budget
//! under a domain-separated 256-bit BLAKE3 digest. On a Sentinel-Core fault:
//! 1. Re-verifies the pinned digest in constant time (failing closed before mutating
//!    any kernel state if tampered).
//! 2. Tears down the faulted Core instance via [`KernelCoordinator::destroy_process`],
//!    draining all linear grants via `CapReclaimer`, reclaiming 100% of its physical
//!    frames, and advancing its full 64-bit monotonic [`Epoch`] (zero `low32() == 0`
//!    wraparound ceiling!).
//! 3. Rotates `core_entry_ep` to `next_epoch` and atomically installs fresh
//!    `SupervisorCore` (`CapSlot(1)`) and `Endpoint(SendRecv)` (`CapSlot(2)`)
//!    capabilities via `SlotMutation` during address-space construction.
//! 4. Reconstructs and activates Sentinel-Core from the verified image without
//!    touching any other live process so Core can reconcile the live process table
//!    via `OpSelector::QueryProcessTable`.

use core::num::NonZeroU8;

use halos_abi::privileged::{ManifestBuf, ProgramAbi, RuneMode};
use halos_abi::{
    CapClass, CapGrantSpec, CapSlot, DomainId, EndpointId, EpRights, Epoch, ProcessId,
    ResourceBudget, SlotMutation, SlotOp, USER_SPACE_VA_LIMIT,
};
use halos_cap::DomainHandle;
use halos_hash::Hasher;
use halos_ipc::{CreateProcessShellSpec, IpcError, Priority, ProcessState};
use halos_kmem::FrameAllocator;
use halos_mem::{ConstructRequest, DEFAULT_SYNTH_VA_BASE, MemError, StacklessPollStackSpec};

use crate::arch::paging::X86PageMapper;
use crate::kernel::pcb::ResolvedGrantTable;
use crate::kernel::{KernelCoordinator, KernelError};

/// Domain-separation prefix for Sentinel-Core BLAKE3 boot-image measurements.
const CORE_MEASURE_DOMAIN: &str = "HALOS v0.6.0 measured Sentinel-Core image";

/// Error returned by [`MeasuredCoreImage::verify_integrity`] or [`recover_sentinel_core`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CoreRecoveryError {
    /// BLAKE3 digest mismatch (image bytes, manifest template, or metadata tampered).
    DigestMismatch,
    /// Faulted process identity or epoch did not match the pinned Core record.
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
}

/// Compute the canonical domain-separated BLAKE3 digest over the immutable Core image,
/// budget, identity, and manifest template fields (deliberately excluding `manifest.epoch`
/// so one boot measurement verifies across arbitrary recovery epochs `1 -> 2 -> 3`).
#[inline(never)]
fn compute_core_digest(
    image_bytes: &[u8],
    manifest: &ManifestBuf,
    budget: ResourceBudget,
    core_pid: ProcessId,
    core_domain: DomainId,
    core_entry_ep: EndpointId,
) -> [u8; 32] {
    let mut h = Hasher::new_derive_key(CORE_MEASURE_DOMAIN);
    h.update(&core_pid.get().to_le_bytes());
    h.update(&core_domain.get().to_le_bytes());
    h.update(&core_entry_ep.get().to_le_bytes());
    h.update(&budget.arena_bytes.to_le_bytes());
    h.update(&budget.stack_bytes.to_le_bytes());
    h.update(&budget.max_regions.to_le_bytes());

    // Immutable manifest template fields (excluding `manifest.epoch`).
    h.update(&manifest.pid.get().to_le_bytes());
    match manifest.abi {
        ProgramAbi::HalosNative {
            root_frame_size,
            initial_state,
        } => {
            h.update(&0u32.to_le_bytes());
            h.update(&root_frame_size.to_le_bytes());
            h.update(&initial_state.to_le_bytes());
        }
        ProgramAbi::HalosRune(RuneMode::Stackless {
            root_frame_size,
            initial_state,
        }) => {
            h.update(&1u32.to_le_bytes());
            h.update(&root_frame_size.to_le_bytes());
            h.update(&initial_state.to_le_bytes());
        }
        ProgramAbi::HalosRune(RuneMode::Stackful) => {
            h.update(&2u32.to_le_bytes());
        }
        ProgramAbi::SystemVAmd64 => {
            h.update(&3u32.to_le_bytes());
        }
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

    h.update(&(image_bytes.len() as u64).to_le_bytes());
    h.update(image_bytes);
    h.finalize()
}

impl<'a> MeasuredCoreImage<'a> {
    /// Pin a Sentinel-Core image and manifest template under a freshly computed BLAKE3 digest.
    pub fn measure(
        image_bytes: &'a [u8],
        manifest: &'a ManifestBuf,
        budget: ResourceBudget,
        core_pid: ProcessId,
        core_domain: DomainId,
        core_domain_handle: DomainHandle,
        core_entry_ep: EndpointId,
    ) -> Self {
        let blake3_digest = compute_core_digest(
            image_bytes,
            manifest,
            budget,
            core_pid,
            core_domain,
            core_entry_ep,
        );
        Self {
            image_bytes,
            manifest,
            budget,
            blake3_digest,
            core_pid,
            core_domain,
            core_domain_handle,
            core_entry_ep,
        }
    }

    /// Re-hash the pinned Core image + manifest template and compare in constant time
    /// against `self.blake3_digest`.
    pub fn verify_integrity(&self) -> Result<(), CoreRecoveryError> {
        let actual = compute_core_digest(
            self.image_bytes,
            self.manifest,
            self.budget,
            self.core_pid,
            self.core_domain,
            self.core_entry_ep,
        );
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

/// Recover a faulted Sentinel-Core process from its BLAKE3-measured boot image (`SENTINEL §6.3`).
pub fn recover_sentinel_core(
    coord: &mut KernelCoordinator,
    measured: &MeasuredCoreImage<'_>,
    faulted_pid: ProcessId,
    faulted_epoch: Epoch,
    priority: Priority,
    ctx: &mut CoreRecoveryContext<'_>,
) -> Result<RecoveredCore, CoreRecoveryError> {
    // 1. Fail closed BEFORE mutating any kernel state if measured image was tampered.
    measured.verify_integrity()?;

    if faulted_pid != measured.core_pid || measured.manifest.pid != measured.core_pid {
        return Err(CoreRecoveryError::IdentityMismatch);
    }

    // 2. Validate authoritative live Core record (epoch, Faulted state, domain).
    let live = coord
        .runtime()
        .processes()
        .get(measured.core_pid)
        .ok_or(CoreRecoveryError::IdentityMismatch)?;
    if live.epoch() != Some(faulted_epoch)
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

    // 3. Full 64-bit monotonic next epoch (zero 32-bit wraparound rejection; Audit A-1.6!).
    let next_epoch = faulted_epoch
        .checked_next()
        .ok_or(CoreRecoveryError::EpochExhausted)?;

    // 4. Validate raw manifest segment/relocation counts before teardown.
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

    // 5. Validate core_entry_ep exists, is open, and belongs to core_domain; capture peer_domain_handle.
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
    let peer_domain_handle = ep.peer_domain_handle;

    // 6. Tear down faulted Core instance and rotate its entry endpoint to `next_epoch`.
    let destroyed_next = coord.destroy_process(
        measured.core_pid,
        faulted_epoch,
        ctx.mapper,
        ctx.frame_alloc,
    )?;
    debug_assert_eq!(destroyed_next, next_epoch);

    let _ = coord.close_endpoint(measured.core_entry_ep, ctx.mapper, ctx.frame_alloc)?;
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

    // 8. Reserve Core shell, then install Slot 1 (`SupervisorCore`) and Slot 2 (`core_entry_ep`)
    //    atomically via `SlotMutation` during address-space construction.
    coord.create_process_shell(
        CreateProcessShellSpec {
            pid: measured.core_pid,
            epoch: next_epoch,
            domain: measured.core_domain_handle,
            priority,
            caller: None,
            initial_mutations: &[],
        },
        |_, _| Err(halos_cap::CapError::InvalidGrantSpec),
        ctx.mapper,
        ctx.frame_alloc,
    )?;

    let install_mutations = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: measured.core_domain,
                rights: CapClass::SENTINEL_CORE,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: measured.core_entry_ep,
                rights: EpRights::SendRecv,
            }),
        },
    ];
    let resolved = ResolvedGrantTable::prepare(
        coord.runtime(),
        None,
        measured.core_domain_handle,
        measured.core_domain_handle,
        None,
        &install_mutations,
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
        install_mutations: &install_mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: crate::arch::core_id(),
        rehydrated_from_epoch: None,
        stackless_poll_stack: StacklessPollStackSpec::PreM3PerProcess {
            pages: NonZeroU8::new(4).unwrap(),
        },
    };
    if let Err(err) = coord.construct_process(
        &req,
        None,
        (ctx.mapper, ctx.frame_alloc),
        |spec, rec| resolved.resolve(spec, rec),
    ) {
        let _ = coord.destroy_process(
            measured.core_pid,
            next_epoch,
            ctx.mapper,
            ctx.frame_alloc,
        );
        return Err(err.into());
    }
    if let Err(err) = coord.activate_process(
        measured.core_pid,
        next_epoch,
        measured.core_entry_ep,
        priority,
    ) {
        let _ = coord.destroy_process(
            measured.core_pid,
            next_epoch,
            ctx.mapper,
            ctx.frame_alloc,
        );
        return Err(err.into());
    }

    let cr3_phys = coord
        .runtime()
        .proc_mem(measured.core_pid, next_epoch)
        .expect("recovered Core memory must be committed")
        .space
        .root
        .pml4_phys();

    Ok(RecoveredCore {
        pid: measured.core_pid,
        new_epoch: next_epoch,
        cr3_phys,
    })
}
