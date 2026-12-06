//! BLAKE3-measured Sentinel-Core recovery primitive (`SENTINEL-SPEC v0.5.0 §6.3`).
//!
//! Pins the immutable boot Sentinel-Core image + manifest template + resource budget
//! under a domain-separated 256-bit BLAKE3 digest. On a Sentinel-Core fault:
//! 1. Re-verifies the pinned digest in constant time (failing closed before mutating
//!    any kernel state if tampered).
//! 2. Tears down the faulted Core instance via [`KernelCoordinator::destroy_process`],
//!    reclaiming 100% of its physical frames and advancing its monotonic [`Epoch`].
//! 3. Mints a fresh [`CapClass::SENTINEL_CORE`] authority capability scoped to
//!    `(core_pid, next_epoch)` (invalidating all stale prior-epoch Core capabilities).
//! 4. Reconstructs and activates Sentinel-Core from the verified image without
//!    touching any other live process so Core can reconcile the live process table
//!    via `OpSelector::QueryProcessTable`.

use halos_abi::privileged::{ManifestBuf, ProgramAbi, RuneMode};
use halos_abi::{Capability, DomainId, EndpointId, Epoch, ProcessId, ResourceBudget};
use halos_cap::CapClass;
use halos_hash::Hasher;
use halos_ipc::{IpcError, Priority, ProcessState};
use halos_mem::{ConstructRequest, DEFAULT_SYNTH_VA_BASE, MemError, StagedFrame};
use halos_rt::FrameAllocator;

use crate::arch::paging::X86PageMapper;
use crate::kernel::{KernelCoordinator, KernelError, USER_IO_DMA_BASE};

/// Domain-separation prefix for Sentinel-Core BLAKE3 boot-image measurements.
const CORE_MEASURE_DOMAIN: &str = "HALOS v0.5.0 measured Sentinel-Core image";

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
    pub core_entry_ep: EndpointId,
}

/// Summary of a successfully recovered Sentinel-Core instance at `new_epoch`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RecoveredCore {
    pub pid: ProcessId,
    pub new_epoch: Epoch,
    pub core_cap: Capability,
    pub cr3_phys: u64,
}

/// Mutable kernel memory/staging scratch resources required by [`recover_sentinel_core`].
///
/// Passes a caller-owned `manifest_scratch` buffer so `ManifestBuf` (~7.5 KiB) is never
/// allocated on the kernel stack in unoptimized debug builds.
pub struct CoreRecoveryContext<'a> {
    pub mapper: &'a mut X86PageMapper,
    pub frame_alloc: &'a FrameAllocator,
    pub staging: &'a mut [StagedFrame],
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
    h.update(&core_pid.0.to_le_bytes());
    h.update(&core_domain.0.to_le_bytes());
    h.update(&core_entry_ep.0.to_le_bytes());
    h.update(&budget.arena_bytes.to_le_bytes());
    h.update(&budget.stack_bytes.to_le_bytes());
    h.update(&budget.max_regions.to_le_bytes());

    // Immutable manifest template fields (excluding `manifest.epoch`).
    h.update(&manifest.pid.0.to_le_bytes());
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
///
/// Validates BLAKE3 integrity, authoritative live process state/epoch/domain, next-epoch
/// low32 non-zero invariant, manifest array bounds, and open entry endpoint ownership
/// BEFORE mutating any kernel state. Rotates `measured.core_entry_ep` to `next_epoch`
/// (preserving any bridged `peer_domain`) and cleans up the new shell on late failure.
pub fn recover_sentinel_core<const MAX_PROCS: usize>(
    coord: &mut KernelCoordinator<MAX_PROCS>,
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
    if live.epoch != faulted_epoch || live.domain != measured.core_domain {
        return Err(CoreRecoveryError::IdentityMismatch);
    }
    if live.state != ProcessState::Faulted {
        return Err(CoreRecoveryError::Kernel(KernelError::Ipc(
            IpcError::InvalidStateTransition,
        )));
    }

    // 3. Validate monotonic next epoch and non-zero low32 before teardown.
    let next_epoch = faulted_epoch
        .checked_next()
        .ok_or(CoreRecoveryError::EpochExhausted)?;
    if next_epoch.low32() == 0 {
        return Err(CoreRecoveryError::EpochExhausted);
    }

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

    // 5. Validate core_entry_ep exists, is open, and belongs to core_domain; capture peer_domain.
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
    if ep.domain != measured.core_domain {
        return Err(CoreRecoveryError::IdentityMismatch);
    }
    let peer_domain = ep.peer_domain;

    // 6. Tear down faulted Core instance and rotate its entry endpoint to `next_epoch`.
    let destroyed_next =
        coord.destroy_process(measured.core_pid, faulted_epoch, ctx.mapper, ctx.frame_alloc)?;
    debug_assert_eq!(destroyed_next, next_epoch);

    let _ = coord.close_endpoint(measured.core_entry_ep)?;
    match peer_domain {
        Some(peer) => {
            coord.create_bridged_endpoint(
                measured.core_entry_ep,
                measured.core_domain,
                peer,
                next_epoch,
            )?;
        }
        None => {
            coord.create_endpoint(measured.core_entry_ep, measured.core_domain, next_epoch)?;
        }
    }

    // 7. Mint fresh SENTINEL_CORE authority capability scoped strictly to (core_pid, next_epoch).
    let core_cap = coord.runtime().authority().mint_authority(
        measured.core_pid.0,
        next_epoch,
        CapClass::SENTINEL_CORE,
    );

    // 8. Patch epoch into caller-owned scratch ManifestBuf (boot template stays untouched).
    *ctx.manifest_scratch = *measured.manifest;
    ctx.manifest_scratch.epoch = next_epoch;

    // 9. Recreate Core shell (core_cap installed once via ConstructRequest.install_caps),
    //    construct address space, and activate (rolling back on late failure).
    coord.create_process_shell(
        measured.core_pid,
        next_epoch,
        measured.core_domain,
        &[],
    )?;

    let req = ConstructRequest {
        pid: measured.core_pid,
        epoch: next_epoch,
        manifest: ctx.manifest_scratch,
        budget: measured.budget,
        image_bytes: measured.image_bytes,
        install_caps: &[core_cap],
        ipc_endpoints: &[measured.core_entry_ep],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_IO_DMA_BASE as usize,
        core: 0,
    };
    if let Err(err) = coord.construct_process(&req, ctx.mapper, ctx.frame_alloc, ctx.staging) {
        let _ = coord.destroy_process(measured.core_pid, next_epoch, ctx.mapper, ctx.frame_alloc);
        return Err(err.into());
    }
    if let Err(err) = coord.activate_process(
        measured.core_pid,
        next_epoch,
        measured.core_entry_ep,
        priority,
    ) {
        let _ = coord.destroy_process(measured.core_pid, next_epoch, ctx.mapper, ctx.frame_alloc);
        return Err(err.into());
    }

    let cr3_phys = coord
        .memory()
        .get(measured.core_pid, next_epoch)
        .expect("recovered Core memory must be committed")
        .space
        .root
        .pml4_phys();

    Ok(RecoveredCore {
        pid: measured.core_pid,
        new_epoch: next_epoch,
        core_cap,
        cr3_phys,
    })
}
