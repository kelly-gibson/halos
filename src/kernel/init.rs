//! Minimal Ring-0 kernel `Init` and live multi-process Ring-3 scheduler loop
//! (`SENTINEL-SPEC-v0_6_0.md §3, §5.2, §6.3`).
//!
//! Launches Ring-3 `sentinel-core` from its BLAKE3-verified PVH `HALOS_BUNDLE`
//! image and pre-baked `sentinel-core.manifest` (**ZERO in-kernel ELF parsing**),
//! creates root `CORE_DOMAIN` (`DomainPolicy::SENTINEL_CORE_ROOT`) in the live
//! Ring-0 `DomainTable`, installs Core's initial `SupervisorCore` + `Endpoint`
//! slots atomically via `SlotMutation`, pins a `MeasuredCoreImage` BLAKE3 digest
//! for live Core recovery, and drives hardware-isolated multi-process Ring-3
//! execution with zero leaked physical frames.

use halos_abi::privileged::{ManifestBuf, ProgramAbi};
use halos_abi::{
    CapClass, CapGrantSpec, CapSlot, DomainId, DomainPolicy, EndpointId, EpRights, Epoch,
    ProcessId, ResourceBudget, ResumeContext, SlotMutation, SlotOp, VirtAddr,
};
use halos_ipc::{CreateProcessShellSpec, MAX_PROCESSES, Priority, ProcessSnapshot};
use halos_kmem::FrameAllocator;
use halos_mem::{ConstructRequest, DEFAULT_SYNTH_VA_BASE, read_frame_header};

use crate::arch::context::{self, FxSaveArea, LiveSliceExit, SavedRegs};
use crate::arch::gdt;
use crate::arch::paging::{self, X86PageMapper};
use crate::arch::syscall;
use crate::boot::modules::boot_modules;
use crate::kernel::core_recovery::MeasuredCoreImage;
use crate::kernel::pcb::ResolvedGrantTable;
use crate::kernel::{
    BulkTransferPool, KernelCoordinator, LiveKernelSession, STACKLESS_POLL_GUARD_VA,
};
use crate::serial::IrqSpinLock;
use crate::serial_println;

const MAX_LIVE_PROCS: usize = 16;
const SCHED_STACK_PAGES: usize = 4;

const CORE_PID: ProcessId = match ProcessId::new(1) {
    Some(p) => p,
    None => unreachable!(),
};
const CORE_DOMAIN: DomainId = match DomainId::new(1) {
    Some(d) => d,
    None => unreachable!(),
};
const CORE_ENTRY_EP: EndpointId = match EndpointId::new(1) {
    Some(e) => e,
    None => unreachable!(),
};

/// Ring-3 `OpSelector::Trace` event emitted by recovered `sentinel-core` once all
/// 4 Milestone M2 Exit Gates pass.
pub const CORE_M2_ALL_GATES_PASSED: u32 = 0x10FF;

/// Ring-3 `OpSelector::Trace` event emitted by `sentinel-core` once all
/// 6 Milestone M3 Exit Gates pass.
pub const CORE_M3_ALL_GATES_PASSED: u32 = 0x50FF;

/// Ring-3 `OpSelector::Trace` event emitted by `sentinel-core` once all
/// 3 Milestone M4 Exit Gates pass (VirtIO-Blk + Persistent VFS + Driver Crash Recovery).
pub const CORE_M4_ALL_GATES_PASSED: u32 = 0x60FF;

/// Ring-3 `OpSelector::Trace` event emitted by `sentinel-core` once all
/// 3 Milestone M5 Exit Gates pass (Cross-ASLR Producer-Agnostic Rehydration + VFS Checkpoint).
pub const CORE_M5_ALL_GATES_PASSED: u32 = 0x70FF;

/// Ring-3 `OpSelector::Trace` event emitted by `sentinel-core` once all
/// 4 Milestone M7 Exit Gates pass (HTrace Observability, Rune Hot-Swap, Scope Confinement & Revocation).
pub const CORE_M7_ALL_GATES_PASSED: u32 = 0x80FF;

const CORE_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 64 * 1024,
    stack_bytes: 64 * 1024,
    max_regions: 16,
    poll_quota_tsc: 0,
};

/// Generous LAPIC preemption quantum so cooperative IPC switches dominate while
/// runaway Ring-3 loops remain strictly preemptible on vector `0x20`.
const LIVE_TIMER_QUANTUM: u32 = 5_000_000;
const MAX_DISPATCH_SLICES: u64 = 4096;

const EMPTY_MANIFEST: ManifestBuf =
    ManifestBuf::new(CORE_PID, Epoch::INITIAL, ProgramAbi::SystemVAmd64, 0);

#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct ProcContext {
    active: bool,
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    cr3_phys: u64,
    regs: SavedRegs,
    fpu: FxSaveArea,
}

impl ProcContext {
    const EMPTY: Self = Self {
        active: false,
        pid: CORE_PID,
        epoch: Epoch::INITIAL,
        domain: CORE_DOMAIN,
        cr3_phys: 0,
        regs: SavedRegs::new_user(0, 0),
        fpu: FxSaveArea::new_clean(),
    };
}

// Static kernel state preventing large structures on the Ring-0 boot stack.
static INIT_COORD: IrqSpinLock<KernelCoordinator<MAX_LIVE_PROCS>> =
    IrqSpinLock::new(KernelCoordinator::new());
static INIT_CORE_MANIFEST: IrqSpinLock<ManifestBuf> = IrqSpinLock::new(EMPTY_MANIFEST);
static INIT_RECOVERY_MANIFEST: IrqSpinLock<ManifestBuf> = IrqSpinLock::new(EMPTY_MANIFEST);
static INIT_BULK_POOL: IrqSpinLock<BulkTransferPool> = IrqSpinLock::new(BulkTransferPool::new());
static INIT_PROC_CTXS: IrqSpinLock<[ProcContext; MAX_LIVE_PROCS]> =
    IrqSpinLock::new([ProcContext::EMPTY; MAX_LIVE_PROCS]);
static INIT_SNAPS: IrqSpinLock<[Option<ProcessSnapshot>; MAX_PROCESSES]> =
    IrqSpinLock::new([None; MAX_PROCESSES]);

/// Find an existing `ProcContext` for `(pid, epoch)`, or initialize a fresh one
/// from `ProcessMemory` (`ResumeContext::Stackful` or `ResumeContext::Stackless`).
fn get_or_init_context<'c>(
    ctxs: &'c mut [ProcContext; MAX_LIVE_PROCS],
    session: &mut LiveKernelSession<'_, MAX_LIVE_PROCS>,
    pid: ProcessId,
    epoch: Epoch,
    resume: ResumeContext,
) -> Result<&'c mut ProcContext, &'static str> {
    for c in ctxs.iter_mut() {
        if c.active
            && session
                .coord()
                .runtime()
                .processes()
                .get_live(c.pid, c.epoch)
                .is_err()
        {
            session.release_stackless_poll_stack(c.pid, c.epoch);
            *c = ProcContext::EMPTY;
        }
    }

    if let Some(idx) = ctxs
        .iter()
        .position(|c| c.active && c.pid == pid && c.epoch == epoch)
    {
        return Ok(&mut ctxs[idx]);
    }

    let (cr3_phys, heap_start, poll_entry, frame_va) = {
        let mem = session
            .coord()
            .memory()
            .get(pid, epoch)
            .ok_or("missing ProcessMemory for dispatched process")?;
        let cr3 = mem.space.root.pml4_phys();
        match resume {
            ResumeContext::Stackful { .. } => (cr3, 0usize, 0usize, 0usize),
            ResumeContext::Stackless { frame } => {
                let hs = mem.heap_range.start.as_usize();
                let fva = hs
                    .checked_add(frame.offset)
                    .ok_or("stackless frame VA overflow")?;
                let hdr = read_frame_header(session.mapper(), &mem.space.root, VirtAddr(fva))
                    .map_err(|_| "failed to read stackless FrameHeader")?;
                (cr3, hs, hdr.poll_entry, fva)
            }
        }
    };

    let mut regs = match resume {
        ResumeContext::Stackful {
            entry_ip, entry_sp, ..
        } => SavedRegs::new_user(entry_ip as u64, entry_sp as u64),
        ResumeContext::Stackless { .. } => {
            let rsp = session.ensure_stackless_poll_stack(pid, epoch)?;
            let mut r = SavedRegs::new_user(poll_entry as u64, rsp);
            r.rdi = heap_start as u64;
            r.rsi = frame_va as u64;
            r
        }
    };
    if !regs.sanitize_for_ring3() {
        session.release_stackless_poll_stack(pid, epoch);
        return Err("non-canonical initial Ring-3 RIP/RSP");
    }

    let target_idx = ctxs
        .iter()
        .position(|c| c.active && c.pid == pid)
        .or_else(|| ctxs.iter().position(|c| !c.active))
        .ok_or("ProcContext table full")?;

    let domain = session
        .coord()
        .runtime()
        .processes()
        .get_live(pid, epoch)
        .map_err(|_| "dispatched process missing from ProcessTable")?
        .domain;

    ctxs[target_idx] = ProcContext {
        active: true,
        pid,
        epoch,
        domain,
        cr3_phys,
        regs,
        fpu: FxSaveArea::new_clean(),
    };
    Ok(&mut ctxs[target_idx])
}

fn invalidate_context(
    ctxs: &mut [ProcContext; MAX_LIVE_PROCS],
    session: &mut LiveKernelSession<'_, MAX_LIVE_PROCS>,
    pid: ProcessId,
    epoch: Epoch,
) {
    session.release_stackless_poll_stack(pid, epoch);
    for ctx in ctxs.iter_mut() {
        if ctx.active && ctx.pid == pid && ctx.epoch == epoch {
            *ctx = ProcContext::EMPTY;
        }
    }
}

struct LiveLoopStats {
    slices: u64,
    preemptions: u64,
    faults_handled: u64,
    core_recoveries: u64,
}

fn run_live_multiprocess_loop(
    session: &mut LiveKernelSession<'_, MAX_LIVE_PROCS>,
    measured_core: &MeasuredCoreImage<'_>,
    ctxs: &mut [ProcContext; MAX_LIVE_PROCS],
    recovery_manifest: &mut ManifestBuf,
) -> Result<LiveLoopStats, &'static str> {
    let mut stats = LiveLoopStats {
        slices: 0,
        preemptions: 0,
        faults_handled: 0,
        core_recoveries: 0,
    };

    for _ in 0..MAX_DISPATCH_SLICES {
        if session.completion_observed() {
            return Ok(stats);
        }

        let Some((pid, epoch, resume, is_state0)) = session.coord_mut().dispatch_next() else {
            return Err("run queue exhausted before completion trace");
        };

        let ctx = get_or_init_context(ctxs, session, pid, epoch, resume)?;
        let cr3_phys = ctx.cr3_phys;

        if is_state0 {
            serial_println!(
                "[INIT] Dispatching stackless proactive state-0: pid={} epoch={} cr3={:#x} rip={:#x}",
                pid.get(),
                epoch.get(),
                cr3_phys,
                ctx.regs.rip,
            );
        }

        // If this process was previously parked on blocking `EndpointRecv` and woken
        // by a sender, deliver the queued Tier-A/Tier-B message + 40-byte RecvMeta.
        if let Some((rax_val, status)) = unsafe { session.complete_woken_recv(pid, epoch, cr3_phys) }
        {
            ctx.regs.rax = rax_val;
            ctx.regs.rdx = status as u64;
        }

        session.set_current(pid, epoch);
        stats.slices += 1;

        let exit = {
            let guard = unsafe { syscall::attach_live_session(session) };
            let res = unsafe {
                context::run_live_slice(
                    pid,
                    epoch,
                    ctx.domain,
                    cr3_phys,
                    &mut ctx.regs,
                    &mut ctx.fpu,
                    LIVE_TIMER_QUANTUM,
                )
            };
            drop(guard);
            res
        };

        match exit {
            LiveSliceExit::SyscallReschedule => {
                if session.completion_observed() {
                    return Ok(stats);
                }
            }
            LiveSliceExit::Preempted => {
                stats.preemptions += 1;
                let _ = session.coord_mut().yield_running(pid, epoch);
            }
            LiveSliceExit::Faulted(fault) => {
                stats.faults_handled += 1;
                invalidate_context(ctxs, session, pid, epoch);

                let notif = fault.notification;
                serial_println!(
                    "[INIT] Ring-3 hardware fault isolated: pid={} epoch={} kind={:?} rip={:#x} cr2={:#x}",
                    notif.pid.get(),
                    notif.epoch.get(),
                    notif.fault,
                    notif.instruction_pointer,
                    fault.cr2,
                );

                let _ = session.report_fault_reclaim(
                    notif.pid,
                    notif.epoch,
                    notif.fault,
                    notif.instruction_pointer,
                    notif.timestamp,
                );

                if notif.pid == CORE_PID {
                    let _ = session.coord_mut().pop_kernel_event();
                    let recovered = session
                        .recover_core(
                            measured_core,
                            notif.pid,
                            notif.epoch,
                            Priority::DEFAULT,
                            recovery_manifest,
                        )
                        .map_err(|_| "BLAKE3 Sentinel-Core recovery failed")?;
                    stats.core_recoveries += 1;
                    serial_println!(
                        "[INIT] GATE 4 BLAKE3 Core Recovery OK: pid={} epoch {} -> {} (CR3={:#x}, sibling processes untouched)",
                        recovered.pid.get(),
                        notif.epoch.get(),
                        recovered.new_epoch.get(),
                        recovered.cr3_phys,
                    );
                }
            }
        }
    }

    Err("exceeded MAX_DISPATCH_SLICES without completion")
}

/// Boot the full HALOS v0.6.0 Ring-3 multi-process system from the verified
/// `HALOS_BUNDLE` PVH initrd (**ZERO in-kernel ELF parsing**).
pub fn run_init_system(phys_alloc: &'static FrameAllocator) -> Result<(), &'static str> {
    let mods = boot_modules().ok_or("BootModuleRegistry not initialized")?;
    let core_elf = mods
        .find_by_name("sentinel-core.elf")
        .ok_or("missing sentinel-core.elf in HALOS_BUNDLE")?;
    let core_manifest_mod = mods
        .find_by_name("sentinel-core.manifest")
        .ok_or("missing sentinel-core.manifest in HALOS_BUNDLE")?;

    serial_println!(
        "[INIT] Booting Ring-3 multi-process system (zero in-kernel ELF parsing; core={} B, manifest={} B, total_modules={})",
        core_elf.bytes.len(),
        core_manifest_mod.bytes.len(),
        mods.len(),
    );

    let mut core_manifest = INIT_CORE_MANIFEST.lock();
    core_manifest
        .decode_exact_into(core_manifest_mod.bytes)
        .map_err(|_| "failed to decode sentinel-core.manifest")?;
    core_manifest.pid = CORE_PID;
    core_manifest.epoch = Epoch::INITIAL;

    let sched_stack = paging::alloc_guarded_kernel_stack(phys_alloc, SCHED_STACK_PAGES);
    let free_before = phys_alloc.free_frame_count();

    let mut coord = INIT_COORD.lock();
    let mut mapper = X86PageMapper::new(phys_alloc, 0);
    let mut recovery_manifest = INIT_RECOVERY_MANIFEST.lock();
    let mut bulk = INIT_BULK_POOL.lock();
    let mut ctxs = INIT_PROC_CTXS.lock();
    *ctxs = [ProcContext::EMPTY; MAX_LIVE_PROCS];

    // Create root `CORE_DOMAIN` (`DomainPolicy::SENTINEL_CORE_ROOT`) in live Ring-0 DomainTable.
    let core_domain_handle = coord
        .create_root_domain(CORE_DOMAIN, DomainPolicy::SENTINEL_CORE_ROOT)
        .map_err(|_| "failed to create root CORE_DOMAIN")?;

    // Pin immutable BLAKE3 digest over Sentinel-Core image + manifest template.
    let measured_core = MeasuredCoreImage::measure(
        core_elf.bytes,
        &core_manifest,
        CORE_BUDGET,
        CORE_PID,
        CORE_DOMAIN,
        core_domain_handle,
        CORE_ENTRY_EP,
    );

    // Construct & activate Ring-3 `sentinel-core` (PID=1, Epoch=1, Domain=1)
    // with atomic Slot 1 (`SupervisorCore`) and Slot 2 (`CORE_ENTRY_EP`).
    let _ = coord
        .create_endpoint(CORE_ENTRY_EP, core_domain_handle, Epoch::INITIAL)
        .map_err(|_| "failed to create Core entry endpoint")?;

    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: CORE_PID,
                epoch: Epoch::INITIAL,
                domain: core_domain_handle,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(halos_cap::CapError::InvalidGrantSpec),
            &mut mapper,
            phys_alloc,
        )
        .map_err(|_| "failed to reserve Core process shell")?;

    let core_mutations = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: CORE_DOMAIN,
                rights: CapClass::SENTINEL_CORE,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: CORE_ENTRY_EP,
                rights: EpRights::SendRecv,
            }),
        },
    ];
    let resolved_core = ResolvedGrantTable::prepare(
        coord.runtime(),
        Some(mods),
        core_domain_handle,
        core_domain_handle,
        None,
        &core_mutations,
    )
    .map_err(|_| "failed to resolve Core initial grants")?;

    let core_req = ConstructRequest {
        pid: CORE_PID,
        epoch: Epoch::INITIAL,
        target_domain: core_domain_handle,
        grant_domain: core_domain_handle,
        manifest: &core_manifest,
        budget: CORE_BUDGET,
        image_bytes: core_elf.bytes,
        install_mutations: &core_mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: STACKLESS_POLL_GUARD_VA as usize,
        core: 0,
        rehydrated_from_epoch: None,
    };
    coord
        .construct_process(
            &core_req,
            None,
            (&mut mapper, phys_alloc),
            |spec, rec| resolved_core.resolve(spec, rec),
        )
        .map_err(|_| "failed to construct Ring-3 sentinel-core address space")?;
    coord
        .activate_process(CORE_PID, Epoch::INITIAL, CORE_ENTRY_EP, Priority::DEFAULT)
        .map_err(|_| "failed to activate Ring-3 sentinel-core")?;

    let core_cr3 = coord
        .memory()
        .get(CORE_PID, Epoch::INITIAL)
        .ok_or("Core memory missing after commit")?
        .space
        .root
        .pml4_phys();
    serial_println!(
        "[INIT] Ring-3 sentinel-core launched (pid=1, epoch=1, CR3={:#x}, entry={:#x})",
        core_cr3,
        core_manifest.entry_point,
    );

    let caller_if = x86_64::instructions::interrupts::are_enabled();
    x86_64::instructions::interrupts::disable();
    let prev_rsp0 = unsafe { gdt::set_rsp0(sched_stack.top_va) };

    let loop_result = {
        let mut session = LiveKernelSession::new(
            &mut coord,
            &mut mapper,
            phys_alloc,
            Some(mods),
            &mut bulk,
        );
        session.set_trace_logging(true);
        session.watch_completion_traces_for(
            CORE_PID,
            &[
                CORE_M2_ALL_GATES_PASSED,
                CORE_M3_ALL_GATES_PASSED,
                CORE_M4_ALL_GATES_PASSED,
                CORE_M5_ALL_GATES_PASSED,
                CORE_M7_ALL_GATES_PASSED,
            ],
        );

        let stats = run_live_multiprocess_loop(
            &mut session,
            &measured_core,
            &mut ctxs,
            &mut recovery_manifest,
        )?;

        session
            .coord()
            .verify_invariants()
            .map_err(|_| "KernelCoordinator invariant check failed at completion")?;

        // Clean teardown of all remaining live processes & domain endpoints.
        let mut snaps = INIT_SNAPS.lock();
        let live_count = session.coord().query_process_table(&mut *snaps);
        let mut domains: [Option<DomainId>; MAX_LIVE_PROCS] = [None; MAX_LIVE_PROCS];
        let mut domain_count = 0usize;
        for snap in snaps[..live_count].iter().flatten() {
            if !domains[..domain_count].contains(&Some(snap.domain))
                && domain_count < MAX_LIVE_PROCS
            {
                domains[domain_count] = Some(snap.domain);
                domain_count += 1;
            }
        }
        for dom in domains[..domain_count].iter().flatten() {
            let _ = session.teardown_domain_reclaim(*dom);
        }
        for snap in snaps[..live_count].iter().flatten() {
            let _ = session.destroy_process_and_clear(snap.pid, snap.epoch);
        }
        if session.bulk().active_count() != 0 || session.bulk().held_frame_count() != 0 {
            return Err("Tier-B BulkTransferPool leaked frames on teardown");
        }
        if session.io_tracker().has_active_resources()
            || session.io_tracker().total_dma_frames() != 0
        {
            return Err("IoResourceTracker leaked MMIO/DMA resources on teardown");
        }
        session
            .coord()
            .verify_invariants()
            .map_err(|_| "KernelCoordinator invariant check failed after teardown")?;

        let _ = crate::kernel::htrace::set_enabled_mask(halos_trace::ProbeProvider::NONE);

        Ok::<(LiveLoopStats, usize), &'static str>((stats, live_count))
    };

    unsafe {
        let _ = gdt::set_rsp0(prev_rsp0);
    }
    if caller_if {
        x86_64::instructions::interrupts::enable();
    }

    let (stats, live_at_completion) = loop_result?;
    let free_after = phys_alloc.free_frame_count();
    if free_after != free_before {
        serial_println!(
            "[INIT] ERROR: physical frame leak detected (before={}, after={}, delta={})",
            free_before,
            free_after,
            free_before as isize - free_after as isize,
        );
        return Err("physical frame leak after teardown");
    }

    let (milestone, gates) = if mods.find_by_name("trace-svc.elf").is_some() {
        ("M7", 4)
    } else if mods.find_by_name("virtio-blk.elf").is_some()
        && mods.find_by_name("rune-stackless.elf").is_some()
    {
        ("M5", 3)
    } else if mods.find_by_name("virtio-blk.elf").is_some() {
        ("M4", 3)
    } else if mods.find_by_name("sentinel-logic.elf").is_some() {
        ("M3", 6)
    } else {
        ("M2", 4)
    };
    log_milestone_passed(milestone, gates, &stats, live_at_completion);
    Ok(())
}

fn log_milestone_passed(
    milestone: &str,
    gates: usize,
    stats: &LiveLoopStats,
    live_at_completion: usize,
) {
    serial_println!(
        "[INIT] === MILESTONE {} ALL {} EXIT GATES PASSED === (slices={}, preempts={}, faults={}, core_recoveries={}, live_procs_reaped={}, leaked_frames=0, syscalls={})",
        milestone,
        gates,
        stats.slices,
        stats.preemptions,
        stats.faults_handled,
        stats.core_recoveries,
        live_at_completion,
        syscall::syscall_count(),
    );
}
