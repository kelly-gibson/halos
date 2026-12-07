//! Minimal Ring-0 kernel `Init` launching the true multi-core SMP Ring-3 OS
//! (`SENTINEL-SPEC-v0_6_0.md §3, §5.2, §6.3`, `ARCH-QA-LOG QA-017`).
//!
//! Launches Ring-3 `sentinel-core` from its BLAKE3-verified PVH `HALOS_BUNDLE`
//! image and pre-baked `sentinel-core.manifest` (**ZERO in-kernel ELF parsing**),
//! creates root `CORE_DOMAIN` (`DomainPolicy::SENTINEL_CORE_ROOT`) in the live
//! Ring-0 `DomainTable`, installs Core's initial `SupervisorCore` + `Endpoint`
//! slots atomically via `SlotMutation`, pins a `'static` `MeasuredCoreImage`
//! BLAKE3 digest for live Core recovery, and enters the symmetric multi-core
//! SMP scheduler across BSP and ALL online APs (`0..online_cpus`) with zero
//! leaked physical frames.

use core::num::NonZeroU8;

use halos_abi::privileged::{ManifestBuf, ProgramAbi};
use halos_abi::{
    CapClass, CapGrantSpec, CapSlot, DomainId, DomainPolicy, EndpointId, EpRights, Epoch,
    ProcessId, ResourceBudget, SlotMutation, SlotOp, USER_SPACE_VA_LIMIT,
};
use halos_ipc::{CreateProcessShellSpec, Priority};
use halos_kmem::{FrameAllocator, OnceInit};
use halos_mem::{ConstructRequest, DEFAULT_SYNTH_VA_BASE, StacklessPollStackSpec};

use crate::arch::paging::X86PageMapper;
use crate::arch::{self, percpu, smp, syscall};
use crate::boot::modules::boot_modules;
use crate::kernel::KernelCoordinator;
use crate::kernel::core_recovery::MeasuredCoreImage;
use crate::kernel::ipc_bridge::PRE_M3_STACKLESS_POLL_PAGES;
use crate::kernel::pcb::ResolvedGrantTable;
use crate::kernel::scheduler::{
    self, KERNEL_STATE, SmpRunConfig, SmpRunStats, enqueue_runnable_under_lock,
};
use crate::serial_println;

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

/// Per-core LAPIC preemption quantum so cooperative IPC dominates while runaway
/// Ring-3 loops remain strictly preemptible on vector `0x20` across every core.
const LIVE_TIMER_QUANTUM: u32 = 5_000_000;

/// Immutable boot-decoded `sentinel-core.manifest` published once via `OnceInit`
/// so `MeasuredCoreImage<'static>` can verify Core recovery on ANY online CPU.
static PINNED_CORE_MANIFEST: OnceInit<ManifestBuf> = OnceInit::new();

#[inline(never)]
fn launch_initial_core(
    coord: &mut KernelCoordinator,
    hw: (&mut X86PageMapper, &FrameAllocator),
    mods: &crate::boot::modules::BootModuleRegistry,
    core_domain_handle: halos_cap::DomainHandle,
    core_manifest: &ManifestBuf,
    core_elf_bytes: &[u8],
) -> Result<u64, &'static str> {
    let (mapper, phys_alloc) = hw;
    let _ = coord
        .create_endpoint(CORE_ENTRY_EP, core_domain_handle, Epoch::INITIAL)
        .map_err(|_| "failed to create Core entry endpoint")?;

    coord
        .create_process_shell(
            CreateProcessShellSpec {
                pid: CORE_PID,
                epoch: Epoch::INITIAL,
                domain: core_domain_handle,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(halos_cap::CapError::InvalidGrantSpec),
            mapper,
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
        manifest: core_manifest,
        budget: CORE_BUDGET,
        image_bytes: core_elf_bytes,
        install_mutations: &core_mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: arch::core_id(),
        rehydrated_from_epoch: None,
        stackless_poll_stack: StacklessPollStackSpec::PreM3PerProcess {
            pages: NonZeroU8::new(PRE_M3_STACKLESS_POLL_PAGES).unwrap(),
        },
    };
    coord
        .construct_process(
            &core_req,
            None,
            (mapper, phys_alloc),
            |spec, rec| resolved_core.resolve(spec, rec),
        )
        .map_err(|_| "failed to construct Ring-3 sentinel-core address space")?;
    coord
        .activate_process(CORE_PID, Epoch::INITIAL, CORE_ENTRY_EP, Priority::DEFAULT)
        .map_err(|_| "failed to activate Ring-3 sentinel-core")?;

    Ok(coord
        .runtime()
        .proc_mem(CORE_PID, Epoch::INITIAL)
        .map_err(|_| "Core memory missing after commit")?
        .space
        .root
        .pml4_phys())
}

/// Boot the full HALOS v0.6.0 Ring-3 multi-process system across ALL online CPUs
/// from the verified `HALOS_BUNDLE` PVH initrd (**ZERO in-kernel ELF parsing**).
pub fn run_init_system(phys_alloc: &'static FrameAllocator) -> Result<(), &'static str> {
    let mods = boot_modules().ok_or("BootModuleRegistry not initialized")?;
    let core_elf = mods
        .find_by_name("sentinel-core.elf")
        .ok_or("missing sentinel-core.elf in HALOS_BUNDLE")?;
    let core_manifest_mod = mods
        .find_by_name("sentinel-core.manifest")
        .ok_or("missing sentinel-core.manifest in HALOS_BUNDLE")?;

    serial_println!(
        "[INIT] Booting Ring-3 multi-core SMP system (online_cpus={}, zero in-kernel ELF parsing; core={} B, manifest={} B, total_modules={})",
        smp::online_cpu_count(),
        core_elf.bytes.len(),
        core_manifest_mod.bytes.len(),
        mods.len(),
    );

    let mut decoded_manifest =
        ManifestBuf::new(CORE_PID, Epoch::INITIAL, ProgramAbi::SystemVAmd64, 0);
    decoded_manifest
        .decode_exact_into(core_manifest_mod.bytes)
        .map_err(|_| "failed to decode sentinel-core.manifest")?;
    decoded_manifest.pid = CORE_PID;
    decoded_manifest.epoch = Epoch::INITIAL;

    let pinned_manifest: &'static ManifestBuf = PINNED_CORE_MANIFEST.init(|| decoded_manifest);

    let free_before = phys_alloc.free_frame_count();
    percpu::reset_counters();
    percpu::clear_all_run_queues();

    let core_cr3 = {
        let mut st = KERNEL_STATE.lock();
        st.modules = Some(mods);
        st.reset_run_metadata();
        st.trace_logging = true;
        st.watch_completion_traces_for(
            CORE_PID,
            &[
                CORE_M2_ALL_GATES_PASSED,
                CORE_M3_ALL_GATES_PASSED,
                CORE_M4_ALL_GATES_PASSED,
                CORE_M5_ALL_GATES_PASSED,
                CORE_M7_ALL_GATES_PASSED,
            ],
        );

        let core_domain_handle = st
            .coord
            .create_root_domain(CORE_DOMAIN, DomainPolicy::SENTINEL_CORE_ROOT)
            .map_err(|_| "failed to create root CORE_DOMAIN")?;

        st.core_recovery_image = Some(MeasuredCoreImage::measure(
            core_elf.bytes,
            pinned_manifest,
            CORE_BUDGET,
            CORE_PID,
            CORE_DOMAIN,
            core_domain_handle,
            CORE_ENTRY_EP,
        ));

        let mut mapper = X86PageMapper::new(phys_alloc, arch::core_id());
        let cr3 = launch_initial_core(
            &mut st.coord,
            (&mut mapper, phys_alloc),
            mods,
            core_domain_handle,
            pinned_manifest,
            core_elf.bytes,
        )?;
        let _ = enqueue_runnable_under_lock(
            &mut st,
            CORE_PID.slot_index(),
            Epoch::INITIAL,
            Priority::DEFAULT,
        );
        cr3
    };

    serial_println!(
        "[INIT] Ring-3 sentinel-core launched (pid=1, epoch=1, CR3={:#x}, entry={:#x})",
        core_cr3,
        pinned_manifest.entry_point,
    );

    let stats = scheduler::run_smp_scheduler(SmpRunConfig {
        timer_quantum: LIVE_TIMER_QUANTUM,
        stop_on_fault: false,
        max_preempt_ticks: 0,
        stop_when_idle: false,
        #[cfg(test)]
        single_core_only: false,
    });

    if !stats.completion_observed {
        return Err("SMP scheduler exited before completion trace");
    }

    {
        let st = KERNEL_STATE.lock();
        st.verify_invariants_smp()
            .map_err(|_| "KERNEL_STATE SMP invariant check failed at completion")?;
    }

    let live_at_completion = scheduler::teardown_all_live_state(phys_alloc)?;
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
    stats: &SmpRunStats,
    live_at_completion: usize,
) {
    let online = smp::online_cpu_count().min(4);
    serial_println!(
        "[INIT] === MILESTONE {} ALL {} EXIT GATES PASSED === (slices={}, preempts={}, faults={}, core_recoveries={}, live_procs_reaped={}, leaked_frames=0, syscalls={}, cpu_dispatches=[{},{},{},{}], online_cpus={})",
        milestone,
        gates,
        stats.slices,
        stats.preemptions,
        stats.faults_handled,
        stats.core_recoveries,
        live_at_completion,
        syscall::syscall_count(),
        stats.per_cpu_dispatches[0],
        if online > 1 { stats.per_cpu_dispatches[1] } else { 0 },
        if online > 2 { stats.per_cpu_dispatches[2] } else { 0 },
        if online > 3 { stats.per_cpu_dispatches[3] } else { 0 },
        smp::online_cpu_count(),
    );
}
