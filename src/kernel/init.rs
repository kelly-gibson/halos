//! Minimal Ring-0 kernel `Init` launching the permanent multi-core SMP Ring-3 OS
//! (`SENTINEL-SPEC-v0_6_0.md §4.3`, `BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1.3, §4.1`,
//! `ARCH-QA-LOG QA-022, QA-024`).
//!
//! Launches Ring-3 `sentinel-core` (`SlotRole::SupervisorCore`, `ProcessId(1)`)
//! from its BLAKE3-verified PVH `HALOS_BUNDLE` v2 image and pre-baked
//! `sentinel-core.manifest` (**ZERO in-kernel ELF parsing, ZERO filename sniffing**):
//! - Allocates the single boot-lifetime 33-frame `KernelStatic` `TopologyStateFrames`,
//! - Creates root `CORE_DOMAIN` (`allow_shutdown = mods.is_qualification_image()`),
//! - Maps `TopologyStateRegion` at `TOPOLOGY_REGION_VA` (`0x0000_7000_0000_0000`)
//!   during staging (**0 IPIs!**),
//! - Installs `CapSlot(1) = SupervisorCore`, `CapSlot(2) = CORE_ENTRY_EP`, and
//!   `CapSlot(3) = ImageRead("system.topology")` symmetrically across cold boot and
//!   BLAKE3-measured `CoreRecovery`,
//! - Enters the permanent multi-core SMP scheduler loop across BSP and all APs
//!   (`0..online_cpus`). Never self-terminates or writes QEMU port `0xf4`
//!   autonomously; exits solely upon an authorized `CapInvoke::SYSTEM_SHUTDOWN (0x30)`
//!   in qualification builds (`ARCH_FLAG_QUALIFICATION_IMAGE` + `allow_shutdown`).

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, Ordering};

use halos_abi::privileged::{ManifestBuf, ProgramAbi};
use halos_abi::{
    DomainId, DomainPolicy, EndpointId, Epoch, ModuleId, ProcessId, ResourceBudget,
    SENTINEL_CORE_ELF_ENTRY_NAME, SENTINEL_CORE_MANIFEST_ENTRY_NAME, USER_SPACE_VA_LIMIT,
};
use halos_cap::DomainHandle;
use halos_ipc::{CreateProcessShellSpec, Priority, SlotRole};
use halos_kmem::FrameAllocator;
use halos_mem::{ConstructRequest, DEFAULT_SYNTH_VA_BASE, TopologyStateFrames};

use crate::arch::paging::X86PageMapper;
use crate::arch::{self, percpu, smp};
use crate::boot::modules::{BootModuleRegistry, boot_modules};
use crate::kernel::KernelCoordinator;
use crate::kernel::core_recovery::{
    MeasuredCoreImage, MeasuredCoreSpec, build_core_initial_mutations,
};
use crate::kernel::pcb::{DeferredMemSlot, ResolvedGrantTable, init_topology_state_frames};
use crate::kernel::scheduler::{
    self, KERNEL_STATE, SmpRunConfig, enqueue_runnable_under_lock,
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

const CORE_BUDGET: ResourceBudget = ResourceBudget {
    arena_bytes: 64 * 1024,
    stack_bytes: 64 * 1024,
    max_regions: 24,
    poll_quota_tsc: 0,
};

/// Per-core LAPIC preemption quantum so cooperative IPC dominates while runaway
/// Ring-3 loops remain strictly preemptible on vector `0x20` across every core.
const LIVE_TIMER_QUANTUM: u32 = 5_000_000;

struct PinnedManifestCell {
    state: AtomicU8,
    inner: UnsafeCell<ManifestBuf>,
}

// SAFETY: `inner` is written once during BSP boot when `state` transitions `0 -> 1`
// and read immutably only after `state == 2` (`Acquire`/`Release`).
unsafe impl Sync for PinnedManifestCell {}

/// Immutable boot-decoded `sentinel-core.manifest` stored directly in `.bss`
/// (zero 6.5 KiB `ManifestBuf` stack allocation on `run_init_system`) so
/// `MeasuredCoreImage<'static>` can verify Core recovery on ANY online CPU.
static PINNED_CORE_MANIFEST: PinnedManifestCell = PinnedManifestCell {
    state: AtomicU8::new(0),
    inner: UnsafeCell::new(ManifestBuf::new(
        CORE_PID,
        Epoch::INITIAL,
        ProgramAbi::systemv_amd64(1),
        0,
    )),
};

#[inline(never)]
fn init_pinned_core_manifest(raw: &[u8]) -> Result<&'static ManifestBuf, &'static str> {
    if PINNED_CORE_MANIFEST.state.load(Ordering::Acquire) == 2 {
        // SAFETY: `state == 2` guarantees permanently immutable `.bss` `ManifestBuf`.
        return Ok(unsafe { &*PINNED_CORE_MANIFEST.inner.get() });
    }
    if PINNED_CORE_MANIFEST
        .state
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("concurrent pinned core manifest initialization");
    }
    // SAFETY: Exclusive initialization ownership while `state == 1`.
    let slot = unsafe { &mut *PINNED_CORE_MANIFEST.inner.get() };
    if slot.decode_exact_into(raw).is_err() {
        PINNED_CORE_MANIFEST.state.store(0, Ordering::Release);
        return Err("failed to decode sentinel-core.manifest");
    }
    slot.pid = CORE_PID;
    slot.epoch = Epoch::INITIAL;
    PINNED_CORE_MANIFEST.state.store(2, Ordering::Release);
    // SAFETY: Initialization is permanently sealed (`state == 2`).
    Ok(unsafe { &*PINNED_CORE_MANIFEST.inner.get() })
}

struct InitialCoreLaunch<'a> {
    mods: &'a BootModuleRegistry,
    core_domain_handle: DomainHandle,
    core_manifest: &'a ManifestBuf,
    core_elf_bytes: &'a [u8],
    system_topology_mod: ModuleId,
    topo_frames: &'a TopologyStateFrames,
}

#[inline(never)]
fn launch_initial_core(
    coord: &mut KernelCoordinator,
    hw: (&mut X86PageMapper, &FrameAllocator),
    launch: &InitialCoreLaunch<'_>,
    resolved_core: &mut ResolvedGrantTable,
    deferred: &mut DeferredMemSlot,
) -> Result<u64, &'static str> {
    let (mapper, phys_alloc) = hw;
    let _ = coord
        .create_endpoint(CORE_ENTRY_EP, launch.core_domain_handle, Epoch::INITIAL)
        .map_err(|_| "failed to create Core entry endpoint")?;

    coord
        .create_process_shell_with_role_deferred(
            CreateProcessShellSpec {
                pid: CORE_PID,
                epoch: Epoch::INITIAL,
                domain: launch.core_domain_handle,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &[],
            },
            SlotRole::SupervisorCore,
            |_, _| Err(halos_cap::CapError::InvalidGrantSpec),
            (mapper, phys_alloc),
            &mut deferred.io,
        )
        .map_err(|_| "failed to reserve SupervisorCore process shell")?;

    let (mutations_buf, mut_count) =
        build_core_initial_mutations(CORE_DOMAIN, CORE_ENTRY_EP, Some(launch.system_topology_mod));
    let core_mutations = &mutations_buf[..mut_count];
    resolved_core
        .prepare_into(
            coord.runtime_mut(),
            Some(launch.mods),
            (launch.core_domain_handle, launch.core_domain_handle),
            None,
            core_mutations,
        )
        .map_err(|_| "failed to resolve Core initial grants")?;

    let core_req = ConstructRequest {
        pid: CORE_PID,
        epoch: Epoch::INITIAL,
        target_domain: launch.core_domain_handle,
        grant_domain: launch.core_domain_handle,
        manifest: launch.core_manifest,
        budget: CORE_BUDGET,
        image_bytes: launch.core_elf_bytes,
        install_mutations: core_mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: arch::core_id(),
        rehydrated_from_epoch: None,
    };
    let construct_res = coord.construct_supervisor_process_deferred(
        &core_req,
        Some(launch.topo_frames),
        (mapper, phys_alloc),
        |spec, rec| resolved_core.resolve(spec, rec),
        deferred,
    );
    resolved_core.refund_unclaimed_trace_frames(coord.runtime_mut().domains_mut());
    construct_res.map_err(|_| "failed to construct Ring-3 sentinel-core address space")?;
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

#[inline(never)]
fn finish_authorized_shutdown(
    shutdown_pid: ProcessId,
    exit_code: u32,
    stats: &scheduler::SmpRunStats,
    free_before_launch: usize,
    phys_alloc: &'static FrameAllocator,
) -> ! {
    let teardown_ok = scheduler::teardown_all_live_state(phys_alloc).is_ok();
    scheduler::drain_remaining_for_shutdown(phys_alloc);
    let free_after_teardown = phys_alloc.free_frame_count();
    let leaked_frames = free_before_launch.saturating_sub(free_after_teardown);
    let online_cpus = smp::online_cpu_count();
    let d = stats.per_cpu_dispatches;
    serial_println!(
        "[SHUTDOWN] BSP exiting after authorized SystemShutdown (pid={}, exit_code={}, teardown_ok={}, slices={}, preempts={}, faults={}, core_recoveries={}, online_cpus={}, cpu_dispatches=[{},{},{},{}], leaked_frames={})",
        shutdown_pid.get(),
        exit_code,
        teardown_ok,
        stats.slices,
        stats.preemptions,
        stats.faults_handled,
        stats.core_recoveries,
        online_cpus,
        d[0],
        d[1],
        d[2],
        d[3],
        leaked_frames,
    );
    let passed = exit_code == 0 && teardown_ok && leaked_frames == 0;
    crate::exit_qemu(if passed {
        crate::QemuExitCode::Success
    } else {
        crate::QemuExitCode::Failed
    });
    crate::arch::x86::interrupts::disable();
    loop {
        crate::arch::x86::hlt();
    }
}

/// Boot the full HALOS v0.6.0 Ring-3 permanent multi-core SMP daemon system
/// across ALL online CPUs from the verified `HALOS_BUNDLE` v2 PVH initrd
/// (**ZERO in-kernel ELF parsing, ZERO filename sniffing**).
///
/// Production images run indefinitely across all online SMP cores. Returns `Err`
/// only on pre-launch boot failures; exits QEMU cleanly on BSP strictly when an
/// authorized qualification actor invokes `CapInvoke::SYSTEM_SHUTDOWN (0x30)`.
pub fn run_init_system(phys_alloc: &'static FrameAllocator) -> Result<(), &'static str> {
    let mods = boot_modules().ok_or("BootModuleRegistry not initialized")?;
    let core_elf = mods
        .find_by_name(SENTINEL_CORE_ELF_ENTRY_NAME)
        .ok_or("missing sentinel-core.elf in HALOS_BUNDLE v2")?;
    let core_manifest_mod = mods
        .find_by_name(SENTINEL_CORE_MANIFEST_ENTRY_NAME)
        .ok_or("missing sentinel-core.manifest in HALOS_BUNDLE v2")?;
    let system_topology_mod = mods
        .system_topology()
        .ok_or("missing system.topology in HALOS_BUNDLE v2")?
        .module_id;

    serial_println!(
        "[INIT] Booting Ring-3 multi-core SMP system (online_cpus={}, zero in-kernel ELF parsing; core={} B, manifest={} B, total_modules={}, qual={})",
        smp::online_cpu_count(),
        core_elf.bytes.len(),
        core_manifest_mod.bytes.len(),
        mods.len(),
        mods.is_qualification_image(),
    );

    let pinned_manifest: &'static ManifestBuf =
        init_pinned_core_manifest(core_manifest_mod.bytes)?;

    // Allocate the single permanent 33-frame KernelStatic TopologyStateRegion once at boot (`QA-023`, `QA-024 §4`).
    let topo_frames = init_topology_state_frames(phys_alloc, Epoch::INITIAL)
        .map_err(|_| "failed to allocate 33-frame KernelStatic TopologyStateRegion")?;
    // Sample baseline free frames strictly AFTER boot-sealed KernelStatic TopologyStateFrames
    // and BEFORE launching Ring-3 processes (`QA-025 §5`).
    let free_before_launch = phys_alloc.free_frame_count();

    percpu::reset_counters();
    percpu::clear_all_run_queues();

    let core_cr3 = {
        let mut st = KERNEL_STATE.lock();
        st.modules = Some(mods);
        st.reset_run_metadata();
        st.trace_logging = true;

        // QA-024 §2 Layer 1: Production boots (`!is_qualification_image()`) strip
        // `allow_shutdown` at root DomainId(1) so no child domain can ever derive it.
        let mut root_policy = DomainPolicy::SENTINEL_CORE_ROOT;
        root_policy.allow_shutdown = mods.is_qualification_image();
        let core_domain_handle = st
            .coord
            .create_root_domain(CORE_DOMAIN, root_policy)
            .map_err(|_| "failed to create root CORE_DOMAIN")?;

        st.core_recovery_image = Some(MeasuredCoreImage::measure(MeasuredCoreSpec {
            image_bytes: core_elf.bytes,
            manifest: pinned_manifest,
            budget: CORE_BUDGET,
            core_pid: CORE_PID,
            core_domain: CORE_DOMAIN,
            core_domain_handle,
            core_entry_ep: CORE_ENTRY_EP,
            system_topology_mod: Some(system_topology_mod),
            modules: Some(mods),
        }));

        let mut mapper = X86PageMapper::new(phys_alloc, arch::core_id());
        let mut scratch = percpu::by_id(arch::core_id()).borrow_scratch();
        let scratch_ref = &mut *scratch;
        let launch_res = launch_initial_core(
            &mut st.coord,
            (&mut mapper, phys_alloc),
            &InitialCoreLaunch {
                mods,
                core_domain_handle,
                core_manifest: pinned_manifest,
                core_elf_bytes: core_elf.bytes,
                system_topology_mod,
                topo_frames,
            },
            &mut scratch_ref.resolved_grants,
            &mut scratch_ref.deferred,
        );
        scratch_ref
            .deferred
            .reclaim_sync(&mut mapper, st.coord.runtime_mut().domains_mut(), phys_alloc);
        drop(scratch);
        let cr3 = launch_res?;
        let _ = enqueue_runnable_under_lock(
            &mut st,
            CORE_PID.slot_index(),
            Epoch::INITIAL,
            Priority::DEFAULT,
        );
        cr3
    };

    serial_println!(
        "[INIT] Ring-3 sentinel-core launched (pid=1, epoch=1, role=SupervisorCore, CR3={:#x}, entry={:#x}, topo_mod={})",
        core_cr3,
        pinned_manifest.entry_point,
        system_topology_mod.get(),
    );

    // Permanent SMP daemon scheduler: runs indefinitely in production mode (`stop_on_fault=false`,
    // `max_preempt_ticks=0`, `stop_when_idle=false`), returning ONLY on authorized `SYSTEM_SHUTDOWN`.
    let stats = scheduler::run_smp_scheduler(SmpRunConfig {
        timer_quantum: LIVE_TIMER_QUANTUM,
        stop_on_fault: false,
        max_preempt_ticks: 0,
        stop_when_idle: false,
        #[cfg(test)]
        single_core_only: false,
    });

    if let Some((shutdown_pid, exit_code)) = stats.shutdown_requested {
        finish_authorized_shutdown(shutdown_pid, exit_code, &stats, free_before_launch, phys_alloc);
    }

    // Defensive permanent idle (never autonomously signal QEMU success).
    loop {
        crate::arch::x86::interrupts::enable_and_hlt();
    }
}
