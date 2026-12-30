//! True multi-core SMP 64-priority O(1) Ring-3 scheduler and `'static`
//! `KERNEL_STATE` coordinator (`HALOS-DESIGN-OVERVIEW §3`, `ARCH-QA-LOG QA-017`).
//!
//! # Lock Hierarchy (`QA-017` rule 1)
//! Strict two-level ordering across all CPUs:
//!   `KERNEL_STATE` (outer) -> `PerCpu[c].local_runq` (leaf, at most one held)
//!
//! - Dispatch on CPU `c`: lock `KERNEL_STATE`, pop leaf `PerCpu[c].local_runq`
//!   (or `try_lock().steal()` from peer `PerCpu[v].local_runq`), immediately call
//!   `dispatch_slot_on_core` while still holding `KERNEL_STATE`, enter published
//!   `CR3`, drop `KERNEL_STATE`, restore FPU, arm local LAPIC timer, and enter
//!   Ring 3 via canonical `return_to_ring3` (`SWAPGS` + `IRETQ`).
//! - Teardown (`report_fault`, `ProcessExit`, `DestroyProcess`, `RevokeDomain`):
//!   extract `ProcessMemory<X86PublishedRoot>` into [`DeferredMemSlot`] under
//!   `KERNEL_STATE`, drop `KERNEL_STATE`, run `reclaim_outside_lock` (`<= 1`
//!   batched shootdown IPI + free PT/RAM frames while spinning cores service
//!   `tlb::service_pending_if_needed()`), then re-acquire `KERNEL_STATE` to call
//!   `domains.credit_frames(domain, charged)` (`QA-017` rule 2).

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use halos_abi::{
    CORE_POLL_STACK_TOP_VA, DomainId, Epoch, FaultKind, FaultNotification, ProcessId, SyscallStatus,
};
use halos_ipc::{
    InvariantError, LivePhase, MAX_PROCESSES, Priority, ProcessSlotState, ProcessState,
    WokenWaiters,
};
use halos_kmem::FrameAllocator;
use halos_mem::ExecState;
use halos_trace::{ProbeEvent, ProbeProvider, probe_id};

use crate::arch::acpi::MAX_CPUS;
use crate::arch::context::{self, FxSaveArea, SavedProcessCtx, SavedRegs, TrapFrame};
use crate::arch::idt::{self, HardwareFaultRecord};
use crate::arch::iommu;
use crate::arch::paging::{self, X86PageMapper};
use crate::arch::percpu::{self, PerCpu};
use crate::arch::{apic, gdt, security, smp, tlb};
use crate::boot::modules::BootModuleRegistry;
use crate::kernel::core_recovery::{
    CoreRecoveryContext, MeasuredCoreImage, recover_sentinel_core_with_scratch,
};
use crate::kernel::htrace;
use crate::kernel::io_caps::DeferredIoReclaim;
use crate::kernel::ipc_bridge::{self, SyscallDisposition};
use crate::kernel::pcb::{DeferredMemSlot, KernelCoordinator};
use crate::kernel::{io_queue, irq};
use crate::serial::IrqSpinLock;
use crate::serial_println;

/// Default per-core LAPIC preemption quantum (periodic/one-shot ticks, DCR=/16).
pub const DEFAULT_SMP_TIMER_QUANTUM: u32 = 2_000_000;

/// Short idle-wakeup timer count used when a core sleeps with a finite `EndpointWait`
/// deadline pending so no core sleeps indefinitely past a TSC timeout.
const IDLE_DEADLINE_POLL_TICKS: u32 = 50_000;

/// Run-time configuration for one [`run_smp_scheduler`] session.
#[derive(Copy, Clone, Debug)]
pub struct SmpRunConfig {
    /// Per-core LAPIC timer quantum (`0` disables timer preemption).
    pub timer_quantum: u32,
    /// Stop scheduler cleanly as soon as any Ring-3 process faults (`true` for fault tests).
    pub stop_on_fault: bool,
    /// Stop scheduler cleanly after this many total hardware timer preemptions (`0` = unlimited).
    pub max_preempt_ticks: u64,
    /// Stop scheduler cleanly when no process is `Running`/`Runnable` and no finite timer waiter exists.
    pub stop_when_idle: bool,
    /// Restrict execution to BSP core 0 only (test-only hook for deterministic single-core
    /// FIFO tick-order tests; production kernels ALWAYS run symmetric SMP across all cores).
    #[cfg(test)]
    pub single_core_only: bool,
}

impl SmpRunConfig {
    /// Const default configuration for static `.bss` initialization.
    pub const DEFAULT_CONST: Self = Self {
        timer_quantum: DEFAULT_SMP_TIMER_QUANTUM,
        stop_on_fault: false,
        max_preempt_ticks: 0,
        stop_when_idle: false,
        #[cfg(test)]
        single_core_only: false,
    };
}

impl Default for SmpRunConfig {
    fn default() -> Self {
        Self::DEFAULT_CONST
    }
}

/// Summary statistics returned when [`run_smp_scheduler`] exits cleanly.
#[derive(Copy, Clone, Debug, Default)]
pub struct SmpRunStats {
    pub slices: u64,
    pub preemptions: u64,
    pub faults_handled: u64,
    pub core_recoveries: u64,
    pub shutdown_requested: Option<(ProcessId, u32)>,
    pub last_fault: Option<HardwareFaultRecord>,
    pub per_cpu_dispatches: [u64; MAX_CPUS],
}

/// Pending asynchronous hardware fault latched for a process currently
/// `Running` on a remote core or in a Ring-0 syscall (`QA-028 §3` Case B).
#[derive(Copy, Clone, Debug)]
pub struct PendingAsyncFault {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub kind: FaultKind,
    pub cr2: u64,
    pub error_code: u64,
}

/// Authoritative `'static` Ring-0 kernel state protected by `KERNEL_STATE` (`IrqSpinLock`).
pub struct GlobalKernelState {
    pub coord: KernelCoordinator,
    pub modules: Option<&'static BootModuleRegistry>,
    pub trace_logging: bool,
    pub shutdown_requested: Option<(ProcessId, u32)>,
    pub last_fault: Option<HardwareFaultRecord>,
    pub core_recovery_image: Option<MeasuredCoreImage<'static>>,
    pub core_recoveries: u64,
    pub faults_handled: u64,
    pub preemptions: u64,
    pub slices: u64,
    pub run_cfg: SmpRunConfig,
    #[cfg(test)]
    pub single_core_only: bool,
    pub preempt_history_active: bool,
    pub preempt_history: [Option<ProcessId>; 32],
    pub preempt_history_len: usize,
    pub per_proc_preempts: [u64; MAX_PROCESSES],
    pub pending_async_faults: [Option<PendingAsyncFault>; MAX_PROCESSES],
    /// In-lock `.bss` scratch keeping `WokenWaiters` (`2 KiB`) off IRQ/timer/htrace stacks.
    pub irq_woken: WokenWaiters,
}

impl GlobalKernelState {
    pub fn reset_run_metadata(&mut self) {
        self.trace_logging = false;
        self.shutdown_requested = None;
        self.last_fault = None;
        self.core_recovery_image = None;
        self.core_recoveries = 0;
        self.faults_handled = 0;
        self.preemptions = 0;
        self.slices = 0;
        self.run_cfg = SmpRunConfig::DEFAULT_CONST;
        #[cfg(test)]
        {
            self.single_core_only = false;
        }
        self.preempt_history_active = false;
        self.preempt_history = [None; 32];
        self.preempt_history_len = 0;
        self.per_proc_preempts = [0; MAX_PROCESSES];
        self.pending_async_faults = [None; MAX_PROCESSES];
    }

    /// Returns `true` iff a latched [`PendingAsyncFault`] matches `(pid, epoch)`.
    #[inline]
    pub fn has_pending_async_fault(&self, pid: ProcessId, epoch: Epoch) -> bool {
        let idx = pid.slot_index();
        idx < MAX_PROCESSES
            && matches!(
                self.pending_async_faults[idx],
                Some(af) if af.pid == pid && af.epoch == epoch
            )
    }

    /// Take and clear a latched [`PendingAsyncFault`] matching `(pid, epoch)`, if any.
    #[inline]
    pub fn take_pending_async_fault(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Option<PendingAsyncFault> {
        let idx = pid.slot_index();
        if idx >= MAX_PROCESSES {
            return None;
        }
        if matches!(self.pending_async_faults[idx], Some(af) if af.pid == pid && af.epoch == epoch) {
            self.pending_async_faults[idx].take()
        } else {
            None
        }
    }

    /// Returns `true` iff the active `BootModuleRegistry` is cryptographically signed
    /// via `HLOSSIG2` with `ARCH_FLAG_QUALIFICATION_IMAGE` (`QA-024 §2`).
    #[inline]
    pub fn is_qualification_image(&self) -> bool {
        self.modules
            .is_some_and(BootModuleRegistry::is_qualification_image)
    }

    /// Audit cross-table invariants across `KernelCoordinator` and the disjoint
    /// union of all `PerCpu[0..MAX_CPUS].local_runq` queues (`QA-017` rule 1),
    /// including exact `body.enqueued_core == Some(c)` bijection with `PerCpu[c].local_runq`.
    pub fn verify_invariants_smp(&self) -> Result<(), InvariantError> {
        let mut slot_meta: [Option<(Epoch, Priority)>; MAX_PROCESSES] = [None; MAX_PROCESSES];
        let mut slot_core: [Option<u8>; MAX_PROCESSES] = [None; MAX_PROCESSES];
        let mut total_queued = 0usize;
        let bound = smp::online_cpu_count().clamp(1, MAX_CPUS);
        for c in 0..bound {
            let rq = percpu::by_id(c).local_runq.lock();
            rq.verify_invariants()?;
            total_queued += rq.len();
            for slot_idx in 0..MAX_PROCESSES {
                if let Some(meta) = rq.entry_meta(slot_idx) {
                    if slot_meta[slot_idx].is_some() {
                        // A process slot must NEVER live in two CPUs' local_runq simultaneously!
                        return Err(InvariantError::RunQueueCountDrift);
                    }
                    slot_meta[slot_idx] = Some(meta);
                    slot_core[slot_idx] = u8::try_from(c).ok();
                }
            }
        }
        for (slot_idx, slot) in self.coord.runtime().processes().slots().iter().enumerate() {
            if let Some(body) = slot.body() {
                if body.enqueued_core != slot_core[slot_idx] {
                    return Err(InvariantError::RunQueueCountDrift);
                }
            } else if slot_core[slot_idx].is_some() {
                return Err(InvariantError::RunQueueCountDrift);
            }
        }
        self.coord
            .runtime()
            .verify_invariants_with_runq(|slot_idx| slot_meta[slot_idx], total_queued)
    }
}

/// Global authoritative `'static` Ring-0 kernel state (`KERNEL_STATE`), initialized
/// directly in `.bss` (`QA-035`).
pub static KERNEL_STATE: IrqSpinLock<GlobalKernelState> = IrqSpinLock::new(GlobalKernelState {
    coord: KernelCoordinator::EMPTY_PER_CPU,
    modules: None,
    trace_logging: false,
    shutdown_requested: None,
    last_fault: None,
    core_recovery_image: None,
    core_recoveries: 0,
    faults_handled: 0,
    preemptions: 0,
    slices: 0,
    run_cfg: SmpRunConfig::DEFAULT_CONST,
    #[cfg(test)]
    single_core_only: false,
    preempt_history_active: false,
    preempt_history: [None; 32],
    preempt_history_len: 0,
    per_proc_preempts: [0; MAX_PROCESSES],
    pending_async_faults: [None; MAX_PROCESSES],
    irq_woken: WokenWaiters::new(),
});

static SMP_SCHEDULER_ACTIVE: AtomicBool = AtomicBool::new(false);
static SMP_SCHEDULER_STOP: AtomicBool = AtomicBool::new(false);
static SMP_SCHED_GO: AtomicBool = AtomicBool::new(false);
static SMP_SCHED_EPOCH: AtomicU64 = AtomicU64::new(0);
static JOINED_SCHED_APS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_SCHED_APS: AtomicUsize = AtomicUsize::new(0);
static IN_FLIGHT_CORE_RECOVERIES: AtomicUsize = AtomicUsize::new(0);
static ENQUEUE_RR_CURSOR: AtomicUsize = AtomicUsize::new(0);
static AP_LAST_SCHED_EPOCH: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Returns `true` while an SMP multi-core scheduling session is active and accepting APs.
#[inline]
pub fn is_smp_scheduler_active() -> bool {
    SMP_SCHEDULER_ACTIVE.load(Ordering::Acquire) && !SMP_SCHEDULER_STOP.load(Ordering::Acquire)
}

/// Signal all cores in the active SMP scheduler session to quiesce cleanly and return.
#[inline]
pub fn request_scheduler_stop() {
    SMP_SCHEDULER_STOP.store(true, Ordering::Release);
    let online = smp::online_cpu_count().clamp(1, MAX_CPUS);
    for c in 0..online {
        percpu::by_id(c)
            .resched_pending
            .store(true, Ordering::Release);
    }
}

/// Pick the best online CPU target for a newly runnable process (`QA-017` rule 1, `Audit A-1.2`):
/// prefers an idle core (starting from a rotating cursor so work spreads evenly across
/// BSP + all APs), otherwise prefers a core currently running a strictly lower-priority task
/// (`running_prio > priority`, triggering immediate priority preemption via `resched_pending`
/// + `0x41` IPI / local syscall-exit reschedule), falling back to the least-loaded core.
///
/// Must be called while holding `KERNEL_STATE` (outer lock).
pub fn enqueue_runnable_under_lock(
    state: &mut GlobalKernelState,
    slot_idx: usize,
    epoch: Epoch,
    priority: Priority,
) -> u64 {
    let online = {
        #[cfg(test)]
        {
            if state.single_core_only {
                1
            } else {
                smp::online_cpu_count().clamp(1, MAX_CPUS)
            }
        }
        #[cfg(not(test))]
        {
            smp::online_cpu_count().clamp(1, MAX_CPUS)
        }
    };
    let mut preempt_target = false;
    let target = if online <= 1 {
        let cpu0 = percpu::by_id(0);
        if !cpu0.is_in_stackless_poll() {
            let running_prio = ProcessId::new(cpu0.current_pid.load(Ordering::Acquire))
                .and_then(|p| state.coord.runtime().processes().get(p))
                .and_then(ProcessSlotState::priority);
            if let Some(rp) = running_prio
                && rp > priority
            {
                preempt_target = true;
            }
        }
        0
    } else {
        let start = ENQUEUE_RR_CURSOR.fetch_add(1, Ordering::Relaxed) % online;
        let mut chosen = start;
        let mut best_len = usize::MAX;
        let mut idle_choice = None;
        let mut lower_prio_choice: Option<(usize, Priority)> = None;

        for offset in 0..online {
            let c = (start + offset) % online;
            let cpu = percpu::by_id(c);
            let cur_raw = cpu.current_pid.load(Ordering::Acquire);
            let qlen = cpu.local_runq.lock().len();
            if cur_raw == 0 && qlen == 0 {
                idle_choice = Some(c);
                break;
            }
            if !cpu.is_in_stackless_poll()
                && let Some(cur_pid) = ProcessId::new(cur_raw)
                && let Some(slot) = state.coord.runtime().processes().get(cur_pid)
                && let Some(rp) = slot.priority()
                && rp > priority
                && lower_prio_choice.is_none_or(|(_, best_rp)| rp > best_rp)
            {
                lower_prio_choice = Some((c, rp));
            }
            if qlen < best_len {
                best_len = qlen;
                chosen = c;
            }
        }
        if let Some(c) = idle_choice {
            c
        } else if let Some((c, _)) = lower_prio_choice {
            preempt_target = true;
            c
        } else {
            chosen
        }
    };

    {
        let mut rq = percpu::by_id(target).local_runq.lock();
        let res = rq.enqueue_with_epoch(slot_idx, epoch, priority);
        assert!(
            res.is_ok(),
            "enqueue_runnable_under_lock duplicate slot {slot_idx} on core {target}"
        );
    }
    state
        .coord
        .runtime_mut()
        .set_enqueued_core(slot_idx, u8::try_from(target).ok());
    if preempt_target {
        percpu::by_id(target)
            .resched_pending
            .store(true, Ordering::Release);
    }
    1u64 << target
}

/// Enqueue every woken process in `woken` onto `PerCpu.local_runq`s under `KERNEL_STATE`,
/// returning the bitmask of CPUs to wake via `IPI_WORK_WAKE_VECTOR (0x41)` AFTER lock release.
pub fn enqueue_woken_under_lock(state: &mut GlobalKernelState, woken: &WokenWaiters) -> u64 {
    let mut mask = 0u64;
    for w in woken.iter() {
        mask |= enqueue_runnable_under_lock(state, w.pid.slot_index(), w.epoch, w.priority);
    }
    mask
}

/// Remove `slot_idx` from whichever `PerCpu[c].local_runq` currently holds it (`QA-017` rule 1).
/// Must be called while holding `KERNEL_STATE` (outer lock).
pub fn remove_from_runq_under_lock(state: &mut GlobalKernelState, slot_idx: usize) {
    if let Some(c) = state.coord.runtime_mut().take_enqueued_core(slot_idx) {
        let idx = c as usize;
        if idx < MAX_CPUS {
            let _ = percpu::by_id(idx).local_runq.lock().remove_slot(slot_idx);
        }
    }
}

/// Fire `IPI_WORK_WAKE_VECTOR (0x41)` to every online remote core set in `wake_mask`.
/// MUST be called strictly AFTER releasing `KERNEL_STATE`.
pub fn send_wake_ipis(wake_mask: u64) {
    let my_core = gdt::active_core_id();
    let local_bit = if my_core < 64 { 1u64 << my_core } else { 0 };
    let mut remote = wake_mask & smp::online_cpu_mask() & !local_bit;
    while remote != 0 {
        let cid = remote.trailing_zeros() as usize;
        remote &= remote - 1;
        if let Some(apic_id) = gdt::apic_id_for_core(cid) {
            apic::send_fixed_ipi(apic_id, apic::IPI_WORK_WAKE_VECTOR);
        }
    }
}

/// Finish a [`DeferredMemSlot`] strictly OUTSIDE `KERNEL_STATE` (`QA-017` rule 2, `SIMPLIFY-1`):
/// 1. Executes `destroy_published_root` (`<= 1` batched shootdown IPI) + physical frame free
///    (plus any deferred live-unpin shootdowns/DMA frees captured during `cspace.drain_all`).
/// 2. Briefly re-acquires `KERNEL_STATE` to credit `DomainTable` strictly AFTER physical free.
#[inline(never)]
pub fn finish_deferred_reclaim(
    deferred: &mut DeferredMemSlot,
    frame_alloc: &'static FrameAllocator,
) {
    let (mem_credit, io_credits) = deferred.reclaim_outside_lock(frame_alloc);
    let has_mem_credit = mem_credit.is_some_and(|(_, charged)| charged > 0);
    if has_mem_credit || io_credits.len > 0 {
        let mut st = KERNEL_STATE.lock();
        if let Some((domain, charged)) = mem_credit
            && charged > 0
        {
            st.coord
                .runtime_mut()
                .domains_mut()
                .credit_frames(domain, charged);
        }
        for c in io_credits.entries[..io_credits.len].iter().flatten() {
            st.coord
                .runtime_mut()
                .domains_mut()
                .credit_frames(c.domain, c.freed);
        }
    }
}

/// Finish a [`DeferredIoReclaim`] strictly OUTSIDE `KERNEL_STATE` (`SIMPLIFY-1` / `QA-017`):
/// executes deferred targeted TLB shootdowns, frees detached DMA chains, and credits
/// `DomainTable` strictly AFTER physical frames are free.
#[inline(never)]
pub fn finish_deferred_io_reclaim(
    deferred_io: &mut DeferredIoReclaim,
    frame_alloc: &'static FrameAllocator,
) {
    if deferred_io.is_empty() {
        return;
    }
    let credits = deferred_io.reclaim_outside_lock(frame_alloc);
    if credits.len > 0 {
        let mut st = KERNEL_STATE.lock();
        for c in credits.entries[..credits.len].iter().flatten() {
            st.coord
                .runtime_mut()
                .domains_mut()
                .credit_frames(c.domain, c.freed);
        }
    }
}

/// If `cpu` is executing a `RunningMode::StacklessPolling` poll, atomically clear
/// `in_stackless_poll`, consume `poll_stack_kernel_dirty`, unmap `PML4[255]`, zero
/// all dirty `CorePollStack` frames, and flush local TLB/paging caches for `root.pcid()`
/// (`0` remote IPIs; `HALOS-MEMORY-SPEC §4.7`, `QA-020`).
#[inline]
pub fn ungraft_stackless_if_active(
    cpu: &'static PerCpu,
    root: &crate::arch::paging::X86PublishedRoot,
) {
    if cpu.in_stackless_poll.swap(false, Ordering::AcqRel) {
        let kdirty = cpu.take_poll_stack_kernel_dirty();
        // SAFETY: `cpu` owns its per-CPU `CorePollStack` exclusively while `IF = 0` under
        // `KERNEL_STATE`, and `root` is the published root currently grafted on this core.
        unsafe {
            let _ = cpu.core_poll_stack().ungraft_and_scrub(root, kdirty);
        }
    }
}

/// Enqueue all woken waiters currently staged inside `st.irq_woken` onto per-CPU
/// run queues, clearing `st.irq_woken` and returning the remote wake IPI bitmask.
#[inline(never)]
pub fn enqueue_irq_woken_under_lock(st: &mut GlobalKernelState) -> u64 {
    let mut wake_mask = 0u64;
    let count = st.irq_woken.len();
    for i in 0..count {
        if let Some(w) = st.irq_woken.get(i) {
            wake_mask |= enqueue_runnable_under_lock(st, w.pid.slot_index(), w.epoch, w.priority);
        }
    }
    st.irq_woken.clear();
    wake_mask
}

/// Under `KERNEL_STATE`, check whether `(pid, epoch)` has a latched asynchronous
/// hardware fault (`IDT 0x42` Case B) and, if so, immediately isolate `(pid, epoch)`
/// into `ProcessSlotState::Faulted` via `report_fault_deferred_into` (`MF-3`).
///
/// Precondition: `(pid, epoch)` has already left its published root and `cpu.current_proc()`
/// has been cleared (or it is not currently `Running` on any core).
#[inline(never)]
pub fn isolate_pending_async_fault_under_lock(
    st: &mut GlobalKernelState,
    target: (ProcessId, Epoch, u64, usize),
    phys_alloc: &'static FrameAllocator,
    deferred: &mut DeferredMemSlot,
    woken_scratch: &mut WokenWaiters,
) -> (u64, bool) {
    let (pid, epoch, ip, core) = target;
    let Some(af) = st.take_pending_async_fault(pid, epoch) else {
        return (0, false);
    };
    remove_from_runq_under_lock(st, pid.slot_index());
    let ts = idt::read_tsc();
    let mut mapper = X86PageMapper::new(phys_alloc, core);
    let mut wake_mask = 0u64;
    woken_scratch.clear();
    if st
        .coord
        .report_fault_deferred_into(
            halos_ipc::FaultReport {
                pid,
                epoch,
                fault_kind: af.kind,
                ip,
                timestamp: ts,
            },
            (&mut mapper, phys_alloc),
            deferred,
            woken_scratch,
        )
        .is_ok()
    {
        wake_mask |= enqueue_woken_under_lock(st, woken_scratch);
        st.faults_handled = st.faults_handled.saturating_add(1);
        st.last_fault = Some(HardwareFaultRecord {
            notification: FaultNotification {
                pid,
                epoch,
                fault: af.kind,
                instruction_pointer: ip,
                timestamp: ts,
            },
            cr2: af.cr2,
            error_code: af.error_code,
            from_ring3: false,
        });
        if st.run_cfg.stop_on_fault {
            request_scheduler_stop();
            wake_mask |= smp::online_cpu_mask();
        }
    }
    (wake_mask, true)
}

/// Latch a synthetic Case B asynchronous hardware fault for `(pid, epoch)` without
/// setting `PerCpu::async_fault_pending` (reproduces the exact Case B race window where
/// the target core enters a rescheduling syscall like `EndpointWait` or preemption
/// before seeing the IPI flag; `MF-3` regression test helper).
#[cfg(test)]
pub fn latch_pending_async_fault_for_test(
    pid: ProcessId,
    epoch: Epoch,
    kind: FaultKind,
    cr2: u64,
    error_code: u64,
) {
    let mut st = KERNEL_STATE.lock();
    let idx = pid.slot_index();
    if idx < MAX_PROCESSES {
        st.pending_async_faults[idx] = Some(PendingAsyncFault {
            pid,
            epoch,
            kind,
            cr2,
            error_code,
        });
    }
}

/// Out-of-line (`#[inline(never)]`) helper isolating a `Runnable` (non-running) process
/// with a latched Case B async fault so [`scheduler_loop_entry`] never allocates a
/// multi-KiB [`DeferredMemSlot`] on its idle loop stack (`MF-3`).
#[inline(never)]
fn isolate_non_running_async_fault_out_of_line(
    cpu: &'static PerCpu,
    pid: ProcessId,
    epoch: Epoch,
    ip: u64,
    core: usize,
) {
    let Some(phys_alloc) = paging::phys_frame_allocator() else {
        panic!("FrameAllocator initialized");
    };
    let mut fscratch = cpu.borrow_fault_scratch();
    let fscratch_ref = &mut *fscratch;
    let (wake_mask, isolated) = {
        let mut st = KERNEL_STATE.lock();
        isolate_pending_async_fault_under_lock(
            &mut st,
            (pid, epoch, ip, core),
            phys_alloc,
            &mut fscratch_ref.deferred,
            &mut fscratch_ref.woken,
        )
    };
    if isolated {
        finish_deferred_reclaim(&mut fscratch_ref.deferred, phys_alloc);
    }
    drop(fscratch);
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
}

/// Out-of-line (`#[inline(never)]`) helper atomically leaving `LivePhase::Running` and
/// isolating `(pid, epoch)` on its latched Case B async fault in a single `KERNEL_STATE`
/// critical section, keeping [`DeferredMemSlot`] off syscall & preemption stacks (`MF-3`).
#[inline(never)]
pub fn isolate_running_async_fault_out_of_line(
    cpu: &'static PerCpu,
    pid: ProcessId,
    epoch: Epoch,
    tf: &TrapFrame,
) -> bool {
    let Some(phys_alloc) = paging::phys_frame_allocator() else {
        panic!("FrameAllocator initialized");
    };
    let mut fscratch = cpu.borrow_fault_scratch();
    let fscratch_ref = &mut *fscratch;
    let (wake_mask, isolated) = {
        let mut st = KERNEL_STATE.lock();
        if !st.has_pending_async_fault(pid, epoch) {
            return false;
        }
        save_and_leave_running_under_lock(
            cpu,
            &mut st,
            pid,
            epoch,
            tf,
            0,
            SyscallStatus::InvalidState,
        );
        cpu.async_fault_pending.store(false, Ordering::Release);
        isolate_pending_async_fault_under_lock(
            &mut st,
            (pid, epoch, tf.rip, cpu.core_id as usize),
            phys_alloc,
            &mut fscratch_ref.deferred,
            &mut fscratch_ref.woken,
        )
    };
    if isolated {
        finish_deferred_reclaim(&mut fscratch_ref.deferred, phys_alloc);
    }
    drop(fscratch);
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
    isolated
}

/// Atomically save the caller's Ring-3 GPRs + x87/SSE state into `body.ctx`,
/// switch `CR3` back to `master_pml4` and Release-clear `active_cpus` bit `core`,
/// and clear `cpu.current_proc` — MUST be called inside the EXACT SAME `KERNEL_STATE`
/// critical section that transitions a process OUT of `LivePhase::Running`!
///
/// Guarantees the golden SMP invariant: whenever `KERNEL_STATE` is unlocked,
/// `active_cpus` bit `c` is set IFF `LivePhase::Running { core: c, .. }` AND
/// `PerCpu[c].current_pid == pid`.
#[inline]
pub fn save_and_leave_running_under_lock(
    cpu: &'static PerCpu,
    st: &mut GlobalKernelState,
    pid: ProcessId,
    epoch: Epoch,
    tf: &TrapFrame,
    ret_val: u64,
    status: SyscallStatus,
) {
    let my_core = cpu.core_id as usize;
    let mut regs = tf.to_saved_regs();
    regs.rax = ret_val;
    regs.rdx = status as u64;
    regs.rdi = 0;
    regs.rsi = 0;
    regs.rcx = 0;
    regs.r8 = 0;
    regs.r9 = 0;
    regs.r10 = 0;
    regs.r11 = 0;
    // Mask CS/SS/RFLAGS while preserving raw user RIP/RSP (non-canonical RSP
    // faults cleanly as CapabilityViolation on next dispatch).
    let _canonical_valid = regs.sanitize_for_ring3();

    if let Ok(slot) = st.coord.runtime_mut().processes_mut().get_live_mut(pid, epoch)
        && let Some(body) = slot.body_mut()
    {
        if !cpu.is_in_stackless_poll() {
            body.ctx.regs = regs;
            // SAFETY: `body.ctx.fpu` is 16-byte aligned and uniquely borrowed under `KERNEL_STATE`.
            unsafe {
                context::fxsave(&mut body.ctx.fpu);
            }
        }
        ungraft_stackless_if_active(cpu, &body.mem.space.root);
        // SAFETY: Leaving the currently active Ring-3 address space on `my_core` under
        // `KERNEL_STATE` (`IF = 0`) before switching back to master kernel CR3.
        unsafe {
            body.mem.space.root.leave_published_root(my_core);
        }
    } else {
        cpu.in_stackless_poll.store(false, Ordering::Release);
        let master = paging::boot_cr3_phys();
        if paging::active_cr3_phys() != master {
            // SAFETY: `master` is the immutable boot kernel PML4 physical address.
            unsafe {
                paging::write_cr3_kernel(master);
            }
        }
    }
    cpu.clear_current_proc();
}

/// Evict a process currently `Running { core: remote_core, .. }` on a peer CPU (`QA-017` rule 2):
/// sets `resched_pending = true` on `remote_core`, fires `IPI_WORK_WAKE_VECTOR (0x41)`,
/// and spins servicing pending TLB shootdowns until `remote_core` leaves `LivePhase::Running`.
pub fn evict_remote_running_core(remote_core: usize, target_pid: ProcessId) {
    if remote_core >= MAX_CPUS {
        return;
    }
    let target_cpu = percpu::by_id(remote_core);
    target_cpu.resched_pending.store(true, Ordering::Release);
    if let Some(apic_id) = gdt::apic_id_for_core(remote_core) {
        apic::send_fixed_ipi(apic_id, apic::IPI_WORK_WAKE_VECTOR);
    }
    while target_cpu.current_pid.load(Ordering::Acquire) == target_pid.get() {
        tlb::service_pending_if_needed();
        core::hint::spin_loop();
    }
}

/// Entry point invoked by each online AP from `arch::smp::ap_rust_entry` whenever
/// `is_smp_scheduler_active()` becomes `true`.
pub fn ap_join_smp_scheduler() {
    let cpu = percpu::current();
    let cid = cpu.core_id as usize;
    assert!(cid > 0 && cid < MAX_CPUS, "ap_join_smp_scheduler on invalid core");

    let epoch = SMP_SCHED_EPOCH.load(Ordering::Acquire);
    if epoch == 0 || AP_LAST_SCHED_EPOCH[cid].load(Ordering::Acquire) == epoch {
        return;
    }
    if !is_smp_scheduler_active() {
        return;
    }
    AP_LAST_SCHED_EPOCH[cid].store(epoch, Ordering::Release);

    // SAFETY: Masking local IRQs on this AP before transitioning onto its scheduler stack.
    unsafe {
        asm!("cli", options(nostack));
    }
    cpu.resched_pending.store(false, Ordering::Release);
    cpu.in_scheduler.store(true, Ordering::Release);
    ACTIVE_SCHED_APS.fetch_add(1, Ordering::AcqRel);
    JOINED_SCHED_APS.fetch_add(1, Ordering::Release);

    // Wait for BSP to confirm all online APs have joined before dispatching any process
    // so a fast AP cannot finish the workload and set `SMP_SCHEDULER_STOP = true` while
    // sibling APs are still waking up from `hlt` (which would starve `JOINED_SCHED_APS`).
    while !SMP_SCHED_GO.load(Ordering::Acquire) && !SMP_SCHEDULER_STOP.load(Ordering::Acquire) {
        tlb::service_pending_if_needed();
        core::hint::spin_loop();
    }

    // SAFETY: `cpu` is this AP's `'static PerCpu` with an initialized guarded `kernel_rsp`.
    unsafe {
        context::enter_scheduler_loop(cpu, scheduler_loop_entry);
    }

    // Back on AP_BOOT_STACK after clean exit from `scheduler_loop_entry`!
    apic::stop_timer();
    cpu.clear_current_proc();
    cpu.in_scheduler.store(false, Ordering::Release);
    ACTIVE_SCHED_APS.fetch_sub(1, Ordering::AcqRel);
    // SAFETY: Re-enabling IRQs on this AP after leaving the scheduler loop cleanly.
    unsafe {
        asm!("sti", options(nostack));
    }
}

/// Launch the symmetric multi-core SMP scheduler across BSP and ALL online APs
/// (`0..online_cpus`, unless `cfg.single_core_only`), running Ring-3 processes
/// concurrently until `SMP_SCHEDULER_STOP` triggers (completion trace, `SYSTEM_SHUTDOWN`,
/// `stop_on_fault`, `max_preempt_ticks`, or `stop_when_idle`), then cleanly quiesce
/// all APs and return [`SmpRunStats`] to the BSP caller.
pub fn run_smp_scheduler(cfg: SmpRunConfig) -> SmpRunStats {
    let bsp = percpu::current();
    assert_eq!(bsp.core_id, 0, "run_smp_scheduler must be initiated by BSP");

    // Ensure any previous AP scheduler participants have completely exited.
    while ACTIVE_SCHED_APS.load(Ordering::Acquire) != 0 {
        tlb::service_pending_if_needed();
        core::hint::spin_loop();
    }

    {
        let mut st = KERNEL_STATE.lock();
        st.run_cfg = cfg;
        #[cfg(test)]
        {
            st.single_core_only = cfg.single_core_only;
        }
        st.slices = 0;
        st.preemptions = 0;
        st.faults_handled = 0;
        st.core_recoveries = 0;
        st.shutdown_requested = None;
        st.last_fault = None;
    }

    let irq_guard = crate::arch::IrqSavedGuard::new();

    let online = smp::online_cpu_count().clamp(1, MAX_CPUS);
    let single_core_only = {
        #[cfg(test)]
        {
            cfg.single_core_only
        }
        #[cfg(not(test))]
        {
            false
        }
    };
    let use_aps = !single_core_only && online > 1;

    SMP_SCHEDULER_STOP.store(false, Ordering::Release);
    SMP_SCHED_GO.store(false, Ordering::Release);
    bsp.resched_pending.store(false, Ordering::Release);

    if use_aps {
        JOINED_SCHED_APS.store(0, Ordering::Release);
        SMP_SCHED_EPOCH.fetch_add(1, Ordering::AcqRel);
        SMP_SCHEDULER_ACTIVE.store(true, Ordering::SeqCst);
        apic::send_ipi_all_excluding_self(apic::IPI_WORK_WAKE_VECTOR);

        // Wait until every online AP has joined before releasing `SMP_SCHED_GO` so all
        // cores participate symmetrically from the very first Ring-3 dispatch.
        while JOINED_SCHED_APS.load(Ordering::Acquire) < (online - 1) {
            tlb::service_pending_if_needed();
            core::hint::spin_loop();
        }
        SMP_SCHED_GO.store(true, Ordering::Release);
    } else {
        SMP_SCHED_GO.store(true, Ordering::Release);
    }

    bsp.in_scheduler.store(true, Ordering::Release);
    // SAFETY: `bsp` is core 0's `'static PerCpu` with an initialized guarded `kernel_rsp`.
    unsafe {
        context::enter_scheduler_loop(bsp, scheduler_loop_entry);
    }
    bsp.in_scheduler.store(false, Ordering::Release);
    apic::stop_timer();
    bsp.clear_current_proc();

    // Ensure master kernel CR3 is active on BSP.
    let master = paging::boot_cr3_phys();
    if paging::active_cr3_phys() != master {
        // SAFETY: `master` is the immutable boot kernel PML4 physical address.
        unsafe {
            paging::write_cr3_kernel(master);
        }
    }

    // Quiesce all APs cleanly back to `ap_rust_entry`.
    SMP_SCHEDULER_STOP.store(true, Ordering::Release);
    SMP_SCHEDULER_ACTIVE.store(false, Ordering::Release);
    if use_aps {
        for c in 1..online {
            percpu::by_id(c)
                .resched_pending
                .store(true, Ordering::Release);
        }
        apic::send_ipi_all_excluding_self(apic::IPI_WORK_WAKE_VECTOR);
        while ACTIVE_SCHED_APS.load(Ordering::Acquire) != 0 {
            tlb::service_pending_if_needed();
            core::hint::spin_loop();
        }
    }

    drop(irq_guard);

    let mut per_cpu_dispatches = [0u64; MAX_CPUS];
    for (c, dst) in per_cpu_dispatches.iter_mut().enumerate().take(online) {
        *dst = percpu::dispatch_count(c);
    }

    let st = KERNEL_STATE.lock();
    SmpRunStats {
        slices: st.slices,
        preemptions: st.preemptions,
        faults_handled: st.faults_handled,
        core_recoveries: st.core_recoveries,
        shutdown_requested: st.shutdown_requested,
        last_fault: st.last_fault,
        per_cpu_dispatches,
    }
}

/// Returns `true` iff NO live process in `ProcessTable` is `Running` or `Runnable`
/// and no finite `EndpointWait` deadline is pending.
fn system_is_completely_idle(st: &GlobalKernelState) -> bool {
    if IN_FLIGHT_CORE_RECOVERIES.load(Ordering::Acquire) > 0 {
        return false;
    }
    if st.coord.runtime().has_pending_finite_waiter() {
        return false;
    }
    for slot in st.coord.runtime().processes().slots() {
        if matches!(
            slot.summary_state(),
            ProcessState::Running | ProcessState::Runnable
        ) {
            return false;
        }
    }
    true
}

/// Pop next runnable process for `cpu` under `KERNEL_STATE` (`QA-017` rule 1):
/// checks `cpu.local_runq` first, then `try_lock().steal()` across peer CPUs!
fn pop_or_steal_under_lock(
    cpu: &'static PerCpu,
    single_core_only: bool,
) -> Option<halos_ipc::RunEntry> {
    if let Some(entry) = cpu.local_runq.lock().dequeue() {
        return Some(entry);
    }
    if single_core_only {
        return None;
    }
    let online = smp::online_cpu_count().clamp(1, MAX_CPUS);
    let my_core = cpu.core_id as usize;
    for offset in 1..online {
        let victim = (my_core + offset) % online;
        if let Some(mut vrq) = percpu::by_id(victim).local_runq.try_lock()
            && let Some(stolen) = vrq.steal()
        {
            return Some(stolen);
        }
    }
    None
}

struct DispatchedSlice {
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    cr3_phys: u64,
    ctx: SavedProcessCtx,
    quantum: u32,
    is_state0: bool,
    regs_valid: bool,
}

struct SchedPickOutcome {
    dispatch: Option<DispatchedSlice>,
    async_fault_target: Option<(ProcessId, Epoch)>,
    wake_mask: u64,
    has_finite_waiter: bool,
}

fn prepare_dispatched_slice(
    cpu: &'static PerCpu,
    my_core: usize,
    st: &mut GlobalKernelState,
    entry: halos_ipc::RunEntry,
) -> Option<DispatchedSlice> {
    let (is_stackless_cand, watchdog_lapic_ticks, deadline_tsc) = st
        .coord
        .runtime()
        .processes()
        .slots()
        .get(entry.slot)
        .and_then(|s| s.body())
        .map_or((false, 0u32, 0u64), |b| match b.exec {
            ExecState::Stackless(_) => {
                let (lapic_ticks, slice_tsc) =
                    crate::arch::compute_poll_watchdog(b.poll_quota_tsc);
                let deadline = idt::read_tsc().saturating_add(slice_tsc);
                (true, lapic_ticks, deadline)
            }
            ExecState::Stackful { .. } => (false, 0, 0),
        });

    let core_u32 = u32::try_from(my_core).unwrap_or(0);
    let (pid, epoch, exec, is_state0) =
        st.coord
            .dispatch_slot_on_core(entry.slot, entry.epoch, core_u32, deadline_tsc)?;
    let slot = st.coord.runtime().processes().get_live(pid, epoch).ok()?;
    let body = slot.body()?;
    let domain = body.domain;
    let cr3_phys = body.mem.space.root.pml4_phys();
    let (mut ctx, quantum, is_stackless) = match exec {
        ExecState::Stackless(meta) => {
            let Some(poll_disp) = body.last_poll_dispatch() else {
                panic!("stackless dispatch must latch StacklessPollDispatch");
            };
            let mut regs = SavedRegs::new_user(
                meta.poll_entry.as_usize() as u64,
                (CORE_POLL_STACK_TOP_VA - 8) as u64,
            );
            regs.rdi = body.mem.heap_range.start.as_usize() as u64;
            regs.rsi = meta.frame_va.as_usize() as u64;
            regs.rdx = poll_disp.packed_rdx();
            regs.r8 = poll_disp.ready_ep_mask;
            let c = SavedProcessCtx {
                regs,
                fpu: FxSaveArea::new_clean(),
            };
            let ticks = if is_stackless_cand {
                watchdog_lapic_ticks
            } else {
                crate::arch::compute_poll_watchdog(body.poll_quota_tsc).0
            };
            (c, ticks, true)
        }
        ExecState::Stackful { .. } => (body.ctx, st.run_cfg.timer_quantum, false),
    };
    let regs_valid = ctx.regs.sanitize_for_ring3();
    if regs_valid {
        cpu.resched_pending.store(false, Ordering::Release);
        cpu.async_fault_pending.store(false, Ordering::Release);
        cpu.poll_stack_kernel_dirty.store(0, Ordering::Release);
        cpu.in_stackless_poll.store(is_stackless, Ordering::Release);
        cpu.set_current_proc(pid, epoch, Some(domain));
        if is_stackless {
            // SAFETY: `cpu` owns its per-CPU `CorePollStack` exclusively under `KERNEL_STATE`
            // (`IF = 0`) and `body.mem.space.root` is valid for this dispatched process.
            unsafe {
                cpu.core_poll_stack().graft(&body.mem.space.root);
            }
        }
        // SAFETY: Entering `body.mem.space.root`'s published CR3 on `my_core` under
        // `KERNEL_STATE` (`IF = 0`) atomically with `LivePhase::Running` and `current_proc`.
        unsafe {
            body.mem.space.root.enter_published_root(my_core);
        }
    } else {
        cpu.in_stackless_poll.store(false, Ordering::Release);
        cpu.set_current_proc(pid, epoch, Some(domain));
    }
    st.slices = st.slices.saturating_add(1);
    Some(DispatchedSlice {
        pid,
        epoch,
        domain,
        cr3_phys,
        ctx,
        quantum,
        is_state0,
        regs_valid,
    })
}

#[inline(never)]
fn select_next_dispatch_under_lock(cpu: &'static PerCpu, my_core: usize) -> SchedPickOutcome {
    let mut st = KERNEL_STATE.lock();
    if SMP_SCHEDULER_STOP.load(Ordering::Acquire) {
        return SchedPickOutcome {
            dispatch: None,
            async_fault_target: None,
            wake_mask: 0,
            has_finite_waiter: false,
        };
    }

    {
        let GlobalKernelState {
            coord, irq_woken, ..
        } = &mut *st;
        irq_woken.clear();
        coord.tick_deadlines_into(idt::read_tsc(), irq_woken);
    }
    let mut wake_mask = enqueue_irq_woken_under_lock(&mut st);
    wake_mask |= htrace::flush_pending_wakes_under_lock(&mut st);

    let single_core_only = {
        #[cfg(test)]
        {
            st.single_core_only
        }
        #[cfg(not(test))]
        {
            false
        }
    };
    let mut dispatch = None;
    let mut async_fault_target = None;
    while let Some(entry) = pop_or_steal_under_lock(cpu, single_core_only) {
        if let Some(af) = st.pending_async_faults.get(entry.slot).copied().flatten()
            && af.epoch == entry.epoch
        {
            let _ = st.coord.runtime_mut().take_enqueued_core(entry.slot);
            async_fault_target = Some((af.pid, af.epoch));
            break;
        }
        if let Some(slice) = prepare_dispatched_slice(cpu, my_core, &mut st, entry) {
            dispatch = Some(slice);
            break;
        }
    }
    if dispatch.is_none() && st.run_cfg.stop_when_idle && system_is_completely_idle(&st) {
        request_scheduler_stop();
        wake_mask |= smp::online_cpu_mask();
    }
    let has_finite_waiter = st.coord.runtime().has_pending_finite_waiter();
    SchedPickOutcome {
        dispatch,
        async_fault_target,
        wake_mask,
        has_finite_waiter,
    }
}

#[inline(never)]
fn enter_idle_halt(cpu: &'static PerCpu, has_finite_waiter: bool) {
    if SMP_SCHEDULER_STOP.load(Ordering::Acquire) {
        return;
    }
    if htrace::has_pending_wakes() {
        let trace_wake = {
            let mut st = KERNEL_STATE.lock();
            htrace::flush_pending_wakes_under_lock(&mut st)
        };
        if trace_wake != 0 {
            send_wake_ipis(trace_wake);
            return;
        }
    }
    if !cpu.local_runq.lock().is_empty() {
        return;
    }
    if has_finite_waiter {
        apic::arm_timer_oneshot(IDLE_DEADLINE_POLL_TICKS);
    }
    cpu.idle_ticks.fetch_add(1, Ordering::Relaxed);
    security::mds_clear_buffers();
    // Intel SDM Vol. 2B: `sti` shadow guarantees the next `hlt` executes atomically
    // before any pending interrupt (IPI 0x41 / timer 0x20 / TLB 0x40) is delivered.
    // SAFETY: Running in Ring 0 with `IF = 0`; atomically enables IRQs and halts until wake.
    unsafe {
        asm!("sti; hlt", options(nostack));
    }
    // SAFETY: Masking local IRQs immediately after waking from `hlt` before re-entering loop.
    unsafe {
        asm!("cli", options(nostack));
    }
    apic::stop_timer();
}

/// Symmetric per-CPU Ring-0 scheduling loop executed identically by BSP and ALL online APs
/// on their dedicated 64 KiB guarded `PerCpu.kernel_rsp` stack!
pub extern "C" fn scheduler_loop_entry(raw_cpu: *const ()) -> ! {
    // SAFETY: Caller passed `(&PER_CPU_TABLE[cid] as *const PerCpu).cast::<()>()`.
    let cpu: &'static PerCpu = unsafe { &*raw_cpu.cast::<PerCpu>() };
    let my_core = cpu.core_id as usize;

    loop {
        // SAFETY: Masking local IRQs at top of the Ring-0 scheduling loop.
        unsafe {
            asm!("cli", options(nostack));
        }

        if SMP_SCHEDULER_STOP.load(Ordering::Acquire) {
            apic::stop_timer();
            send_wake_ipis(smp::online_cpu_mask());
            let caller_rsp = cpu.sched_caller_rsp.load(Ordering::Acquire);
            // SAFETY: `caller_rsp` was saved by `enter_scheduler_loop` on this CPU.
            unsafe {
                context::exit_scheduler_loop(caller_rsp);
            }
        }

        let pick = select_next_dispatch_under_lock(cpu, my_core);

        if let Some((fpid, fepoch)) = pick.async_fault_target {
            if pick.wake_mask != 0 {
                send_wake_ipis(pick.wake_mask);
            }
            isolate_non_running_async_fault_out_of_line(cpu, fpid, fepoch, 0, my_core);
            continue;
        }

        if pick.wake_mask != 0 {
            send_wake_ipis(pick.wake_mask);
        }

        if let Some(mut slice) = pick.dispatch {
            #[cfg(not(test))]
            if slice.is_state0 {
                serial_println!(
                    "[SCHED c={}] Dispatching stackless proactive state-0: pid={} epoch={} cr3={:#x} rip={:#x}",
                    my_core,
                    slice.pid.get(),
                    slice.epoch.get(),
                    slice.cr3_phys,
                    slice.ctx.regs.rip,
                );
            }
            #[cfg(test)]
            let _ = (slice.is_state0, slice.cr3_phys);

            if !slice.regs_valid {
                let bad_rip = slice.ctx.regs.rip;
                handle_ring3_fault_common(
                    cpu,
                    slice.pid,
                    slice.epoch,
                    Some(slice.domain),
                    Ring3FaultInfo {
                        kind: FaultKind::CapabilityViolation,
                        rip: bad_rip,
                        cr2: 0,
                        error_code: 0,
                    },
                );
            }

            cpu.dispatch_count.fetch_add(1, Ordering::AcqRel);

            // SAFETY: `slice.ctx.fpu` is a 16-byte aligned sanitized `FxSaveArea`.
            unsafe {
                context::fxrstor(&mut slice.ctx.fpu);
            }
            if slice.quantum > 0 {
                apic::arm_timer_oneshot(slice.quantum);
            }
            // SAFETY: Published Ring-3 CR3 is loaded, `slice.ctx.regs` is sanitized, and
            // `cpu` is this core's `'static PerCpu`.
            unsafe {
                context::return_to_ring3(cpu, &slice.ctx.regs);
            }
        }

        enter_idle_halt(cpu, pick.has_finite_waiter);
    }
}

/// Handle `TRAP_VECTOR_SYSCALL (0x100)` from Ring 3 on `cpu`.
pub fn handle_syscall_trap(cpu: &'static PerCpu, tf: &mut TrapFrame) {
    // QA-028 §3 Case B: deliver any latched asynchronous DMA fault before dispatching syscall.
    if cpu.async_fault_pending.load(Ordering::Acquire) {
        handle_pending_async_fault_trap(cpu, tf);
    }

    let Some((pid, epoch, domain)) = cpu.current_proc() else {
        tf.scrub_syscall_caller_saved(0, SyscallStatus::InvalidState as u64);
        return;
    };

    let res = ipc_bridge::dispatch_syscall_smp(cpu, pid, epoch, domain, tf);

    // Apply return pair & zero caller-saved scratch registers.
    tf.scrub_syscall_caller_saved(res.ret_val, res.status as u64);

    match res.disposition {
        SyscallDisposition::Reschedule { .. } => {
            // Rescheduling syscall already saved `body.ctx`, called `leave_published_root`,
            // and cleared `cpu.current_proc` atomically inside `KERNEL_STATE`!
            apic::stop_timer();
            let master = paging::boot_cr3_phys();
            if paging::active_cr3_phys() != master {
                // SAFETY: `master` is the immutable boot kernel PML4 physical address.
                unsafe {
                    paging::write_cr3_kernel(master);
                }
            }
            // SAFETY: `cpu` is this core's `'static PerCpu`; resets stack to `kernel_rsp`.
            unsafe {
                context::jump_to_scheduler_loop(cpu, scheduler_loop_entry);
            }
        }
        SyscallDisposition::ReturnToRing3 => {
            // QA-028 §3 Case B: if an IOMMU fault latched while we were inside this Ring-0
            // syscall (even during `StacklessPolling`), isolate cleanly before returning to Ring 3!
            if cpu.async_fault_pending.load(Ordering::Acquire) {
                handle_pending_async_fault_trap(cpu, tf);
            }
            // QA-032 §2: Flush any pending HTrace watermark notification latched during this
            // syscall before returning to Ring 3.
            if htrace::has_pending_wakes() {
                htrace::flush_pending_wakes_blocking();
            }
            // QA-020 rule 3: never preempt mid-poll during non-preemptible `StacklessPolling`!
            let interrupted_by_resched = !cpu.is_in_stackless_poll()
                && (SMP_SCHEDULER_STOP.load(Ordering::Acquire)
                    || cpu.resched_pending.swap(false, Ordering::AcqRel));
            if !interrupted_by_resched {
                // Fast synchronous syscall return via canonical IRETQ!
                // Verify canonical RIP/RSP so Ring-0 #GP on IRETQ is impossible (`QA-017` rule 3).
                if !tf.sanitize_for_ring3() {
                    let bad_rip = tf.rip;
                    handle_ring3_fault_common(
                        cpu,
                        pid,
                        epoch,
                        domain,
                        Ring3FaultInfo {
                            kind: FaultKind::CapabilityViolation,
                            rip: bad_rip,
                            cr2: 0,
                            error_code: 0,
                        },
                    );
                }
                return;
            }

            // Synchronous syscall preempted at exit by `SMP_SCHEDULER_STOP` or remote eviction:
            // check latched async fault out-of-line OR save context + yield atomically!
            apic::stop_timer();
            if !isolate_running_async_fault_out_of_line(cpu, pid, epoch, tf) {
                let wake_mask = {
                    let mut st = KERNEL_STATE.lock();
                    save_and_leave_running_under_lock(
                        cpu,
                        &mut st,
                        pid,
                        epoch,
                        tf,
                        res.ret_val,
                        res.status,
                    );
                    cpu.async_fault_pending.store(false, Ordering::Release);
                    if let Ok(Some((slot_idx, ep, prio))) =
                        st.coord.runtime_mut().yield_running_smp(pid, epoch)
                    {
                        enqueue_runnable_under_lock(&mut st, slot_idx, ep, prio)
                    } else {
                        0
                    }
                };
                if wake_mask != 0 {
                    send_wake_ipis(wake_mask);
                }
            }
            // SAFETY: Process has left Ring-3 CR3 and `cpu` is this core's `'static PerCpu`.
            unsafe {
                context::jump_to_scheduler_loop(cpu, scheduler_loop_entry);
            }
        }
    }
}

/// Handle Ring-3 LAPIC timer preemption (`0x20`) or remote eviction IPI (`0x41` with `resched_pending`).
pub fn handle_preempt_trap(cpu: &'static PerCpu, tf: &mut TrapFrame) -> ! {
    apic::stop_timer();
    let my_core = cpu.core_id as usize;
    let Some((pid, epoch, _domain)) = cpu.current_proc() else {
        let master = paging::boot_cr3_phys();
        if paging::active_cr3_phys() != master {
            // SAFETY: `master` is the immutable boot kernel PML4 physical address.
            unsafe {
                paging::write_cr3_kernel(master);
            }
        }
        // SAFETY: `cpu` is this core's `'static PerCpu`; resets stack to `kernel_rsp`.
        unsafe {
            context::jump_to_scheduler_loop(cpu, scheduler_loop_entry);
        }
    };

    let regs = tf.to_saved_regs();
    let mut fpu = FxSaveArea::new_clean();
    // SAFETY: `fpu` is a 16-byte aligned local `FxSaveArea`.
    unsafe {
        context::fxsave(&mut fpu);
    }

    let mut need_async_fault_isolate = false;
    let wake_mask = {
        let mut st = KERNEL_STATE.lock();
        let mut wm = htrace::flush_pending_wakes_under_lock(&mut st);
        if tf.vector == u64::from(apic::TIMER_IRQ_VECTOR) {
            st.preemptions = st.preemptions.saturating_add(1);
            let slot_idx = pid.slot_index();
            if slot_idx < MAX_PROCESSES {
                st.per_proc_preempts[slot_idx] = st.per_proc_preempts[slot_idx].saturating_add(1);
            }
            if st.preempt_history_active && st.preempt_history_len < st.preempt_history.len() {
                let pos = st.preempt_history_len;
                st.preempt_history[pos] = Some(pid);
                st.preempt_history_len += 1;
            }
            if st.run_cfg.max_preempt_ticks > 0 && st.preemptions >= st.run_cfg.max_preempt_ticks {
                request_scheduler_stop();
                wm |= smp::online_cpu_mask();
            }
        }

        // MF-3 Barrier 1: Isolate immediately if a Case B async DMA fault was latched
        // before preemption rather than re-enqueuing a zombie driver as `Runnable`!
        if st.has_pending_async_fault(pid, epoch) {
            need_async_fault_isolate = true;
        } else {
            if let Ok(slot) = st.coord.runtime_mut().processes_mut().get_live_mut(pid, epoch)
                && let Some(body) = slot.body_mut()
            {
                // SAFETY: Leaving preempted Ring-3 address space on `my_core` under
                // `KERNEL_STATE` (`IF = 0`) before jumping back to `scheduler_loop_entry`.
                unsafe {
                    body.mem.space.root.leave_published_root(my_core);
                }
                body.ctx = SavedProcessCtx { regs, fpu };
            }
            cpu.clear_current_proc();
            cpu.async_fault_pending.store(false, Ordering::Release);
            if let Ok(Some((slot_idx, ep, prio))) =
                st.coord.runtime_mut().yield_running_smp(pid, epoch)
            {
                wm |= enqueue_runnable_under_lock(&mut st, slot_idx, ep, prio);
            }
        }
        wm
    };

    if need_async_fault_isolate {
        let _ = isolate_running_async_fault_out_of_line(cpu, pid, epoch, tf);
    }
    cpu.clear_current_proc();
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
    // SAFETY: Process has left Ring-3 CR3 and `cpu` is this core's `'static PerCpu`.
    unsafe {
        context::jump_to_scheduler_loop(cpu, scheduler_loop_entry);
    }
}

#[derive(Clone, Copy)]
struct Ring3FaultInfo {
    kind: FaultKind,
    rip: u64,
    cr2: u64,
    error_code: u64,
}

/// Handle authoritative LAPIC one-shot `PollTimeout` watchdog expiry (`0x20`)
/// while executing a non-preemptible `RunningMode::StacklessPolling` poll (`QA-020` rule 1).
pub fn handle_stackless_poll_timeout_trap(cpu: &'static PerCpu, tf: &mut TrapFrame) -> ! {
    apic::stop_timer();
    let Some((pid, epoch, domain)) = cpu.current_proc() else {
        cpu.in_stackless_poll.store(false, Ordering::Release);
        let master = paging::boot_cr3_phys();
        if paging::active_cr3_phys() != master {
            // SAFETY: `master` is the immutable boot kernel PML4 physical address.
            unsafe {
                paging::write_cr3_kernel(master);
            }
        }
        // SAFETY: `cpu` is this core's `'static PerCpu`; resets stack to `kernel_rsp`.
        unsafe {
            context::jump_to_scheduler_loop(cpu, scheduler_loop_entry);
        }
    };
    handle_ring3_fault_common(
        cpu,
        pid,
        epoch,
        domain,
        Ring3FaultInfo {
            kind: FaultKind::PollTimeout,
            rip: tf.rip,
            cr2: 0,
            error_code: 0,
        },
    )
}

/// Handle Ring-3 architectural hardware exceptions (`#PF`, `#UD`, `#GP`, `#DE`, etc.) on `cpu`.
pub fn handle_ring3_exception_trap(
    cpu: &'static PerCpu,
    tf: &mut TrapFrame,
    kind: FaultKind,
    cr2: u64,
    error_code: u64,
) -> ! {
    apic::stop_timer();
    let Some((pid, epoch, domain)) = cpu.current_proc() else {
        panic!(
            "Ring-3 exception {:?} on core {} with no active current_proc (RIP={:#x}, CR2={:#x})",
            kind, cpu.core_id, tf.rip, cr2
        );
    };
    handle_ring3_fault_common(
        cpu,
        pid,
        epoch,
        domain,
        Ring3FaultInfo {
            kind,
            rip: tf.rip,
            cr2,
            error_code,
        },
    )
}

/// Deliver a latched asynchronous hardware fault (e.g., `FaultKind::DmaViolation`
/// from IDT `0x42`) on the core currently executing the offending driver (`QA-028 §3` Case B).
///
/// Diverges into [`handle_ring3_fault_common`] iff `cpu.current_proc()` matches the
/// latched `(pid, epoch)` (bystander-safe: returns cleanly if the slot already moved on).
pub fn handle_pending_async_fault_trap(cpu: &'static PerCpu, tf: &mut TrapFrame) {
    let Some((pid, epoch, domain)) = cpu.current_proc() else {
        return;
    };
    let pending = {
        let mut st = KERNEL_STATE.lock();
        // MF-3 Barrier 3: Clear `async_fault_pending` strictly under `KERNEL_STATE`
        // while inspecting the currently running `(pid, epoch)` so a concurrent Case B
        // latch from another core can never be dropped!
        cpu.async_fault_pending.store(false, Ordering::Release);
        st.take_pending_async_fault(pid, epoch)
    };
    if let Some(af) = pending {
        handle_ring3_fault_common(
            cpu,
            pid,
            epoch,
            domain,
            Ring3FaultInfo {
                kind: af.kind,
                rip: tf.rip,
                cr2: af.cr2,
                error_code: af.error_code,
            },
        );
    }
}

fn emit_iommu_fault_probes(
    rec: iommu::DmaFaultEvent,
    ts: u64,
    owner_for_trace: Option<(ProcessId, Option<DomainId>)>,
    case_c_faulted: Option<(ProcessId, Epoch, Option<DomainId>)>,
) {
    if !htrace::is_provider_enabled(ProbeProvider::FAULT) {
        return;
    }
    let (pid_opt, dom_opt) = match owner_for_trace {
        Some((p, d)) => (Some(p), d),
        None => (None, None),
    };
    let mut evt = ProbeEvent::new_optional(
        ProbeProvider::FAULT,
        probe_id::FAULT_IOMMU_DMA,
        pid_opt,
        dom_opt,
        [
            u64::from(rec.bdf.to_u32()),
            rec.fault_iova,
            u64::from(rec.is_write),
            u64::from(rec.reason_code),
        ],
    );
    evt.timestamp_tsc = ts;
    htrace::emit_probe(evt);

    if let Some((pid, _epoch, dom_opt)) = case_c_faulted {
        let mut f_evt = ProbeEvent::new_optional(
            ProbeProvider::FAULT,
            probe_id::FAULT_RING3,
            Some(pid),
            dom_opt,
            [
                FaultKind::DmaViolation as u64,
                0,
                rec.fault_iova,
                u64::from(rec.reason_code),
            ],
        );
        f_evt.timestamp_tsc = ts;
        htrace::emit_probe(f_evt);
    }
}

fn isolate_iommu_case_c_under_lock(
    st: &mut GlobalKernelState,
    owner: (ProcessId, Epoch, Option<DomainId>),
    fault_ctx: (usize, &'static FrameAllocator, u64, iommu::DmaFaultEvent),
    fscratch: &mut crate::arch::percpu::FaultScratchArena,
) -> (u64, Option<(ProcessId, Epoch, Option<DomainId>)>) {
    let (owner_pid, owner_epoch, owner_domain) = owner;
    let (my_core, phys_alloc, ts, rec) = fault_ctx;
    remove_from_runq_under_lock(st, owner_pid.slot_index());
    let mut mapper = X86PageMapper::new(phys_alloc, my_core);
    fscratch.woken.clear();
    if st
        .coord
        .report_fault_deferred_into(
            halos_ipc::FaultReport {
                pid: owner_pid,
                epoch: owner_epoch,
                fault_kind: FaultKind::DmaViolation,
                ip: 0,
                timestamp: ts,
            },
            (&mut mapper, phys_alloc),
            &mut fscratch.deferred,
            &mut fscratch.woken,
        )
        .is_err()
    {
        return (0, None);
    }
    let mut wake_mask = enqueue_woken_under_lock(st, &fscratch.woken);
    st.faults_handled = st.faults_handled.saturating_add(1);
    st.last_fault = Some(HardwareFaultRecord {
        notification: FaultNotification {
            pid: owner_pid,
            epoch: owner_epoch,
            fault: FaultKind::DmaViolation,
            instruction_pointer: 0,
            timestamp: ts,
        },
        cr2: rec.fault_iova,
        error_code: u64::from(rec.reason_code),
        from_ring3: false,
    });
    if st.run_cfg.stop_on_fault {
        request_scheduler_stop();
        wake_mask |= smp::online_cpu_mask();
    }
    (wake_mask, Some((owner_pid, owner_epoch, owner_domain)))
}

#[inline(never)]
fn process_iommu_fault_record(
    cpu: &'static PerCpu,
    from_ring3: bool,
    my_core: usize,
    phys_alloc: &'static FrameAllocator,
    ts: u64,
    rec: iommu::DmaFaultEvent,
) -> Option<(ProcessId, Epoch, Option<DomainId>, u64, u64)> {
    let mut fscratch = cpu.borrow_fault_scratch();
    let fscratch_ref = &mut *fscratch;
    let mut wake_mask = 0u64;
    let mut owner_for_trace: Option<(ProcessId, Option<DomainId>)> = None;
    let mut case_c_faulted: Option<(ProcessId, Epoch, Option<DomainId>)> = None;
    let mut case_a_target = None;

    {
        let mut st = KERNEL_STATE.lock();
        let owner = st
            .coord
            .io_tracker()
            .owner_of_bdf(rec.bdf)
            .or_else(|| io_queue::owner_of_bdf(rec.bdf));

        if let Some((owner_pid, owner_epoch)) = owner
            && let Ok(slot) = st.coord.runtime().processes().get_live(owner_pid, owner_epoch)
            && let Some((body, phase)) = slot.live_parts()
        {
            let owner_domain = Some(body.domain);
            owner_for_trace = Some((owner_pid, owner_domain));

            if let LivePhase::Running {
                core: running_core, ..
            } = *phase
            {
                let running_c = running_core as usize;
                let is_case_a = running_c == my_core
                    && from_ring3
                    && matches!(
                        cpu.current_proc(),
                        Some((cur_pid, cur_ep, _))
                            if cur_pid == owner_pid && cur_ep == owner_epoch
                    );
                if is_case_a {
                    case_a_target = Some((
                        owner_pid,
                        owner_epoch,
                        owner_domain,
                        rec.fault_iova,
                        u64::from(rec.reason_code),
                    ));
                } else if running_c < MAX_CPUS {
                    let slot_idx = owner_pid.slot_index();
                    if slot_idx < MAX_PROCESSES {
                        st.pending_async_faults[slot_idx] = Some(PendingAsyncFault {
                            pid: owner_pid,
                            epoch: owner_epoch,
                            kind: FaultKind::DmaViolation,
                            cr2: rec.fault_iova,
                            error_code: u64::from(rec.reason_code),
                        });
                    }
                    let target_cpu = percpu::by_id(running_c);
                    target_cpu.async_fault_pending.store(true, Ordering::Release);
                    target_cpu.resched_pending.store(true, Ordering::Release);
                    if running_c != my_core {
                        wake_mask |= 1u64 << running_c;
                    }
                }
            } else {
                let (wm, faulted) = isolate_iommu_case_c_under_lock(
                    &mut st,
                    (owner_pid, owner_epoch, owner_domain),
                    (my_core, phys_alloc, ts, rec),
                    fscratch_ref,
                );
                wake_mask |= wm;
                case_c_faulted = faulted;
            }
        }
    }

    emit_iommu_fault_probes(rec, ts, owner_for_trace, case_c_faulted);
    finish_deferred_reclaim(&mut fscratch_ref.deferred, phys_alloc);
    drop(fscratch);
    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
    case_a_target
}

#[inline(never)]
fn drain_and_process_iommu_faults(
    cpu: &'static PerCpu,
    from_ring3: bool,
) -> Option<(ProcessId, Epoch, Option<DomainId>, u64, u64)> {
    let mut records = [None; 16];
    let count = iommu::drain_and_quiesce_faults(&mut records);
    // Always acknowledge LAPIC before any possible Case A divergence to `scheduler_loop_entry`.
    apic::eoi();

    if count == 0 {
        return None;
    }

    let my_core = cpu.core_id as usize;
    let Some(phys_alloc) = paging::phys_frame_allocator() else {
        panic!("FrameAllocator initialized");
    };
    let ts = idt::read_tsc();
    let mut case_a_target: Option<(ProcessId, Epoch, Option<DomainId>, u64, u64)> = None;

    for rec in records[..count].iter().flatten().copied() {
        if let Some(target) =
            process_iommu_fault_record(cpu, from_ring3, my_core, phys_alloc, ts, rec)
        {
            case_a_target = Some(target);
        }
    }
    case_a_target
}

/// Handle hardware IOMMU DMA/IR fault interrupt (`IDT 0x42` = `IOMMU_FAULT_VECTOR`)
/// arriving from Ring 3 following the binding 3-way SMP isolation state machine
/// (`IOMMU-IO-SPEC §7`, `QA-028 §3`).
///
/// - **Case A:** Offending device owner is `Running` on THIS core AND `tf.is_from_ring3()`
///   AND `cpu.current_proc()` matches `(owner_pid, owner_epoch)` -> diverge directly into
///   `handle_ring3_fault_common(..., FaultKind::DmaViolation, ...)`. Never faults a bystander!
/// - **Case B:** Offending device owner is `Running` on remote core `B` (or on this core
///   inside a Ring-0 syscall) -> latch `pending_async_faults[slot]`, set
///   `async_fault_pending = true` + `resched_pending = true` on core `B`, send `0x41` IPI.
///   NEVER calls `mark_pending_teardown`!
/// - **Case C:** Offending device owner is NOT `Running` -> `remove_from_runq_under_lock`,
///   `report_fault_deferred(FaultKind::DmaViolation)`, drop `KERNEL_STATE`,
///   `finish_deferred_reclaim`, send `wake_mask` IPIs.
pub fn handle_iommu_fault_trap(cpu: &'static PerCpu, tf: &mut TrapFrame) {
    if let Some((pid, epoch, domain, fault_iova, reason)) =
        drain_and_process_iommu_faults(cpu, tf.is_from_ring3())
    {
        handle_ring3_fault_common(
            cpu,
            pid,
            epoch,
            domain,
            Ring3FaultInfo {
                kind: FaultKind::DmaViolation,
                rip: tf.rip,
                cr2: fault_iova,
                error_code: reason,
            },
        );
    }
}

/// Handle hardware IOMMU DMA/IR fault interrupt (`IDT 0x42`) arriving while executing
/// in Ring 0 (`CPL == 0`). Structurally handles Cases B and C only (Case A is impossible
/// at `CPL == 0`) without pulling Ring-3 fault/CoreRecovery paths into `handle_ring0_trap`.
pub fn handle_iommu_fault_trap_ring0(cpu: &'static PerCpu) {
    let _ = drain_and_process_iommu_faults(cpu, false);
}

#[inline(never)]
fn run_core_recovery_phase(
    cpu: &'static PerCpu,
    phys_alloc: &'static FrameAllocator,
    measured_core: MeasuredCoreImage<'static>,
    pid: ProcessId,
    epoch: Epoch,
    kind: FaultKind,
) -> u64 {
    let my_core = cpu.core_id as usize;
    let topo_frames = crate::kernel::pcb::topology_state_frames();
    let mut scratch = cpu.borrow_scratch();
    let scratch_ref = &mut *scratch;
    let mut mapper = X86PageMapper::new(phys_alloc, my_core);
    let mut wake_mask = 0u64;
    let recovery_res = {
        let mut st = KERNEL_STATE.lock();
        scratch_ref.woken.clear();
        let mut ctx = CoreRecoveryContext {
            mapper: &mut mapper,
            frame_alloc: phys_alloc,
            manifest_scratch: &mut scratch_ref.manifest,
            topology_frames: topo_frames,
            deferred: &mut scratch_ref.deferred,
        };
        let res = recover_sentinel_core_with_scratch(
            &mut st.coord,
            &measured_core,
            (pid, epoch, Priority::DEFAULT),
            &mut ctx,
            (&mut scratch_ref.resolved_grants, &mut scratch_ref.evicted),
            &mut scratch_ref.woken,
        );
        if let Ok(ref recovered) = res {
            if let Some(topo) = topo_frames
                && let Err(err) = halos_mem::record_core_recovery_header(
                    &mut mapper,
                    topo,
                    kind,
                    recovered.new_epoch,
                )
            {
                panic!("record_core_recovery_header on Page 0 KernelRecoveryHeader: {err:?}");
            }
            wake_mask |= enqueue_woken_under_lock(&mut st, &scratch_ref.woken);
            scratch_ref.woken.clear();
            let _sf_ev = st.coord.latch_sentinel_fault_into(
                kind,
                epoch,
                recovered.new_epoch,
                &mut scratch_ref.woken,
            );
            wake_mask |= enqueue_woken_under_lock(&mut st, &scratch_ref.woken);
            st.core_recoveries = st.core_recoveries.saturating_add(1);
            wake_mask |= enqueue_runnable_under_lock(
                &mut st,
                recovered.pid.slot_index(),
                recovered.new_epoch,
                Priority::DEFAULT,
            );
        }
        res
    };
    finish_deferred_reclaim(&mut scratch.deferred, phys_alloc);
    drop(scratch);

    match recovery_res {
        Ok(recovered) => {
            if htrace::is_provider_enabled(ProbeProvider::FAULT) {
                htrace::emit_probe(ProbeEvent::new(
                    ProbeProvider::FAULT,
                    probe_id::FAULT_CORE_RECOVERY,
                    pid,
                    measured_core.core_domain,
                    [epoch.get(), recovered.new_epoch.get(), 1, 0],
                ));
            }
            serial_println!(
                "[INIT] GATE 4 BLAKE3 Core Recovery OK: pid={} epoch {} -> {} (CR3={:#x}, sibling processes untouched)",
                recovered.pid.get(),
                epoch.get(),
                recovered.new_epoch.get(),
                recovered.cr3_phys,
            );
        }
        Err(err) => {
            if htrace::is_provider_enabled(ProbeProvider::FAULT) {
                htrace::emit_probe(ProbeEvent::new(
                    ProbeProvider::FAULT,
                    probe_id::FAULT_CORE_RECOVERY,
                    pid,
                    measured_core.core_domain,
                    [epoch.get(), 0, 0, 0],
                ));
            }
            panic!("BLAKE3 Sentinel-Core recovery failed: {err:?}");
        }
    }
    IN_FLIGHT_CORE_RECOVERIES.fetch_sub(1, Ordering::AcqRel);
    wake_mask
}

#[inline(never)]
fn isolate_ring3_fault_phase(
    cpu: &'static PerCpu,
    phys_alloc: &'static FrameAllocator,
    my_core: usize,
    target: (ProcessId, Epoch, FaultKind),
    rip_ts: (u64, u64),
    fault_record: HardwareFaultRecord,
) -> (Option<MeasuredCoreImage<'static>>, bool, bool, u64) {
    let (pid, epoch, kind) = target;
    let (rip, ts) = rip_ts;
    let mut scratch = cpu.borrow_scratch();
    let result = {
        let mut st = KERNEL_STATE.lock();
        if let Ok(slot) = st.coord.runtime().processes().get_live(pid, epoch)
            && let Some(body) = slot.body()
        {
            ungraft_stackless_if_active(cpu, &body.mem.space.root);
            // SAFETY: Leaving faulted Ring-3 address space on `my_core` under `KERNEL_STATE`
            // (`IF = 0`) after ungrafting `CorePollStack`.
            unsafe {
                body.mem.space.root.leave_published_root(my_core);
            }
        } else {
            cpu.in_stackless_poll.store(false, Ordering::Release);
            let master = paging::boot_cr3_phys();
            if paging::active_cr3_phys() != master {
                // SAFETY: `master` is the immutable boot kernel PML4 physical address.
                unsafe {
                    paging::write_cr3_kernel(master);
                }
            }
        }
        cpu.clear_current_proc();
        remove_from_runq_under_lock(&mut st, pid.slot_index());

        let mut mapper = X86PageMapper::new(phys_alloc, my_core);
        let mut f_wake = 0u64;
        let scratch_ref = &mut *scratch;
        scratch_ref.woken.clear();
        if st
            .coord
            .report_fault_deferred_into(
                halos_ipc::FaultReport {
                    pid,
                    epoch,
                    fault_kind: kind,
                    ip: rip,
                    timestamp: ts,
                },
                (&mut mapper, phys_alloc),
                &mut scratch_ref.deferred,
                &mut scratch_ref.woken,
            )
            .is_ok()
        {
            f_wake = enqueue_woken_under_lock(&mut st, &scratch_ref.woken);
        }
        st.faults_handled = st.faults_handled.saturating_add(1);
        st.last_fault = Some(fault_record);

        let rec_img = st.core_recovery_image.filter(|img| img.core_pid == pid);
        if st.run_cfg.stop_on_fault {
            request_scheduler_stop();
        } else if rec_img.is_some() {
            IN_FLIGHT_CORE_RECOVERIES.fetch_add(1, Ordering::AcqRel);
        }
        (rec_img, st.trace_logging, st.run_cfg.stop_on_fault, f_wake)
    };

    cpu.clear_current_proc();
    finish_deferred_reclaim(&mut scratch.deferred, phys_alloc);
    drop(scratch);
    result
}

#[inline(never)]
fn handle_ring3_fault_common(
    cpu: &'static PerCpu,
    pid: ProcessId,
    epoch: Epoch,
    domain: Option<DomainId>,
    info: Ring3FaultInfo,
) -> ! {
    let Ring3FaultInfo {
        kind,
        rip,
        cr2,
        error_code,
    } = info;
    apic::stop_timer();
    let my_core = cpu.core_id as usize;
    let Some(phys_alloc) = paging::phys_frame_allocator() else {
        panic!("FrameAllocator initialized");
    };
    let ts = idt::read_tsc();

    let notification = FaultNotification {
        pid,
        epoch,
        fault: kind,
        instruction_pointer: rip,
        timestamp: ts,
    };

    if htrace::is_provider_enabled(ProbeProvider::FAULT) {
        let mut evt = ProbeEvent::new_optional(
            ProbeProvider::FAULT,
            probe_id::FAULT_RING3,
            Some(pid),
            domain,
            [kind as u64, rip, cr2, error_code],
        );
        evt.timestamp_tsc = ts;
        htrace::emit_probe(evt);
    }

    let fault_record = HardwareFaultRecord {
        notification,
        cr2,
        error_code,
        from_ring3: true,
    };

    let (core_recovery_img, should_log, stop_now, fault_wake_mask) = isolate_ring3_fault_phase(
        cpu,
        phys_alloc,
        my_core,
        (pid, epoch, kind),
        (rip, ts),
        fault_record,
    );

    if should_log {
        serial_println!(
            "[INIT] Ring-3 hardware fault isolated: pid={} epoch={} kind={:?} rip={:#x} cr2={:#x}",
            pid.get(),
            epoch.get(),
            kind,
            rip,
            cr2,
        );
    }

    let mut wake_mask = fault_wake_mask | if stop_now { smp::online_cpu_mask() } else { 0u64 };
    if !stop_now
        && let Some(measured_core) = core_recovery_img
    {
        wake_mask |= run_core_recovery_phase(cpu, phys_alloc, measured_core, pid, epoch, kind);
    }

    if wake_mask != 0 {
        send_wake_ipis(wake_mask);
    }
    // SAFETY: Faulted process has left Ring-3 CR3 and `cpu` is this core's `'static PerCpu`.
    unsafe {
        context::jump_to_scheduler_loop(cpu, scheduler_loop_entry);
    }
}

#[inline(never)]
fn teardown_domain_endpoints_once(dom: DomainId, phys_alloc: &'static FrameAllocator) {
    let _irq = crate::arch::IrqSavedGuard::new();
    let cpu = percpu::by_id(crate::arch::core_id());
    let mut scratch = cpu.borrow_scratch();
    let scratch_ref = &mut *scratch;
    {
        let mut st = KERNEL_STATE.lock();
        if let Some(dom_h) = st.coord.domains().lookup_by_id(dom) {
            let reset_log = crate::kernel::pcb::ResetOutcomeLog::new(&mut scratch_ref.deferred.io);
            let mut mapper = X86PageMapper::new(phys_alloc, crate::arch::core_id());
            scratch_ref.evicted.clear();
            scratch_ref.woken.clear();
            {
                let (rt, io, vfs) = st.coord.split_mut();
                let mut cap = crate::kernel::pcb::Ring0CapReclaimer::new(io, vfs, &reset_log);
                rt.teardown_domain_endpoints_into(
                    dom_h,
                    &mut cap,
                    Some(phys_alloc),
                    &mut scratch_ref.evicted,
                    &mut scratch_ref.woken,
                );
            }
            reset_log.flush_live_unpins(st.coord.runtime_mut(), &mut mapper, phys_alloc);
        }
    }
    finish_deferred_io_reclaim(&mut scratch_ref.deferred.io, phys_alloc);
    drop(scratch);
}

#[inline(never)]
fn destroy_process_once(pid: ProcessId, epoch: Epoch, phys_alloc: &'static FrameAllocator) {
    let _irq = crate::arch::IrqSavedGuard::new();
    let cpu = percpu::by_id(crate::arch::core_id());
    let mut scratch = cpu.borrow_scratch();
    {
        let mut st = KERNEL_STATE.lock();
        remove_from_runq_under_lock(&mut st, pid.slot_index());
        let mut mapper = X86PageMapper::new(phys_alloc, crate::arch::core_id());
        let _destroyed = st
            .coord
            .destroy_process_deferred(pid, epoch, (&mut mapper, phys_alloc), &mut scratch.deferred)
            .is_ok();
    }
    finish_deferred_reclaim(&mut scratch.deferred, phys_alloc);
    drop(scratch);
}

/// Cleanly tear down ALL live processes and domains in `KERNEL_STATE` using
/// deferred shootdowns outside the lock, verifying `0` leaked IO resources
/// and `verify_invariants_smp() == Ok(())`.
#[inline(never)]
pub fn teardown_all_live_state(phys_alloc: &'static FrameAllocator) -> Result<usize, &'static str> {
    let mut live_procs: [Option<(ProcessId, Epoch, DomainId)>; MAX_PROCESSES] =
        [None; MAX_PROCESSES];
    let live_count = {
        let st = KERNEL_STATE.lock();
        let mut n = 0usize;
        for slot in st.coord.runtime().processes().slots() {
            if let (Some(pid), Some(epoch), Some(domain)) = (slot.pid(), slot.epoch(), slot.domain())
                && n < MAX_PROCESSES
            {
                live_procs[n] = Some((pid, epoch, domain));
                n += 1;
            }
        }
        n
    };

    // 1. Collect unique live domains and tear down their endpoints.
    let mut domains: [Option<DomainId>; halos_cap::MAX_DOMAINS] = [None; halos_cap::MAX_DOMAINS];
    let mut domain_count = 0usize;
    for &(_, _, dom) in live_procs[..live_count].iter().flatten() {
        if !domains[..domain_count].contains(&Some(dom)) && domain_count < domains.len() {
            domains[domain_count] = Some(dom);
            domain_count += 1;
        }
    }
    for dom in domains[..domain_count].iter().flatten() {
        teardown_domain_endpoints_once(*dom, phys_alloc);
    }

    // 2. Destroy every live process with deferred shootdowns outside KERNEL_STATE.
    for &(pid, epoch, _) in live_procs[..live_count].iter().flatten() {
        destroy_process_once(pid, epoch, phys_alloc);
    }

    percpu::clear_all_run_queues();

    {
        let st = KERNEL_STATE.lock();
        let remaining_dma: usize = st
            .coord
            .runtime()
            .processes()
            .slots()
            .iter()
            .filter_map(|s| s.body())
            .map(|b| {
                b.mem
                    .regions_iter()
                    .filter(|r| {
                        matches!(
                            r.backing,
                            halos_abi::RegionBacking::DmaPinned { .. }
                                | halos_abi::RegionBacking::IoQueuePool { .. }
                        )
                    })
                    .count()
            })
            .sum();
        if st.coord.io_tracker().has_active_resources()
            || io_queue::has_active_devices()
            || irq::active_route_count() != 0
            || remaining_dma != 0
        {
            return Err("IoResourceTracker/IoQueue/IRQ leaked hardware resources on teardown");
        }
        st.verify_invariants_smp()
            .map_err(|_| "KERNEL_STATE SMP invariant check failed after teardown")?;
    }

    Ok(live_count)
}

/// Final post-teardown drain reclaiming any remaining open endpoints, queued
/// `TierBBulk` frames, or linear capabilities in domains with zero live
/// processes (`QA-025 §5`; invoked strictly on authorized qualification
/// shutdown or test reset).
#[inline(never)]
pub fn drain_remaining_for_shutdown(phys_alloc: &'static FrameAllocator) {
    let _irq = crate::arch::IrqSavedGuard::new();
    let cpu = percpu::by_id(crate::arch::core_id());
    let mut scratch = cpu.borrow_scratch();
    {
        let mut st = KERNEL_STATE.lock();
        let reset_log = crate::kernel::pcb::ResetOutcomeLog::new(&mut scratch.deferred.io);
        let mut mapper = X86PageMapper::new(phys_alloc, crate::arch::core_id());
        {
            let (rt, io, vfs) = st.coord.split_mut();
            let mut cap = crate::kernel::pcb::Ring0CapReclaimer::new(io, vfs, &reset_log);
            let mut mem =
                crate::kernel::pcb::Ring0MemReclaimer::new(&mut mapper, phys_alloc, &reset_log);
            let mut reclaimers = halos_ipc::KernelReclaimers {
                cap: &mut cap,
                mem: &mut mem,
                frames: Some(phys_alloc),
            };
            rt.drain_all_for_teardown_with(&mut reclaimers);
        }
        reset_log.flush_live_unpins(st.coord.runtime_mut(), &mut mapper, phys_alloc);
    }
    finish_deferred_io_reclaim(&mut scratch.deferred.io, phys_alloc);
    drop(scratch);
}

/// Reset `KERNEL_STATE` completely between bare-metal `#[test_case]` invocations,
/// draining all remaining processes/endpoints with zero leaked frames and resetting
/// `KernelCoordinator` in-place with zero stack bloat (`QA-017` rule 4).
#[cfg(test)]
pub fn reset_kernel_state_for_test(phys_alloc: &'static FrameAllocator) {
    let _torn = teardown_all_live_state(phys_alloc).is_ok();
    percpu::clear_all_run_queues();
    percpu::reset_counters();
    drain_remaining_for_shutdown(phys_alloc);
    assert_eq!(
        htrace::active_session_count(),
        0,
        "HTrace TraceSession leaked across reset_kernel_state_for_test"
    );
    {
        let mut st = KERNEL_STATE.lock();
        assert_eq!(
            st.coord.vfs_mounts().active_count(),
            0,
            "VfsMountRegistry slot leaked across reset_kernel_state_for_test"
        );
        st.coord.vfs_mounts_mut().reset_in_place();
        st.coord.runtime_mut().reset_empty_in_place();
        st.modules = None;
        st.reset_run_metadata();
    }
    irq::reset_all_routes_for_test();
    iommu::reset_fault_stats_for_test();
    let _topo_frames =
        crate::kernel::pcb::reset_topology_state_frames_for_test(phys_alloc, Epoch::INITIAL);
}
