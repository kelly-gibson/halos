//! Per-CPU `gs:`-indexed kernel state (`PerCpu`), lock-free per-CPU
//! [`SyscallScratchArena`] (replacing all 7 v0.5.0 global scratch spinlocks),
//! and per-CPU 64-priority O(1) [`BitmapRunQueue`] (`HALOS-DESIGN-OVERVIEW §3.1`,
//! `ARCH-QA-LOG QA-017`).
//!
//! # `GS.base` / `SWAPGS` Invariant (`QA-017` rule 3)
//! - While executing in **Ring 0 (`CPL = 0`)**:
//!   `IA32_GS_BASE = &PER_CPU[core_id]` (`gs:0x00 == self_ptr`),
//!   `IA32_KERNEL_GS_BASE = 0` (user GS).
//! - While executing in **Ring 3 (`CPL = 3`)**:
//!   `IA32_GS_BASE = 0` (user GS),
//!   `IA32_KERNEL_GS_BASE = &PER_CPU[core_id]`.
//!
//! `SYSCALL` enters unconditionally from CPL=3 and runs `swapgs`; IDT stubs
//! check `(saved_cs & 3) == 3` before `swapgs` on entry and CPL=0-returning exit;
//! `return_to_ring3` runs `swapgs` + canonical `iretq`.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::mem::offset_of;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering, compiler_fence};

use halos_abi::privileged::{ManifestBuf, ProgramAbi};
use halos_abi::syscall::{PROCESS_SNAPSHOT_WIRE_SIZE, ProcessSnapshotRecord};
use halos_abi::{
    CORE_POLL_STACK_PAGES, CORE_POLL_STACK_TOP_VA, CORE_POLL_STACK_VA, DomainId, Epoch, FRAME_SIZE,
    ProcessId,
};
use halos_ipc::{BitmapRunQueue, EvictedWaiters, MAX_PROCESSES, WokenWaiters};
use halos_kmem::OnceInit;
use halos_mem::ActivePollStackFrames;
use halos_trace::PROBE_EVENT_WIRE_SIZE;

use crate::arch::acpi::MAX_CPUS;
use crate::arch::context::SavedRegs;
use crate::arch::paging::CorePollStack;
use crate::kernel::pcb::{DeferredMemSlot, ResolvedGrantTable};
use crate::serial::IrqSpinLock;

/// Size of the per-CPU privileged syscall wire command staging buffer (16 KiB).
pub const WIRE_SCRATCH_BYTES: usize = 16_384;

/// Size of the per-CPU stackless continuation frame capture/rehydration buffer (16 KiB).
pub const FRAME_SCRATCH_BYTES: usize = 16_384;

/// Number of `ProbeEvent` records staged per `TRACE_SESSION_DRAIN` copy chunk (64 * 64 B = 4 KiB).
pub const DRAIN_CHUNK_EVENTS: usize = 64;

const PLACEHOLDER_PID: ProcessId = match ProcessId::new(1) {
    Some(p) => p,
    None => unreachable!(),
};

/// Lock-free per-CPU syscall staging arena (`PerCpu.scratch`), replacing all 7
/// v0.5.0 global scratch spinlocks (`SYSCALL_*_SCRATCH`, `DRAIN_WIRE_SCRATCH`).
///
/// Borrowed **exclusively** inside synchronous non-preemptible Ring-0 syscall
/// decode/encode blocks (`IF = 0`), guarded by [`PerCpu::scratch_in_use`] and
/// dropped strictly before yielding, parking, or re-entering the scheduler.
/// ISR and IPI handlers MUST NEVER borrow `SyscallScratchArena`.
#[repr(C, align(64))]
pub struct SyscallScratchArena {
    pub wire: [u8; WIRE_SCRATCH_BYTES],
    pub manifest: ManifestBuf,
    pub snaps: [Option<ProcessSnapshotRecord>; MAX_PROCESSES],
    pub snap_wire: [u8; MAX_PROCESSES * PROCESS_SNAPSHOT_WIRE_SIZE],
    pub frame: [u8; FRAME_SCRATCH_BYTES],
    pub drain_wire: [u8; DRAIN_CHUNK_EVENTS * PROBE_EVENT_WIRE_SIZE],
    /// Per-CPU deferred memory + I/O reclaim scratch (`NEW-MF-2`: keeps `MAX_DEFERRED_IO_BATCH = 24`
    /// reclamation batches off Ring-0 debug kernel stacks!).
    pub deferred: DeferredMemSlot,
    /// Per-CPU pre-resolved grant table keeping `ResolvedGrantTable` (~2.1 KiB) off Ring-0 stacks.
    pub resolved_grants: ResolvedGrantTable,
    /// Per-CPU woken-waiter scratch keeping `WokenWaiters` (~2 KiB) off Ring-0 stacks.
    pub woken: WokenWaiters,
    /// Per-CPU evicted-waiter scratch keeping `EvictedWaiters` (~1 KiB) off Ring-0 stacks.
    pub evicted: EvictedWaiters,
    /// Per-CPU slot-mutation scratch for `ConstructAddressSpace` wire decoding.
    pub install_mutations: [halos_abi::SlotMutation; halos_abi::MAX_SLOT_MUTATIONS],
}

impl SyscallScratchArena {
    pub const fn new() -> Self {
        Self {
            wire: [0u8; WIRE_SCRATCH_BYTES],
            manifest: ManifestBuf::new(
                PLACEHOLDER_PID,
                Epoch::INITIAL,
                ProgramAbi::systemv_amd64(1),
                0,
            ),
            snaps: [None; MAX_PROCESSES],
            snap_wire: [0u8; MAX_PROCESSES * PROCESS_SNAPSHOT_WIRE_SIZE],
            frame: [0u8; FRAME_SCRATCH_BYTES],
            drain_wire: [0u8; DRAIN_CHUNK_EVENTS * PROBE_EVENT_WIRE_SIZE],
            deferred: DeferredMemSlot::new(),
            resolved_grants: ResolvedGrantTable::empty(),
            woken: WokenWaiters::new(),
            evicted: EvictedWaiters::new(),
            install_mutations: [halos_abi::SlotMutation::EMPTY; halos_abi::MAX_SLOT_MUTATIONS],
        }
    }
}

impl Default for SyscallScratchArena {
    fn default() -> Self {
        Self::new()
    }
}

/// Dedicated per-CPU fault/ISR deferred reclamation scratch (strictly disjoint
/// from [`SyscallScratchArena`] so `IDT 0x42` IOMMU faults or async fault
/// isolation can NEVER collide with an in-progress syscall scratch borrow!).
#[repr(C, align(64))]
pub struct FaultScratchArena {
    pub deferred: DeferredMemSlot,
    pub woken: WokenWaiters,
}

impl FaultScratchArena {
    pub const fn new() -> Self {
        Self {
            deferred: DeferredMemSlot::new(),
            woken: WokenWaiters::new(),
        }
    }
}

impl Default for FaultScratchArena {
    fn default() -> Self {
        Self::new()
    }
}

/// Cacheline-aligned per-CPU kernel state anchored at `IA32_GS_BASE` in Ring 0.
///
/// Assembly-fixed ABI header offsets (`const _` asserted below):
/// - `gs:0x00`: `self_ptr: *mut PerCpu`
/// - `gs:0x08`: `kernel_rsp: u64` (unified Ring-0 trap/syscall stack top == `TSS.RSP0`)
/// - `gs:0x10`: `user_rsp_scratch: u64` (temporary `SYSCALL` user RSP save slot)
/// - `gs:0x18`: `core_id: u32` (dense logical CPU index `0..MAX_CPUS`)
/// - `gs:0x1C`: `lapic_id: u32` (hardware Local APIC ID)
#[repr(C, align(64))]
pub struct PerCpu {
    pub self_ptr: *mut PerCpu,
    pub kernel_rsp: u64,
    pub user_rsp_scratch: u64,
    pub core_id: u32,
    pub lapic_id: u32,
    pub current_pid: AtomicU64,
    pub current_epoch: AtomicU64,
    pub current_domain: AtomicU64,
    pub resched_pending: AtomicBool,
    pub async_fault_pending: AtomicBool,
    pub in_scheduler: AtomicBool,
    pub in_stackless_poll: AtomicBool,
    pub in_htrace_emit: AtomicBool,
    pub poll_stack_kernel_dirty: AtomicU8,
    pub sched_caller_rsp: AtomicU64,
    pub dispatch_count: AtomicU64,
    pub idle_ticks: AtomicU64,
    pub local_runq: IrqSpinLock<BitmapRunQueue>,
    core_poll_stack: OnceInit<CorePollStack>,
    scratch_in_use: AtomicBool,
    fault_scratch_in_use: AtomicBool,
    staging_regs: UnsafeCell<SavedRegs>,
    pub scratch: UnsafeCell<SyscallScratchArena>,
    fault_scratch: UnsafeCell<FaultScratchArena>,
}

// SAFETY:
// - `self_ptr`, `kernel_rsp`, `core_id`, `lapic_id` are initialized once by CPU `core_id`
//   (or updated on BSP before APs run) with `SeqCst` barriers.
// - `user_rsp_scratch` and `scratch` are accessed strictly by owning CPU `core_id` with `IF = 0`
//   and non-reentrancy enforced by `scratch_in_use`.
// - All cross-core fields (`current_*`, `resched_pending`, `in_scheduler`, `dispatch_count`,
//   `idle_ticks`, `local_runq`) are atomics or `IrqSpinLock`-protected.
unsafe impl Sync for PerCpu {}
// SAFETY: `PerCpu` slots are permanently pinned in static `.bss` and never moved across threads;
// all shared fields are atomic or `IrqSpinLock`-protected.
unsafe impl Send for PerCpu {}

const _: () = {
    assert!(offset_of!(PerCpu, self_ptr) == 0x00);
    assert!(offset_of!(PerCpu, kernel_rsp) == 0x08);
    assert!(offset_of!(PerCpu, user_rsp_scratch) == 0x10);
    assert!(offset_of!(PerCpu, core_id) == 0x18);
    assert!(offset_of!(PerCpu, lapic_id) == 0x1C);
};

impl PerCpu {
    const fn new_zeroed() -> Self {
        Self {
            self_ptr: ptr::null_mut(),
            kernel_rsp: 0,
            user_rsp_scratch: 0,
            core_id: 0,
            lapic_id: 0,
            current_pid: AtomicU64::new(0),
            current_epoch: AtomicU64::new(0),
            current_domain: AtomicU64::new(0),
            resched_pending: AtomicBool::new(false),
            async_fault_pending: AtomicBool::new(false),
            in_scheduler: AtomicBool::new(false),
            in_stackless_poll: AtomicBool::new(false),
            in_htrace_emit: AtomicBool::new(false),
            poll_stack_kernel_dirty: AtomicU8::new(0),
            sched_caller_rsp: AtomicU64::new(0),
            dispatch_count: AtomicU64::new(0),
            idle_ticks: AtomicU64::new(0),
            local_runq: IrqSpinLock::new(BitmapRunQueue::new()),
            core_poll_stack: OnceInit::new(),
            scratch_in_use: AtomicBool::new(false),
            fault_scratch_in_use: AtomicBool::new(false),
            staging_regs: UnsafeCell::new(SavedRegs::new_user(0, 0)),
            scratch: UnsafeCell::new(SyscallScratchArena::new()),
            fault_scratch: UnsafeCell::new(FaultScratchArena::new()),
        }
    }

    /// Currently executing Ring-3 `(ProcessId, Epoch, Option<DomainId>)` on this CPU.
    #[inline]
    pub fn current_proc(&self) -> Option<(ProcessId, Epoch, Option<DomainId>)> {
        let pid = ProcessId::new(self.current_pid.load(Ordering::Acquire))?;
        let epoch = Epoch::new(self.current_epoch.load(Ordering::Acquire))?;
        let domain = DomainId::new(self.current_domain.load(Ordering::Acquire));
        Some((pid, epoch, domain))
    }

    /// Record the Ring-3 process now active on this CPU.
    #[inline]
    pub fn set_current_proc(&self, pid: ProcessId, epoch: Epoch, domain: Option<DomainId>) {
        self.current_pid.store(pid.get(), Ordering::Release);
        self.current_epoch.store(epoch.get(), Ordering::Release);
        self.current_domain
            .store(domain.map_or(0, DomainId::get), Ordering::Release);
    }

    /// Clear the active Ring-3 process identity on this CPU (CPU is now idle/scheduling).
    #[inline]
    pub fn clear_current_proc(&self) {
        self.current_pid.store(0, Ordering::Release);
        self.current_epoch.store(0, Ordering::Release);
        self.current_domain.store(0, Ordering::Release);
    }

    /// Publish this CPU's Option B [`CorePollStack`] once during boot / SMP bring-up.
    #[inline]
    pub fn init_core_poll_stack(&self, stack: CorePollStack) {
        let _ = self.core_poll_stack.init(|| stack);
    }

    /// Access this CPU's Option B [`CorePollStack`].
    #[inline]
    pub fn core_poll_stack(&self) -> &CorePollStack {
        let Some(stack) = self.core_poll_stack.get() else {
            panic!("CorePollStack must be initialized during CPU bring-up");
        };
        stack
    }

    /// Snapshot the 4 physical RAM frame IDs backing this CPU's `CorePollStack`
    /// for `UserIpcServices.poll_stack` / `ValidatedUserSlice*::validate_with_poll_stack`.
    #[inline]
    pub fn core_poll_stack_active_frames(&self) -> ActivePollStackFrames {
        self.core_poll_stack().active_frames()
    }

    /// Returns `true` iff this CPU is currently executing a non-preemptible
    /// `RunningMode::StacklessPolling` poll (`QA-020`).
    #[inline]
    pub fn is_in_stackless_poll(&self) -> bool {
        self.in_stackless_poll.load(Ordering::Acquire)
    }

    /// Record any 4 KiB pages of `[CORE_POLL_STACK_VA, CORE_POLL_STACK_TOP_VA)`
    /// overlapped by a writable Ring-0 `PHYS_MAP_BASE` user slice `[va, va + len)`
    /// so `ungraft_and_scrub` zeroes them even if Ring 3 never wrote through
    /// `CORE_POLL_STACK_VA` (`QA-020` rule 2a).
    #[inline]
    pub fn mark_poll_stack_dirty_range(&self, va: u64, len: usize) {
        if len == 0 {
            return;
        }
        let Some(end) = va.checked_add(len as u64) else {
            return;
        };
        let ps_start = CORE_POLL_STACK_VA as u64;
        let ps_top = CORE_POLL_STACK_TOP_VA as u64;
        if end <= ps_start || va >= ps_top {
            return;
        }
        let overlap_start = va.max(ps_start);
        let overlap_end = end.min(ps_top);
        let first_page =
            usize::try_from((overlap_start - ps_start) / (FRAME_SIZE as u64)).unwrap_or(0);
        let last_page =
            usize::try_from((overlap_end - 1 - ps_start) / (FRAME_SIZE as u64)).unwrap_or(0);
        let mut mask = 0u8;
        for k in first_page..=last_page.min(CORE_POLL_STACK_PAGES - 1) {
            mask |= 1u8 << k;
        }
        if mask != 0 {
            self.poll_stack_kernel_dirty
                .fetch_or(mask, Ordering::Release);
        }
    }

    /// Atomically consume and clear this CPU's 4-bit `poll_stack_kernel_dirty` mask (`QA-020`).
    #[inline]
    pub fn take_poll_stack_kernel_dirty(&self) -> u8 {
        self.poll_stack_kernel_dirty.swap(0, Ordering::AcqRel)
    }

    /// Copy `regs` into this CPU's static `.bss` `staging_regs` slot (disjoint from
    /// `kernel_rsp`) right before `_halos_return_to_ring3` resets `RSP = kernel_rsp`.
    #[inline]
    pub fn stage_regs_for_iret(&self, regs: &SavedRegs) -> *const SavedRegs {
        assert!(
            !crate::arch::x86::interrupts::are_enabled(),
            "stage_regs_for_iret requires IF=0"
        );
        // SAFETY: Accessed strictly by local CPU with IF=0 right before IRETQ.
        unsafe {
            self.staging_regs.get().write(*regs);
        }
        self.staging_regs.get().cast_const()
    }

    /// Exclusively borrow this CPU's lock-free [`SyscallScratchArena`].
    ///
    /// Asserts unconditionally (in both debug and release builds) that local
    /// interrupts are disabled (`IF = 0`) and that no nested borrow is active
    /// on this CPU (`QA-017` / Carbon Trap 2).
    #[inline]
    pub fn borrow_scratch(&self) -> SyscallScratchGuard<'_> {
        assert!(
            !crate::arch::x86::interrupts::are_enabled(),
            "PerCpu::borrow_scratch requires IF=0 (non-preemptible syscall context)"
        );
        assert!(
            !self.scratch_in_use.swap(true, Ordering::Acquire),
            "re-entrant borrow of PerCpu.scratch on core {}",
            self.core_id
        );
        SyscallScratchGuard { cpu: self }
    }

    /// Exclusively borrow this CPU's dedicated fault/ISR [`FaultScratchArena`]
    /// (disjoint from [`Self::borrow_scratch`] so `IDT 0x42` / async faults
    /// never collide with syscall scratch).
    #[inline]
    pub fn borrow_fault_scratch(&self) -> FaultScratchGuard<'_> {
        assert!(
            !crate::arch::x86::interrupts::are_enabled(),
            "PerCpu::borrow_fault_scratch requires IF=0"
        );
        assert!(
            !self.fault_scratch_in_use.swap(true, Ordering::Acquire),
            "re-entrant borrow of PerCpu.fault_scratch on core {}",
            self.core_id
        );
        FaultScratchGuard { cpu: self }
    }
}

/// RAII non-reentrant guard over the executing CPU's [`FaultScratchArena`].
pub struct FaultScratchGuard<'a> {
    cpu: &'a PerCpu,
}

impl Deref for FaultScratchGuard<'_> {
    type Target = FaultScratchArena;

    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: Exclusive borrow on local CPU with IF=0 enforced by `fault_scratch_in_use`.
        unsafe { &*self.cpu.fault_scratch.get() }
    }
}

impl DerefMut for FaultScratchGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Exclusive borrow on local CPU with IF=0 enforced by `fault_scratch_in_use`.
        unsafe { &mut *self.cpu.fault_scratch.get() }
    }
}

impl Drop for FaultScratchGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.cpu.fault_scratch_in_use.store(false, Ordering::Release);
    }
}

/// RAII non-reentrant guard over the executing CPU's [`SyscallScratchArena`].
pub struct SyscallScratchGuard<'a> {
    cpu: &'a PerCpu,
}

impl Deref for SyscallScratchGuard<'_> {
    type Target = SyscallScratchArena;

    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: Exclusive borrow on local CPU with IF=0 enforced by `scratch_in_use`.
        unsafe { &*self.cpu.scratch.get() }
    }
}

impl DerefMut for SyscallScratchGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Exclusive borrow on local CPU with IF=0 enforced by `scratch_in_use`.
        unsafe { &mut *self.cpu.scratch.get() }
    }
}

impl Drop for SyscallScratchGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.cpu.scratch_in_use.store(false, Ordering::Release);
    }
}

/// Static `.bss` per-CPU table (`MAX_CPUS = 16`, ~720 KiB total `.bss`, 0 heap allocations).
static PER_CPU_TABLE: [PerCpu; MAX_CPUS] = [const { PerCpu::new_zeroed() }; MAX_CPUS];

/// Initialize slot `core_id` in `PER_CPU_TABLE` and return its raw address for
/// programming `IA32_GS_BASE` (`gdt::init_cpu_slot`).
///
/// # Safety
/// Must be called at most once per `core_id` during CPU bring-up on CPU `core_id`.
pub unsafe fn init_slot(core_id: usize, lapic_id: u32, kernel_rsp: u64) -> *mut PerCpu {
    assert!(core_id < MAX_CPUS, "core_id {core_id} exceeds MAX_CPUS");
    assert!(
        kernel_rsp != 0 && kernel_rsp.is_multiple_of(16),
        "PerCpu kernel_rsp must be non-zero and 16-byte aligned"
    );
    let slot_ptr = (&raw const PER_CPU_TABLE[core_id]).cast_mut();
    let core_id_u32 = u32::try_from(core_id).unwrap_or(0);
    let self_ptr_dst = slot_ptr
        .wrapping_byte_add(offset_of!(PerCpu, self_ptr))
        .cast::<*mut PerCpu>();
    let kernel_rsp_dst = slot_ptr
        .wrapping_byte_add(offset_of!(PerCpu, kernel_rsp))
        .cast::<u64>();
    let user_rsp_dst = slot_ptr
        .wrapping_byte_add(offset_of!(PerCpu, user_rsp_scratch))
        .cast::<u64>();
    let core_id_dst = slot_ptr
        .wrapping_byte_add(offset_of!(PerCpu, core_id))
        .cast::<u32>();
    let lapic_id_dst = slot_ptr
        .wrapping_byte_add(offset_of!(PerCpu, lapic_id))
        .cast::<u32>();
    // SAFETY: Caller guarantees single-init ownership of CPU `core_id`'s static `PerCpu` slot.
    unsafe {
        self_ptr_dst.write(slot_ptr);
    }
    // SAFETY: Single-init write to CPU `core_id`'s static `PerCpu::kernel_rsp`.
    unsafe {
        kernel_rsp_dst.write(kernel_rsp);
    }
    // SAFETY: Single-init write to CPU `core_id`'s static `PerCpu::user_rsp_scratch`.
    unsafe {
        user_rsp_dst.write(0);
    }
    // SAFETY: Single-init write to CPU `core_id`'s static `PerCpu::core_id`.
    unsafe {
        core_id_dst.write(core_id_u32);
    }
    // SAFETY: Single-init write to CPU `core_id`'s static `PerCpu::lapic_id`.
    unsafe {
        lapic_id_dst.write(lapic_id);
    }
    compiler_fence(Ordering::SeqCst);
    slot_ptr
}

/// Update BSP (`core_id = 0`) `lapic_id` once LAPIC MMIO is mapped.
pub fn set_bsp_lapic_id(lapic_id: u32) {
    let lapic_id_dst = (&raw const PER_CPU_TABLE[0])
        .cast_mut()
        .wrapping_byte_add(offset_of!(PerCpu, lapic_id))
        .cast::<u32>();
    // SAFETY: Called once on BSP before SMP bring-up to record BSP's LAPIC ID.
    unsafe {
        lapic_id_dst.write(lapic_id);
    }
    compiler_fence(Ordering::SeqCst);
}

/// Update BSP (`core_id = 0`) `kernel_rsp` to a guard-bounded higher-half stack
/// once `finalize_kernel_page_tables` has run (before SMP bring-up).
///
/// # Safety
/// Must be called on BSP with interrupts disabled and no active Ring-3 execution.
pub unsafe fn set_bsp_kernel_rsp(kernel_rsp: u64) {
    assert!(
        kernel_rsp != 0 && kernel_rsp.is_multiple_of(16),
        "BSP kernel_rsp must be 16-byte aligned"
    );
    let kernel_rsp_dst = (&raw const PER_CPU_TABLE[0])
        .cast_mut()
        .wrapping_byte_add(offset_of!(PerCpu, kernel_rsp))
        .cast::<u64>();
    // SAFETY: Caller guarantees BSP execution with IRQs disabled and no active Ring-3 process.
    unsafe {
        kernel_rsp_dst.write(kernel_rsp);
    }
    compiler_fence(Ordering::SeqCst);
}

/// Fast $O(1)$ read of `&'static PerCpu` for the executing CPU via `gs:0x00` (`self_ptr`).
///
/// Requires `gdt::init()` (on BSP) or `gdt::init_ap()` (on AP) to have initialized
/// `IA32_GS_BASE = &PER_CPU_TABLE[core_id]`.
#[inline]
pub fn current() -> &'static PerCpu {
    let ptr: *const PerCpu;
    // SAFETY: Ring 0 maintains `IA32_GS_BASE = &PER_CPU_TABLE[core_id]` with
    // `self_ptr` at offset `0x00` (`QA-017` rule 3).
    unsafe {
        asm!(
            "mov {}, gs:[0]",
            out(reg) ptr,
            options(nostack, preserves_flags, readonly),
        );
    }
    assert!(!ptr.is_null(), "PerCpu::current() read null gs:[0]");
    // SAFETY: `ptr` was initialized by `init_slot` to a `'static` entry in `PER_CPU_TABLE`.
    unsafe { &*ptr }
}

/// Direct lookup of `&'static PerCpu` for logical core `core_id` (`0..MAX_CPUS`).
#[inline]
pub fn by_id(core_id: usize) -> &'static PerCpu {
    assert!(core_id < MAX_CPUS, "core_id {core_id} exceeds MAX_CPUS");
    &PER_CPU_TABLE[core_id]
}

/// Return the number of Ring-3 process dispatches executed on logical CPU `core_id`.
#[inline]
pub fn dispatch_count(core_id: usize) -> u64 {
    if core_id >= MAX_CPUS {
        return 0;
    }
    PER_CPU_TABLE[core_id].dispatch_count.load(Ordering::Acquire)
}

/// Return the number of idle `hlt` cycles observed on logical CPU `core_id`.
#[inline]
pub fn idle_ticks(core_id: usize) -> u64 {
    if core_id >= MAX_CPUS {
        return 0;
    }
    PER_CPU_TABLE[core_id].idle_ticks.load(Ordering::Acquire)
}

/// Zero all per-CPU dispatch/idle counters (used at the start of a fresh qualification
/// or SMP contention test to prove true multi-core execution during that window).
pub fn reset_counters() {
    for cpu in &PER_CPU_TABLE {
        cpu.dispatch_count.store(0, Ordering::Release);
        cpu.idle_ticks.store(0, Ordering::Release);
    }
}

/// Drain all per-CPU `local_runq` queues cleanly (used by test reset helpers).
pub fn clear_all_run_queues() {
    for cpu in &PER_CPU_TABLE {
        let mut rq = cpu.local_runq.lock();
        while rq.dequeue().is_some() {}
    }
}
