//! Preemptive Ring-3 context switch, FPU/SSE `FXSAVE`/`FXRSTOR`, and
//! hardware LAPIC timer preemption runner backed by the O(1) `BitmapRunQueue`
//! and a guard-bounded `SchedulerStack` (`PML4[416]`).
//!
//! `SWAPGS` invariant:
//! `gdt::init()` leaves `IA32_GS_BASE = 0` (Ring 3) and
//! `IA32_KERNEL_GS_BASE = &BSP_PER_CPU` (Ring-0 `SYSCALL`). Because
//! `_halos_timer_irq_entry` runs on `TSS.RSP0` without touching `gs:` and
//! `IA32_FMASK` clears `IF` during `SYSCALL`, `GS_BASE` / `KERNEL_GS_BASE`
//! remain strictly invariant across all Ring-3 timer IRQs and syscalls.

use core::arch::{asm, global_asm};
use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::{AtomicU32, Ordering};
use halos_abi::{DomainId, Epoch, FRAME_SIZE, FaultKind, FaultNotification, ProcessId, RegionId};
use halos_ipc::KernelRuntime;
use halos_kmem::FrameAllocator;
use halos_mem::SchedulerStack;
use x86_64::registers::control::{Cr0, Cr0Flags, Cr4, Cr4Flags};

use crate::arch::apic;
use crate::arch::gdt::{self, KERNEL_CS_RAW, KERNEL_SS_RAW, USER_CS_RAW, USER_SS_RAW};
use crate::arch::idt::{self, ArmedExecContext, HardwareFaultRecord};
use crate::arch::paging::{self, GuardedKernelStack, X86PageMapper};
use crate::arch::syscall::{SyscallCalleeSaved, SyscallFrame};
use crate::kernel::KernelCoordinator;
use crate::serial::IrqSpinLock;

/// Clean Ring-3 `RFLAGS` for preemptive execution (`IF = 1`, reserved bit 1 = `1`).
pub const USER_PREEMPT_RFLAGS: u64 = 0x0202;

/// Default architectural `MXCSR_MASK` when CPU reports `0` (Intel SDM Vol. 2A `FXSAVE`).
const DEFAULT_MXCSR_MASK: u32 = 0x0000_FFBF;

/// Hardware-probed `MXCSR_MASK` cached during [`init_fpu`].
static MXCSR_MASK: AtomicU32 = AtomicU32::new(DEFAULT_MXCSR_MASK);

/// Returns the hardware-probed `MXCSR_MASK` used to sanitize `FxSaveArea` before `FXRSTOR64`.
#[inline]
pub fn mxcsr_mask() -> u32 {
    MXCSR_MASK.load(Ordering::Acquire)
}

/// Full Ring-3 GPR + hardware `IRETQ` frame saved onto `TSS.RSP0` by `_halos_timer_irq_entry`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SavedRegs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    // Hardware IRETQ frame pushed by CPU on interrupt/exception:
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl SavedRegs {
    /// Construct an initial Ring-3 context ready for preemptive execution (`IF = 1`).
    #[inline]
    pub const fn new_user(rip: u64, rsp: u64) -> Self {
        Self {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rbp: 0,
            rdi: 0,
            rsi: 0,
            rdx: 0,
            rcx: 0,
            rbx: 0,
            rax: 0,
            rip,
            cs: USER_CS_RAW as u64,
            rflags: USER_PREEMPT_RFLAGS,
            rsp,
            ss: USER_SS_RAW as u64,
        }
    }

    /// Enforce Ring-3 segment selectors, strip privileged/debug `RFLAGS` bits
    /// (`IOPL | NT | VM | RF | TF`), ensure `USER_PREEMPT_RFLAGS`, and return
    /// `true` iff both `RIP` and `RSP` lie in canonical lower-half user space
    /// (`< 0x0000_8000_0000_0000`).
    #[inline]
    #[must_use]
    pub fn sanitize_for_ring3(&mut self) -> bool {
        self.cs = USER_CS_RAW as u64;
        self.ss = USER_SS_RAW as u64;
        self.rflags =
            (self.rflags & !(0x3000 | 0x4000 | 0x20000 | 0x10000 | 0x0100)) | USER_PREEMPT_RFLAGS;
        (self.rip >> 47) == 0 && (self.rsp >> 47) == 0
    }
}

#[inline]
fn non_canonical_fault(pid: ProcessId, epoch: Epoch, rip: u64) -> HardwareFaultRecord {
    HardwareFaultRecord {
        notification: FaultNotification {
            pid,
            epoch,
            fault: FaultKind::CapabilityViolation,
            instruction_pointer: rip,
            timestamp: idt::read_tsc(),
        },
        cr2: 0,
        error_code: 0,
        from_ring3: true,
    }
}

/// 16-byte-aligned 512-byte x87/MMX/SSE `FXSAVE64` / `FXRSTOR64` save area.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct FxSaveArea(pub [u8; 512]);

impl FxSaveArea {
    /// Initialize a clean architectural x87/SSE state (`FCW = 0x037F`, `MXCSR = 0x1F80`).
    #[inline]
    pub const fn new_clean() -> Self {
        let mut buf = [0u8; 512];
        // x87 FPU Control Word (bytes 0..2): 0x037F (all exceptions masked, 64-bit precision)
        buf[0] = 0x7F;
        buf[1] = 0x03;
        // SSE MXCSR (bytes 24..28): 0x1F80 (all SIMD exceptions masked, round-to-nearest)
        buf[24] = 0x80;
        buf[25] = 0x1F;
        Self(buf)
    }

    /// Mask `MXCSR` (`buf[24..28]`) against hardware `MXCSR_MASK` so `FXRSTOR64`
    /// can never fault with `#GP` on reserved MXCSR bits.
    #[inline]
    pub fn sanitize(&mut self) {
        let mxcsr = u32::from_le_bytes([self.0[24], self.0[25], self.0[26], self.0[27]]);
        let clean = mxcsr & mxcsr_mask();
        self.0[24..28].copy_from_slice(&clean.to_le_bytes());
    }
}

impl Default for FxSaveArea {
    #[inline]
    fn default() -> Self {
        Self::new_clean()
    }
}

// Compile-time layout proofs locking Rust structs to `_halos_timer_irq_entry` and
// `_halos_ring3_enter` assembly offsets.
const _: () = {
    assert!(size_of::<SavedRegs>() == 20 * 8);
    assert!(offset_of!(SavedRegs, r15) == 0);
    assert!(offset_of!(SavedRegs, r14) == 8);
    assert!(offset_of!(SavedRegs, r13) == 16);
    assert!(offset_of!(SavedRegs, r12) == 24);
    assert!(offset_of!(SavedRegs, r11) == 32);
    assert!(offset_of!(SavedRegs, r10) == 40);
    assert!(offset_of!(SavedRegs, r9) == 48);
    assert!(offset_of!(SavedRegs, r8) == 56);
    assert!(offset_of!(SavedRegs, rbp) == 64);
    assert!(offset_of!(SavedRegs, rdi) == 72);
    assert!(offset_of!(SavedRegs, rsi) == 80);
    assert!(offset_of!(SavedRegs, rdx) == 88);
    assert!(offset_of!(SavedRegs, rcx) == 96);
    assert!(offset_of!(SavedRegs, rbx) == 104);
    assert!(offset_of!(SavedRegs, rax) == 112);
    assert!(offset_of!(SavedRegs, rip) == 120);
    assert!(offset_of!(SavedRegs, cs) == 128);
    assert!(offset_of!(SavedRegs, rflags) == 136);
    assert!(offset_of!(SavedRegs, rsp) == 144);
    assert!(offset_of!(SavedRegs, ss) == 152);
    assert!(size_of::<FxSaveArea>() == 512);
    assert!(align_of::<FxSaveArea>() == 16);
};

/// Per-process preemptive execution slot holding saved GPRs, FPU/SSE state, and accounting.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct PreemptSlot {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub cr3_phys: u64,
    pub regs: SavedRegs,
    pub fpu: FxSaveArea,
    pub ticks_run: u64,
    pub faulted: bool,
}

impl PreemptSlot {
    /// Construct a fresh preemptive execution slot for a Ring-3 process.
    #[inline]
    pub const fn new(
        pid: ProcessId,
        epoch: Epoch,
        cr3_phys: u64,
        entry_rip: u64,
        user_rsp: u64,
    ) -> Self {
        Self {
            pid,
            epoch,
            cr3_phys,
            regs: SavedRegs::new_user(entry_rip, user_rsp),
            fpu: FxSaveArea::new_clean(),
            ticks_run: 0,
            faulted: false,
        }
    }
}

/// Summary returned after a hardware-preemptive scheduler session completes.
#[derive(Copy, Clone, Debug)]
pub struct PreemptSummary {
    pub total_ticks: u64,
    pub history_len: usize,
    pub fault: Option<HardwareFaultRecord>,
    pub scheduler_stack: SchedulerStack,
}

/// Enable hardware x87/SSE support (`CR0.MP=1`, `CR0.EM=0`, `CR0.TS=0`, `CR4.OSFXSR=1`,
/// `CR4.OSXMMEXCPT=1`) and probe hardware `MXCSR_MASK` via `FXSAVE64` so Ring-3 SSE
/// and `fxsave64`/`fxrstor64` execute cleanly while the kernel itself remains compiled
/// with `-mmx,-sse,+soft-float`.
pub fn init_fpu() {
    unsafe {
        Cr0::update(|flags| {
            flags.remove(Cr0Flags::EMULATE_COPROCESSOR | Cr0Flags::TASK_SWITCHED);
            flags.insert(Cr0Flags::MONITOR_COPROCESSOR | Cr0Flags::NUMERIC_ERROR);
        });
        Cr4::update(|flags| {
            flags.insert(Cr4Flags::OSFXSR | Cr4Flags::OSXMMEXCPT_ENABLE);
        });
        asm!("fninit", options(nomem, nostack, preserves_flags));

        let mut probe = FxSaveArea([0u8; 512]);
        fxsave(&mut probe);
        let hw_mask = u32::from_le_bytes([probe.0[28], probe.0[29], probe.0[30], probe.0[31]]);
        let mask = if hw_mask == 0 {
            DEFAULT_MXCSR_MASK
        } else {
            hw_mask
        };
        MXCSR_MASK.store(mask, Ordering::Release);
    }
}

/// Save current x87/SSE hardware state into 16-byte-aligned `area`.
///
/// # Safety
/// [`init_fpu`] must have been called prior to invoking `fxsave64`.
#[inline]
pub unsafe fn fxsave(area: &mut FxSaveArea) {
    debug_assert_eq!((area.0.as_ptr() as usize) % 16, 0);
    unsafe {
        asm!(
            "fxsave64 [{ptr}]",
            ptr = in(reg) area.0.as_mut_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

/// Sanitize `MXCSR` and restore x87/SSE hardware state from 16-byte-aligned `area`.
///
/// # Safety
/// [`init_fpu`] must have been called and `area` must contain valid `FXSAVE64` state.
#[inline]
pub unsafe fn fxrstor(area: &mut FxSaveArea) {
    debug_assert_eq!((area.0.as_ptr() as usize) % 16, 0);
    area.sanitize();
    unsafe {
        asm!(
            "fxrstor64 [{ptr}]",
            ptr = in(reg) area.0.as_ptr(),
            options(nostack, preserves_flags),
        );
    }
}

struct ActivePreemptSession {
    runtime_ptr: *mut KernelRuntime,
    slots_ptr: *mut PreemptSlot,
    slots_len: usize,
    current_slot: usize,
    kernel_cr3: u64,
    timer_initial_count: u32,
    exit_rip: u64,
    exit_rsp: u64,
    max_ticks: u64,
    ticks_elapsed: u64,
    history_ptr: *mut ProcessId,
    history_cap: usize,
    history_len: usize,
    synthetic_fault: Option<HardwareFaultRecord>,
}

// SAFETY: Accessed strictly on BSP under IrqSpinLock with interrupts masked.
unsafe impl Send for ActivePreemptSession {}

static ACTIVE_SESSION: IrqSpinLock<Option<ActivePreemptSession>> = IrqSpinLock::new(None);

/// Exit reason returned by [`run_live_slice`] after one Ring-3 execution slice.
#[derive(Copy, Clone, Debug)]
pub enum LiveSliceExit {
    /// Process invoked `Yield`, parked on blocking `EndpointRecv`, or hit watched completion trace.
    SyscallReschedule,
    /// Hardware LAPIC timer vector `0x20` preempted the running Ring-3 process.
    Preempted,
    /// Hardware Ring-3 exception (`#PF`, `#UD`, `#GP`, etc.) stopped the process immediately.
    Faulted(HardwareFaultRecord),
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum LiveSliceExitKind {
    None,
    SyscallReschedule,
    Preempted,
}

struct ActiveLiveSlice {
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    cr3_phys: u64,
    kernel_cr3: u64,
    timer_initial_count: u32,
    regs_ptr: *mut SavedRegs,
    fpu_ptr: *mut FxSaveArea,
    exit_rip: u64,
    exit_rsp: u64,
    exit_reason: LiveSliceExitKind,
}

// SAFETY: Accessed strictly on BSP under IrqSpinLock with interrupts masked.
unsafe impl Send for ActiveLiveSlice {}

static ACTIVE_LIVE_SLICE: IrqSpinLock<Option<ActiveLiveSlice>> = IrqSpinLock::new(None);

/// Called by `arch::syscall::halos_syscall_dispatch` when a live syscall requests
/// cooperative rescheduling. Saves full Ring-3 GPR + FPU context into the active
/// [`ActiveLiveSlice`], stops the LAPIC timer, disarms IDT fault recovery, restores
/// `kernel_cr3`, and returns `Some((exit_rip, exit_rsp))` to exit cleanly to Ring 0.
pub(crate) fn live_slice_try_syscall_exit(
    frame: &SyscallFrame,
    saved: &SyscallCalleeSaved,
) -> Option<(u64, u64)> {
    let mut guard = ACTIVE_LIVE_SLICE.lock();
    let slice = guard.as_mut()?;

    let mut regs = SavedRegs {
        r15: saved.r15,
        r14: saved.r14,
        r13: saved.r13,
        r12: saved.r12,
        r11: frame.user_rflags,
        r10: 0,
        r9: 0,
        r8: 0,
        rbp: saved.rbp,
        rdi: 0,
        rsi: 0,
        rdx: frame.ret_status,
        rcx: frame.user_rip,
        rbx: saved.rbx,
        rax: frame.ret_val,
        rip: frame.user_rip,
        cs: USER_CS_RAW as u64,
        rflags: frame.user_rflags,
        rsp: saved.user_rsp,
        ss: USER_SS_RAW as u64,
    };
    // Mask CS/SS/RFLAGS and preserve raw user RIP/RSP without panicking;
    // any non-canonical RIP/RSP is cleanly faulted on the next slice entry.
    let _ = regs.sanitize_for_ring3();

    unsafe {
        *slice.regs_ptr = regs;
        fxsave(&mut *slice.fpu_ptr);
    }

    apic::stop_timer();
    idt::disarm_exec_context();
    unsafe {
        paging::write_cr3_phys(slice.kernel_cr3);
    }

    slice.exit_reason = LiveSliceExitKind::SyscallReschedule;
    Some((slice.exit_rip, slice.exit_rsp))
}

/// Execute one live Ring-3 time slice for `(pid, epoch)` in `cr3_phys`, returning
/// when the process cooperatively reschedules (`Yield` / blocking `EndpointRecv` /
/// watched completion trace), is preempted by the hardware LAPIC timer, or faults.
///
/// # Safety
/// - `cr3_phys` must be a valid PML4 physical address sharing higher-half kernel mappings.
/// - `TSS.RSP0` must point to a valid mapped kernel stack (e.g., `GuardedKernelStack`).
/// - Local interrupts must be disabled (`IF = 0`) on entry.
pub unsafe fn run_live_slice(
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainId,
    cr3_phys: u64,
    regs: &mut SavedRegs,
    fpu: &mut FxSaveArea,
    timer_initial_count: u32,
) -> LiveSliceExit {
    let kernel_cr3 = paging::boot_cr3_phys();
    if !regs.sanitize_for_ring3() {
        return LiveSliceExit::Faulted(non_canonical_fault(pid, epoch, regs.rip));
    }

    {
        let mut guard = ACTIVE_LIVE_SLICE.lock();
        assert!(guard.is_none(), "nested live Ring-3 slice unsupported");
        *guard = Some(ActiveLiveSlice {
            pid,
            epoch,
            domain,
            cr3_phys,
            kernel_cr3,
            timer_initial_count,
            regs_ptr: regs as *mut SavedRegs,
            fpu_ptr: fpu as *mut FxSaveArea,
            exit_rip: 0,
            exit_rsp: 0,
            exit_reason: LiveSliceExitKind::None,
        });
    }

    unsafe {
        _halos_ring3_enter(halos_live_slice_arm_and_launch);
    }

    // Unconditionally stop timer, disarm fault bridge, and ensure kernel CR3 is active.
    apic::stop_timer();
    idt::disarm_exec_context();
    unsafe {
        if paging::active_cr3_phys() != kernel_cr3 {
            paging::write_cr3_phys(kernel_cr3);
        }
    }

    let finished = ACTIVE_LIVE_SLICE
        .lock()
        .take()
        .expect("active live slice missing at exit");

    if let Some(fault) = idt::take_last_fault() {
        return LiveSliceExit::Faulted(fault);
    }

    match finished.exit_reason {
        LiveSliceExitKind::SyscallReschedule => LiveSliceExit::SyscallReschedule,
        LiveSliceExitKind::Preempted => LiveSliceExit::Preempted,
        LiveSliceExitKind::None => LiveSliceExit::Preempted,
    }
}

extern "C" fn halos_live_slice_arm_and_launch(exit_rip: u64, exit_rsp: u64) -> *const SavedRegs {
    let mut guard = ACTIVE_LIVE_SLICE.lock();
    let slice = guard
        .as_mut()
        .expect("halos_live_slice_arm_and_launch without active live slice");
    slice.exit_rip = exit_rip;
    slice.exit_rsp = exit_rsp;

    idt::arm_exec_context(ArmedExecContext {
        pid: slice.pid,
        epoch: slice.epoch,
        domain: Some(slice.domain),
        recover_rip: exit_rip,
        recover_rsp: exit_rsp,
        kernel_cr3: slice.kernel_cr3,
    });

    let user_cr3 = slice.cr3_phys;
    let timer_count = slice.timer_initial_count;
    let regs_ptr: *const SavedRegs = slice.regs_ptr;

    unsafe {
        fxrstor(&mut *slice.fpu_ptr);
        paging::write_cr3_phys(user_cr3);
    }

    if timer_count > 0 {
        apic::arm_timer_periodic(timer_count);
    }
    regs_ptr
}

fn find_slot(slots: &[PreemptSlot], pid: ProcessId, epoch: Epoch) -> Option<usize> {
    slots
        .iter()
        .position(|s| s.pid == pid && s.epoch == epoch && !s.faulted)
}

/// Entry address of the naked LAPIC timer IRQ stub (`apic::TIMER_IRQ_VECTOR`).
#[inline]
pub fn timer_irq_entry_addr() -> u64 {
    _halos_timer_irq_entry as *const () as usize as u64
}

/// Entry address of the naked LAPIC spurious IRQ stub (`apic::SPURIOUS_IRQ_VECTOR`, no EOI).
#[inline]
pub fn spurious_irq_entry_addr() -> u64 {
    _halos_spurious_irq_entry as *const () as usize as u64
}

/// Run a real hardware LAPIC-timer-preemptive scheduling session over `coord`'s
/// O(1) `BitmapRunQueue` and `slots`, executing Ring-3 -> Ring-0 interrupts on
/// the guard-bounded `sched_stack` (`PML4[416]`).
///
/// Dispatches the first runnable process from `coord`, arms the hardware LAPIC
/// periodic timer at `timer_initial_count`, and switches full 15-GPR, `FXSAVE`/`FXRSTOR`,
/// and `CR3` context on every hardware vector `0x20` IRQ until `max_ticks` preemptions
/// have occurred or a process faults.
pub fn run_preemptive_round_robin<const MAX_PROCS: usize>(
    coord: &mut KernelCoordinator<MAX_PROCS>,
    slots: &mut [PreemptSlot],
    sched_stack: &GuardedKernelStack,
    timer_initial_count: u32,
    max_ticks: u64,
    history_out: &mut [ProcessId],
    hw: (&mut X86PageMapper, &FrameAllocator),
) -> PreemptSummary {
    let (mapper, frame_alloc) = hw;
    let page = FRAME_SIZE as u64;
    assert!(
        sched_stack.guard_va + page == sched_stack.bottom_va
            && sched_stack.top_va > sched_stack.bottom_va
            && sched_stack.top_va.is_multiple_of(16),
        "invalid GuardedKernelStack bounds"
    );
    let sched_desc = sched_stack.as_scheduler_stack(RegionId(0xFF01));
    assert_eq!(sched_desc.base, sched_stack.top_va as usize);
    assert_eq!(sched_desc.limit, sched_stack.bottom_va as usize);
    assert_eq!(
        sched_desc.base - sched_desc.limit,
        sched_stack.pages * FRAME_SIZE
    );

    if max_ticks == 0 || slots.is_empty() {
        return PreemptSummary {
            total_ticks: 0,
            history_len: 0,
            fault: None,
            scheduler_stack: sched_desc,
        };
    }

    let Some((first_pid, first_epoch, _, _)) = coord.dispatch_next() else {
        return PreemptSummary {
            total_ticks: 0,
            history_len: 0,
            fault: None,
            scheduler_stack: sched_desc,
        };
    };
    let first_idx = find_slot(slots, first_pid, first_epoch)
        .expect("dispatched process must have a matching PreemptSlot");

    if !slots[first_idx].regs.sanitize_for_ring3() {
        let f = non_canonical_fault(first_pid, first_epoch, slots[first_idx].regs.rip);
        slots[first_idx].faulted = true;
        let _ = coord.report_fault(
            f.notification.pid,
            f.notification.epoch,
            f.notification.fault,
            f.notification.instruction_pointer,
            f.notification.timestamp,
            (mapper, frame_alloc),
        );
        return PreemptSummary {
            total_ticks: 0,
            history_len: 0,
            fault: Some(f),
            scheduler_stack: sched_desc,
        };
    }

    let kernel_cr3 = paging::boot_cr3_phys();

    // Preserve caller RFLAGS.IF and mask interrupts across session setup and TSS.RSP0 swap.
    let caller_if = x86_64::instructions::interrupts::are_enabled();
    x86_64::instructions::interrupts::disable();

    {
        let mut active = ACTIVE_SESSION.lock();
        assert!(active.is_none(), "nested preemptive session is unsupported");
        *active = Some(ActivePreemptSession {
            runtime_ptr: coord.runtime_mut() as *mut KernelRuntime,
            slots_ptr: slots.as_mut_ptr(),
            slots_len: slots.len(),
            current_slot: first_idx,
            kernel_cr3,
            timer_initial_count,
            exit_rip: 0,
            exit_rsp: 0,
            max_ticks,
            ticks_elapsed: 0,
            history_ptr: history_out.as_mut_ptr(),
            history_cap: history_out.len(),
            history_len: 0,
            synthetic_fault: None,
        });
    }

    // Run Ring-3 -> Ring-0 hardware interrupts directly on the guard-bounded SchedulerStack!
    let prev_rsp0 = unsafe { gdt::set_rsp0(sched_stack.top_va) };

    unsafe {
        _halos_ring3_enter(halos_preempt_arm_and_launch);
    }

    // Unconditionally stop timer, disarm fault context, and restore TSS.RSP0 + kernel CR3.
    apic::stop_timer();
    idt::disarm_exec_context();
    unsafe {
        let _ = gdt::set_rsp0(prev_rsp0);
        if paging::active_cr3_phys() != kernel_cr3 {
            paging::write_cr3_phys(kernel_cr3);
        }
    }

    let finished = ACTIVE_SESSION
        .lock()
        .take()
        .expect("active preemptive session missing at exit");
    let fault = idt::take_last_fault().or(finished.synthetic_fault);
    if let Some(f) = fault {
        slots[finished.current_slot].faulted = true;
        let _ = coord.report_fault(
            f.notification.pid,
            f.notification.epoch,
            f.notification.fault,
            f.notification.instruction_pointer,
            f.notification.timestamp,
            (mapper, frame_alloc),
        );
    }

    if caller_if {
        x86_64::instructions::interrupts::enable();
    }

    PreemptSummary {
        total_ticks: finished.ticks_elapsed,
        history_len: finished.history_len,
        fault,
        scheduler_stack: sched_desc,
    }
}

/// Called by `_halos_ring3_enter` with IRQs masked to arm the fault bridge,
/// sanitize & restore the initial process's FPU state + CR3, arm the LAPIC periodic timer,
/// and return `&slots[first_idx].regs` so assembly can `IRETQ` into Ring 3.
extern "C" fn halos_preempt_arm_and_launch(exit_rip: u64, exit_rsp: u64) -> *const SavedRegs {
    let mut active = ACTIVE_SESSION.lock();
    let sess = active
        .as_mut()
        .expect("halos_preempt_arm_and_launch without active session");
    sess.exit_rip = exit_rip;
    sess.exit_rsp = exit_rsp;

    let slots = unsafe { core::slice::from_raw_parts_mut(sess.slots_ptr, sess.slots_len) };
    let first = &mut slots[sess.current_slot];
    if !first.regs.sanitize_for_ring3() {
        sess.synthetic_fault = Some(non_canonical_fault(first.pid, first.epoch, first.regs.rip));
        return core::ptr::null();
    }

    let first_domain = unsafe { (*sess.runtime_ptr).processes().get_live(first.pid, first.epoch) }
        .ok()
        .map(|p| p.domain);
    idt::arm_exec_context(ArmedExecContext {
        pid: first.pid,
        epoch: first.epoch,
        domain: first_domain,
        recover_rip: exit_rip,
        recover_rsp: exit_rsp,
        kernel_cr3: sess.kernel_cr3,
    });

    let first_cr3 = first.cr3_phys;
    let timer_count = sess.timer_initial_count;

    unsafe {
        fxrstor(&mut first.fpu);
        paging::write_cr3_phys(first_cr3);
    }
    let regs_ptr: *const SavedRegs = &raw const first.regs;

    // Arm hardware LAPIC periodic timer (IF is still 0 until assembly executes IRETQ with RFLAGS=0x202).
    apic::arm_timer_periodic(timer_count);
    regs_ptr
}

/// Hardware LAPIC vector `0x20` timer IRQ dispatcher invoked by `_halos_timer_irq_entry`.
///
/// Mutates `regs` in place on the `TSS.RSP0` stack so `_halos_timer_irq_entry` pops
/// the next process's GPRs + `IRETQ` frame (or jumps cleanly to Ring-0 `exit_rip`
/// when `max_ticks` is reached).
#[unsafe(no_mangle)]
extern "C" fn halos_timer_irq_dispatch(regs: &mut SavedRegs) {
    // 0. Check single-slice live multi-process dispatcher first.
    {
        let mut live = ACTIVE_LIVE_SLICE.lock();
        if let Some(slice) = live.as_mut() {
            unsafe {
                *slice.regs_ptr = *regs;
                fxsave(&mut *slice.fpu_ptr);
            }
            slice.exit_reason = LiveSliceExitKind::Preempted;
            apic::stop_timer();
            apic::eoi();
            idt::disarm_exec_context();
            unsafe {
                paging::write_cr3_phys(slice.kernel_cr3);
            }
            regs.rip = slice.exit_rip;
            regs.cs = KERNEL_CS_RAW as u64;
            regs.rflags = 0x0002;
            regs.rsp = slice.exit_rsp;
            regs.ss = KERNEL_SS_RAW as u64;
            return;
        }
    }

    let mut active = ACTIVE_SESSION.lock();
    let Some(sess) = active.as_mut() else {
        apic::eoi();
        return;
    };

    let slots = unsafe { core::slice::from_raw_parts_mut(sess.slots_ptr, sess.slots_len) };
    let cur_idx = sess.current_slot;

    // 1. Save interrupted Ring-3 GPRs + x87/SSE state into current slot.
    slots[cur_idx].regs = *regs;
    unsafe {
        fxsave(&mut slots[cur_idx].fpu);
    }
    slots[cur_idx].ticks_run += 1;

    let cur_pid = slots[cur_idx].pid;
    let cur_epoch = slots[cur_idx].epoch;

    if sess.history_len < sess.history_cap {
        unsafe {
            *sess.history_ptr.add(sess.history_len) = cur_pid;
        }
        sess.history_len += 1;
    }
    sess.ticks_elapsed += 1;

    // Yield current process back to the O(1) BitmapRunQueue FIFO tail and pick next runnable process.
    let rt = unsafe { &mut *sess.runtime_ptr };
    let _ = rt.yield_running(cur_pid, cur_epoch);

    // 2. Stop session if tick budget reached; otherwise dispatch next highest-priority process.
    let next_idx_opt = if sess.ticks_elapsed >= sess.max_ticks {
        None
    } else {
        rt.dispatch_next()
            .and_then(|(next_pid, next_epoch, _, _)| find_slot(slots, next_pid, next_epoch))
    };

    if let Some(next_idx) = next_idx_opt {
        let next = &mut slots[next_idx];
        if !next.regs.sanitize_for_ring3() {
            sess.current_slot = next_idx;
            sess.synthetic_fault = Some(non_canonical_fault(next.pid, next.epoch, next.regs.rip));
        } else {
            let next_cr3 = next.cr3_phys;
            let next_pid = next.pid;
            let next_epoch = next.epoch;

            if next_idx != cur_idx {
                unsafe {
                    paging::write_cr3_phys(next_cr3);
                }
            }
            let next_domain = rt
                .processes()
                .get_live(next_pid, next_epoch)
                .ok()
                .map(|p| p.domain);
            idt::update_armed_identity(next_pid, next_epoch, next_domain);
            unsafe {
                fxrstor(&mut next.fpu);
            }
            *regs = next.regs;
            sess.current_slot = next_idx;
            apic::eoi();
            return;
        }
    }

    // Clean Ring-0 session exit (tick budget reached, queue empty, or non-canonical Ring-3 fault):
    // stop LAPIC timer, EOI, disarm fault bridge, restore kernel CR3.
    apic::stop_timer();
    apic::eoi();
    idt::disarm_exec_context();
    unsafe {
        paging::write_cr3_phys(sess.kernel_cr3);
    }
    regs.rip = sess.exit_rip;
    regs.cs = KERNEL_CS_RAW as u64;
    regs.rflags = 0x0002; // IF = 0 on Ring-0 return
    regs.rsp = sess.exit_rsp;
    regs.ss = KERNEL_SS_RAW as u64;
}

unsafe extern "C" {
    fn _halos_timer_irq_entry();
    fn _halos_spurious_irq_entry();
    fn _halos_ring3_enter(arm_fn: extern "C" fn(u64, u64) -> *const SavedRegs);
}

global_asm!(
    r#"
.section .text

/*
 * _halos_timer_irq_entry (IDT vector 0x20):
 * Hardware pushed [SS, RSP, RFLAGS, CS, RIP] onto 16-byte-aligned TSS.RSP0.
 * Pushing all 15 GPRs yields a 160-byte SavedRegs aligned to 16 bytes for SysV call.
 * Does NOT touch gs: so IA32_GS_BASE / IA32_KERNEL_GS_BASE stay invariant.
 */
.global _halos_timer_irq_entry
.balign 16
_halos_timer_irq_entry:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    cld
    cmp qword ptr [rip + HALOS_SMAP_ENABLED], 0
    je 2f
    clac
2:
    mov rdi, rsp
    call halos_timer_irq_dispatch

    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    cmp qword ptr [rip + HALOS_MD_CLEAR_ENABLED], 0
    je 3f
    verw word ptr [rip + HALOS_MDS_VERW_SELECTOR]
3:
    iretq

/*
 * _halos_spurious_irq_entry (IDT vector 0xFF):
 * Per Intel SDM Vol. 3A §10.9, spurious interrupts MUST NOT send EOI.
 */
.global _halos_spurious_irq_entry
.balign 16
_halos_spurious_irq_entry:
    iretq

/*
 * _halos_ring3_enter(rdi = arm_fn: extern "C" fn(exit_rip: u64, exit_rsp: u64) -> *const SavedRegs):
 * Saves callee-saved registers, invokes arm_fn(.Lring3_exit, rsp), and if non-null
 * enters Ring 3 via IRETQ (enabling IF=1). SyscallReschedule, LAPIC timer preemption,
 * and IDT hardware faults all converge cleanly onto .Lring3_exit with IF=0.
 */
.global _halos_ring3_enter
.balign 16
_halos_ring3_enter:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    mov r12, rdi                    /* preserve arm_fn across arg setup */
    lea rdi, [rip + .Lring3_exit]
    mov rsi, rsp
    sub rsp, 8                      /* 6 pushes + return addr = 7 qwords -> align RSP to 16B */
    call r12
    add rsp, 8

    test rax, rax
    jz .Lring3_exit

    /* rax = *const SavedRegs of dispatched Ring-3 process */
    push qword ptr [rax + 152]      /* ss */
    push qword ptr [rax + 144]      /* rsp */
    push qword ptr [rax + 136]      /* rflags (0x202 -> IF=1) */
    push qword ptr [rax + 128]      /* cs */
    push qword ptr [rax + 120]      /* rip */
    mov r15, [rax +   0]
    mov r14, [rax +   8]
    mov r13, [rax +  16]
    mov r12, [rax +  24]
    mov r11, [rax +  32]
    mov r10, [rax +  40]
    mov r9,  [rax +  48]
    mov r8,  [rax +  56]
    mov rbp, [rax +  64]
    mov rdi, [rax +  72]
    mov rsi, [rax +  80]
    mov rdx, [rax +  88]
    mov rcx, [rax +  96]
    mov rbx, [rax + 104]
    mov rax, [rax + 112]
    cmp qword ptr [rip + HALOS_MD_CLEAR_ENABLED], 0
    je 4f
    verw word ptr [rip + HALOS_MDS_VERW_SELECTOR]
4:
    iretq

.Lring3_exit:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
"#
);
