//! x86_64 Interrupt Descriptor Table (IDT) and hardware fault-to-`FaultNotification` bridge.
//!
//! Implements `SENTINEL-SPEC v0.5.0 §6.2–§6.3`:
//! - `#PF` (Page Fault, vector 14)       -> `FaultKind::PageFault` (records CR2)
//! - `#UD` (Invalid Opcode, vector 6)    -> `FaultKind::IllegalInstruction`
//! - `#GP` (General Protection, vec 13)  -> `FaultKind::CapabilityViolation`
//! - `#DF` (Double Fault, vector 8)      -> dedicated IST1 stack, fatal panic
//!
//! When an active process execution context is armed via [`arm_exec_context`],
//! any hardware exception immediately stops the offending context, emits an
//! exact-once [`FaultNotification`] into the registered kernel fault sink
//! (and directly into [`halos_ipc::KernelRuntime`] when attached), restores the
//! boot `CR3`, and redirects `IRETQ` cleanly to the kernel's Ring-0 recovery
//! landing pad.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use halos_abi::{DomainId, Epoch, FaultKind, FaultNotification, ProcessId};
use lazy_static::lazy_static;
use x86_64::VirtAddr;
use x86_64::registers::control::{Cr2, Cr3, Cr3Flags};
use x86_64::registers::rflags::RFlags;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame, PageFaultErrorCode};
use x86_64::structures::paging::PhysFrame as X86PhysFrame;
use x86_64::PhysAddr;

use crate::arch::apic;
use crate::arch::context;
use crate::arch::gdt::{DOUBLE_FAULT_IST_INDEX, KERNEL_CS_RAW, KERNEL_SS_RAW};
use crate::arch::security;
use crate::arch::tlb;
use crate::arch::uaccess;
use crate::serial::{IrqSpinLock, serial_panic_write};
use crate::{QemuExitCode, exit_qemu};

/// Last hardware fault observed by the IDT bridge, including x86_64 diagnostic metadata.
#[derive(Copy, Clone, Debug)]
pub struct HardwareFaultRecord {
    pub notification: FaultNotification,
    pub cr2: u64,
    pub error_code: u64,
    pub from_ring3: bool,
}

/// Armed execution context for the currently running process on this core.
#[derive(Copy, Clone, Debug)]
pub struct ArmedExecContext {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: Option<DomainId>,
    /// Ring-0 recovery RIP to redirect `IRETQ` to on fault (stops offending process immediately).
    pub recover_rip: u64,
    /// Ring-0 recovery RSP paired with `recover_rip`.
    pub recover_rsp: u64,
    /// Boot/kernel PML4 physical address to restore into `CR3` before returning to Ring-0 recovery.
    pub kernel_cr3: u64,
}

static BREAKPOINT_HITS: AtomicU64 = AtomicU64::new(0);
static FAULT_CAPTURED: AtomicBool = AtomicBool::new(false);
static ARMED_CTX: IrqSpinLock<Option<ArmedExecContext>> = IrqSpinLock::new(None);
static LAST_FAULT: IrqSpinLock<Option<HardwareFaultRecord>> = IrqSpinLock::new(None);

/// Optional sink hook invoked inside the fault bridge to forward directly into `KernelRuntime`.
type FaultSinkFn = fn(FaultNotification);
static FAULT_SINK: IrqSpinLock<Option<FaultSinkFn>> = IrqSpinLock::new(None);

/// Read the hardware timestamp counter (`RDTSC`) for `FaultNotification::timestamp`.
#[inline]
pub fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Register a callback invoked synchronously when a hardware fault produces a [`FaultNotification`].
pub fn set_fault_sink(sink: Option<FaultSinkFn>) {
    *FAULT_SINK.lock() = sink;
}

/// Arm the active process execution context before entering Ring 3 (or running a fault-monitored routine).
pub fn arm_exec_context(ctx: ArmedExecContext) {
    FAULT_CAPTURED.store(false, Ordering::Release);
    *LAST_FAULT.lock() = None;
    *ARMED_CTX.lock() = Some(ctx);
}

/// Disarm the active process execution context (e.g., on normal exit).
pub fn disarm_exec_context() {
    *ARMED_CTX.lock() = None;
}

/// Update `(pid, epoch, domain)` on the currently armed execution context during a preemptive switch.
#[inline]
pub fn update_armed_identity(pid: ProcessId, epoch: Epoch, domain: Option<DomainId>) {
    if let Some(ctx) = ARMED_CTX.lock().as_mut() {
        ctx.pid = pid;
        ctx.epoch = epoch;
        ctx.domain = domain;
    }
}

/// Take the last captured [`HardwareFaultRecord`], if a hardware exception fired while armed.
pub fn take_last_fault() -> Option<HardwareFaultRecord> {
    if !FAULT_CAPTURED.swap(false, Ordering::AcqRel) {
        return None;
    }
    LAST_FAULT.lock().take()
}

/// Returns how many `#BP` breakpoint traps have fired since boot.
pub fn breakpoint_hits() -> u64 {
    BREAKPOINT_HITS.load(Ordering::Acquire)
}

lazy_static! {
    static ref IDT: InterruptDescriptorTable = {
        let mut idt = InterruptDescriptorTable::new();
        idt.divide_error.set_handler_fn(divide_error_handler);
        idt.breakpoint.set_handler_fn(breakpoint_handler);
        idt.overflow.set_handler_fn(overflow_handler);
        idt.bound_range_exceeded
            .set_handler_fn(bound_range_exceeded_handler);
        idt.invalid_opcode.set_handler_fn(invalid_opcode_handler);
        idt.device_not_available
            .set_handler_fn(device_not_available_handler);
        idt.segment_not_present
            .set_handler_fn(segment_not_present_handler);
        idt.stack_segment_fault
            .set_handler_fn(stack_segment_fault_handler);
        idt.general_protection_fault
            .set_handler_fn(general_protection_handler);
        idt.page_fault.set_handler_fn(page_fault_handler);
        idt.x87_floating_point
            .set_handler_fn(x87_floating_point_handler);
        idt.alignment_check
            .set_handler_fn(alignment_check_handler);
        idt.simd_floating_point
            .set_handler_fn(simd_floating_point_handler);
        unsafe {
            idt.double_fault
                .set_handler_fn(double_fault_handler)
                .set_stack_index(DOUBLE_FAULT_IST_INDEX);
            idt[apic::TIMER_IRQ_VECTOR]
                .set_handler_addr(VirtAddr::new(context::timer_irq_entry_addr()));
            idt[apic::SPURIOUS_IRQ_VECTOR]
                .set_handler_addr(VirtAddr::new(context::spurious_irq_entry_addr()));
            idt[apic::LEGACY_PIC1_SPURIOUS_VECTOR]
                .set_handler_addr(VirtAddr::new(context::spurious_irq_entry_addr()));
            idt[apic::LEGACY_PIC2_SPURIOUS_VECTOR]
                .set_handler_addr(VirtAddr::new(context::spurious_irq_entry_addr()));
            idt[apic::IPI_TLB_SHOOTDOWN_VECTOR]
                .set_handler_fn(tlb::tlb_shootdown_ipi_handler);
            idt[apic::IPI_WORK_WAKE_VECTOR]
                .set_handler_fn(tlb::work_wake_ipi_handler);
        }
        idt
    };
}

/// Load the HALOS x86_64 IDT. Must be called after `gdt::init()`.
pub fn init() {
    IDT.load();
}

fn fatal_halt(args: core::fmt::Arguments) -> ! {
    serial_panic_write(args);
    exit_qemu(QemuExitCode::Failed);
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}

/// Common hardware fault-to-`FaultNotification` dispatcher.
///
/// Strictly gates on `CPL == 3` BEFORE touching `ARMED_CTX` so unhandled Ring-0
/// faults panic cleanly rather than corrupting `SWAPGS` or locks. If an
/// [`ArmedExecContext`] is present, consumes it atomically (exact-once stop
/// semantics), restores `CR3 = ctx.kernel_cr3` and stops the LAPIC timer BEFORE
/// invoking any registered sink, records [`HardwareFaultRecord`], and rewrites
/// `stack_frame` to return to Ring-0 `(recover_rip, recover_rsp)`.
///
/// Returns `true` if handled & recovered, or `false` if this is an unhandled kernel fault.
fn dispatch_hardware_fault(
    stack_frame: &mut InterruptStackFrame,
    kind: FaultKind,
    cr2: u64,
    error_code: u64,
) -> bool {
    if (stack_frame.code_segment.0 & 0x3) != 3 {
        return false;
    }

    let ctx = match ARMED_CTX.lock().take() {
        Some(c) => c,
        None => return false,
    };

    // Restore kernel boot page table and stop LAPIC timer BEFORE invoking sink(notification).
    if ctx.kernel_cr3 != 0 {
        let frame = X86PhysFrame::containing_address(PhysAddr::new(ctx.kernel_cr3));
        unsafe {
            Cr3::write(frame, Cr3Flags::empty());
        }
    }
    apic::stop_timer();

    let rip = stack_frame.instruction_pointer.as_u64();
    let ts = read_tsc();
    let notification = FaultNotification {
        pid: ctx.pid,
        epoch: ctx.epoch,
        fault: kind,
        instruction_pointer: rip,
        timestamp: ts,
    };

    if crate::kernel::htrace::is_provider_enabled(halos_trace::ProbeProvider::FAULT) {
        let mut evt = halos_trace::ProbeEvent::new_optional(
            halos_trace::ProbeProvider::FAULT,
            halos_trace::probe_id::FAULT_RING3,
            Some(ctx.pid),
            ctx.domain,
            [kind as u64, rip, cr2, error_code],
        );
        evt.timestamp_tsc = ts;
        crate::kernel::htrace::emit_probe(evt);
    }

    *LAST_FAULT.lock() = Some(HardwareFaultRecord {
        notification,
        cr2,
        error_code,
        from_ring3: true,
    });
    FAULT_CAPTURED.store(true, Ordering::Release);

    let sink = *FAULT_SINK.lock();
    if let Some(sink) = sink {
        sink(notification);
    }

    // Redirect IRETQ back to Ring-0 recovery landing pad with clean flags (IF=0).
    unsafe {
        let mut frame = stack_frame.as_mut();
        frame.update(|val| {
            val.instruction_pointer = VirtAddr::new(ctx.recover_rip);
            val.code_segment = x86_64::structures::gdt::SegmentSelector(KERNEL_CS_RAW);
            val.cpu_flags = RFlags::from_bits_truncate(0x0002);
            val.stack_pointer = VirtAddr::new(ctx.recover_rsp);
            val.stack_segment = x86_64::structures::gdt::SegmentSelector(KERNEL_SS_RAW);
        });
    }
    true
}

fn dispatch_or_fatal(
    stack_frame: &mut InterruptStackFrame,
    kind: FaultKind,
    error_code: u64,
    tag: &str,
) {
    if dispatch_hardware_fault(stack_frame, kind, 0, error_code) {
        return;
    }
    fatal_halt(format_args!(
        "[FATAL {}] Unhandled exception (err={:#x}) at RIP={:#x}\n{:#?}\n",
        tag,
        error_code,
        stack_frame.instruction_pointer.as_u64(),
        stack_frame
    ));
}

extern "x86-interrupt" fn breakpoint_handler(_stack_frame: InterruptStackFrame) {
    security::clac_on_entry();
    BREAKPOINT_HITS.fetch_add(1, Ordering::AcqRel);
}

extern "x86-interrupt" fn divide_error_handler(mut stack_frame: InterruptStackFrame) {
    security::clac_on_entry();
    dispatch_or_fatal(&mut stack_frame, FaultKind::IllegalInstruction, 0, "#DE");
}

extern "x86-interrupt" fn overflow_handler(mut stack_frame: InterruptStackFrame) {
    security::clac_on_entry();
    dispatch_or_fatal(&mut stack_frame, FaultKind::IllegalInstruction, 0, "#OF");
}

extern "x86-interrupt" fn bound_range_exceeded_handler(mut stack_frame: InterruptStackFrame) {
    security::clac_on_entry();
    dispatch_or_fatal(&mut stack_frame, FaultKind::IllegalInstruction, 0, "#BR");
}

extern "x86-interrupt" fn invalid_opcode_handler(mut stack_frame: InterruptStackFrame) {
    security::clac_on_entry();
    dispatch_or_fatal(&mut stack_frame, FaultKind::IllegalInstruction, 0, "#UD");
}

extern "x86-interrupt" fn device_not_available_handler(mut stack_frame: InterruptStackFrame) {
    security::clac_on_entry();
    dispatch_or_fatal(&mut stack_frame, FaultKind::IllegalInstruction, 0, "#NM");
}

extern "x86-interrupt" fn x87_floating_point_handler(mut stack_frame: InterruptStackFrame) {
    security::clac_on_entry();
    dispatch_or_fatal(&mut stack_frame, FaultKind::IllegalInstruction, 0, "#MF");
}

extern "x86-interrupt" fn simd_floating_point_handler(mut stack_frame: InterruptStackFrame) {
    security::clac_on_entry();
    dispatch_or_fatal(&mut stack_frame, FaultKind::IllegalInstruction, 0, "#XM");
}

extern "x86-interrupt" fn segment_not_present_handler(
    mut stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    security::clac_on_entry();
    dispatch_or_fatal(
        &mut stack_frame,
        FaultKind::CapabilityViolation,
        error_code,
        "#NP",
    );
}

extern "x86-interrupt" fn stack_segment_fault_handler(
    mut stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    security::clac_on_entry();
    dispatch_or_fatal(
        &mut stack_frame,
        FaultKind::CapabilityViolation,
        error_code,
        "#SS",
    );
}

extern "x86-interrupt" fn general_protection_handler(
    mut stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    security::clac_on_entry();
    dispatch_or_fatal(
        &mut stack_frame,
        FaultKind::CapabilityViolation,
        error_code,
        "#GP",
    );
}

extern "x86-interrupt" fn alignment_check_handler(
    mut stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    security::clac_on_entry();
    dispatch_or_fatal(
        &mut stack_frame,
        FaultKind::CapabilityViolation,
        error_code,
        "#AC",
    );
}

extern "x86-interrupt" fn page_fault_handler(
    mut stack_frame: InterruptStackFrame,
    error_code: PageFaultErrorCode,
) {
    security::clac_on_entry();
    let cr2 = Cr2::read_raw();
    // Ring-0 uaccess #PF fixup table check: strictly requires CPL=0, CR2 within
    // canonical user range [USER_VA_MIN, USER_SPACE_VA_LIMIT), and non-instruction-fetch.
    if (stack_frame.code_segment.0 & 0x3) == 0
        && (halos_mem::USER_VA_MIN as u64..halos_abi::USER_SPACE_VA_LIMIT as u64).contains(&cr2)
        && !error_code.contains(PageFaultErrorCode::INSTRUCTION_FETCH)
    {
        let fault_rip = stack_frame.instruction_pointer.as_u64();
        if let Some(fixup_rip) = uaccess::lookup_fixup(fault_rip) {
            unsafe {
                let mut frame = stack_frame.as_mut();
                frame.update(|val| {
                    val.instruction_pointer = VirtAddr::new(fixup_rip);
                    // Defense-in-depth SMAP discipline: clear RFLAGS.AC on the saved frame
                    // before IRETQ (and `_halos_uaccess_fixup` also executes `clac`).
                    val.cpu_flags.remove(RFlags::ALIGNMENT_CHECK);
                });
            }
            return;
        }
    }
    if dispatch_hardware_fault(&mut stack_frame, FaultKind::PageFault, cr2, error_code.bits()) {
        return;
    }
    fatal_halt(format_args!(
        "[FATAL #PF] Unhandled Page Fault at CR2={:#x}, err={:?}, RIP={:#x}\n{:#?}\n",
        cr2,
        error_code,
        stack_frame.instruction_pointer.as_u64(),
        stack_frame
    ));
}

extern "x86-interrupt" fn double_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) -> ! {
    security::clac_on_entry();
    fatal_halt(format_args!(
        "[FATAL #DF] Double Fault (err={:#x})\n{:#?}\n",
        error_code, stack_frame
    ));
}
