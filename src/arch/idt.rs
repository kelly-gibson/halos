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
use halos_abi::{Epoch, FaultKind, FaultNotification, ProcessId};
use lazy_static::lazy_static;
use x86_64::VirtAddr;
use x86_64::registers::control::{Cr2, Cr3, Cr3Flags};
use x86_64::registers::rflags::RFlags;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame, PageFaultErrorCode};
use x86_64::structures::paging::PhysFrame as X86PhysFrame;
use x86_64::PhysAddr;

use crate::arch::gdt::{DOUBLE_FAULT_IST_INDEX, KERNEL_CS_RAW, KERNEL_SS_RAW};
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
        idt.breakpoint.set_handler_fn(breakpoint_handler);
        idt.invalid_opcode.set_handler_fn(invalid_opcode_handler);
        idt.general_protection_fault
            .set_handler_fn(general_protection_handler);
        idt.page_fault.set_handler_fn(page_fault_handler);
        unsafe {
            idt.double_fault
                .set_handler_fn(double_fault_handler)
                .set_stack_index(DOUBLE_FAULT_IST_INDEX);
        }
        idt
    };
}

/// Load the HALOS x86_64 IDT. Must be called after `gdt::init()`.
pub fn init() {
    IDT.load();
}

/// Common hardware fault-to-`FaultNotification` dispatcher.
///
/// If an [`ArmedExecContext`] is present, consumes it atomically (guaranteeing exact-once
/// stop semantics), constructs [`FaultNotification`], notifies any registered sink,
/// restores `CR3 = ctx.kernel_cr3`, and rewrites `stack_frame` to return to Ring-0
/// `(recover_rip, recover_rsp)`.
///
/// Returns `true` if handled & recovered, or `false` if this is an unhandled kernel fault.
fn dispatch_hardware_fault(
    stack_frame: &mut InterruptStackFrame,
    kind: FaultKind,
    cr2: u64,
    error_code: u64,
) -> bool {
    let ctx = match ARMED_CTX.lock().take() {
        Some(c) => c,
        None => return false,
    };

    let rip = stack_frame.instruction_pointer.as_u64();
    let from_ring3 = (stack_frame.code_segment.0 & 0x3) == 3;
    let notification = FaultNotification {
        pid: ctx.pid,
        epoch: ctx.epoch,
        fault: kind,
        instruction_pointer: rip,
        timestamp: read_tsc(),
    };

    *LAST_FAULT.lock() = Some(HardwareFaultRecord {
        notification,
        cr2,
        error_code,
        from_ring3,
    });
    FAULT_CAPTURED.store(true, Ordering::Release);

    let sink = *FAULT_SINK.lock();
    if let Some(sink) = sink {
        sink(notification);
    }

    // Restore kernel boot page table if we faulted under a process CR3.
    if ctx.kernel_cr3 != 0 {
        let frame = X86PhysFrame::containing_address(PhysAddr::new(ctx.kernel_cr3));
        unsafe {
            Cr3::write(frame, Cr3Flags::empty());
        }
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

extern "x86-interrupt" fn breakpoint_handler(_stack_frame: InterruptStackFrame) {
    BREAKPOINT_HITS.fetch_add(1, Ordering::AcqRel);
}

extern "x86-interrupt" fn invalid_opcode_handler(mut stack_frame: InterruptStackFrame) {
    if dispatch_hardware_fault(&mut stack_frame, FaultKind::IllegalInstruction, 0, 0) {
        return;
    }
    serial_panic_write(format_args!(
        "[FATAL #UD] Unhandled Invalid Opcode at RIP={:#x}\n{:#?}\n",
        stack_frame.instruction_pointer.as_u64(),
        stack_frame
    ));
    exit_qemu(QemuExitCode::Failed);
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}

extern "x86-interrupt" fn general_protection_handler(
    mut stack_frame: InterruptStackFrame,
    error_code: u64,
) {
    if dispatch_hardware_fault(
        &mut stack_frame,
        FaultKind::CapabilityViolation,
        0,
        error_code,
    ) {
        return;
    }
    serial_panic_write(format_args!(
        "[FATAL #GP] Unhandled General Protection Fault (err={:#x}) at RIP={:#x}\n{:#?}\n",
        error_code,
        stack_frame.instruction_pointer.as_u64(),
        stack_frame
    ));
    exit_qemu(QemuExitCode::Failed);
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}

extern "x86-interrupt" fn page_fault_handler(
    mut stack_frame: InterruptStackFrame,
    error_code: PageFaultErrorCode,
) {
    let cr2 = Cr2::read_raw();
    if dispatch_hardware_fault(&mut stack_frame, FaultKind::PageFault, cr2, error_code.bits()) {
        return;
    }
    serial_panic_write(format_args!(
        "[FATAL #PF] Unhandled Page Fault at CR2={:#x}, err={:?}, RIP={:#x}\n{:#?}\n",
        cr2,
        error_code,
        stack_frame.instruction_pointer.as_u64(),
        stack_frame
    ));
    exit_qemu(QemuExitCode::Failed);
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}

extern "x86-interrupt" fn double_fault_handler(
    stack_frame: InterruptStackFrame,
    error_code: u64,
) -> ! {
    serial_panic_write(format_args!(
        "[FATAL #DF] Double Fault (err={:#x})\n{:#?}\n",
        error_code,
        stack_frame
    ));
    exit_qemu(QemuExitCode::Failed);
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}
