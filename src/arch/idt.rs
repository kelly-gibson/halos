//! Unified x86_64 Interrupt Descriptor Table (IDT) with CPL-aware `SWAPGS`,
//! canonical [`TrapFrame`] dispatch, and zero single-core `ARMED_CTX` / `LAST_FAULT`
//! globals (`HALOS-DESIGN-OVERVIEW §3.2`, `ARCH-QA-LOG QA-017`).
//!
//! Every exception, LAPIC timer (`0x20`), TLB shootdown IPI (`0x40`), and work-wake
//! IPI (`0x41`) pushes the exact 176-byte [`TrapFrame`], tests `(saved_cs & 3) == 3`
//! before executing `swapgs` on both entry and exit, and routes through
//! [`halos_trap_entry`]. `#DF` (vector 8) runs on each CPU's dedicated `IST1` stack.

use core::arch::{asm, global_asm};
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};
use halos_abi::{FaultKind, FaultNotification, IO_IRQ_VECTOR_MAX, IO_IRQ_VECTOR_MIN};
use lazy_static::lazy_static;
use x86_64::VirtAddr;
use x86_64::registers::control::Cr2;
use x86_64::structures::idt::{Entry, HandlerFunc, InterruptDescriptorTable};

use crate::arch::apic;
use crate::arch::context::{
    FORBIDDEN_USER_RFLAGS_MASK, TRAP_VECTOR_SYSCALL, TrapFrame, USER_PREEMPT_RFLAGS,
};
use crate::arch::gdt::DOUBLE_FAULT_IST_INDEX;
use crate::arch::iommu;
use crate::arch::percpu;
use crate::arch::tlb;
use crate::serial::serial_panic_write;
use crate::{QemuExitCode, exit_qemu};

/// Diagnostic hardware fault record captured when Ring 3 triggers an architectural exception.
#[derive(Copy, Clone, Debug)]
pub struct HardwareFaultRecord {
    pub notification: FaultNotification,
    pub cr2: u64,
    pub error_code: u64,
    pub from_ring3: bool,
}

static BREAKPOINT_HITS: AtomicU64 = AtomicU64::new(0);

/// Read the hardware timestamp counter (`RDTSC`).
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

/// Returns how many `#BP` breakpoint traps have fired since boot.
#[inline]
pub fn breakpoint_hits() -> u64 {
    BREAKPOINT_HITS.load(Ordering::Acquire)
}

fn fatal_halt(args: core::fmt::Arguments) -> ! {
    serial_panic_write(args);
    exit_qemu(QemuExitCode::Failed);
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}

/// Map an x86_64 exception vector (`0..32`) to its HALOS [`FaultKind`] and short diagnostic tag.
#[inline]
fn exception_kind_and_tag(vector: u64) -> (FaultKind, &'static str) {
    match vector {
        0 => (FaultKind::IllegalInstruction, "#DE"),
        1 => (FaultKind::CapabilityViolation, "#DB"),
        2 => (FaultKind::CapabilityViolation, "NMI"),
        3 => (FaultKind::IllegalInstruction, "#BP"),
        4 => (FaultKind::IllegalInstruction, "#OF"),
        5 => (FaultKind::IllegalInstruction, "#BR"),
        6 => (FaultKind::IllegalInstruction, "#UD"),
        7 => (FaultKind::IllegalInstruction, "#NM"),
        10 => (FaultKind::CapabilityViolation, "#TS"),
        11 => (FaultKind::CapabilityViolation, "#NP"),
        12 => (FaultKind::CapabilityViolation, "#SS"),
        13 => (FaultKind::CapabilityViolation, "#GP"),
        14 => (FaultKind::PageFault, "#PF"),
        16 => (FaultKind::IllegalInstruction, "#MF"),
        17 => (FaultKind::CapabilityViolation, "#AC"),
        18 => (FaultKind::CapabilityViolation, "#MC"),
        19 => (FaultKind::IllegalInstruction, "#XM"),
        20 => (FaultKind::CapabilityViolation, "#VE"),
        21 => (FaultKind::CapabilityViolation, "#CP"),
        28 => (FaultKind::CapabilityViolation, "#HV"),
        29 => (FaultKind::CapabilityViolation, "#VC"),
        30 => (FaultKind::CapabilityViolation, "#SX"),
        _ => (FaultKind::CapabilityViolation, "#EXC"),
    }
}

/// Unified Rust trap entry point invoked by BOTH `_halos_syscall_entry` (`vector == 0x100`)
/// and EVERY IDT vector (`0..=0xFF`, excluding `#DF` and spurious IRQs).
///
/// Preconditions guaranteed by assembly entry:
/// - `IF = 0` (interrupt gate or `SYSCALL` `IA32_FMASK`), `DF = 0` (`cld`), `AC = 0` (`clac` / `FMASK`).
/// - `IA32_GS_BASE == &PER_CPU[core_id]` (via CPL-aware `SWAPGS`).
/// - `tf` is 16-byte aligned and matches `TrapFrame` (`176` bytes).
#[unsafe(no_mangle)]
pub extern "C" fn halos_trap_entry(tf: &mut TrapFrame) {
    let cpu = percpu::current();

    match tf.vector {
        TRAP_VECTOR_SYSCALL => {
            crate::arch::syscall::record_syscall();
            crate::kernel::scheduler::handle_syscall_trap(cpu, tf);
        }
        v if v == apic::IPI_TLB_SHOOTDOWN_VECTOR as u64 => {
            tlb::service_pending_if_needed();
            apic::eoi();
        }
        v if v == apic::IPI_WORK_WAKE_VECTOR as u64 => {
            apic::eoi();
            // QA-028 §3 Case B: asynchronous DMA fault isolation preempts even
            // `StacklessPolling` safely (`handle_ring3_fault_common` ungrafts CorePollStack).
            if tf.is_from_ring3() && cpu.async_fault_pending.load(Ordering::Acquire) {
                crate::kernel::scheduler::handle_pending_async_fault_trap(cpu, tf);
            }
            // If a Ring-3 process was interrupted and another core requested eviction
            // (`pending_teardown` or scheduler stop), preempt immediately (`QA-017` rule 2),
            // EXCEPT while executing a non-preemptible `StacklessPolling` poll (`QA-020` rule 3)!
            if tf.is_from_ring3()
                && !cpu.is_in_stackless_poll()
                && cpu.resched_pending.swap(false, Ordering::AcqRel)
            {
                crate::kernel::scheduler::handle_preempt_trap(cpu, tf);
            }
        }
        v if v == iommu::IOMMU_FAULT_VECTOR as u64 => {
            crate::kernel::scheduler::handle_iommu_fault_trap(cpu, tf);
        }
        v if (IO_IRQ_VECTOR_MIN as u64..=IO_IRQ_VECTOR_MAX as u64).contains(&v) => {
            crate::kernel::irq::handle_device_irq_vector(v as u8);
        }
        v if v == apic::TIMER_IRQ_VECTOR as u64 => {
            apic::eoi();
            if tf.is_from_ring3() {
                if cpu.async_fault_pending.load(Ordering::Acquire) {
                    crate::kernel::scheduler::handle_pending_async_fault_trap(cpu, tf);
                }
                if cpu.is_in_stackless_poll() {
                    // Authoritative xAPIC one-shot PollTimeout watchdog (`QA-020` rule 1).
                    let remaining = apic::timer_current_count();
                    if remaining == 0 {
                        crate::kernel::scheduler::handle_stackless_poll_timeout_trap(cpu, tf);
                    } else {
                        apic::arm_timer_oneshot(remaining);
                    }
                } else {
                    crate::kernel::scheduler::handle_preempt_trap(cpu, tf);
                }
            }
        }
        3 => {
            if tf.is_from_ring3() {
                crate::kernel::scheduler::handle_ring3_exception_trap(
                    cpu,
                    tf,
                    FaultKind::IllegalInstruction,
                    0,
                    tf.error_code,
                );
            }
            // `#BP` Breakpoint trap (used by IDT self-test from CPL=0).
            BREAKPOINT_HITS.fetch_add(1, Ordering::AcqRel);
        }
        8 => {
            fatal_halt(format_args!(
                "[FATAL #DF] Double Fault on core {} (err={:#x}, RIP={:#x}, CS={:#x}, RSP={:#x})\n",
                cpu.core_id, tf.error_code, tf.rip, tf.cs, tf.rsp
            ));
        }
        v => {
            let (kind, tag) = exception_kind_and_tag(v);
            let cr2 = if v == 14 { Cr2::read_raw() } else { 0 };
            if tf.is_from_ring3() {
                crate::kernel::scheduler::handle_ring3_exception_trap(
                    cpu,
                    tf,
                    kind,
                    cr2,
                    tf.error_code,
                );
            }
            fatal_halt(format_args!(
                "[FATAL {}] Unhandled Ring-0 exception on core {} (vec={}, err={:#x}, CR2={:#x}, RIP={:#x}, CS={:#x}, RSP={:#x})\n",
                tag, cpu.core_id, v, tf.error_code, cr2, tf.rip, tf.cs, tf.rsp
            ));
        }
    }

    // Scrub forbidden Ring-3 RFLAGS (TF, AC, NT, IOPL, RF, VM) and enforce canonical
    // `IF | 0x2` on EVERY trap exit back to CPL=3 (`Audit A-1.3`).
    if tf.is_from_ring3() {
        tf.rflags = (tf.rflags & !FORBIDDEN_USER_RFLAGS_MASK) | USER_PREEMPT_RFLAGS;
    }
}

const _: () = assert!(
    size_of::<InterruptDescriptorTable>() == 256 * size_of::<Entry<HandlerFunc>>(),
    "IDT layout must be 256 contiguous 16-byte descriptors"
);

unsafe extern "C" {
    fn _halos_isr_0();
    fn _halos_isr_1();
    fn _halos_isr_2();
    fn _halos_isr_3();
    fn _halos_isr_4();
    fn _halos_isr_5();
    fn _halos_isr_6();
    fn _halos_isr_7();
    fn _halos_isr_8();
    fn _halos_isr_9();
    fn _halos_isr_10();
    fn _halos_isr_11();
    fn _halos_isr_12();
    fn _halos_isr_13();
    fn _halos_isr_14();
    fn _halos_isr_15();
    fn _halos_isr_16();
    fn _halos_isr_17();
    fn _halos_isr_18();
    fn _halos_isr_19();
    fn _halos_isr_20();
    fn _halos_isr_21();
    fn _halos_isr_22();
    fn _halos_isr_23();
    fn _halos_isr_24();
    fn _halos_isr_25();
    fn _halos_isr_26();
    fn _halos_isr_27();
    fn _halos_isr_28();
    fn _halos_isr_29();
    fn _halos_isr_30();
    fn _halos_isr_31();
    fn _halos_isr_0x20();
    fn _halos_isr_0x40();
    fn _halos_isr_0x41();
    fn _halos_isr_0x42();
    static _halos_irq_stub_table: [u64; 144];
    fn _halos_spurious_irq_entry();
}

#[inline]
fn fn_addr(f: unsafe extern "C" fn()) -> VirtAddr {
    VirtAddr::new(f as *const () as usize as u64)
}

/// Populate a reserved architectural exception slot (`0..32`) that `x86_64::InterruptDescriptorTable`
/// keeps private, ensuring every vector `0..32` has a valid `PRESENT = 1` gate (`Audit A-1.3`).
unsafe fn set_reserved_exception_gate(
    idt: &mut InterruptDescriptorTable,
    vector: usize,
    handler: unsafe extern "C" fn(),
) {
    assert!(vector < 32, "reserved exception vector must be in 0..32");
    let entries = (&raw mut *idt).cast::<Entry<HandlerFunc>>();
    unsafe {
        (*entries.add(vector)).set_handler_addr(fn_addr(handler));
    }
}

lazy_static! {
    static ref IDT: InterruptDescriptorTable = {
        let mut idt = InterruptDescriptorTable::new();
        unsafe {
            idt.divide_error.set_handler_addr(fn_addr(_halos_isr_0));
            idt.debug.set_handler_addr(fn_addr(_halos_isr_1));
            idt.non_maskable_interrupt
                .set_handler_addr(fn_addr(_halos_isr_2));
            idt.breakpoint.set_handler_addr(fn_addr(_halos_isr_3));
            idt.overflow.set_handler_addr(fn_addr(_halos_isr_4));
            idt.bound_range_exceeded
                .set_handler_addr(fn_addr(_halos_isr_5));
            idt.invalid_opcode.set_handler_addr(fn_addr(_halos_isr_6));
            idt.device_not_available
                .set_handler_addr(fn_addr(_halos_isr_7));
            idt.double_fault
                .set_handler_addr(fn_addr(_halos_isr_8))
                .set_stack_index(DOUBLE_FAULT_IST_INDEX);
            set_reserved_exception_gate(&mut idt, 9, _halos_isr_9);
            idt.invalid_tss.set_handler_addr(fn_addr(_halos_isr_10));
            idt.segment_not_present
                .set_handler_addr(fn_addr(_halos_isr_11));
            idt.stack_segment_fault
                .set_handler_addr(fn_addr(_halos_isr_12));
            idt.general_protection_fault
                .set_handler_addr(fn_addr(_halos_isr_13));
            idt.page_fault.set_handler_addr(fn_addr(_halos_isr_14));
            set_reserved_exception_gate(&mut idt, 15, _halos_isr_15);
            idt.x87_floating_point
                .set_handler_addr(fn_addr(_halos_isr_16));
            idt.alignment_check.set_handler_addr(fn_addr(_halos_isr_17));
            idt.machine_check.set_handler_addr(fn_addr(_halos_isr_18));
            idt.simd_floating_point
                .set_handler_addr(fn_addr(_halos_isr_19));
            idt.virtualization.set_handler_addr(fn_addr(_halos_isr_20));
            idt.cp_protection_exception
                .set_handler_addr(fn_addr(_halos_isr_21));
            set_reserved_exception_gate(&mut idt, 22, _halos_isr_22);
            set_reserved_exception_gate(&mut idt, 23, _halos_isr_23);
            set_reserved_exception_gate(&mut idt, 24, _halos_isr_24);
            set_reserved_exception_gate(&mut idt, 25, _halos_isr_25);
            set_reserved_exception_gate(&mut idt, 26, _halos_isr_26);
            set_reserved_exception_gate(&mut idt, 27, _halos_isr_27);
            idt.hv_injection_exception
                .set_handler_addr(fn_addr(_halos_isr_28));
            idt.vmm_communication_exception
                .set_handler_addr(fn_addr(_halos_isr_29));
            idt.security_exception
                .set_handler_addr(fn_addr(_halos_isr_30));
            set_reserved_exception_gate(&mut idt, 31, _halos_isr_31);

            idt[apic::TIMER_IRQ_VECTOR].set_handler_addr(fn_addr(_halos_isr_0x20));
            idt[apic::IPI_TLB_SHOOTDOWN_VECTOR].set_handler_addr(fn_addr(_halos_isr_0x40));
            idt[apic::IPI_WORK_WAKE_VECTOR].set_handler_addr(fn_addr(_halos_isr_0x41));
            idt[iommu::IOMMU_FAULT_VECTOR].set_handler_addr(fn_addr(_halos_isr_0x42));
            for (i, &stub_addr) in _halos_irq_stub_table.iter().enumerate() {
                let vec = IO_IRQ_VECTOR_MIN + (i as u8);
                idt[vec].set_handler_addr(VirtAddr::new(stub_addr));
            }
            idt[apic::SPURIOUS_IRQ_VECTOR].set_handler_addr(fn_addr(_halos_spurious_irq_entry));
            idt[apic::LEGACY_PIC1_SPURIOUS_VECTOR]
                .set_handler_addr(fn_addr(_halos_spurious_irq_entry));
            idt[apic::LEGACY_PIC2_SPURIOUS_VECTOR]
                .set_handler_addr(fn_addr(_halos_spurious_irq_entry));
        }
        idt
    };
}

/// Load the shared HALOS x86_64 IDT on the calling CPU. Must be called after `gdt::init()` / `gdt::init_ap()`.
pub fn init() {
    IDT.load();
}

global_asm!(
    r#"
.section .text

.macro HALOS_ISR_NOERR vec, name
.global \name
.balign 16
\name:
    push 0
    push \vec
    jmp _halos_idt_common
.endm

.macro HALOS_ISR_ERR vec, name
.global \name
.balign 16
\name:
    push \vec
    jmp _halos_idt_common
.endm

HALOS_ISR_NOERR 0,    _halos_isr_0
HALOS_ISR_NOERR 1,    _halos_isr_1
HALOS_ISR_NOERR 2,    _halos_isr_2
HALOS_ISR_NOERR 3,    _halos_isr_3
HALOS_ISR_NOERR 4,    _halos_isr_4
HALOS_ISR_NOERR 5,    _halos_isr_5
HALOS_ISR_NOERR 6,    _halos_isr_6
HALOS_ISR_NOERR 7,    _halos_isr_7
HALOS_ISR_ERR   8,    _halos_isr_8
HALOS_ISR_NOERR 9,    _halos_isr_9
HALOS_ISR_ERR   10,   _halos_isr_10
HALOS_ISR_ERR   11,   _halos_isr_11
HALOS_ISR_ERR   12,   _halos_isr_12
HALOS_ISR_ERR   13,   _halos_isr_13
HALOS_ISR_ERR   14,   _halos_isr_14
HALOS_ISR_NOERR 15,   _halos_isr_15
HALOS_ISR_NOERR 16,   _halos_isr_16
HALOS_ISR_ERR   17,   _halos_isr_17
HALOS_ISR_NOERR 18,   _halos_isr_18
HALOS_ISR_NOERR 19,   _halos_isr_19
HALOS_ISR_NOERR 20,   _halos_isr_20
HALOS_ISR_ERR   21,   _halos_isr_21
HALOS_ISR_NOERR 22,   _halos_isr_22
HALOS_ISR_NOERR 23,   _halos_isr_23
HALOS_ISR_NOERR 24,   _halos_isr_24
HALOS_ISR_NOERR 25,   _halos_isr_25
HALOS_ISR_NOERR 26,   _halos_isr_26
HALOS_ISR_NOERR 27,   _halos_isr_27
HALOS_ISR_NOERR 28,   _halos_isr_28
HALOS_ISR_ERR   29,   _halos_isr_29
HALOS_ISR_ERR   30,   _halos_isr_30
HALOS_ISR_NOERR 31,   _halos_isr_31
HALOS_ISR_NOERR 0x20, _halos_isr_0x20
HALOS_ISR_NOERR 0x40, _halos_isr_0x40
HALOS_ISR_NOERR 0x41, _halos_isr_0x41
HALOS_ISR_NOERR 0x42, _halos_isr_0x42

.irp hi, 5,6,7,8,9,a,b,c,d
  .irp lo, 0,1,2,3,4,5,6,7,8,9,a,b,c,d,e,f
    HALOS_ISR_NOERR 0x\hi\lo, _halos_isr_0x\hi\lo
  .endr
.endr

.section .rodata
.global _halos_irq_stub_table
.balign 8
_halos_irq_stub_table:
.irp hi, 5,6,7,8,9,a,b,c,d
  .irp lo, 0,1,2,3,4,5,6,7,8,9,a,b,c,d,e,f
    .quad _halos_isr_0x\hi\lo
  .endr
.endr
.section .text

/*
 * _halos_idt_common:
 * Unified IDT entry pushing 15 GPRs above [vector, error_code, rip, cs, rflags, rsp, ss]
 * to form a 16-byte-aligned 176-byte TrapFrame, executing CPL-aware SWAPGS on entry
 * and exit (`QA-017` rule 3).
 */
.balign 16
_halos_idt_common:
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
    je 1f
    clac
1:
    /* Test (TrapFrame.cs & 3) == 3 before SWAPGS on entry */
    test qword ptr [rsp + 0x90], 3
    jz 2f
    swapgs
2:
    mov rdi, rsp
    call halos_trap_entry

.global _halos_trap_exit
.balign 16
_halos_trap_exit:
    /* Test (TrapFrame.cs & 3) == 3 before RFLAGS scrub + MDS VERW + SWAPGS on exit */
    test qword ptr [rsp + 0x90], 3
    jz 4f
    /* Strip TF, IOPL, NT, RF, VM, AC (0x77100) and enforce IF | 0x2 (0x0202) (`Audit A-1.3`) */
    and qword ptr [rsp + 0x98], -0x77101
    or  qword ptr [rsp + 0x98], 0x0202
    cmp qword ptr [rip + HALOS_MD_CLEAR_ENABLED], 0
    je 3f
    verw word ptr [rip + HALOS_MDS_VERW_SELECTOR]
3:
    swapgs
4:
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
    add rsp, 16
    iretq

/*
 * _halos_spurious_irq_entry (0xFF, 0x37, 0x3F):
 * Per Intel SDM Vol. 3A §10.9, spurious interrupts MUST NOT send EOI.
 * Executes zero Ring-0 memory loads/stores (never touches kernel data or secrets),
 * so an MDS VERW buffer clear is unnecessary before IRETQ (`NIT-1`).
 */
.global _halos_spurious_irq_entry
.balign 16
_halos_spurious_irq_entry:
    iretq
"#
);
