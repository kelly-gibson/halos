//! x86_64 Global Descriptor Table (GDT), Task State Segment (TSS), and per-CPU MSR setup.
//!
//! GDT selector layout is strictly ordered for `SYSCALL` / `SYSRETQ` (`IA32_STAR`):
//! - `0x00`: Null descriptor
//! - `0x08`: Kernel 64-bit code (`DPL = 0`, RX) -> `KERNEL_CS = 0x08`
//! - `0x10`: Kernel 64-bit data (`DPL = 0`, RW) -> `KERNEL_SS = 0x10`
//! - `0x18`: User 64-bit data (`DPL = 3`, RW)   -> `USER_SS   = 0x1B`
//! - `0x20`: User 64-bit code (`DPL = 3`, RX)   -> `USER_CS   = 0x23`
//! - `0x28`: 64-bit TSS descriptor (16 bytes)
//!
//! With `IA32_STAR[47:32] = 0x08` and `IA32_STAR[63:48] = 0x10`:
//! - `SYSCALL` loads `CS = 0x08`, `SS = 0x10`
//! - `SYSRETQ` loads `CS = (0x10 + 16) | 3 = 0x23`, `SS = (0x10 + 8) | 3 = 0x1B`

use core::cell::UnsafeCell;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{Ordering, compiler_fence};
use lazy_static::lazy_static;
use x86_64::VirtAddr;
use x86_64::instructions::segmentation::{CS, DS, ES, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::registers::model_specific::Msr;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;

/// IST index 0 (`IST1`) reserved exclusively for `#DF` (Double Fault) stack.
pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;

/// Raw segment selectors verified against `IA32_STAR` at runtime during `init()`.
pub const KERNEL_CS_RAW: u16 = 0x08;
pub const KERNEL_SS_RAW: u16 = 0x10;
pub const USER_SS_RAW: u16 = 0x1B; // 0x18 | RPL 3
pub const USER_CS_RAW: u16 = 0x23; // 0x20 | RPL 3

const KERNEL_STACK_SIZE: usize = 64 * 1024;
const DOUBLE_FAULT_STACK_SIZE: usize = 32 * 1024;
const SYSCALL_STACK_SIZE: usize = 64 * 1024;

#[repr(align(16))]
struct AlignedStack<const N: usize>([u8; N]);

static mut RING0_RSP0_STACK: AlignedStack<KERNEL_STACK_SIZE> =
    AlignedStack([0u8; KERNEL_STACK_SIZE]);
static mut DOUBLE_FAULT_STACK: AlignedStack<DOUBLE_FAULT_STACK_SIZE> =
    AlignedStack([0u8; DOUBLE_FAULT_STACK_SIZE]);
static mut SYSCALL_KERNEL_STACK: AlignedStack<SYSCALL_STACK_SIZE> =
    AlignedStack([0u8; SYSCALL_STACK_SIZE]);

/// Per-CPU scratch block pointed to by `IA32_KERNEL_GS_BASE` for `swapgs` in `_halos_syscall_entry`.
///
/// Field offsets are ABI-fixed and referenced directly from assembly:
/// - offset `0`: `kernel_syscall_rsp`
/// - offset `8`: `user_rsp_scratch`
/// - offset `16`: `core_id`
#[repr(C, align(64))]
pub struct PerCpuData {
    pub kernel_syscall_rsp: u64,
    pub user_rsp_scratch: u64,
    pub core_id: u64,
}

static mut BSP_PER_CPU: PerCpuData = PerCpuData {
    kernel_syscall_rsp: 0,
    user_rsp_scratch: 0,
    core_id: 0,
};

#[derive(Copy, Clone, Debug)]
pub struct Selectors {
    pub kernel_code: SegmentSelector,
    pub kernel_data: SegmentSelector,
    pub user_data: SegmentSelector,
    pub user_code: SegmentSelector,
    pub tss: SegmentSelector,
}

struct SyncTss(UnsafeCell<TaskStateSegment>);

// SAFETY: Mutated only during single-core boot init or with IRQs masked via `set_rsp0`.
unsafe impl Sync for SyncTss {}

static TSS: SyncTss = SyncTss(UnsafeCell::new(TaskStateSegment::new()));

lazy_static! {
    static ref GDT: (GlobalDescriptorTable, Selectors) = {
        let mut gdt = GlobalDescriptorTable::new();
        let kernel_code = gdt.append(Descriptor::kernel_code_segment());
        let kernel_data = gdt.append(Descriptor::kernel_data_segment());
        let user_data = gdt.append(Descriptor::user_data_segment());
        let user_code = gdt.append(Descriptor::user_code_segment());
        let tss = gdt.append(unsafe { Descriptor::tss_segment_unchecked(TSS.0.get()) });
        (
            gdt,
            Selectors {
                kernel_code,
                kernel_data,
                user_data,
                user_code,
                tss,
            },
        )
    };
}

/// Update `TSS.RSP0` (Ring-3 -> Ring-0 interrupt/exception stack top) and return the previous value.
///
/// # Safety
/// Must be called with local interrupts masked (`IF = 0`), and `new_rsp0` must be a
/// 16-byte-aligned higher-half kernel stack top mapped in every active user `CR3`.
#[inline]
pub unsafe fn set_rsp0(new_rsp0: u64) -> u64 {
    debug_assert_eq!(new_rsp0 % 16, 0, "TSS RSP0 must be 16-byte aligned");
    unsafe {
        // TaskStateSegment is #[repr(C, packed(4))] (RSP0 at offset 4), so use
        // raw unaligned pointer reads/writes with compiler_fence (zero &mut TSS aliasing).
        let rsp0_ptr = addr_of_mut!((*TSS.0.get()).privilege_stack_table[0]);
        let prev = rsp0_ptr.read_unaligned().as_u64();
        rsp0_ptr.write_unaligned(VirtAddr::new(new_rsp0));
        compiler_fence(Ordering::SeqCst);
        prev
    }
}

/// Load the HALOS 64-bit GDT, reload segment registers + TSS, and program
/// `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE` / `IA32_TSC_AUX` for BSP (`core_id = 0`).
pub fn init() -> Selectors {
    unsafe {
        let rsp0_top = {
            let start = addr_of!(RING0_RSP0_STACK.0) as u64;
            VirtAddr::new((start + KERNEL_STACK_SIZE as u64) & !0xFu64)
        };
        let df_top = {
            let start = addr_of!(DOUBLE_FAULT_STACK.0) as u64;
            VirtAddr::new((start + DOUBLE_FAULT_STACK_SIZE as u64) & !0xFu64)
        };
        let rsp0_ptr = addr_of_mut!((*TSS.0.get()).privilege_stack_table[0]);
        let ist_ptr =
            addr_of_mut!((*TSS.0.get()).interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize]);
        rsp0_ptr.write_unaligned(rsp0_top);
        ist_ptr.write_unaligned(df_top);
        compiler_fence(Ordering::SeqCst);
    }

    GDT.0.load();
    let sel = GDT.1;

    assert_eq!(sel.kernel_code.0, KERNEL_CS_RAW, "KERNEL_CS selector mismatch");
    assert_eq!(sel.kernel_data.0, KERNEL_SS_RAW, "KERNEL_SS selector mismatch");
    assert_eq!(sel.user_data.0, USER_SS_RAW, "USER_SS selector mismatch");
    assert_eq!(sel.user_code.0, USER_CS_RAW, "USER_CS selector mismatch");

    unsafe {
        CS::set_reg(sel.kernel_code);
        SS::set_reg(sel.kernel_data);
        DS::set_reg(sel.kernel_data);
        ES::set_reg(sel.kernel_data);
        load_tss(sel.tss);

        let syscall_top =
            ((addr_of!(SYSCALL_KERNEL_STACK.0) as u64) + SYSCALL_STACK_SIZE as u64) & !0xFu64;
        let per_cpu_ptr = core::ptr::addr_of_mut!(BSP_PER_CPU);
        (*per_cpu_ptr).kernel_syscall_rsp = syscall_top;
        (*per_cpu_ptr).user_rsp_scratch = 0;
        (*per_cpu_ptr).core_id = 0;

        // IA32_GS_BASE = 0 (user GS when in Ring 3); IA32_KERNEL_GS_BASE = &BSP_PER_CPU
        // so `swapgs` on SYSCALL entry activates BSP_PER_CPU.
        let mut gs_base = Msr::new(0xC000_0101);
        let mut kernel_gs_base = Msr::new(0xC000_0102);
        let mut tsc_aux = Msr::new(0xC000_0103);
        gs_base.write(0);
        kernel_gs_base.write(per_cpu_ptr as u64);
        // IA32_TSC_AUX = 0 (BSP core_id for RDPID / RDTSCP)
        tsc_aux.write(0);
    }

    sel
}
