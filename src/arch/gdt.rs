//! Per-CPU x86_64 Global Descriptor Table (GDT), Task State Segment (TSS), and MSR setup.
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
//!
//! Each CPU core `0..MAX_CPUS` owns an independent cacheline-aligned [`PerCpuData`],
//! [`TaskStateSegment`], and [`GlobalDescriptorTable`] slot, with `IA32_TSC_AUX`
//! programmed to `core_id` so `RDTSCP` (`active_core_id()` / `crate::arch::core_id()`)
//! identifies the executing core in O(1) without touching memory.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{Ordering, compiler_fence};
use x86_64::VirtAddr;
use x86_64::instructions::segmentation::{CS, DS, ES, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::registers::model_specific::Msr;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;

use crate::arch::acpi::MAX_CPUS;

/// IST index 0 (`IST1`) reserved exclusively for `#DF` (Double Fault) stack.
pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;

/// Raw segment selectors verified against `IA32_STAR` at runtime during `init()` / `init_ap()`.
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
/// - offset `24`: `apic_id`
#[repr(C, align(64))]
pub struct PerCpuData {
    pub kernel_syscall_rsp: u64,
    pub user_rsp_scratch: u64,
    pub core_id: u64,
    pub apic_id: u32,
    pub _pad: u32,
}

impl PerCpuData {
    const fn new_zeroed() -> Self {
        Self {
            kernel_syscall_rsp: 0,
            user_rsp_scratch: 0,
            core_id: 0,
            apic_id: 0,
            _pad: 0,
        }
    }
}

#[repr(align(64))]
struct SyncPerCpu(UnsafeCell<PerCpuData>);

// SAFETY: Slot `core_id` is initialized and mutated exclusively by CPU `core_id`.
unsafe impl Sync for SyncPerCpu {}

#[repr(align(64))]
struct SyncTss(UnsafeCell<TaskStateSegment>);

// SAFETY: Slot `core_id` is initialized by CPU `core_id` and mutated only with local IRQs masked.
unsafe impl Sync for SyncTss {}

#[repr(align(64))]
struct SyncGdt(UnsafeCell<GlobalDescriptorTable>);

// SAFETY: Slot `core_id` is written once by CPU `core_id` before `lgdt` and immutable thereafter.
unsafe impl Sync for SyncGdt {}

static PER_CPU: [SyncPerCpu; MAX_CPUS] =
    [const { SyncPerCpu(UnsafeCell::new(PerCpuData::new_zeroed())) }; MAX_CPUS];
static TSS_TABLE: [SyncTss; MAX_CPUS] =
    [const { SyncTss(UnsafeCell::new(TaskStateSegment::new())) }; MAX_CPUS];
static GDT_TABLE: [SyncGdt; MAX_CPUS] =
    [const { SyncGdt(UnsafeCell::new(GlobalDescriptorTable::new())) }; MAX_CPUS];

#[derive(Copy, Clone, Debug)]
pub struct Selectors {
    pub kernel_code: SegmentSelector,
    pub kernel_data: SegmentSelector,
    pub user_data: SegmentSelector,
    pub user_code: SegmentSelector,
    pub tss: SegmentSelector,
}

/// Return the logical core ID of the executing CPU by reading `IA32_TSC_AUX` via `RDTSCP`
/// (delegating directly to [`crate::arch::core_id`]).
#[inline]
pub fn active_core_id() -> usize {
    crate::arch::core_id()
}

/// Verify `CPUID.(EAX=0x8000_0001):EDX[27]` (`RDTSCP`) is supported before
/// programming `IA32_TSC_AUX` (`[MF-5]`).
fn assert_rdtscp_supported() {
    let max_ext: u32;
    let ext_edx: u32;
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 0x8000_0000u32 => max_ext,
            out("ecx") _,
            out("edx") _,
            options(nomem, preserves_flags),
        );
    }
    assert!(
        max_ext >= 0x8000_0001,
        "CPU lacks extended CPUID leaf 0x8000_0001 (RDTSCP unavailable)"
    );
    unsafe {
        asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 0x8000_0001u32 => _,
            out("ecx") _,
            out("edx") ext_edx,
            options(nomem, preserves_flags),
        );
    }
    assert!(
        (ext_edx & (1 << 27)) != 0,
        "CPU lacks RDTSCP support (CPUID.80000001h:EDX[27] == 0)"
    );
}

/// Record the BSP's hardware Local APIC ID into `PER_CPU[0]` once LAPIC MMIO is mapped.
pub fn set_bsp_apic_id(apic_id: u32) {
    unsafe {
        let ptr = addr_of_mut!((*PER_CPU[0].0.get()).apic_id);
        ptr.write(apic_id);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Update the executing core's `TSS.RSP0` (Ring-3 -> Ring-0 interrupt/exception stack top)
/// and return the previous value.
///
/// # Safety
/// Must be called with local interrupts masked (`IF = 0`), and `new_rsp0` must be a
/// 16-byte-aligned higher-half kernel stack top mapped in every active user `CR3`.
#[inline]
pub unsafe fn set_rsp0(new_rsp0: u64) -> u64 {
    debug_assert_eq!(new_rsp0 % 16, 0, "TSS RSP0 must be 16-byte aligned");
    let core_id = active_core_id();
    assert!(core_id < MAX_CPUS, "active_core_id out of bounds");
    unsafe {
        // TaskStateSegment is #[repr(C, packed(4))] (RSP0 at offset 4), so use
        // raw unaligned pointer reads/writes with compiler_fence (zero &mut TSS aliasing).
        let rsp0_ptr = addr_of_mut!((*TSS_TABLE[core_id].0.get()).privilege_stack_table[0]);
        let prev = rsp0_ptr.read_unaligned().as_u64();
        rsp0_ptr.write_unaligned(VirtAddr::new(new_rsp0));
        compiler_fence(Ordering::SeqCst);
        prev
    }
}

/// Common per-CPU GDT, TSS, segment register, and MSR bring-up for core `core_id`.
///
/// # Safety
/// Must be called at most once per `core_id`, executing on CPU `core_id`, with
/// valid 16-byte-aligned higher-half stack tops.
unsafe fn init_cpu_slot(
    core_id: usize,
    apic_id: u32,
    rsp0_top: u64,
    df_ist_top: u64,
    syscall_rsp_top: u64,
) -> Selectors {
    assert!(core_id < MAX_CPUS, "core_id {core_id} exceeds MAX_CPUS");
    assert_eq!(rsp0_top % 16, 0, "RSP0 top must be 16-byte aligned");
    assert_eq!(df_ist_top % 16, 0, "DF IST top must be 16-byte aligned");
    assert_eq!(
        syscall_rsp_top % 16,
        0,
        "SYSCALL RSP top must be 16-byte aligned"
    );

    let sel = unsafe {
        let tss_ptr = TSS_TABLE[core_id].0.get();
        let rsp0_ptr = addr_of_mut!((*tss_ptr).privilege_stack_table[0]);
        let ist_ptr =
            addr_of_mut!((*tss_ptr).interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize]);
        rsp0_ptr.write_unaligned(VirtAddr::new(rsp0_top));
        ist_ptr.write_unaligned(VirtAddr::new(df_ist_top));
        compiler_fence(Ordering::SeqCst);

        let mut gdt = GlobalDescriptorTable::new();
        let kernel_code = gdt.append(Descriptor::kernel_code_segment());
        let kernel_data = gdt.append(Descriptor::kernel_data_segment());
        let user_data = gdt.append(Descriptor::user_data_segment());
        let user_code = gdt.append(Descriptor::user_code_segment());
        let tss = gdt.append(Descriptor::tss_segment_unchecked(tss_ptr));

        let gdt_ptr = GDT_TABLE[core_id].0.get();
        gdt_ptr.write(gdt);
        compiler_fence(Ordering::SeqCst);
        (*gdt_ptr).load_unsafe();

        Selectors {
            kernel_code,
            kernel_data,
            user_data,
            user_code,
            tss,
        }
    };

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

        let per_cpu_ptr = PER_CPU[core_id].0.get();
        addr_of_mut!((*per_cpu_ptr).kernel_syscall_rsp).write(syscall_rsp_top);
        addr_of_mut!((*per_cpu_ptr).user_rsp_scratch).write(0);
        addr_of_mut!((*per_cpu_ptr).core_id).write(core_id as u64);
        addr_of_mut!((*per_cpu_ptr).apic_id).write(apic_id);
        compiler_fence(Ordering::SeqCst);

        // IA32_GS_BASE = 0 (user GS when in Ring 3); IA32_KERNEL_GS_BASE = &PER_CPU[core_id]
        // so `swapgs` on SYSCALL entry activates this core's PerCpuData.
        let mut gs_base = Msr::new(0xC000_0101);
        let mut kernel_gs_base = Msr::new(0xC000_0102);
        let mut tsc_aux = Msr::new(0xC000_0103);
        gs_base.write(0);
        kernel_gs_base.write(per_cpu_ptr as u64);
        // IA32_TSC_AUX = core_id for RDTSCP / RDPID (crate::arch::core_id() & halos_kmem::core_id()).
        tsc_aux.write(core_id as u64);
    }

    sel
}

/// Load the HALOS 64-bit GDT, reload segment registers + TSS, and program
/// `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE` / `IA32_TSC_AUX` for BSP (`core_id = 0`).
pub fn init() -> Selectors {
    assert_rdtscp_supported();
    // SAFETY: Called once on BSP (`core_id = 0`) during single-core bring-up.
    unsafe {
        let rsp0_top =
            ((addr_of!(RING0_RSP0_STACK.0) as u64) + KERNEL_STACK_SIZE as u64) & !0xFu64;
        let df_top =
            ((addr_of!(DOUBLE_FAULT_STACK.0) as u64) + DOUBLE_FAULT_STACK_SIZE as u64) & !0xFu64;
        let syscall_top =
            ((addr_of!(SYSCALL_KERNEL_STACK.0) as u64) + SYSCALL_STACK_SIZE as u64) & !0xFu64;
        init_cpu_slot(0, 0, rsp0_top, df_top, syscall_top)
    }
}

/// Initialize per-AP GDT, TSS, segment registers, `IA32_GS_BASE`, `IA32_KERNEL_GS_BASE`,
/// and `IA32_TSC_AUX = core_id` for Application Processor `core_id` (`1..MAX_CPUS`).
///
/// # Safety
/// Must be called once on AP `core_id` with valid 16-byte-aligned higher-half
/// guard-bounded stack tops mapped in `master_pml4`.
pub unsafe fn init_ap(
    core_id: usize,
    apic_id: u32,
    rsp0_top: u64,
    df_ist_top: u64,
    syscall_rsp_top: u64,
) -> Selectors {
    assert!(core_id > 0 && core_id < MAX_CPUS, "invalid AP core_id");
    unsafe { init_cpu_slot(core_id, apic_id, rsp0_top, df_ist_top, syscall_rsp_top) }
}
