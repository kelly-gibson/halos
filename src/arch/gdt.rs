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
//! Each CPU core `0..MAX_CPUS` owns an independent cacheline-aligned
//! [`crate::arch::percpu::PerCpu`], [`TaskStateSegment`], and
//! [`GlobalDescriptorTable`] slot, with:
//! - `IA32_GS_BASE        = &PER_CPU[core_id]` (active in Ring 0; `QA-017` rule 3)
//! - `IA32_KERNEL_GS_BASE = 0` (swapped into `GS_BASE` on Ring-3 return via `SWAPGS`)
//! - `IA32_TSC_AUX        = core_id` (so `RDTSCP` / `crate::arch::core_id()` runs in $O(1)$)
//! - `TSS.RSP0            = PerCpu[core_id].kernel_rsp` (unified Ring-0 trap/syscall stack)
//! - `TSS.IST1            = dedicated #DF stack` (strictly distinct from `kernel_rsp`)

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ptr::{addr_of, addr_of_mut};
use core::sync::atomic::{AtomicU32, Ordering, compiler_fence};
use x86_64::VirtAddr;
use x86_64::instructions::segmentation::{CS, DS, ES, SS, Segment};
use x86_64::instructions::tables::load_tss;
use x86_64::registers::model_specific::Msr;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;

use crate::arch::acpi::MAX_CPUS;
use crate::arch::percpu;

/// IST index 0 (`IST1`) reserved exclusively for `#DF` (Double Fault) stack.
pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;

/// Raw segment selectors verified against `IA32_STAR` at runtime during `init()` / `init_ap()`.
pub const KERNEL_CS_RAW: u16 = 0x08;
pub const KERNEL_SS_RAW: u16 = 0x10;
pub const USER_SS_RAW: u16 = 0x1B; // 0x18 | RPL 3
pub const USER_CS_RAW: u16 = 0x23; // 0x20 | RPL 3

const EARLY_BSP_KERNEL_STACK_SIZE: usize = 64 * 1024;
const DOUBLE_FAULT_STACK_SIZE: usize = 32 * 1024;

#[repr(align(16))]
struct AlignedStack<const N: usize>([u8; N]);

static mut EARLY_BSP_RING0_STACK: AlignedStack<EARLY_BSP_KERNEL_STACK_SIZE> =
    AlignedStack([0u8; EARLY_BSP_KERNEL_STACK_SIZE]);
static mut BSP_DOUBLE_FAULT_STACK: AlignedStack<DOUBLE_FAULT_STACK_SIZE> =
    AlignedStack([0u8; DOUBLE_FAULT_STACK_SIZE]);

#[repr(align(64))]
struct SyncTss(UnsafeCell<TaskStateSegment>);

// SAFETY: Slot `core_id` is initialized by CPU `core_id` and mutated only with local IRQs masked.
unsafe impl Sync for SyncTss {}

#[repr(align(64))]
struct SyncGdt(UnsafeCell<GlobalDescriptorTable>);

// SAFETY: Slot `core_id` is written once by CPU `core_id` before `lgdt` and immutable thereafter.
unsafe impl Sync for SyncGdt {}

static APIC_IDS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(u32::MAX) }; MAX_CPUS];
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
/// programming `IA32_TSC_AUX`.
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

/// Record the BSP's hardware Local APIC ID into `PER_CPU[0]` and `APIC_IDS[0]`
/// once LAPIC MMIO is mapped.
pub fn set_bsp_apic_id(apic_id: u32) {
    percpu::set_bsp_lapic_id(apic_id);
    APIC_IDS[0].store(apic_id, Ordering::Release);
}

/// Lock-free lookup of the hardware Local APIC ID recorded for logical core `core_id`.
#[inline]
pub fn apic_id_for_core(core_id: usize) -> Option<u8> {
    if core_id >= MAX_CPUS {
        return None;
    }
    let raw = APIC_IDS[core_id].load(Ordering::Acquire);
    u8::try_from(raw).ok()
}

/// Upgrade BSP's (`core_id = 0`) unified trap/syscall stack (`TSS[0].RSP0` AND
/// `PerCpu[0].kernel_rsp`) to a guard-bounded higher-half stack in `PML4[416]`
/// once `finalize_kernel_page_tables` has run.
///
/// # Safety
/// Must be called on BSP with interrupts disabled and no active Ring-3 process.
pub unsafe fn upgrade_bsp_kernel_stack(kernel_rsp_top: u64) {
    assert_eq!(active_core_id(), 0, "upgrade_bsp_kernel_stack requires BSP");
    assert_eq!(kernel_rsp_top % 16, 0, "kernel_rsp must be 16-byte aligned");
    unsafe {
        let rsp0_ptr = addr_of_mut!((*TSS_TABLE[0].0.get()).privilege_stack_table[0]);
        rsp0_ptr.write_unaligned(VirtAddr::new(kernel_rsp_top));
        percpu::set_bsp_kernel_rsp(kernel_rsp_top);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Common per-CPU GDT, TSS, `PerCpu`, segment register, and MSR bring-up for core `core_id`.
///
/// # Safety
/// Must be called at most once per `core_id`, executing on CPU `core_id`, with
/// valid 16-byte-aligned higher-half stack tops (`kernel_rsp_top` distinct from `df_ist_top`).
unsafe fn init_cpu_slot(
    core_id: usize,
    apic_id: u32,
    kernel_rsp_top: u64,
    df_ist_top: u64,
) -> Selectors {
    assert!(core_id < MAX_CPUS, "core_id {core_id} exceeds MAX_CPUS");
    assert_eq!(kernel_rsp_top % 16, 0, "kernel_rsp top must be 16-byte aligned");
    assert_eq!(df_ist_top % 16, 0, "DF IST top must be 16-byte aligned");
    assert_ne!(
        kernel_rsp_top, df_ist_top,
        "#DF IST stack must be distinct from PerCpu.kernel_rsp"
    );

    let sel = unsafe {
        let tss_ptr = TSS_TABLE[core_id].0.get();
        let rsp0_ptr = addr_of_mut!((*tss_ptr).privilege_stack_table[0]);
        let ist_ptr =
            addr_of_mut!((*tss_ptr).interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize]);
        rsp0_ptr.write_unaligned(VirtAddr::new(kernel_rsp_top));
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

        let per_cpu_ptr = percpu::init_slot(core_id, apic_id, kernel_rsp_top);
        APIC_IDS[core_id].store(apic_id, Ordering::Release);

        // `QA-017` rule 3:
        //   Ring 0: IA32_GS_BASE = &PER_CPU[core_id], IA32_KERNEL_GS_BASE = 0 (user GS).
        //   Ring 3: swapgs on exit sets IA32_GS_BASE = 0, IA32_KERNEL_GS_BASE = &PER_CPU[core_id].
        let mut gs_base = Msr::new(0xC000_0101);
        let mut kernel_gs_base = Msr::new(0xC000_0102);
        let mut tsc_aux = Msr::new(0xC000_0103);
        gs_base.write(per_cpu_ptr as u64);
        kernel_gs_base.write(0);
        // IA32_TSC_AUX = core_id for RDTSCP (`crate::arch::core_id()` & `halos_kmem::core_id()`).
        tsc_aux.write(core_id as u64);
    }

    sel
}

/// Load the HALOS 64-bit GDT, reload segment registers + TSS, and program
/// `IA32_GS_BASE = &PER_CPU[0]` / `IA32_KERNEL_GS_BASE = 0` / `IA32_TSC_AUX = 0` for BSP.
pub fn init() -> Selectors {
    assert_rdtscp_supported();
    // SAFETY: Called once on BSP (`core_id = 0`) during single-core bring-up.
    unsafe {
        let kernel_rsp_top = ((addr_of!(EARLY_BSP_RING0_STACK.0) as u64)
            + EARLY_BSP_KERNEL_STACK_SIZE as u64)
            & !0xFu64;
        let df_top = ((addr_of!(BSP_DOUBLE_FAULT_STACK.0) as u64)
            + DOUBLE_FAULT_STACK_SIZE as u64)
            & !0xFu64;
        init_cpu_slot(0, 0, kernel_rsp_top, df_top)
    }
}

/// Initialize per-AP GDT, TSS, `PerCpu`, segment registers, `IA32_GS_BASE = &PER_CPU[core_id]`,
/// `IA32_KERNEL_GS_BASE = 0`, and `IA32_TSC_AUX = core_id` for AP `core_id` (`1..MAX_CPUS`).
///
/// # Safety
/// Must be called once on AP `core_id` with valid 16-byte-aligned higher-half
/// guard-bounded stack tops mapped in `master_pml4`.
pub unsafe fn init_ap(
    core_id: usize,
    apic_id: u32,
    kernel_rsp_top: u64,
    df_ist_top: u64,
) -> Selectors {
    assert!(core_id > 0 && core_id < MAX_CPUS, "invalid AP core_id");
    unsafe { init_cpu_slot(core_id, apic_id, kernel_rsp_top, df_ist_top) }
}
