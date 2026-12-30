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
//! - `TSS.IST2            = dedicated NMI / #MC emergency stack` (strictly distinct from `kernel_rsp` and `IST1`)

use core::arch::x86_64::__cpuid;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering, compiler_fence};

use crate::arch::acpi::MAX_CPUS;
use crate::arch::percpu;
use crate::arch::x86::{
    Descriptor, GlobalDescriptorTable, Msr, SegmentSelector, TaskStateSegment, VirtAddr, load_ds,
    load_es, load_ss, load_tss, reload_cs,
};

/// IST index 0 (`IST1`) reserved exclusively for `#DF` (Double Fault) stack.
pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;

/// IST index 1 (`IST2`) reserved exclusively for `NMI` (vector `2`) and `#MC` (vector `18`)
/// non-maskable emergency traps so they never run on an interrupted Ring-0 kernel stack.
pub const NMI_MC_IST_INDEX: u16 = 1;

/// Raw segment selectors verified against `IA32_STAR` at runtime during `init()` / `init_ap()`.
pub const KERNEL_CS_RAW: u16 = 0x08;
pub const KERNEL_SS_RAW: u16 = 0x10;
pub const USER_SS_RAW: u16 = 0x1B; // 0x18 | RPL 3
pub const USER_CS_RAW: u16 = 0x23; // 0x20 | RPL 3

const EARLY_BSP_KERNEL_STACK_SIZE: usize = 64 * 1024;
const DOUBLE_FAULT_STACK_SIZE: usize = 32 * 1024;
const NMI_MC_STACK_SIZE: usize = 16 * 1024;

#[repr(align(16))]
struct AlignedStack<const N: usize>([u8; N]);

static mut EARLY_BSP_RING0_STACK: AlignedStack<EARLY_BSP_KERNEL_STACK_SIZE> =
    AlignedStack([0u8; EARLY_BSP_KERNEL_STACK_SIZE]);
static mut BSP_DOUBLE_FAULT_STACK: AlignedStack<DOUBLE_FAULT_STACK_SIZE> =
    AlignedStack([0u8; DOUBLE_FAULT_STACK_SIZE]);
static mut BSP_NMI_MC_STACK: AlignedStack<NMI_MC_STACK_SIZE> =
    AlignedStack([0u8; NMI_MC_STACK_SIZE]);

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
    let max_ext = __cpuid(0x8000_0000).eax;
    assert!(
        max_ext >= 0x8000_0001,
        "CPU lacks extended CPUID leaf 0x8000_0001 (RDTSCP unavailable)"
    );
    let ext_edx = __cpuid(0x8000_0001).edx;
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
    let tss_ptr = TSS_TABLE[0].0.get();
    // SAFETY: Caller guarantees BSP execution with interrupts masked and no active Ring-3 process.
    unsafe {
        TaskStateSegment::set_rsp0(tss_ptr, VirtAddr::new(kernel_rsp_top));
    }
    // SAFETY: Caller guarantees exclusive BSP access to `PER_CPU[0]` with IRQs disabled.
    unsafe {
        percpu::set_bsp_kernel_rsp(kernel_rsp_top);
    }
    compiler_fence(Ordering::SeqCst);
}

/// Common per-CPU GDT, TSS, `PerCpu`, segment register, and MSR bring-up for core `core_id`.
///
/// # Safety
/// Must be called at most once per `core_id`, executing on CPU `core_id`, with
/// valid pairwise-distinct 16-byte-aligned stack tops (`kernel_rsp_top`, `df_ist_top`, `nmi_mc_ist_top`).
unsafe fn init_cpu_slot(
    core_id: usize,
    apic_id: u32,
    kernel_rsp_top: u64,
    df_ist_top: u64,
    nmi_mc_ist_top: u64,
) -> Selectors {
    assert!(core_id < MAX_CPUS, "core_id {core_id} exceeds MAX_CPUS");
    assert_eq!(kernel_rsp_top % 16, 0, "kernel_rsp top must be 16-byte aligned");
    assert_eq!(df_ist_top % 16, 0, "DF IST top must be 16-byte aligned");
    assert_eq!(nmi_mc_ist_top % 16, 0, "NMI/#MC IST top must be 16-byte aligned");
    assert_ne!(
        kernel_rsp_top, df_ist_top,
        "#DF IST stack must be distinct from PerCpu.kernel_rsp"
    );
    assert_ne!(
        kernel_rsp_top, nmi_mc_ist_top,
        "NMI/#MC IST2 stack must be distinct from PerCpu.kernel_rsp"
    );
    assert_ne!(
        df_ist_top, nmi_mc_ist_top,
        "NMI/#MC IST2 stack must be distinct from #DF IST1 stack"
    );

    let tss_ptr = TSS_TABLE[core_id].0.get();
    // SAFETY: Caller guarantees exclusive single-init access to CPU `core_id`'s TSS slot.
    unsafe {
        TaskStateSegment::set_rsp0(tss_ptr, VirtAddr::new(kernel_rsp_top));
    }
    // SAFETY: Caller guarantees exclusive single-init access to CPU `core_id`'s TSS slot.
    unsafe {
        TaskStateSegment::set_ist(
            tss_ptr,
            usize::from(DOUBLE_FAULT_IST_INDEX),
            VirtAddr::new(df_ist_top),
        );
    }
    // SAFETY: Caller guarantees exclusive single-init access to CPU `core_id`'s TSS slot.
    unsafe {
        TaskStateSegment::set_ist(
            tss_ptr,
            usize::from(NMI_MC_IST_INDEX),
            VirtAddr::new(nmi_mc_ist_top),
        );
    }
    compiler_fence(Ordering::SeqCst);

    let mut gdt = GlobalDescriptorTable::new();
    let kernel_code = gdt.append(Descriptor::kernel_code_segment());
    let kernel_data = gdt.append(Descriptor::kernel_data_segment());
    let user_data = gdt.append(Descriptor::user_data_segment());
    let user_code = gdt.append(Descriptor::user_code_segment());
    // SAFETY: `tss_ptr` points to the `'static`-lived `TSS_TABLE[core_id]` slot.
    let tss_desc = unsafe { Descriptor::tss_segment_unchecked(tss_ptr.cast_const()) };
    let tss = gdt.append(tss_desc);

    let gdt_ptr = GDT_TABLE[core_id].0.get();
    // SAFETY: Exclusive single-init write to CPU `core_id`'s `'static` GDT slot.
    unsafe {
        gdt_ptr.write(gdt);
    }
    compiler_fence(Ordering::SeqCst);
    // SAFETY: `gdt_ptr` points to the initialized `'static` GDT slot for CPU `core_id`.
    let gdt_ref = unsafe { &*gdt_ptr.cast_const() };
    // SAFETY: `gdt_ref` resides in permanent `.bss` storage for the lifetime of the kernel.
    unsafe {
        gdt_ref.load_unsafe();
    }

    let sel = Selectors {
        kernel_code,
        kernel_data,
        user_data,
        user_code,
        tss,
    };

    assert_eq!(sel.kernel_code.0, KERNEL_CS_RAW, "KERNEL_CS selector mismatch");
    assert_eq!(sel.kernel_data.0, KERNEL_SS_RAW, "KERNEL_SS selector mismatch");
    assert_eq!(sel.user_data.0, USER_SS_RAW, "USER_SS selector mismatch");
    assert_eq!(sel.user_code.0, USER_CS_RAW, "USER_CS selector mismatch");

    // Reload segment registers and TR strictly BEFORE writing `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE` (`QA-034 §3a(3)`).
    // SAFETY: `sel.kernel_code` is a valid Ring-0 64-bit RX code descriptor in the active GDT.
    unsafe {
        reload_cs(sel.kernel_code);
    }
    // SAFETY: `sel.kernel_data` is a valid Ring-0 RW data descriptor in the active GDT.
    unsafe {
        load_ss(sel.kernel_data);
    }
    // SAFETY: `sel.kernel_data` is a valid Ring-0 RW data descriptor in the active GDT.
    unsafe {
        load_ds(sel.kernel_data);
    }
    // SAFETY: `sel.kernel_data` is a valid Ring-0 RW data descriptor in the active GDT.
    unsafe {
        load_es(sel.kernel_data);
    }
    // SAFETY: `sel.tss` references the freshly written Available 64-bit TSS descriptor in the active GDT.
    unsafe {
        load_tss(sel.tss);
    }

    // SAFETY: Called once per `core_id` on CPU `core_id` with valid `kernel_rsp_top`.
    let per_cpu_ptr = unsafe { percpu::init_slot(core_id, apic_id, kernel_rsp_top) };
    APIC_IDS[core_id].store(apic_id, Ordering::Release);

    // `QA-017` rule 3:
    //   Ring 0: IA32_GS_BASE = &PER_CPU[core_id], IA32_KERNEL_GS_BASE = 0 (user GS).
    //   Ring 3: swapgs on exit sets IA32_GS_BASE = 0, IA32_KERNEL_GS_BASE = &PER_CPU[core_id].
    let mut gs_base = Msr::new(0xC000_0101);
    let mut kernel_gs_base = Msr::new(0xC000_0102);
    let mut tsc_aux = Msr::new(0xC000_0103);
    // SAFETY: `IA32_GS_BASE` points to the `'static`-lived `PER_CPU[core_id]` slot.
    unsafe {
        gs_base.write(per_cpu_ptr as usize as u64);
    }
    // SAFETY: `IA32_KERNEL_GS_BASE` starts at `0` for initial Ring-3 user GS after `swapgs`.
    unsafe {
        kernel_gs_base.write(0);
    }
    // SAFETY: `assert_rdtscp_supported()` verified `IA32_TSC_AUX` availability for `core_id`.
    unsafe {
        tsc_aux.write(core_id as u64);
    }

    sel
}

/// Load the HALOS 64-bit GDT, reload segment registers + TSS, and program
/// `IA32_GS_BASE = &PER_CPU[0]` / `IA32_KERNEL_GS_BASE = 0` / `IA32_TSC_AUX = 0` for BSP.
pub fn init() -> Selectors {
    assert_rdtscp_supported();
    // SAFETY: Taking the raw address of static `.bss` early BSP stack without dereferencing.
    let early_base = unsafe { &raw const EARLY_BSP_RING0_STACK.0 } as usize as u64;
    let kernel_rsp_top = (early_base + EARLY_BSP_KERNEL_STACK_SIZE as u64) & !0xFu64;
    // SAFETY: Taking the raw address of static `.bss` BSP `#DF` IST stack without dereferencing.
    let df_base = unsafe { &raw const BSP_DOUBLE_FAULT_STACK.0 } as usize as u64;
    let df_top = (df_base + DOUBLE_FAULT_STACK_SIZE as u64) & !0xFu64;
    // SAFETY: Taking the raw address of static `.bss` BSP `NMI`/`#MC` IST2 stack without dereferencing.
    let nmi_mc_base = unsafe { &raw const BSP_NMI_MC_STACK.0 } as usize as u64;
    let nmi_mc_top = (nmi_mc_base + NMI_MC_STACK_SIZE as u64) & !0xFu64;
    // SAFETY: Called once on BSP (`core_id = 0`) during single-core bring-up with
    // pairwise-distinct 16-byte-aligned static `.bss` stack tops.
    unsafe { init_cpu_slot(0, 0, kernel_rsp_top, df_top, nmi_mc_top) }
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
    nmi_mc_ist_top: u64,
) -> Selectors {
    assert!(core_id > 0 && core_id < MAX_CPUS, "invalid AP core_id");
    // SAFETY: Caller upholds single-init AP bring-up contract with valid guard-bounded stack tops.
    unsafe { init_cpu_slot(core_id, apic_id, kernel_rsp_top, df_ist_top, nmi_mc_ist_top) }
}
