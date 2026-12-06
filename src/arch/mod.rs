//! x86_64 hardware bring-up for HALOS kernel.
//!
//! Brings up in strict dependency order:
//! 1. [`paging::enable_hw_wx_enforcement`] (`IA32_EFER.NXE`, `CR0.WP`, boot `CR3`)
//! 2. [`context::init_fpu`] (`CR0.MP=1`, `CR0.EM=0`, `CR4.OSFXSR=1` for Ring-3 SSE + `FXSAVE`/`FXRSTOR`)
//! 3. [`gdt::init`] (SYSCALL-compatible 64-bit GDT + TSS `RSP0`/`IST1` + `KERNEL_GS_BASE` + `TSC_AUX`)
//! 4. [`idt::init`] (`#PF` + uaccess fixup, `#UD`, `#GP`, `#DF(IST1)`, `#BP`, LAPIC timer `0x20` & spurious `0xFF`)
//! 5. [`syscall::init`] (`IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK`)
//! 6. [`entropy::init_boot_entropy`] (`RDSEED` -> `RDRAND` -> `RDTSC` jitter -> BLAKE3 `CapSecret`)
//! 7. [`paging::init_phys_memory`] (platform-neutral [`BootInfo`] RAM -> `halos_rt::FrameAllocator`)
//! 8. [`paging::finalize_kernel_page_tables`] (4 KiB strict W^X higher-half PML4 + guard page + pre-allocated `PML4[384]`/`PML4[416]` + drop `PML4[0]`)
//! 9. [`apic::init`] (legacy 8259 PIC mask + LAPIC MMIO remap + timer divider setup)

pub mod apic;
pub mod context;
pub mod entropy;
pub mod gdt;
pub mod idt;
pub mod paging;
pub mod syscall;
pub mod uaccess;

use crate::arch::entropy::EntropySource;
use crate::boot::boot_info::BootInfo;
use halos_rt::FrameAllocator;

/// Summary of x86_64 hardware bring-up state.
#[derive(Copy, Clone, Debug)]
pub struct HardwareBringupInfo {
    pub boot_cr3_phys: u64,
    pub free_phys_frames: usize,
    pub total_phys_frames: usize,
    pub entropy_source: EntropySource,
    pub lapic_id: u32,
    pub lapic_mmio_va: u64,
}

/// Initialize all x86_64 hardware tables, W^X enforcement, FPU/SSE context state,
/// IDT fault/IRQ bridge, `SYSCALL`/`SYSRETQ` MSRs, hardware entropy, physical RAM
/// frame allocator, strict 4 KiB W^X higher-half master kernel PML4, and Local APIC.
pub fn init(boot: &BootInfo) -> (HardwareBringupInfo, &'static FrameAllocator) {
    let _initial_boot_cr3 = paging::enable_hw_wx_enforcement();
    context::init_fpu();
    let selectors = gdt::init();
    idt::init();
    syscall::init(selectors);
    let entropy_source = entropy::init_boot_entropy();
    let phys_alloc = paging::init_phys_memory(boot);
    let boot_cr3_phys = paging::finalize_kernel_page_tables(phys_alloc);
    let lapic = apic::init(phys_alloc);

    let info = HardwareBringupInfo {
        boot_cr3_phys,
        free_phys_frames: phys_alloc.free_frame_count(),
        total_phys_frames: phys_alloc.frame_count(),
        entropy_source,
        lapic_id: lapic.lapic_id,
        lapic_mmio_va: lapic.mmio_va,
    };
    (info, phys_alloc)
}
