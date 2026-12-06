//! x86_64 hardware bring-up for HALOS kernel.
//!
//! Brings up in strict dependency order:
//! 1. [`paging::enable_hw_wx_enforcement`] (`IA32_EFER.NXE`, `CR0.WP`, boot `CR3`)
//! 2. [`gdt::init`] (SYSCALL-compatible 64-bit GDT + TSS `RSP0`/`IST1` + `KERNEL_GS_BASE` + `TSC_AUX`)
//! 3. [`idt::init`] (`#PF`, `#UD`, `#GP`, `#DF(IST1)`, `#BP` -> `FaultNotification` bridge)
//! 4. [`syscall::init`] (`IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK`)
//! 5. [`entropy::init_boot_entropy`] (`RDSEED` -> `RDRAND` -> `RDTSC` jitter -> SHA-256 `CapSecret`)
//! 6. [`paging::init_phys_memory`] (platform-neutral [`BootInfo`] RAM -> `halos_rt::FrameAllocator`)

pub mod entropy;
pub mod gdt;
pub mod idt;
pub mod paging;
pub mod syscall;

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
}

/// Initialize all x86_64 hardware tables, W^X enforcement, IDT fault bridge,
/// `SYSCALL`/`SYSRETQ` MSRs, hardware entropy, and physical RAM frame allocator
/// from platform-neutral [`BootInfo`].
pub fn init(boot: &BootInfo) -> (HardwareBringupInfo, &'static FrameAllocator) {
    let boot_cr3_phys = paging::enable_hw_wx_enforcement();
    let selectors = gdt::init();
    idt::init();
    syscall::init(selectors);
    let entropy_source = entropy::init_boot_entropy();
    let phys_alloc = paging::init_phys_memory(boot);

    let info = HardwareBringupInfo {
        boot_cr3_phys,
        free_phys_frames: phys_alloc.free_frame_count(),
        total_phys_frames: phys_alloc.frame_count(),
        entropy_source,
    };
    (info, phys_alloc)
}
