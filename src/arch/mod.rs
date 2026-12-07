//! x86_64 hardware bring-up for HALOS kernel.
//!
//! Brings up in strict dependency order:
//! 1. [`paging::enable_hw_wx_enforcement`] (`IA32_EFER.NXE`, `CR0.WP`, boot `CR3`)
//! 2. [`context::init_fpu`] (`CR0.MP=1`, `CR0.EM=0`, `CR4.OSFXSR=1` for Ring-3 SSE + `FXSAVE`/`FXRSTOR`)
//! 3. [`gdt::init`] (SYSCALL-compatible 64-bit GDT + TSS `RSP0`/`IST1` + `KERNEL_GS_BASE` + `TSC_AUX`)
//! 4. [`idt::init`] (`#PF` + uaccess fixup, `#UD`, `#GP`, `#DF(IST1)`, `#BP`, LAPIC timer `0x20`, IPIs `0x40`/`0x41`, spurious `0xFF`)
//! 5. [`syscall::init`] (`IA32_EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK`)
//! 6. [`entropy::init_boot_entropy`] (`RDSEED` -> `RDRAND` -> `RDTSC` jitter -> BLAKE3 boot seed)
//! 7. [`paging::init_phys_memory`] (platform-neutral [`BootInfo`] RAM -> `halos_kmem::FrameAllocator`)
//! 8. [`paging::finalize_kernel_page_tables`] (4 KiB strict W^X higher-half PML4 + guard page + pre-allocated `PML4[384]`/`PML4[416]` + drop `PML4[0]`)
//! 9. [`apic::init`] (legacy 8259 PIC mask + LAPIC MMIO remap + timer divider setup)
//! 10. [`acpi::discover`] (RSDP -> XSDT/RSDT -> MADT `APIC` + optional `DMAR` discovery)
//! 11. [`smp::init`] (16->32->64 AP trampoline + INIT-SIPI-SIPI multi-core bring-up)

pub mod acpi;
pub mod apic;
pub mod context;
pub mod entropy;
pub mod gdt;
pub mod idt;
pub mod paging;
pub mod pci;
pub mod percpu;
pub mod security;
pub mod smp;
pub mod syscall;
pub mod tlb;
pub mod uaccess;

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::entropy::EntropySource;
use crate::boot::boot_info::BootInfo;
use halos_kmem::FrameAllocator;

/// Calibrated TSC frequency in kHz (defaults to 2.0 GHz until [`calibrate_tsc`] runs).
static TSC_KHZ: AtomicU64 = AtomicU64::new(2_000_000);

/// Calibrate the approximate TSC frequency against PIT channel 2 (`apic::busy_wait_us(1_000)`),
/// clamping to `[100 MHz, 10 GHz]` so `EndpointWait` finite deadlines stay well-behaved across
/// both KVM and slow 2-core TCG emulation.
fn calibrate_tsc() -> u64 {
    let start = idt::read_tsc();
    apic::busy_wait_us(1_000);
    let delta = idt::read_tsc().saturating_sub(start);
    let khz = delta.clamp(100_000, 10_000_000);
    TSC_KHZ.store(khz, Ordering::Release);
    khz
}

/// Convert a relative nanosecond timeout into TSC ticks using the boot-calibrated frequency.
/// Returns at least `1` tick for any non-zero `ns`.
#[inline]
pub fn ns_to_tsc(ns: u64) -> u64 {
    if ns == 0 {
        return 0;
    }
    let khz = TSC_KHZ.load(Ordering::Acquire);
    let ticks = (u128::from(ns) * u128::from(khz)) / 1_000_000u128;
    u64::try_from(ticks).unwrap_or(u64::MAX).max(1)
}

/// Return the logical core ID of the executing CPU by reading `IA32_TSC_AUX` via `RDTSCP`.
#[inline]
pub fn core_id() -> usize {
    let aux: u32;
    // SAFETY: `rdtscp` reads `IA32_TSC_AUX` programmed per core during GDT/SMP bring-up
    // without accessing memory or modifying flags.
    unsafe {
        asm!(
            "rdtscp",
            out("eax") _,
            out("edx") _,
            out("ecx") aux,
            options(nomem, nostack, preserves_flags),
        );
    }
    aux as usize
}

/// RAII guard that saves `RFLAGS.IF`, masks local interrupts (`cli`) without
/// `nomem` (preventing compiler reordering across the critical section), and
/// restores `sti` on drop iff interrupts were previously enabled.
pub struct IrqSavedGuard {
    irq_was_enabled: bool,
}

impl IrqSavedGuard {
    #[inline]
    pub fn new() -> Self {
        let rflags: u64;
        unsafe {
            asm!("pushfq; pop {}; cli", out(reg) rflags);
        }
        Self {
            irq_was_enabled: (rflags & (1 << 9)) != 0,
        }
    }
}

impl Default for IrqSavedGuard {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for IrqSavedGuard {
    #[inline]
    fn drop(&mut self) {
        if self.irq_was_enabled {
            unsafe {
                asm!("sti", options(nostack));
            }
        }
    }
}

/// Summary of x86_64 hardware bring-up state.
#[derive(Copy, Clone, Debug)]
pub struct HardwareBringupInfo {
    pub boot_cr3_phys: u64,
    pub free_phys_frames: usize,
    pub total_phys_frames: usize,
    pub entropy_source: EntropySource,
    pub lapic_id: u32,
    pub lapic_mmio_va: u64,
    pub online_cpus: usize,
    pub discovered_cpus: usize,
    pub security: security::SecurityFeatures,
    pub virtio_blk_pci: Option<pci::VirtioBlkPciDevice>,
}

/// Initialize all x86_64 hardware tables, W^X enforcement, FPU/SSE context state,
/// IDT fault/IRQ/IPI bridge, `SYSCALL`/`SYSRETQ` MSRs, hardware entropy, physical RAM
/// frame allocator, strict 4 KiB W^X higher-half master kernel PML4, Local APIC,
/// ACPI MADT discovery, and multi-core SMP bring-up.
pub fn init(boot: &BootInfo) -> (HardwareBringupInfo, &'static FrameAllocator) {
    let _initial_boot_cr3 = paging::enable_hw_wx_enforcement();
    context::init_fpu();
    let selectors = gdt::init();
    idt::init();
    syscall::init(selectors);
    let entropy_source = entropy::init_boot_entropy();
    let phys_alloc = paging::init_phys_memory(boot);
    let boot_cr3_phys = paging::finalize_kernel_page_tables(phys_alloc);
    // Upgrade BSP's unified trap/syscall stack (`PerCpu[0].kernel_rsp == TSS[0].RSP0`)
    // to a 128 KiB guard-bounded higher-half stack in `PML4[416]` (symmetric with APs).
    let bsp_trap_stack = paging::alloc_guarded_kernel_stack(phys_alloc, 32);
    unsafe {
        gdt::upgrade_bsp_kernel_stack(bsp_trap_stack.top_va);
    }
    assert_eq!(
        percpu::current().core_id,
        0,
        "BSP PerCpu gs:0x00 self_ptr/core_id mismatch"
    );
    let security = security::init_bsp();
    let lapic = apic::init(phys_alloc);
    gdt::set_bsp_apic_id(lapic.lapic_id);
    let _tsc_khz = calibrate_tsc();
    let acpi_info = acpi::discover(boot);
    let smp_info = smp::init(acpi_info.as_ref(), phys_alloc);
    let virtio_blk_pci = pci::discover_virtio_blk(
        boot,
        acpi_info.as_ref(),
        lapic.phys_base,
        phys_alloc,
    );

    let info = HardwareBringupInfo {
        boot_cr3_phys,
        free_phys_frames: phys_alloc.free_frame_count(),
        total_phys_frames: phys_alloc.frame_count(),
        entropy_source,
        lapic_id: lapic.lapic_id,
        lapic_mmio_va: lapic.mmio_va,
        online_cpus: smp_info.online_cpus,
        discovered_cpus: smp_info.discovered_cpus,
        security,
        virtio_blk_pci,
    };
    (info, phys_alloc)
}
