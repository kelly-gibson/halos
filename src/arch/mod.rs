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
pub mod iommu;
pub mod paging;
pub mod pci;
pub mod percpu;
pub mod security;
pub mod smp;
pub mod syscall;
pub mod tlb;
pub mod uaccess;
pub mod x86;

use core::arch::asm;
use core::arch::x86_64::__cpuid;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::entropy::EntropySource;
use crate::boot::boot_info::BootInfo;
use halos_kmem::FrameAllocator;

/// Calibrated TSC frequency in kHz (defaults to 2.0 GHz until [`calibrate_tsc_and_lapic`] runs).
static TSC_KHZ: AtomicU64 = AtomicU64::new(2_000_000);

/// Calibrated Local APIC timer ticks per millisecond in `/16` mode (`QA-020` rule 1).
static LAPIC_TICKS_PER_MS: AtomicU64 = AtomicU64::new(62_500);

/// Minimum calibrated stackless poll watchdog slice (`50 µs`; `QA-020` rule 1).
pub const MIN_POLL_SLICE_US: u64 = 50;

/// Maximum / default calibrated stackless poll watchdog slice (`5 ms`; `QA-020` rule 1).
pub const MAX_POLL_SLICE_US: u64 = 5_000;

/// Minimum hardware LAPIC one-shot watchdog count (`64` ticks; `QA-020` rule 1).
pub const MIN_WATCHDOG_LAPIC_TICKS: u32 = 64;

/// Probe architectural CPUID timing leaves (`0x4000_0010` hypervisor timing,
/// `0x15` crystal/TSC ratio, `0x16` processor base MHz) for PIT-less microVMs
/// (Cloud Hypervisor, Firecracker, PIT-less UEFI hardware).
fn probe_cpuid_tsc_khz() -> u64 {
    let max_basic = __cpuid(0).eax;
    if max_basic >= 1 {
        let leaf1 = __cpuid(1);
        if (leaf1.ecx & (1 << 31)) != 0 {
            let hv_max_leaf = __cpuid(0x4000_0000).eax;
            if hv_max_leaf >= 0x4000_0010 {
                let hv_timing = __cpuid(0x4000_0010);
                let khz = u64::from(hv_timing.eax);
                if (100_000..=10_000_000).contains(&khz) {
                    return khz;
                }
            }
        }
    }
    if max_basic >= 0x15 {
        let l15 = __cpuid(0x15);
        if l15.eax != 0 && l15.ebx != 0 && l15.ecx != 0 {
            let denom = u128::from(l15.eax) * 1_000u128;
            let numer = u128::from(l15.ecx) * u128::from(l15.ebx);
            if let Ok(khz) = u64::try_from(numer / denom)
                && (100_000..=10_000_000).contains(&khz)
            {
                return khz;
            }
        }
    }
    if max_basic >= 0x16 {
        let base_mhz = u64::from(__cpuid(0x16).eax & 0xFFFF);
        if (100..=10_000).contains(&base_mhz) {
            return base_mhz * 1_000;
        }
    }
    2_000_000
}

/// Single-pass boot calibration of both `TSC_KHZ` and `LAPIC_TICKS_PER_MS` against
/// PIT channel 2 when present (`IF = 0`; `QA-020` rule 1), falling back cleanly on
/// PIT-less microVMs (Cloud Hypervisor, Firecracker) to CPUID TSC frequency +
/// live 1 ms `RDTSC`-referenced LAPIC timer calibration.
fn calibrate_tsc_and_lapic() -> (u64, u64) {
    let _irq = IrqSavedGuard::new();
    apic::arm_timer_masked_calibration();
    let start_tsc = idt::read_tsc();
    let pit_ok = apic::try_pit_wait_us(1_000);
    let end_tsc = idt::read_tsc();
    let cur_lapic = apic::timer_current_count();
    apic::stop_timer();

    let (tsc_khz, lapic_per_ms) = if pit_ok {
        let tk = end_tsc.saturating_sub(start_tsc).clamp(100_000, 10_000_000);
        let lp = u64::from(u32::MAX.saturating_sub(cur_lapic)).clamp(1_000, 1_000_000);
        (tk, lp)
    } else {
        let tk = probe_cpuid_tsc_khz();
        apic::arm_timer_masked_calibration();
        let t0 = idt::read_tsc();
        for _ in 0..100_000_000u32 {
            if idt::read_tsc().saturating_sub(t0) >= tk {
                break;
            }
            core::hint::spin_loop();
        }
        let lapic_after = apic::timer_current_count();
        apic::stop_timer();
        let lp = u64::from(u32::MAX.saturating_sub(lapic_after)).clamp(1_000, 1_000_000);
        (tk, lp)
    };
    TSC_KHZ.store(tsc_khz, Ordering::Release);
    LAPIC_TICKS_PER_MS.store(lapic_per_ms, Ordering::Release);
    (tsc_khz, lapic_per_ms)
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

/// Convert a TSC tick count to microseconds using the boot-calibrated `TSC_KHZ`.
#[inline]
pub fn tsc_to_us(ticks: u64) -> u64 {
    if ticks == 0 {
        return 0;
    }
    let khz = TSC_KHZ.load(Ordering::Acquire).max(1);
    let us = (u128::from(ticks) * 1_000u128) / u128::from(khz);
    u64::try_from(us).unwrap_or(u64::MAX)
}

/// Convert microseconds to TSC ticks using the boot-calibrated `TSC_KHZ`.
#[inline]
pub fn us_to_tsc(us: u64) -> u64 {
    ns_to_tsc(us.saturating_mul(1_000))
}

/// Convert microseconds to Local APIC `/16` timer ticks using `LAPIC_TICKS_PER_MS` (`QA-020`).
#[inline]
pub fn us_to_lapic_ticks(us: u64) -> u32 {
    let per_ms = LAPIC_TICKS_PER_MS.load(Ordering::Acquire);
    let ticks = (u128::from(us) * u128::from(per_ms)) / 1_000u128;
    u32::try_from(ticks)
        .unwrap_or(u32::MAX)
        .max(MIN_WATCHDOG_LAPIC_TICKS)
}

/// Compute `(watchdog_lapic_ticks, poll_slice_tsc)` for a stackless process's
/// `ResourceBudget.poll_quota_tsc` per `QA-020` rule 1:
/// - `poll_quota_tsc == 0` -> `MAX_POLL_SLICE_US` (`5_000 µs` = `5 ms`, safe for 2-core TCG).
/// - `poll_quota_tsc > 0`  -> `tsc_to_us(poll_quota_tsc).clamp(MIN_POLL_SLICE_US, MAX_POLL_SLICE_US)`.
#[inline]
pub fn compute_poll_watchdog(poll_quota_tsc: u32) -> (u32, u64) {
    let effective_us = if poll_quota_tsc == 0 {
        MAX_POLL_SLICE_US
    } else {
        tsc_to_us(u64::from(poll_quota_tsc)).clamp(MIN_POLL_SLICE_US, MAX_POLL_SLICE_US)
    };
    let lapic_ticks = us_to_lapic_ticks(effective_us).max(MIN_WATCHDOG_LAPIC_TICKS);
    let slice_tsc = us_to_tsc(effective_us);
    (lapic_ticks, slice_tsc)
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
/// restores prior `IF` via `pushfq`/`popfq` on drop iff interrupts were enabled.
pub struct IrqSavedGuard {
    irq_was_enabled: bool,
}

impl IrqSavedGuard {
    #[inline]
    pub fn new() -> Self {
        let rflags: u64;
        // SAFETY: Ring-0 code saves local RFLAGS and masks maskable IRQs for the guard scope.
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
            // SAFETY: Restores the exact `RFLAGS.IF = 1` state saved upon guard construction
            // via `pushfq`/`popfq` (emitting zero literal `sti` instructions and acting as a
            // full compiler memory barrier).
            unsafe {
                asm!("pushfq; or qword ptr [rsp], 0x200; popfq");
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
    pub pci_function_count: usize,
    pub pci_used_ecam: bool,
    pub iommu: iommu::IommuInitSummary,
    pub virtio_blk_pci: Option<pci::PciFunctionDesc>,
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
    // SAFETY: Single-core BSP boot with interrupts disabled and no active Ring-3 process.
    unsafe {
        gdt::upgrade_bsp_kernel_stack(bsp_trap_stack.top_va);
    }
    percpu::by_id(0).init_core_poll_stack(paging::CorePollStack::alloc(phys_alloc, 0));
    assert_eq!(
        percpu::current().core_id,
        0,
        "BSP PerCpu gs:0x00 self_ptr/core_id mismatch"
    );
    let security = security::init_bsp();
    let lapic = apic::init(phys_alloc);
    gdt::set_bsp_apic_id(lapic.lapic_id);
    let (_tsc_khz, _lapic_per_ms) = calibrate_tsc_and_lapic();
    let acpi_info = acpi::discover(boot);
    let smp_info = smp::init(acpi_info, phys_alloc);
    let (pci_function_count, pci_used_ecam) = pci::discover_all(
        boot,
        acpi_info,
        lapic.phys_base,
        phys_alloc,
    );
    let iommu = iommu::init(acpi_info, phys_alloc);
    let virtio_blk_pci = pci::first_virtio_blk();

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
        pci_function_count,
        pci_used_ecam,
        iommu,
        virtio_blk_pci,
    };
    (info, phys_alloc)
}
