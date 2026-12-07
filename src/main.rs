#![no_std]
#![no_main]
#![feature(custom_test_frameworks)]
#![test_runner(crate::test_runner)]
#![reexport_test_harness_main = "test_main"]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

pub mod arch;
pub mod boot;
pub mod kernel;
#[cfg(test)]
mod kernel_tests;
mod serial;

#[cfg(feature = "insecure-ci-test-signing-key")]
pub use boot::modules::__HALOS_INSECURE_CI_TEST_KEY_ACTIVE;

use boot::boot_info::BootInfo;
use boot::pvh_info::PvhBootInfo;

/// Physical address of Xen PVH `HvmStartInfo`, published with `Release` in `pvh_rust_entry`.
static PVH_START_INFO_PHYS: AtomicU64 = AtomicU64::new(0);

/// Returns the validated Xen PVH boot info passed in EBX at direct-boot entry.
pub fn pvh_boot_info() -> Option<PvhBootInfo> {
    let phys = PVH_START_INFO_PHYS.load(Ordering::Acquire);
    if phys == 0 {
        return None;
    }
    unsafe { PvhBootInfo::from_phys_addr(phys).ok() }
}

/// Unconditionally terminate boot on fatal error: signal QEMU failure,
/// mask interrupts, and halt forever (never falls through to `Success`).
fn fail_boot() -> ! {
    exit_qemu(QemuExitCode::Failed);
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial::serial_panic_write(format_args!("[PANIC] {}\n", info));
    fail_boot()
}

/// 64-bit Rust entry point reached from `_pvh_start32 -> _pvh_start64` (Xen HVM/PVH Direct Boot ABI).
#[unsafe(no_mangle)]
pub extern "C" fn pvh_rust_entry(start_info_phys: u64) -> ! {
    serial::init();
    PVH_START_INFO_PHYS.store(start_info_phys, Ordering::Release);

    serial_println!("HALOS x86_64 booting via Xen PVH direct boot ABI...");
    match pvh_boot_info() {
        Some(info) => {
            let boot_info = BootInfo::from_pvh(&info, start_info_phys);
            serial_println!(
                "BootInfo OK (pvh_v={}, usable_regions={}, usable_ram={} MiB, rsdp={:#x?}, frame_size={} B)",
                info.version(),
                boot_info.usable_regions().len(),
                boot_info.total_usable_ram / (1024 * 1024),
                boot_info.rsdp_paddr,
                halos_kmem::FRAME_SIZE,
            );
            let (hw, phys_alloc) = arch::init(&boot_info);
            serial_println!(
                "x86_64 HW bring-up OK (higher-half CR3={:#x}, PML4[0] dropped, 4K W^X+guard active, NXE+WP+SCE+FPU+GDT+TSS+IDT, LAPIC id={} @ {:#x}, entropy={:?}, phys_free={}/{} frames)",
                hw.boot_cr3_phys,
                hw.lapic_id,
                hw.lapic_mmio_va,
                hw.entropy_source,
                hw.free_phys_frames,
                hw.total_phys_frames,
            );
            serial_println!(
                "Security OK (SMEP={} SMAP={} UMIP={} PGE={} PCIDE={} INVPCID={} MD_CLEAR={})",
                hw.security.smep,
                hw.security.smap,
                hw.security.umip,
                hw.security.pge,
                hw.security.pcide,
                hw.security.invpcid,
                hw.security.md_clear,
            );
            serial_println!(
                "SMP OK (online={}/{} CPUs)",
                hw.online_cpus,
                hw.discovered_cpus,
            );
            serial_println!(
                "PCIe/IOMMU OK (pci_funcs={}, ecam={}, iommu={:?}, units={}, ir={}, coherent={}, cm={})",
                hw.pci_function_count,
                hw.pci_used_ecam,
                hw.iommu.kind,
                hw.iommu.unit_count,
                hw.iommu.interrupt_remapping,
                hw.iommu.coherent,
                hw.iommu.caching_mode,
            );
            if let Some(vblk) = hw.virtio_blk_pci
                && let Some(vc) = vblk.virtio
                && let Some(bar) = vblk.bars[vc.common_bar as usize]
            {
                serial_println!(
                    "PCIe VirtIO-Blk OK (bdf={:04x}:{:02x}:{:02x}.{}, vid={:#06x}, did={:#06x}, bar{}={:#x} size={} KiB, msix_vecs={})",
                    vblk.bdf.segment,
                    vblk.bdf.bus,
                    vblk.bdf.dev(),
                    vblk.bdf.func(),
                    vblk.vendor_id,
                    vblk.device_id,
                    vc.common_bar,
                    bar.phys_base,
                    bar.size / 1024,
                    vblk.msix.map_or(0, |m| m.table_size),
                );
            }
            match boot::modules::init_boot_modules(&boot_info) {
                Ok(mods) => {
                    if !mods.is_empty() {
                        if let Some(pk) = mods.signer_pubkey {
                            serial_println!(
                                "BootModuleRegistry OK ({} BLAKE3-verified v2 entries, HLOSSIG2 Ed25519 pubkey={:02x}{:02x}{:02x}{:02x}..{:02x}{:02x}, svn={}, arch_flags={:#x}, qual={})",
                                mods.len(),
                                pk[0],
                                pk[1],
                                pk[2],
                                pk[3],
                                pk[30],
                                pk[31],
                                mods.rollback_svn,
                                mods.boot_bundle_arch_flags(),
                                mods.is_qualification_image(),
                            );
                        } else {
                            serial_println!(
                                "BootModuleRegistry OK ({} BLAKE3-verified v2 entries, unsigned)",
                                mods.len(),
                            );
                        }
                        #[cfg(not(test))]
                        if let Err(msg) = kernel::init::run_init_system(phys_alloc) {
                            serial_println!("ERROR: kernel Init system failed: {}", msg);
                            fail_boot();
                        }
                    }
                }
                Err(err) => {
                    serial_println!(
                        "ERROR: PVH boot module bundle verification failed: {:?}",
                        err
                    );
                    fail_boot();
                }
            }
            let _ = phys_alloc;
        }
        None => {
            serial_println!(
                "ERROR: invalid or missing PVH hvm_start_info at {:#x}",
                start_info_phys
            );
            fail_boot();
        }
    }

    #[cfg(test)]
    test_main();

    // Production daemon lifecycle (`BOOT-SUPPLY-CHAIN-SPEC §4.1`, `QA-024 §2`):
    // NEVER write QEMU port `0xf4` autonomously; idle cleanly in `sti; hlt`.
    serial_println!("HALOS PVH kernel boot complete (no initrd); entering permanent idle.");
    loop {
        x86_64::instructions::interrupts::enable_and_hlt();
    }
}

#[cfg(test)]
pub fn test_runner(tests: &[&dyn Fn()]) {
    let phys_alloc = crate::arch::paging::phys_frame_allocator().expect("PVH FrameAllocator");
    let _ = crate::kernel::pcb::init_topology_state_frames(phys_alloc, halos_abi::Epoch::INITIAL)
        .expect("boot KernelStatic TopologyStateFrames");
    serial_println!("Running {} bare-metal PVH kernel tests", tests.len());
    for test in tests {
        test();
    }
    serial_println!("All {} bare-metal PVH tests passed; exiting QEMU.", tests.len());
    exit_qemu(QemuExitCode::Success);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum QemuExitCode {
    Success = 0x10,
    Failed = 0x11,
}

pub fn exit_qemu(exit_code: QemuExitCode) {
    use x86_64::instructions::port::Port;

    unsafe {
        let mut port = Port::new(0xf4);
        port.write(exit_code as u32);
    }
}
