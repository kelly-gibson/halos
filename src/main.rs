#![no_std]
#![no_main]
#![feature(custom_test_frameworks)]
#![test_runner(crate::test_runner)]
#![reexport_test_harness_main = "test_main"]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

pub mod boot;
mod serial;
pub mod vga_buffer;

#[cfg(test)]
use boot::pvh_info::HVM_MEMMAP_TYPE_RAM;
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

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial_println!("[PANIC] {}", info);
    exit_qemu(QemuExitCode::Failed);
    loop {
        x86_64::instructions::hlt();
    }
}

/// 64-bit Rust entry point reached from `_pvh_start32 -> _pvh_start64` (Xen HVM/PVH Direct Boot ABI).
#[unsafe(no_mangle)]
pub extern "C" fn pvh_rust_entry(start_info_phys: u64) -> ! {
    PVH_START_INFO_PHYS.store(start_info_phys, Ordering::Release);

    serial_println!("HALOS x86_64 booting via Xen PVH direct boot ABI...");
    match pvh_boot_info() {
        Some(info) => {
            serial_println!(
                "PVH hvm_start_info OK (v={}, flags={:#x}, memmap_entries={}, usable_ram={} MiB, rsdp={:#x?}, frame_size={} B)",
                info.version(),
                info.flags(),
                info.memmap().len(),
                info.total_usable_ram_bytes() / (1024 * 1024),
                info.rsdp_paddr(),
                halos_rt::FRAME_SIZE,
            );
        }
        None => {
            serial_println!("ERROR: invalid or missing PVH hvm_start_info at {:#x}", start_info_phys);
            exit_qemu(QemuExitCode::Failed);
        }
    }

    #[cfg(test)]
    test_main();

    serial_println!("HALOS PVH kernel boot complete; halting.");
    exit_qemu(QemuExitCode::Success);
    loop {
        x86_64::instructions::hlt();
    }
}

#[cfg(test)]
pub fn test_runner(tests: &[&dyn Fn()]) {
    serial_println!("Running {} bare-metal PVH kernel tests", tests.len());
    for test in tests {
        test();
    }
    serial_println!("All {} bare-metal PVH tests passed; exiting QEMU.", tests.len());
    exit_qemu(QemuExitCode::Success);
}

#[test_case]
fn trivial_assertion() {
    serial_print!("trivial_assertion... ");
    assert_eq!(1 + 1, 2);
    serial_println!("[ok]");
}

#[test_case]
fn pvh_start_info_and_memmap_valid() {
    serial_print!("pvh_start_info_and_memmap_valid... ");
    let info = pvh_boot_info().expect("PVH hvm_start_info must be valid");
    assert!(info.version() >= 1, "PVH ABI version must be >= 1");
    let entries = info.memmap();
    assert!(!entries.is_empty(), "PVH memmap must contain entries");
    let ram_regions = entries.iter().filter(|e| e.entry_type == HVM_MEMMAP_TYPE_RAM).count();
    assert!(ram_regions > 0, "PVH memmap must advertise usable RAM");
    assert!(info.total_usable_ram_bytes() >= 64 * 1024 * 1024);
    serial_println!("[ok] ({} RAM regions, {} MiB)", ram_regions, info.total_usable_ram_bytes() / (1024 * 1024));
}

#[test_case]
fn halos_rt_frame_allocator_and_arena_in_pvh_guest() {
    use core::alloc::Layout;
    use core::sync::atomic::{AtomicU64, AtomicUsize};
    use halos_rt::{FrameAllocator, ProcessArena};

    serial_print!("halos_rt_frame_allocator_and_arena_in_pvh_guest... ");
    static BITMAP: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    let alloc = FrameAllocator::new(&BITMAP, 100, &HINTS);
    let f0 = alloc.alloc_frame_from(0).expect("frame 0");
    let f1 = alloc.alloc_frame_from(0).expect("frame 1");
    assert_ne!(f0, f1);
    alloc.free_frame(f0);
    let f_reuse = alloc.alloc_frame_from(0).expect("reused frame");
    assert_eq!(f_reuse, f0);

    let mut backing = [0u8; 256];
    let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
    let p1 = arena.alloc_raw(Layout::from_size_align(32, 16).unwrap());
    let p2 = arena.alloc_raw(Layout::from_size_align(32, 16).unwrap());
    assert!(!p1.is_null() && !p2.is_null() && p1 != p2);
    assert_eq!((p1 as usize) % 16, 0);
    assert_eq!((p2 as usize) % 16, 0);
    serial_println!("[ok]");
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
