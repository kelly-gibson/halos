//! Real x86_64 4-level higher-half kernel & hardware `PageMapper` over Xen PVH physical RAM.
//!
//! Virtual address layout (canonical 48-bit split, `HALOS-MEMORY-SPEC-v0_6_0.md §4`):
//! - `0x0000_0000_0000_1000 .. 0x0000_7F80_0000_0000`: Per-process Ring-3 user space (`PML4[0..255]`)
//! - `0x0000_7F80_0000_0000 .. 0x0000_8000_0000_0000`: Reserved for M3 per-core `CorePollStack` (`PML4[255]`)
//! - `0xFFFF_8000_0000_0000 .. +dynamic RAM ceiling`: Dynamic physical direct-map (`PML4[256..384]`, 2 MiB RW+NX)
//! - `0xFFFF_C000_0000_0000 ..`:                      Kernel MMIO remap window (`PML4[384]`, UC RW+NX)
//! - `0xFFFF_D000_0000_0000 ..`:                      Guarded kernel stack window (`PML4[416]`, RW+NX)
//! - `0xFFFF_FFFF_8000_0000 ..`:                      Higher-half kernel image (`PML4[511]`, 4 KiB W^X)
//!
//! [`init_phys_memory`] dynamically sizes `[bitmap]` + `[FrameMeta; N]` from the
//! loader-reported physical RAM ceiling (lifting the legacy 256 MiB / 65,536-frame
//! cap) and publishes `&'static halos_kmem::FrameAllocator` via `halos_kmem::OnceInit`.
//! [`finalize_kernel_page_tables`] replaces the boot 2 MiB tables with a fresh
//! master kernel PML4 enforcing 4 KiB strict hardware W^X (`.text` RX, `.rodata`
//! RO+NX, `.data`/`.bss` RW+NX, `_boot_stack_guard` unmapped), extending the
//! physical direct-map to `max(4 GiB, align_up_2m(max_usable_ram_phys))`, and
//! dropping `PML4[0..256]` forever.

use core::arch::asm;
use core::mem::{align_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use halos_abi::{FRAME_SIZE, Protection, USER_SPACE_VA_LIMIT, VirtAddr};
use halos_kmem::{
    FRAME_LIST_END, FrameAllocator, FrameMeta, FrameState, OnceInit, OwnedFrameChain,
    OwnedPhysFrame, PhysFrameId,
};
use halos_mem::{MemError, PageMapper, USER_VA_MIN};
use x86_64::PhysAddr;
use x86_64::VirtAddr as X86VirtAddr;
use x86_64::instructions::tlb;
use x86_64::registers::control::{Cr0, Cr0Flags, Cr3, Cr3Flags};
use x86_64::registers::model_specific::{Efer, EferFlags};
use x86_64::structures::paging::{PageTable, PageTableFlags, PhysFrame as X86PhysFrame};

use crate::boot::boot_info::BootInfo;
use crate::boot::pvh_info::HvmStartInfo;
use crate::serial::IrqSpinLock;

/// Physical memory direct-map base (`PML4[256..384]`, mapped 2 MiB RW+NX).
pub const PHYS_MAP_BASE: u64 = 0xFFFF_8000_0000_0000;

/// Kernel MMIO remap window base (`PML4[384]`, reserved for LAPIC/IOAPIC/PCIe).
pub const MMIO_WINDOW_BASE: u64 = 0xFFFF_C000_0000_0000;

/// Guard-bounded kernel stack window base (`PML4[416]`, e.g., per-core `SchedulerStack`s).
pub const KERNEL_STACK_WINDOW_BASE: u64 = 0xFFFF_D000_0000_0000;

/// Higher-half kernel virtual base (`-2 GiB`, `PML4[511]`, `PDPT[510]`).
pub const KERNEL_VMA_BASE: u64 = 0xFFFF_FFFF_8000_0000;

/// Initial 4 GiB direct-map window installed by early PVH boot tables (`entry.S`).
pub const BOOT_DIRECT_MAP_LIMIT: u64 = 4 * 1024 * 1024 * 1024;

/// Hard architectural ceiling of `PML4[256..384]` (128 PML4 slots × 512 GiB = 64 TiB).
pub const MAX_DIRECT_MAP_BYTES: u64 = MMIO_WINDOW_BASE - PHYS_MAP_BASE;

/// 2 MiB huge-page alignment used for the higher-half physical direct-map.
const HUGE_PAGE_2M: u64 = 2 * 1024 * 1024;

unsafe extern "C" {
    static _text_start: u8;
    static _text_end: u8;
    static _rodata_start: u8;
    static _rodata_end: u8;
    static _data_start: u8;
    static _data_end: u8;
    static _boot_stack_guard: u8;
    static _boot_stack_bottom: u8;
    static _boot_stack_top: u8;
}

static PHYS_HINTS: [AtomicUsize; crate::arch::acpi::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; crate::arch::acpi::MAX_CPUS];
static PHYS_ALLOC: OnceInit<FrameAllocator> = OnceInit::new();
static BOOT_CR3_PHYS: AtomicU64 = AtomicU64::new(0);
static MASTER_CR3_ONCE: OnceInit<u64> = OnceInit::new();
static DIRECT_MAP_LIMIT_BYTES: AtomicU64 = AtomicU64::new(BOOT_DIRECT_MAP_LIMIT);
static MAX_USABLE_RAM_PHYS: AtomicU64 = AtomicU64::new(0);

const MAX_MMIO_CACHED: usize = 32;
/// Maximum 4 KiB pages addressable within a single 512 GiB PML4 slot (`1 << 27`).
const MAX_SINGLE_PML4_WINDOW_PAGES: u64 = 1u64 << 27;

struct KernelVmState {
    mmio_next_page: u64,
    mmio_cache: [(u64, u64); MAX_MMIO_CACHED],
    mmio_cache_len: usize,
    kstack_next_page: u64,
}

static KERNEL_VM: IrqSpinLock<KernelVmState> = IrqSpinLock::new(KernelVmState {
    mmio_next_page: 0,
    mmio_cache: [(0, 0); MAX_MMIO_CACHED],
    mmio_cache_len: 0,
    kstack_next_page: 0,
});

/// Guard-bounded supervisor kernel stack mapped in [`KERNEL_STACK_WINDOW_BASE`].
///
/// The page at `guard_va` is strictly NOT PRESENT; usable RW+NX pages occupy
/// `[bottom_va, top_va)` (`pages` consecutive 4 KiB frames).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct GuardedKernelStack {
    pub guard_va: u64,
    pub bottom_va: u64,
    pub top_va: u64,
    pub pages: usize,
}

impl GuardedKernelStack {
    /// Construct the corresponding [`halos_mem::SchedulerStack`] descriptor.
    #[inline]
    pub const fn as_scheduler_stack(
        &self,
        region: halos_abi::RegionId,
    ) -> halos_mem::SchedulerStack {
        halos_mem::SchedulerStack {
            region,
            base: self.top_va as usize,
            limit: self.bottom_va as usize,
        }
    }
}

/// Exclusive upper physical address currently mapped in `PHYS_MAP_BASE`.
///
/// Starts at `BOOT_DIRECT_MAP_LIMIT` (`4 GiB`) during early boot and expands in
/// [`finalize_kernel_page_tables`] to `max(4 GiB, align_up_2m(max_usable_ram_phys))`.
#[inline]
pub fn direct_map_limit() -> u64 {
    DIRECT_MAP_LIMIT_BYTES.load(Ordering::Acquire)
}

/// Exclusive upper physical address of usable RAM discovered at boot.
#[inline]
pub fn max_usable_ram_phys() -> u64 {
    MAX_USABLE_RAM_PHYS.load(Ordering::Acquire)
}

/// Translate a physical address covered by the direct-map into its higher-half virtual address.
#[inline]
pub const fn phys_to_virt(phys: u64) -> u64 {
    PHYS_MAP_BASE + phys
}

/// Translate a physical address `< direct_map_limit()` to its direct-mapped kernel mutable pointer.
#[inline]
fn phys_to_mut_ptr<T>(phys: u64) -> *mut T {
    let limit = direct_map_limit();
    assert!(
        phys < limit,
        "physical address {phys:#x} outside active direct-map ({limit:#x})"
    );
    phys_to_virt(phys) as usize as *mut T
}

/// Translate a physical address `< direct_map_limit()` to its direct-mapped kernel const pointer.
#[inline]
fn phys_to_const_ptr<T>(phys: u64) -> *const T {
    let limit = direct_map_limit();
    assert!(
        phys < limit,
        "physical address {phys:#x} outside active direct-map ({limit:#x})"
    );
    phys_to_virt(phys) as usize as *const T
}

#[inline]
const fn align_up_u64(val: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    let mask = align - 1;
    val.checked_add(mask)
        .expect("physical address alignment overflow")
        & !mask
}

#[inline]
const fn align_down_u64(val: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    val & !(align - 1)
}

/// Physical `[start, end)` bounds of the loaded kernel image exported by `linker/pvh.ld`.
///
/// Uses `movabs` (`R_X86_64_64`) because physical addresses (`0x0010_0000+`) lie outside
/// the `-2 GiB` range addressable by `code-model: kernel` PC-relative relocations.
#[inline]
pub fn kernel_phys_range() -> (u64, u64) {
    let start: u64;
    let end: u64;
    unsafe {
        asm!(
            "movabs {start}, offset _kernel_phys_start",
            "movabs {end}, offset _kernel_phys_end",
            start = out(reg) start,
            end = out(reg) end,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    (start, end)
}

/// Page-aligned higher-half virtual start address of kernel `.text`.
#[inline]
pub fn kernel_text_start_va() -> u64 {
    (&raw const _text_start) as u64
}

/// Page-aligned higher-half virtual start address of kernel `.rodata`.
#[inline]
pub fn kernel_rodata_start_va() -> u64 {
    (&raw const _rodata_start) as u64
}

/// Page-aligned higher-half virtual start address of kernel `.data` / `.bss`.
#[inline]
pub fn kernel_data_start_va() -> u64 {
    (&raw const _data_start) as u64
}

/// Page-aligned higher-half virtual address of the unmapped 4 KiB boot-stack guard page.
#[inline]
pub fn boot_stack_guard_va() -> u64 {
    (&raw const _boot_stack_guard) as u64
}

/// Page-aligned higher-half virtual base of the usable boot stack (directly above guard page).
#[inline]
pub fn boot_stack_bottom_va() -> u64 {
    (&raw const _boot_stack_bottom) as u64
}

/// Page-aligned higher-half virtual top of the boot stack.
#[inline]
pub fn boot_stack_top_va() -> u64 {
    (&raw const _boot_stack_top) as u64
}

/// Enable real x86_64 hardware W^X enforcement (`IA32_EFER.NXE = 1`, `CR0.WP = 1`)
/// and record the initial boot PML4 physical address.
pub fn enable_hw_wx_enforcement() -> u64 {
    unsafe {
        Efer::update(|flags| {
            flags.insert(EferFlags::NO_EXECUTE_ENABLE);
        });
        Cr0::update(|flags| {
            flags.insert(Cr0Flags::WRITE_PROTECT);
        });
    }
    let (boot_frame, _flags) = Cr3::read();
    let cr3_phys = boot_frame.start_address().as_u64();
    BOOT_CR3_PHYS.store(cr3_phys, Ordering::Release);
    cr3_phys
}

/// Physical address of the active master kernel PML4 (updated when [`finalize_kernel_page_tables`] switches `CR3`).
#[inline]
pub fn boot_cr3_phys() -> u64 {
    BOOT_CR3_PHYS.load(Ordering::Acquire)
}

/// Physical address of the hardware PML4 currently loaded in `CR3`.
#[inline]
pub fn active_cr3_phys() -> u64 {
    let (frame, _flags) = Cr3::read();
    frame.start_address().as_u64()
}

/// Load a 4 KiB-aligned PML4 physical address directly into `CR3`.
///
/// # Safety
/// `cr3_phys` must point to a valid 4-level PML4 mapping the executing higher-half kernel.
#[inline]
pub unsafe fn write_cr3_phys(cr3_phys: u64) {
    assert_eq!(
        cr3_phys & 0x8000_0000_0000_0FFF,
        0,
        "CR3 physical address must be 4 KiB-aligned with PCID/NOFLUSH bits clear"
    );
    let frame = X86PhysFrame::containing_address(PhysAddr::new(cr3_phys));
    unsafe {
        Cr3::write(frame, Cr3Flags::empty());
    }
}

/// Convert a [`Protection`] enum into exact x86_64 user leaf PTE flags (structural W^X).
///
/// Rejects `Protection::None` fail-closed so `GUARD` pages are never mapped `PRESENT`.
#[inline]
pub const fn prot_to_x86_flags(prot: Protection) -> Result<PageTableFlags, MemError> {
    match prot {
        Protection::None => Err(MemError::InvalidProtection),
        Protection::ReadOnly => Ok(PageTableFlags::PRESENT
            .union(PageTableFlags::USER_ACCESSIBLE)
            .union(PageTableFlags::NO_EXECUTE)),
        Protection::ReadWrite => Ok(PageTableFlags::PRESENT
            .union(PageTableFlags::WRITABLE)
            .union(PageTableFlags::USER_ACCESSIBLE)
            .union(PageTableFlags::NO_EXECUTE)),
        Protection::ReadExecute => {
            Ok(PageTableFlags::PRESENT.union(PageTableFlags::USER_ACCESSIBLE))
        }
    }
}

/// Decode x86_64 leaf PTE flags back into [`Protection`], rejecting any W+X state.
#[inline]
pub fn x86_flags_to_prot(flags: PageTableFlags) -> Option<Protection> {
    if !flags.contains(PageTableFlags::PRESENT) {
        return None;
    }
    let writable = flags.contains(PageTableFlags::WRITABLE);
    let nx = flags.contains(PageTableFlags::NO_EXECUTE);
    match (writable, nx) {
        (false, true) => Some(Protection::ReadOnly),
        (true, true) => Some(Protection::ReadWrite),
        (false, false) => Some(Protection::ReadExecute),
        (true, false) => None, // W+X is illegal
    }
}

/// Fixed-capacity boot reservation list used during early bitmap/`FrameMeta` carving.
struct ReservedSpans {
    spans: [(u64, u64); 32],
    len: usize,
}

impl ReservedSpans {
    const fn new() -> Self {
        Self {
            spans: [(0, 0); 32],
            len: 0,
        }
    }

    fn push_byte_range(&mut self, addr: u64, len: u64) {
        if len == 0 {
            return;
        }
        let page = FRAME_SIZE as u64;
        let start = align_down_u64(addr, page);
        let end = align_up_u64(addr.saturating_add(len), page);
        if start >= end {
            return;
        }
        assert!(self.len < self.spans.len(), "boot reserved span table full");
        self.spans[self.len] = (start, end);
        self.len += 1;
    }

    fn slice(&self) -> &[(u64, u64)] {
        &self.spans[..self.len]
    }
}

/// Find a contiguous `carve_bytes`-sized physical span inside usable RAM below
/// `BOOT_DIRECT_MAP_LIMIT` (already accessible via the boot 4 GiB direct map)
/// that does not overlap any reserved boot interval.
fn find_boot_carve_span(
    boot: &BootInfo,
    min_usable_addr: u64,
    carve_bytes: u64,
    reserved: &[(u64, u64)],
) -> Option<u64> {
    let page = FRAME_SIZE as u64;
    for region in boot.usable_regions() {
        let Some(region_end) = region.phys_start.checked_add(region.len) else {
            continue;
        };
        let mut cursor = align_up_u64(region.phys_start.max(min_usable_addr), page);
        let limit = align_down_u64(region_end.min(BOOT_DIRECT_MAP_LIMIT), page);
        while let Some(cand_end) = cursor.checked_add(carve_bytes) {
            if cand_end > limit {
                break;
            }
            let mut bumped = false;
            for &(r_start, r_end) in reserved {
                if cursor < r_end && cand_end > r_start {
                    cursor = align_up_u64(r_end, page);
                    bumped = true;
                    break;
                }
            }
            if !bumped {
                return Some(cursor);
            }
        }
    }
    None
}

fn seal_range_in_tables(
    bitmap: &[AtomicU64],
    meta: &[FrameMeta],
    frame_count: usize,
    start_phys: u64,
    end_phys: u64,
) {
    if start_phys >= end_phys {
        return;
    }
    let page = FRAME_SIZE as u64;
    let first = (start_phys / page) as usize;
    let last = end_phys.div_ceil(page) as usize;
    for (f, m) in meta
        .iter()
        .enumerate()
        .take(last.min(frame_count))
        .skip(first)
    {
        let word = f / 64;
        let bit = 1u64 << (f % 64);
        bitmap[word].fetch_or(bit, Ordering::Relaxed);
        m.next_frame.store(FRAME_LIST_END, Ordering::Relaxed);
        m.owner_tag.store(0, Ordering::Relaxed);
        m.flags.store(0, Ordering::Relaxed);
        m.state.store(FrameState::Reserved as u8, Ordering::Relaxed);
    }
}

/// Initialize the global physical [`FrameAllocator`] from platform-neutral [`BootInfo`].
///
/// Dynamically computes `max_usable_ram_phys` across all E820/PVH usable RAM
/// regions (no 256 MiB / `MAX_PHYS_FRAMES` cap), boot-carves contiguous physical
/// frames for `bitmap` + `[FrameMeta; N]` inside `PHYS_MAP_BASE`, seals low 1 MiB,
/// kernel image, PVH metadata, boot modules, and the carved metadata frames
/// themselves as `FrameState::Reserved`, seals phantom tail bits, and publishes
/// `&'static FrameAllocator` via `halos_kmem::OnceInit` (`Release`/`Acquire` per `ADR-0001`).
pub fn init_phys_memory(boot: &BootInfo) -> &'static FrameAllocator {
    PHYS_ALLOC.init(|| {
        let page = FRAME_SIZE as u64;
        let (kernel_phys_start, kernel_phys_end_raw) = kernel_phys_range();
        assert!(
            kernel_phys_start >= 0x0010_0000
                && kernel_phys_end_raw > kernel_phys_start
                && kernel_phys_end_raw < BOOT_DIRECT_MAP_LIMIT,
            "invalid physical kernel bounds: [{:#x}, {:#x})",
            kernel_phys_start,
            kernel_phys_end_raw
        );
        let kernel_phys_end = align_up_u64(kernel_phys_end_raw, page);
        let min_usable_addr = kernel_phys_end.max(0x0010_0000);

        // Compute the highest usable RAM physical address (capped by 64 TiB direct-map slot range).
        let mut max_ram = 0u64;
        for region in boot.usable_regions() {
            if let Some(end) = region.phys_start.checked_add(region.len) {
                let aligned_end = align_down_u64(end.min(MAX_DIRECT_MAP_BYTES), page);
                if aligned_end > max_ram {
                    max_ram = aligned_end;
                }
            }
        }
        assert!(
            max_ram > min_usable_addr,
            "insufficient usable physical RAM reported by loader ({max_ram:#x} <= {min_usable_addr:#x})"
        );
        let frame_count = usize::try_from(max_ram / page)
            .expect("physical frame count exceeds usize");
        assert!(frame_count > 0, "zero physical frames discovered");

        // Collect all physical boot reservations before carving allocator metadata.
        let mut reserved = ReservedSpans::new();
        reserved.push_byte_range(0, 0x0010_0000);
        reserved.push_byte_range(
            kernel_phys_start,
            kernel_phys_end.saturating_sub(kernel_phys_start),
        );
        if boot.source_info_phys != 0 {
            reserved.push_byte_range(
                boot.source_info_phys,
                size_of::<HvmStartInfo>() as u64,
            );
        }
        reserved.push_byte_range(boot.memmap_phys_range.0, boot.memmap_phys_range.1);
        reserved.push_byte_range(boot.modlist_phys_range.0, boot.modlist_phys_range.1);
        reserved.push_byte_range(boot.cmdline_phys_range.0, boot.cmdline_phys_range.1);
        for m in boot.modules() {
            reserved.push_byte_range(m.phys_start, m.len);
            reserved.push_byte_range(m.cmdline_phys_range.0, m.cmdline_phys_range.1);
        }

        // Compute exact boot-carve layout: `[AtomicU64; bitmap_words]` followed by
        // 16-byte aligned `[FrameMeta; frame_count]`.
        let bitmap_words = frame_count.div_ceil(64);
        let bitmap_bytes = (bitmap_words as u64)
            .checked_mul(size_of::<AtomicU64>() as u64)
            .expect("bitmap size overflow");
        let meta_offset = align_up_u64(bitmap_bytes, align_of::<FrameMeta>() as u64);
        let meta_bytes = (frame_count as u64)
            .checked_mul(size_of::<FrameMeta>() as u64)
            .expect("FrameMeta table size overflow");
        let carve_bytes = align_up_u64(
            meta_offset
                .checked_add(meta_bytes)
                .expect("allocator metadata carve overflow"),
            page,
        );

        let carve_phys = find_boot_carve_span(boot, min_usable_addr, carve_bytes, reserved.slice())
            .expect("unable to boot-carve contiguous RAM below 4 GiB for bitmap + [FrameMeta; N]");
        let carve_end = carve_phys + carve_bytes;
        reserved.push_byte_range(carve_phys, carve_bytes);

        // Initialize every word to all-1s (`Reserved`) and every FrameMeta to `FrameState::Reserved`.
        let bitmap_ptr = phys_to_mut_ptr::<AtomicU64>(carve_phys);
        let meta_ptr = phys_to_mut_ptr::<FrameMeta>(carve_phys + meta_offset);
        // SAFETY: `[carve_phys, carve_end)` is exclusive usable RAM < 4 GiB, mapped
        // RW+NX in `PHYS_MAP_BASE`, page-aligned (>= 16-byte aligned), and reserved
        // permanently for the `'static` lifetime of the kernel.
        let (bitmap, meta): (&'static [AtomicU64], &'static [FrameMeta]) = unsafe {
            for w in 0..bitmap_words {
                ptr::write(bitmap_ptr.add(w), AtomicU64::new(u64::MAX));
            }
            for f in 0..frame_count {
                ptr::write(meta_ptr.add(f), FrameMeta::reserved());
            }
            (
                core::slice::from_raw_parts(bitmap_ptr, bitmap_words),
                core::slice::from_raw_parts(meta_ptr, frame_count),
            )
        };

        // Release free frames within usable RAM regions.
        for region in boot.usable_regions() {
            let Some(region_end) = region.phys_start.checked_add(region.len) else {
                continue;
            };
            let start = align_up_u64(region.phys_start.max(min_usable_addr), page);
            let end = align_down_u64(region_end.min(max_ram), page);
            if start >= end {
                continue;
            }
            let first_frame = (start / page) as usize;
            let last_frame = (end / page) as usize;
            for (f, m) in meta.iter().enumerate().take(last_frame).skip(first_frame) {
                let word = f / 64;
                let bit = 1u64 << (f % 64);
                bitmap[word].fetch_and(!bit, Ordering::Relaxed);
                m.next_frame.store(FRAME_LIST_END, Ordering::Relaxed);
                m.owner_tag.store(0, Ordering::Relaxed);
                m.flags.store(0, Ordering::Relaxed);
                m.state.store(FrameState::Free as u8, Ordering::Relaxed);
            }
        }

        // Re-seal every reserved span (low 1 MiB, kernel, PVH tables, modules, and carved metadata).
        for &(r_start, r_end) in reserved.slice() {
            seal_range_in_tables(bitmap, meta, frame_count, r_start, r_end);
        }
        // Belt-and-suspenders: explicitly ensure carved metadata stays reserved.
        seal_range_in_tables(bitmap, meta, frame_count, carve_phys, carve_end);

        MAX_USABLE_RAM_PHYS.store(max_ram, Ordering::Release);
        FrameAllocator::new(bitmap, meta, frame_count, &PHYS_HINTS)
    })
}

/// Access the globally published physical [`FrameAllocator`], if initialized.
#[inline]
pub fn phys_frame_allocator() -> Option<&'static FrameAllocator> {
    PHYS_ALLOC.get()
}

fn alloc_zeroed_kernel_table(phys_alloc: &'static FrameAllocator) -> u64 {
    let frame = phys_alloc
        .alloc_frame_from(0, FrameState::KernelStatic)
        .expect("out of physical frames while building master kernel page tables");
    let phys = frame.phys_addr();
    unsafe {
        ptr::write_bytes(phys_to_mut_ptr::<u8>(phys), 0, FRAME_SIZE);
    }
    let _ = frame.leak_static();
    phys
}

fn kernel_get_or_create_table_with_flags(
    phys_alloc: &'static FrameAllocator,
    table_phys: u64,
    index: usize,
    entry_flags: PageTableFlags,
) -> u64 {
    let table = unsafe { &mut *phys_to_mut_ptr::<PageTable>(table_phys) };
    let entry = &mut table[index];
    if entry.is_unused() {
        let child_phys = alloc_zeroed_kernel_table(phys_alloc);
        entry.set_addr(PhysAddr::new(child_phys), entry_flags);
        child_phys
    } else {
        assert!(
            !entry.flags().contains(PageTableFlags::HUGE_PAGE),
            "unexpected huge page while building kernel page tables"
        );
        entry.addr().as_u64()
    }
}

fn kernel_get_or_create_table(
    phys_alloc: &'static FrameAllocator,
    table_phys: u64,
    index: usize,
) -> u64 {
    // Supervisor-only intermediate table (U=0); leaf PTEs enforce exact W^X.
    kernel_get_or_create_table_with_flags(
        phys_alloc,
        table_phys,
        index,
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE,
    )
}

fn map_kernel_4k_page(
    pml4_phys: u64,
    phys_alloc: &'static FrameAllocator,
    va: u64,
    phys: u64,
    flags: PageTableFlags,
) {
    assert!(
        va.is_multiple_of(FRAME_SIZE as u64),
        "unaligned kernel VA {:#x}",
        va
    );
    assert!(
        phys.is_multiple_of(FRAME_SIZE as u64),
        "unaligned kernel PA {:#x}",
        phys
    );
    let p4 = ((va >> 39) & 0x1FF) as usize;
    let p3 = ((va >> 30) & 0x1FF) as usize;
    let p2 = ((va >> 21) & 0x1FF) as usize;
    let p1 = ((va >> 12) & 0x1FF) as usize;

    let pdpt_phys = kernel_get_or_create_table(phys_alloc, pml4_phys, p4);
    let pd_phys = kernel_get_or_create_table(phys_alloc, pdpt_phys, p3);
    let pt_phys = kernel_get_or_create_table(phys_alloc, pd_phys, p2);

    let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pt_phys) };
    assert!(
        pt[p1].is_unused(),
        "overlapping kernel section mapping at VA {:#x}",
        va
    );
    pt[p1].set_addr(PhysAddr::new(phys), flags);
}

/// Map `[0, direct_map_bytes)` into `PHYS_MAP_BASE` (`PML4[256..384]`) using
/// supervisor-only 2 MiB RW+NX huge pages.
fn map_dynamic_direct_map(
    master_pml4_phys: u64,
    phys_alloc: &'static FrameAllocator,
    direct_map_bytes: u64,
) {
    assert!(
        (BOOT_DIRECT_MAP_LIMIT..=MAX_DIRECT_MAP_BYTES).contains(&direct_map_bytes)
            && direct_map_bytes.is_multiple_of(HUGE_PAGE_2M),
        "invalid dynamic direct-map size {direct_map_bytes:#x}"
    );
    let upper_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
    let leaf_2m_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::HUGE_PAGE;

    let mut phys = 0u64;
    while phys < direct_map_bytes {
        let va = PHYS_MAP_BASE + phys;
        let p4 = ((va >> 39) & 0x1FF) as usize;
        let p3 = ((va >> 30) & 0x1FF) as usize;
        let p2 = ((va >> 21) & 0x1FF) as usize;
        assert!(
            (256..384).contains(&p4),
            "direct-map PML4 index {p4} collided with non-direct-map window"
        );
        let pdpt_phys = kernel_get_or_create_table_with_flags(
            phys_alloc,
            master_pml4_phys,
            p4,
            upper_flags,
        );
        let pd_phys = kernel_get_or_create_table_with_flags(
            phys_alloc,
            pdpt_phys,
            p3,
            upper_flags,
        );
        let pd = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pd_phys) };
        pd[p2].set_addr(PhysAddr::new(phys), leaf_2m_flags);
        phys += HUGE_PAGE_2M;
    }
}

/// Build and activate the production master kernel PML4:
/// 1. Allocates a fresh zeroed master PML4 from `phys_alloc` (`FrameState::KernelStatic`).
/// 2. Maps `[0, max(4 GiB, align_up_2m(max_usable_ram_phys)))` into `PHYS_MAP_BASE`
///    (`PML4[256..384]`) using 2 MiB RW+NX supervisor huge pages.
/// 3. Maps `.text` (RX), `.rodata` (RO+NX), and `.data`/`.bss` (RW+NX) at 4 KiB
///    granularity in `PML4[511]` with strict hardware W^X (supervisor-only, `U=0`).
/// 4. Leaves `_boot_stack_guard` strictly NOT PRESENT so boot-stack overflow faults cleanly.
/// 5. Leaves `PML4[0..256]` completely empty (permanently drops the temporary low identity map).
/// 6. Loads the master PML4 into `CR3`, updates [`boot_cr3_phys`], and publishes [`direct_map_limit`].
pub fn finalize_kernel_page_tables(phys_alloc: &'static FrameAllocator) -> u64 {
    *MASTER_CR3_ONCE.init(|| {
        let old_cr3_phys = boot_cr3_phys();
        assert!(old_cr3_phys != 0, "boot CR3 must be recorded before finalizing");

        let text_start = (&raw const _text_start) as u64;
        let text_end = (&raw const _text_end) as u64;
        let rodata_start = (&raw const _rodata_start) as u64;
        let rodata_end = (&raw const _rodata_end) as u64;
        let data_start = (&raw const _data_start) as u64;
        let data_end = (&raw const _data_end) as u64;
        let guard_va = (&raw const _boot_stack_guard) as u64;
        let stack_bottom = (&raw const _boot_stack_bottom) as u64;
        let stack_top = (&raw const _boot_stack_top) as u64;

        let page = FRAME_SIZE as u64;
        for sym in [
            text_start,
            text_end,
            rodata_start,
            rodata_end,
            data_start,
            data_end,
            guard_va,
            stack_bottom,
            stack_top,
        ] {
            assert!(
                sym >= KERNEL_VMA_BASE && sym.is_multiple_of(page),
                "higher-half kernel symbol {:#x} must be >= KERNEL_VMA_BASE and 4 KiB aligned",
                sym
            );
        }
        assert!(
            text_start < text_end
                && text_end <= rodata_start
                && rodata_start <= rodata_end
                && rodata_end <= data_start
                && data_start < data_end,
            "kernel sections must be ordered and non-overlapping"
        );
        assert!(
            guard_va >= data_start
                && guard_va + page == stack_bottom
                && stack_bottom < stack_top
                && stack_top <= data_end,
            "boot stack guard must sit immediately below _boot_stack_bottom inside .bss"
        );

        let master_pml4_phys = alloc_zeroed_kernel_table(phys_alloc);

        // Build dynamic supervisor RW+NX 2 MiB direct-map covering at least 4 GiB
        // and all discovered usable RAM up to `MAX_DIRECT_MAP_BYTES`.
        let discovered_ram = max_usable_ram_phys();
        let target_direct_map = align_up_u64(
            discovered_ram.max(BOOT_DIRECT_MAP_LIMIT),
            HUGE_PAGE_2M,
        )
        .min(MAX_DIRECT_MAP_BYTES);
        map_dynamic_direct_map(master_pml4_phys, phys_alloc, target_direct_map);

        // Strict 4 KiB W^X kernel mappings (all supervisor-only, U=0):
        //   .text        -> PRESENT (RX: W=0, NX=0)
        //   .rodata      -> PRESENT | NO_EXECUTE (RO+NX: W=0, NX=1)
        //   .data / .bss -> PRESENT | WRITABLE | NO_EXECUTE (RW+NX: W=1, NX=1),
        //                   EXCLUDING `_boot_stack_guard` (left strictly NOT PRESENT!).
        let rx_flags = PageTableFlags::PRESENT;
        let ro_nx_flags = PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE;
        let rw_nx_flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;

        let mut va = text_start;
        while va < text_end {
            map_kernel_4k_page(master_pml4_phys, phys_alloc, va, va - KERNEL_VMA_BASE, rx_flags);
            va += page;
        }

        va = rodata_start;
        while va < rodata_end {
            map_kernel_4k_page(
                master_pml4_phys,
                phys_alloc,
                va,
                va - KERNEL_VMA_BASE,
                ro_nx_flags,
            );
            va += page;
        }

        va = data_start;
        while va < data_end {
            if va != guard_va {
                map_kernel_4k_page(
                    master_pml4_phys,
                    phys_alloc,
                    va,
                    va - KERNEL_VMA_BASE,
                    rw_nx_flags,
                );
            }
            va += page;
        }

        // Pre-allocate empty supervisor PDPT frames for PML4[384] (MMIO_WINDOW_BASE)
        // and PML4[416] (KERNEL_STACK_WINDOW_BASE) BEFORE returning master_pml4_phys.
        // Every user PML4 cloned via X86PageMapper::create_root() copies PML4[256..512],
        // so MMIO mappings (LAPIC) and guarded kernel stacks added later are immediately
        // visible across ALL process CR3 address spaces without per-process sync.
        let mmio_p4 = ((MMIO_WINDOW_BASE >> 39) & 0x1FF) as usize;
        let kstack_p4 = ((KERNEL_STACK_WINDOW_BASE >> 39) & 0x1FF) as usize;
        assert_eq!(mmio_p4, 384);
        assert_eq!(kstack_p4, 416);
        let _ = kernel_get_or_create_table(phys_alloc, master_pml4_phys, mmio_p4);
        let _ = kernel_get_or_create_table(phys_alloc, master_pml4_phys, kstack_p4);

        // Switch hardware CR3 to the master kernel PML4 (flushes TLB, drops PML4[0] forever).
        let master_frame = X86PhysFrame::containing_address(PhysAddr::new(master_pml4_phys));
        unsafe {
            Cr3::write(master_frame, Cr3Flags::empty());
        }
        DIRECT_MAP_LIMIT_BYTES.store(target_direct_map, Ordering::Release);
        BOOT_CR3_PHYS.store(master_pml4_phys, Ordering::Release);
        master_pml4_phys
    })
}

/// Map a 4 KiB physical MMIO page into [`MMIO_WINDOW_BASE`] with strong-uncacheable
/// supervisor-only flags (`PRESENT | WRITABLE | NO_EXECUTE | NO_CACHE | WRITE_THROUGH`).
///
/// Idempotent: repeated calls for an already-mapped `phys_base` return the existing VA.
pub fn map_mmio_page(phys_alloc: &'static FrameAllocator, phys_base: u64) -> u64 {
    let page = FRAME_SIZE as u64;
    assert!(
        phys_base.is_multiple_of(page),
        "MMIO physical base {:#x} must be 4 KiB aligned",
        phys_base
    );
    let master_pml4 = boot_cr3_phys();
    assert!(
        master_pml4 != 0,
        "master kernel PML4 must be finalized before map_mmio_page"
    );

    let mut vm = KERNEL_VM.lock();
    for &(cached_phys, cached_va) in &vm.mmio_cache[..vm.mmio_cache_len] {
        if cached_phys == phys_base {
            return cached_va;
        }
    }

    assert!(
        vm.mmio_cache_len < MAX_MMIO_CACHED,
        "MMIO mapping cache exhausted"
    );
    let next_page = vm
        .mmio_next_page
        .checked_add(1)
        .expect("MMIO window page count overflow");
    assert!(
        next_page < MAX_SINGLE_PML4_WINDOW_PAGES,
        "MMIO window exceeded single PML4 slot"
    );
    let offset = vm
        .mmio_next_page
        .checked_mul(page)
        .expect("MMIO window byte offset overflow");
    let va = MMIO_WINDOW_BASE
        .checked_add(offset)
        .expect("MMIO window virtual address overflow");
    vm.mmio_next_page = next_page;

    let mmio_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    map_kernel_4k_page(master_pml4, phys_alloc, va, phys_base, mmio_flags);
    tlb::flush(X86VirtAddr::new(va));

    let idx = vm.mmio_cache_len;
    vm.mmio_cache[idx] = (phys_base, va);
    vm.mmio_cache_len += 1;
    va
}

/// Allocate a guard-bounded supervisor stack of `pages` 4 KiB RW+NX pages inside
/// [`KERNEL_STACK_WINDOW_BASE`], leaving the bottom `guard_va` page strictly NOT PRESENT.
pub fn alloc_guarded_kernel_stack(
    phys_alloc: &'static FrameAllocator,
    pages: usize,
) -> GuardedKernelStack {
    assert!(pages > 0, "guarded kernel stack must reserve at least 1 page");
    let master_pml4 = boot_cr3_phys();
    assert!(
        master_pml4 != 0,
        "master kernel PML4 must be finalized before alloc_guarded_kernel_stack"
    );

    let page = FRAME_SIZE as u64;
    let rw_nx_flags =
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;

    let mut vm = KERNEL_VM.lock();
    let span_pages = (pages as u64)
        .checked_add(1)
        .expect("kernel stack page count overflow");
    let next_page = vm
        .kstack_next_page
        .checked_add(span_pages)
        .expect("kernel stack window page count overflow");
    assert!(
        next_page < MAX_SINGLE_PML4_WINDOW_PAGES,
        "kernel stack window exceeded single PML4 slot"
    );
    let base_offset = vm
        .kstack_next_page
        .checked_mul(page)
        .expect("kernel stack window byte offset overflow");
    let guard_va = KERNEL_STACK_WINDOW_BASE
        .checked_add(base_offset)
        .expect("kernel stack window virtual address overflow");
    let bottom_va = guard_va
        .checked_add(page)
        .expect("kernel stack bottom virtual address overflow");
    let stack_bytes = (pages as u64)
        .checked_mul(page)
        .expect("kernel stack byte size overflow");
    let top_va = bottom_va
        .checked_add(stack_bytes)
        .expect("kernel stack top virtual address overflow");
    vm.kstack_next_page = next_page;

    for i in 0..pages {
        let frame = phys_alloc
            .alloc_frame_from(0, FrameState::KernelStatic)
            .expect("out of physical frames while allocating guarded kernel stack");
        let phys = frame.phys_addr();
        unsafe {
            ptr::write_bytes(phys_to_mut_ptr::<u8>(phys), 0, FRAME_SIZE);
        }
        let _ = frame.leak_static();
        let page_offset = (i as u64)
            .checked_mul(page)
            .expect("kernel stack page offset overflow");
        let va = bottom_va
            .checked_add(page_offset)
            .expect("kernel stack page virtual address overflow");
        map_kernel_4k_page(master_pml4, phys_alloc, va, phys, rw_nx_flags);
        tlb::flush(X86VirtAddr::new(va));
    }

    GuardedKernelStack {
        guard_va,
        bottom_va,
        top_va,
        pages,
    }
}

/// Inspect the flags of `PML4[index]` in the page-table root at `cr3_phys`.
pub fn pml4_entry_flags(cr3_phys: u64, index: usize) -> Option<PageTableFlags> {
    if cr3_phys == 0 || index >= 512 {
        return None;
    }
    let pml4 = unsafe { &*phys_to_const_ptr::<PageTable>(cr3_phys) };
    let entry = &pml4[index];
    if entry.is_unused() {
        None
    } else {
        Some(entry.flags())
    }
}

/// Returns `true` if `PML4[index]` in `cr3_phys` is marked `PRESENT`.
pub fn is_pml4_entry_present(cr3_phys: u64, index: usize) -> bool {
    pml4_entry_flags(cr3_phys, index)
        .is_some_and(|flags| flags.contains(PageTableFlags::PRESENT))
}

/// Walk the active master kernel `CR3` for `va`, returning `(phys_addr, leaf_flags)` if mapped.
pub fn lookup_kernel_pte(va: u64) -> Option<(u64, PageTableFlags)> {
    let cr3_phys = boot_cr3_phys();
    if cr3_phys == 0 {
        return None;
    }
    let p4 = ((va >> 39) & 0x1FF) as usize;
    let p3 = ((va >> 30) & 0x1FF) as usize;
    let p2 = ((va >> 21) & 0x1FF) as usize;
    let p1 = ((va >> 12) & 0x1FF) as usize;

    let pml4 = unsafe { &*phys_to_const_ptr::<PageTable>(cr3_phys) };
    let e4 = &pml4[p4];
    if !e4.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }

    let pdpt = unsafe { &*phys_to_const_ptr::<PageTable>(e4.addr().as_u64()) };
    let e3 = &pdpt[p3];
    if !e3.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }
    if e3.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Some((e3.addr().as_u64(), e3.flags()));
    }

    let pd = unsafe { &*phys_to_const_ptr::<PageTable>(e3.addr().as_u64()) };
    let e2 = &pd[p2];
    if !e2.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }
    if e2.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Some((e2.addr().as_u64(), e2.flags()));
    }

    let pt = unsafe { &*phys_to_const_ptr::<PageTable>(e2.addr().as_u64()) };
    let e1 = &pt[p1];
    if !e1.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }
    Some((e1.addr().as_u64(), e1.flags()))
}

/// Hardware x86_64 4-level page-table root owning a linear 4 KiB PML4 frame plus
/// an unbounded intrusive [`OwnedFrameChain`] of intermediate PDPT/PD/PT frames
/// (`FrameState::PageTable`, lifting the legacy `MAX_PT_FRAMES = 64` ceiling).
#[derive(Debug)]
pub struct X86PageTableRoot {
    pml4_frame: OwnedPhysFrame,
    pt_chain: OwnedFrameChain,
}

impl X86PageTableRoot {
    /// Physical address of the hardware PML4 frame suitable for writing into `CR3`.
    #[inline]
    pub const fn pml4_phys(&self) -> u64 {
        self.pml4_frame.phys_addr()
    }

    /// Number of intermediate page-table frames (PDPT + PD + PT) owned by this root.
    #[inline]
    pub const fn intermediate_frame_count(&self) -> usize {
        self.pt_chain.len() as usize
    }
}

/// Real x86_64 4-level hardware [`PageMapper`] backed by PVH physical RAM frames
/// accessed through the higher-half direct-map (`PHYS_MAP_BASE`).
pub struct X86PageMapper {
    frame_alloc: &'static FrameAllocator,
    core: usize,
}

impl X86PageMapper {
    /// Create a hardware mapper backed by `frame_alloc`.
    pub const fn new(frame_alloc: &'static FrameAllocator, core: usize) -> Self {
        Self { frame_alloc, core }
    }

    fn alloc_zeroed_table_frame(&self) -> Result<OwnedPhysFrame, MemError> {
        let frame = self
            .frame_alloc
            .alloc_frame_from(self.core, FrameState::PageTable)
            .ok_or(MemError::OutOfFrames)?;
        let phys = frame.phys_addr();
        unsafe {
            ptr::write_bytes(phys_to_mut_ptr::<u8>(phys), 0, FRAME_SIZE);
        }
        Ok(frame)
    }

    fn validate_frame(&self, frame: PhysFrameId) -> Result<u64, MemError> {
        let idx = usize::try_from(frame.0).map_err(|_| MemError::InvalidFrame(frame))?;
        if idx >= self.frame_alloc.frame_count() {
            return Err(MemError::InvalidFrame(frame));
        }
        frame
            .checked_byte_addr()
            .filter(|&phys| phys < direct_map_limit())
            .ok_or(MemError::InvalidFrame(frame))
    }

    #[inline]
    fn table_indices(virt: VirtAddr) -> Result<(usize, usize, usize, usize), MemError> {
        if !virt.0.is_multiple_of(FRAME_SIZE) {
            return Err(MemError::UnalignedAddress(virt));
        }
        let v = virt.0 as u64;
        // Canonical Ring-3 user bounds [USER_VA_MIN, USER_SPACE_VA_LIMIT):
        // protects null guard page (0x0..0xFFF) and guarantees p4 < 255
        // (keeping PML4[255] strictly empty for M3's `CorePollStack` and
        // structurally preventing CVE-2012-0217 non-canonical SYSRET traps).
        if v < USER_VA_MIN as u64 || v >= USER_SPACE_VA_LIMIT as u64 {
            return Err(MemError::InvalidVirtualAddress(v));
        }
        let p4 = ((v >> 39) & 0x1FF) as usize;
        let p3 = ((v >> 30) & 0x1FF) as usize;
        let p2 = ((v >> 21) & 0x1FF) as usize;
        let p1 = ((v >> 12) & 0x1FF) as usize;
        Ok((p4, p3, p2, p1))
    }

    /// Walk or allocate an intermediate user page-table level, prepending new
    /// frames into `root.pt_chain` with zero fixed frame cap.
    fn get_or_create_next_table(
        &self,
        root: &mut X86PageTableRoot,
        table_phys: u64,
        index: usize,
    ) -> Result<u64, MemError> {
        let table = unsafe { &mut *phys_to_mut_ptr::<PageTable>(table_phys) };
        let entry = &mut table[index];
        if entry.is_unused() {
            let child_frame = self.alloc_zeroed_table_frame()?;
            let child_phys = child_frame.phys_addr();
            self.frame_alloc
                .link_frame_chain(&mut root.pt_chain, child_frame, 0);
            entry.set_addr(
                PhysAddr::new(child_phys),
                PageTableFlags::PRESENT
                    | PageTableFlags::WRITABLE
                    | PageTableFlags::USER_ACCESSIBLE,
            );
            Ok(child_phys)
        } else {
            if entry.flags().contains(PageTableFlags::HUGE_PAGE) {
                return Err(MemError::AlreadyMapped(VirtAddr(0)));
            }
            Ok(entry.addr().as_u64())
        }
    }

    /// Read-only walk to the leaf PT physical address + P1 index, if all levels exist.
    fn walk_to_leaf_pt(
        root: &X86PageTableRoot,
        virt: VirtAddr,
    ) -> Result<Option<(u64, usize)>, MemError> {
        let (p4, p3, p2, p1) = Self::table_indices(virt)?;
        let pml4 = unsafe { &*phys_to_const_ptr::<PageTable>(root.pml4_phys()) };
        let e4 = &pml4[p4];
        if e4.is_unused() || e4.flags().contains(PageTableFlags::HUGE_PAGE) {
            return Ok(None);
        }
        let pdpt = unsafe { &*phys_to_const_ptr::<PageTable>(e4.addr().as_u64()) };
        let e3 = &pdpt[p3];
        if e3.is_unused() || e3.flags().contains(PageTableFlags::HUGE_PAGE) {
            return Ok(None);
        }
        let pd = unsafe { &*phys_to_const_ptr::<PageTable>(e3.addr().as_u64()) };
        let e2 = &pd[p2];
        if e2.is_unused() || e2.flags().contains(PageTableFlags::HUGE_PAGE) {
            return Ok(None);
        }
        Ok(Some((e2.addr().as_u64(), p1)))
    }

    /// Map a 4 KiB physical PCIe/MMIO BAR page into a Ring-3 process's isolated
    /// `X86PageTableRoot` with strong-uncacheable user flags:
    /// `PRESENT | WRITABLE | USER_ACCESSIBLE | NO_EXECUTE | NO_CACHE | WRITE_THROUGH`.
    ///
    /// Device MMIO physical addresses lie outside RAM `FrameAllocator` bounds and
    /// MUST be unmapped via [`Self::unmap_user_mmio_page`] (never freed to `FrameAllocator`).
    pub fn map_user_mmio_page(
        &mut self,
        root: &mut X86PageTableRoot,
        virt: VirtAddr,
        phys_addr: u64,
    ) -> Result<(), MemError> {
        if !phys_addr.is_multiple_of(FRAME_SIZE as u64) {
            return Err(MemError::UnalignedAddress(virt));
        }
        let (p4, p3, p2, p1) = Self::table_indices(virt)?;
        let pdpt_phys = self.get_or_create_next_table(root, root.pml4_phys(), p4)?;
        let pd_phys = self.get_or_create_next_table(root, pdpt_phys, p3)?;
        let pt_phys = self.get_or_create_next_table(root, pd_phys, p2)?;

        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pt_phys) };
        if !pt[p1].is_unused() {
            return Err(MemError::AlreadyMapped(virt));
        }

        let flags = PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::NO_EXECUTE
            | PageTableFlags::NO_CACHE
            | PageTableFlags::WRITE_THROUGH;
        pt[p1].set_addr(PhysAddr::new(phys_addr), flags);
        if active_cr3_phys() == root.pml4_phys() {
            tlb::flush(X86VirtAddr::new(virt.0 as u64));
        }
        Ok(())
    }

    #[inline]
    fn shootdown_root_page(root: &X86PageTableRoot, virt: VirtAddr) {
        if crate::arch::smp::online_cpu_count() > 1 || active_cr3_phys() == root.pml4_phys() {
            crate::arch::tlb::shootdown_page(virt.0 as u64);
        }
    }

    /// Unmap a user MMIO BAR page from `root` with synchronous cross-core TLB
    /// shootdown, without returning a `PhysFrameId` (device BARs are never RAM frames).
    pub fn unmap_user_mmio_page(
        &mut self,
        root: &mut X86PageTableRoot,
        virt: VirtAddr,
    ) -> Result<bool, MemError> {
        let Some((pt_phys, p1)) = Self::walk_to_leaf_pt(root, virt)? else {
            return Ok(false);
        };
        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pt_phys) };
        if pt[p1].is_unused() {
            return Ok(false);
        }
        pt[p1].set_unused();
        Self::shootdown_root_page(root, virt);
        Ok(true)
    }
}

impl PageMapper for X86PageMapper {
    type Root = X86PageTableRoot;

    fn create_root(&mut self) -> Result<Self::Root, MemError> {
        let pml4_frame = self.alloc_zeroed_table_frame()?;
        let pml4_phys = pml4_frame.phys_addr();

        let master_phys = boot_cr3_phys();
        assert!(
            master_phys != 0,
            "master kernel PML4 must be initialized before create_root"
        );
        let master_pml4 = unsafe { &*phys_to_const_ptr::<PageTable>(master_phys) };
        let new_pml4 = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pml4_phys) };
        // Clone ONLY higher-half supervisor kernel entries PML4[256..512];
        // PML4[0..256] stay 100% empty for Ring-3 user space.
        for idx in 256..512 {
            new_pml4[idx] = master_pml4[idx].clone();
        }

        Ok(X86PageTableRoot {
            pml4_frame,
            pt_chain: OwnedFrameChain::empty(FrameState::PageTable),
        })
    }

    fn destroy_root(&mut self, root: Self::Root) {
        assert_ne!(
            active_cr3_phys(),
            root.pml4_phys(),
            "cannot destroy active CR3"
        );
        // Synchronously shoot down any stale paging-structure / TLB entries across
        // all online cores BEFORE freeing intermediate PT frames and the PML4 frame.
        crate::arch::tlb::shootdown_all();
        // Free every intermediate PDPT/PD/PT frame in O(N) via intrusive FrameMeta chain.
        self.frame_alloc
            .free_frame_chain(root.pt_chain, FrameState::PageTable);
        // Free the PML4 frame itself.
        self.frame_alloc
            .free_frame(root.pml4_frame, FrameState::PageTable);
    }

    fn map_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
    ) -> Result<(), MemError> {
        let flags = prot_to_x86_flags(prot)?;
        let frame_phys = self.validate_frame(frame)?;
        let (p4, p3, p2, p1) = Self::table_indices(virt)?;

        let pdpt_phys = self.get_or_create_next_table(root, root.pml4_phys(), p4)?;
        let pd_phys = self.get_or_create_next_table(root, pdpt_phys, p3)?;
        let pt_phys = self.get_or_create_next_table(root, pd_phys, p2)?;

        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pt_phys) };
        if !pt[p1].is_unused() {
            return Err(MemError::AlreadyMapped(virt));
        }

        pt[p1].set_addr(PhysAddr::new(frame_phys), flags);
        if active_cr3_phys() == root.pml4_phys() {
            tlb::flush(X86VirtAddr::new(virt.0 as u64));
        }
        Ok(())
    }

    fn unmap_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
    ) -> Result<Option<PhysFrameId>, MemError> {
        let Some((pt_phys, p1)) = Self::walk_to_leaf_pt(root, virt)? else {
            return Ok(None);
        };
        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pt_phys) };
        if pt[p1].is_unused() {
            return Ok(None);
        }
        let prev_phys = pt[p1].addr().as_u64();
        pt[p1].set_unused();
        Self::shootdown_root_page(root, virt);
        Ok(Some(PhysFrameId(prev_phys / (FRAME_SIZE as u64))))
    }

    fn lookup(&self, root: &Self::Root, virt: VirtAddr) -> Option<(PhysFrameId, Protection)> {
        let (pt_phys, p1) = Self::walk_to_leaf_pt(root, virt).ok()??;
        let pt = unsafe { &*phys_to_const_ptr::<PageTable>(pt_phys) };
        let entry = &pt[p1];
        if entry.is_unused() {
            return None;
        }
        let prot = x86_flags_to_prot(entry.flags())?;
        Some((
            PhysFrameId(entry.addr().as_u64() / (FRAME_SIZE as u64)),
            prot,
        ))
    }

    fn write_frame(
        &mut self,
        frame: PhysFrameId,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemError> {
        let phys = self.validate_frame(frame)?;
        let end = offset
            .checked_add(data.len())
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        if end > FRAME_SIZE {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        if !data.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(
                    data.as_ptr(),
                    phys_to_mut_ptr::<u8>(phys + offset as u64),
                    data.len(),
                );
            }
        }
        Ok(())
    }

    fn zero_frame(&mut self, frame: PhysFrameId) -> Result<(), MemError> {
        let phys = self.validate_frame(frame)?;
        unsafe {
            ptr::write_bytes(phys_to_mut_ptr::<u8>(phys), 0, FRAME_SIZE);
        }
        Ok(())
    }

    fn read_frame(
        &self,
        frame: PhysFrameId,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), MemError> {
        let phys = self.validate_frame(frame)?;
        let end = offset
            .checked_add(out.len())
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        if end > FRAME_SIZE {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        if !out.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(
                    phys_to_const_ptr::<u8>(phys + offset as u64),
                    out.as_mut_ptr(),
                    out.len(),
                );
            }
        }
        Ok(())
    }

    #[inline]
    fn root_frame_count(&self, root: &Self::Root) -> u32 {
        1u32.saturating_add(root.intermediate_frame_count() as u32)
    }

    fn pt_frames_for_page(&self, root: &Self::Root, virt: VirtAddr) -> u32 {
        let Ok((p4, p3, p2, _p1)) = Self::table_indices(virt) else {
            return 0;
        };
        let pml4 = unsafe { &*phys_to_const_ptr::<PageTable>(root.pml4_phys()) };
        let e4 = &pml4[p4];
        if e4.is_unused() {
            return 3;
        }
        if e4.flags().contains(PageTableFlags::HUGE_PAGE) {
            return 0;
        }
        let pdpt = unsafe { &*phys_to_const_ptr::<PageTable>(e4.addr().as_u64()) };
        let e3 = &pdpt[p3];
        if e3.is_unused() {
            return 2;
        }
        if e3.flags().contains(PageTableFlags::HUGE_PAGE) {
            return 0;
        }
        let pd = unsafe { &*phys_to_const_ptr::<PageTable>(e3.addr().as_u64()) };
        let e2 = &pd[p2];
        if e2.is_unused() {
            return 1;
        }
        0
    }
}
