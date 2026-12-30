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
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::mem::{align_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering, fence};

use halos_abi::{
    CORE_POLL_GUARD_LOWER_VA, CORE_POLL_STACK_PAGES, CORE_POLL_STACK_PML4_IDX,
    CORE_POLL_STACK_TOP_VA, CORE_POLL_STACK_VA, FRAME_SIZE, PageRange, Protection,
    USER_SPACE_VA_LIMIT, VirtAddr,
};
use halos_kmem::{
    FRAME_LIST_END, FrameAllocator, FrameMeta, FrameState, OnceInit, OwnedFrameChain,
    OwnedPhysFrame, PhysFrameId,
};
use halos_mem::{ActivePollStackFrames, CacheMode, MemError, PageMapper, USER_VA_MIN};
use crate::arch::x86::{
    Cr0, Cr0Flags, Cr3, Efer, EferFlags, PageTable, PageTableFlags, PhysAddr,
    VirtAddr as X86VirtAddr, invlpg,
};

use crate::boot::boot_info::BootInfo;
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
static MAX_PHYS_ADDR_ONCE: OnceInit<u64> = OnceInit::new();
static CACHE_FLUSH_INFO_ONCE: OnceInit<(bool, usize)> = OnceInit::new();

#[derive(Copy, Clone, Debug)]
struct UefiKernelPhysWindow {
    vma_base: u64,
    phys_base: u64,
    phys_size: u64,
}

static UEFI_KERNEL_WINDOW: OnceInit<UefiKernelPhysWindow> = OnceInit::new();

const MAX_MMIO_CACHED: usize = 512;
const MAX_MMIO_RANGES_CACHED: usize = 64;
/// Maximum 4 KiB pages addressable within a single 512 GiB PML4 slot (`1 << 27`).
const MAX_SINGLE_PML4_WINDOW_PAGES: u64 = 1u64 << 27;

struct KernelVmState {
    mmio_next_page: u64,
    mmio_cache: [(u64, u64); MAX_MMIO_CACHED],
    mmio_cache_len: usize,
    mmio_range_cache: [(u64, u64, u64); MAX_MMIO_RANGES_CACHED],
    mmio_range_cache_len: usize,
    ecam_probe_va: u64,
    kstack_next_page: u64,
}

static KERNEL_VM: IrqSpinLock<KernelVmState> = IrqSpinLock::new(KernelVmState {
    mmio_next_page: 0,
    mmio_cache: [(0, 0); MAX_MMIO_CACHED],
    mmio_cache_len: 0,
    mmio_range_cache: [(0, 0, 0); MAX_MMIO_RANGES_CACHED],
    mmio_range_cache_len: 0,
    ecam_probe_va: 0,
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
    pub fn as_scheduler_stack(&self, region: halos_abi::RegionId) -> halos_mem::SchedulerStack {
        halos_mem::SchedulerStack {
            region,
            base: usize::try_from(self.top_va).unwrap_or(0),
            limit: usize::try_from(self.bottom_va).unwrap_or(0),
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

/// Architectural maximum physical address (`1u64 << cpuid_maxphyaddr()`, fallback
/// `39` bits = `512 GiB` when CPUID leaf `0x8000_0008` is absent; `IOMMU-IO-SPEC §2.2`).
#[inline]
pub fn max_phys_addr() -> u64 {
    *MAX_PHYS_ADDR_ONCE.init(|| {
        let max_ext_leaf = __cpuid(0x8000_0000).eax;
        let bits = if max_ext_leaf >= 0x8000_0008 {
            let raw = __cpuid(0x8000_0008).eax & 0xFF;
            if (32..=52).contains(&raw) { raw } else { 39 }
        } else {
            39
        };
        1u64 << bits
    })
}

/// Detect `(has_clflushopt, cache_line_bytes)` via CPUID (`0x01` & `0x07`) once.
fn cache_flush_info() -> (bool, usize) {
    *CACHE_FLUSH_INFO_ONCE.init(|| {
        let max_basic = __cpuid(0).eax;
        let leaf1 = __cpuid(1);
        let has_clfsh = (leaf1.edx & (1 << 19)) != 0;
        let line_size = if has_clfsh {
            let raw = (((leaf1.ebx >> 8) & 0xFF) as usize) * 8;
            if raw.is_power_of_two() && (16..=256).contains(&raw) {
                raw
            } else {
                64
            }
        } else {
            64
        };
        let has_clflushopt = max_basic >= 7 && (__cpuid_count(7, 0).ebx & (1 << 23)) != 0;
        (has_clflushopt, line_size)
    })
}

/// Flush CPU data-cache lines covering `[va, va + len)` and issue `sfence`
/// (`IOMMU-IO-SPEC §3.2`: mandatory before VT-d Context/IOTLB/IEC Queued
/// Invalidation whenever `ECAP_REG.C == 0` non-coherent hardware walk).
#[inline]
pub fn clflush_range(va: u64, len: usize) {
    if len == 0 {
        return;
    }
    let (has_clflushopt, line_size) = cache_flush_info();
    let mask = (line_size as u64) - 1;
    let mut cur = va & !mask;
    let end = va.saturating_add(len as u64);
    if has_clflushopt {
        while cur < end {
            // SAFETY: `has_clflushopt` was verified by CPUID leaf 7; `cur` lies in mapped kernel memory.
            unsafe {
                asm!("clflushopt [{}]", in(reg) cur, options(nostack, preserves_flags));
            }
            cur = cur.saturating_add(line_size as u64);
        }
    } else {
        while cur < end {
            // SAFETY: `clflush` is architectural on x86_64; `cur` lies in mapped kernel memory.
            unsafe {
                asm!("clflush [{}]", in(reg) cur, options(nostack, preserves_flags));
            }
            cur = cur.saturating_add(line_size as u64);
        }
    }
    // SAFETY: `sfence` orders preceding cache-line flushes globally on x86_64.
    unsafe {
        asm!("sfence", options(nostack, preserves_flags));
    }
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
    usize::try_from(phys_to_virt(phys)).unwrap_or(0) as *mut T
}

/// Translate a physical address `< direct_map_limit()` to its direct-mapped kernel const pointer.
#[inline]
fn phys_to_const_ptr<T>(phys: u64) -> *const T {
    let limit = direct_map_limit();
    assert!(
        phys < limit,
        "physical address {phys:#x} outside active direct-map ({limit:#x})"
    );
    usize::try_from(phys_to_virt(phys)).unwrap_or(0) as *const T
}

#[inline]
const fn align_up_u64(val: u64, align: u64) -> u64 {
    assert!(align.is_power_of_two());
    let mask = align - 1;
    let Some(sum) = val.checked_add(mask) else {
        panic!("physical address alignment overflow");
    };
    sum & !mask
}

#[inline]
const fn align_down_u64(val: u64, align: u64) -> u64 {
    assert!(align.is_power_of_two());
    val & !(align - 1)
}

#[inline]
fn checked_add_or_panic(a: u64, b: u64, msg: &str) -> u64 {
    let Some(v) = a.checked_add(b) else {
        panic!("{msg}");
    };
    v
}

#[inline]
fn checked_mul_or_panic(a: u64, b: u64, msg: &str) -> u64 {
    let Some(v) = a.checked_mul(b) else {
        panic!("{msg}");
    };
    v
}

/// Record the dynamic physical backing window allocated by `boot/halos-uefi-loader`
/// for the higher-half kernel segments (`QA-036 §3(1)-(2)`).
///
/// Must be called strictly once during early `uefi_rust_entry` BEFORE `arch::init`.
pub fn set_uefi_kernel_phys_window(vma_base: u64, phys_base: u64, phys_size: u64) {
    let text_start = (&raw const _text_start) as u64;
    let data_end = (&raw const _data_end) as u64;
    let expected_size = data_end.saturating_sub(text_start);
    let page = FRAME_SIZE as u64;
    assert_eq!(
        vma_base, text_start,
        "UEFI handoff kernel_vma_base ({vma_base:#x}) != _text_start ({text_start:#x})"
    );
    assert_eq!(
        phys_size, expected_size,
        "UEFI handoff kernel_phys_size ({phys_size:#x}) != _data_end - _text_start ({expected_size:#x})"
    );
    assert!(
        phys_base >= 0x0010_0000
            && phys_base.is_multiple_of(page)
            && phys_base
                .checked_add(phys_size)
                .is_some_and(|end| end <= BOOT_DIRECT_MAP_LIMIT),
        "UEFI handoff kernel physical window [{phys_base:#x}, +{phys_size:#x}) out of valid <4 GiB range"
    );
    let _ = UEFI_KERNEL_WINDOW.init(|| UefiKernelPhysWindow {
        vma_base,
        phys_base,
        phys_size,
    });
}

/// Translate a higher-half kernel virtual address in `[_text_start, _data_end)`
/// to its physical frame address for both PVH (`va - KERNEL_VMA_BASE`) and UEFI
/// dynamic allocation (`kernel_phys_base + (va - kernel_vma_base)`).
#[inline]
fn kernel_va_to_phys(va: u64) -> u64 {
    if let Some(w) = UEFI_KERNEL_WINDOW.get() {
        assert!(
            va >= w.vma_base && va < w.vma_base + w.phys_size,
            "higher-half kernel VA {va:#x} outside UEFI kernel window [{:#x}, {:#x})",
            w.vma_base,
            w.vma_base + w.phys_size,
        );
        w.phys_base + (va - w.vma_base)
    } else {
        va - KERNEL_VMA_BASE
    }
}

/// Physical `[start, end)` bounds of the loaded kernel image.
///
/// Returns the dynamic UEFI allocation window when booted via `boot/halos-uefi-loader`
/// (`QA-036 §3(2)`), or the linked `_kernel_phys_start.._kernel_phys_end` range on PVH.
#[inline]
pub fn kernel_phys_range() -> (u64, u64) {
    if let Some(w) = UEFI_KERNEL_WINDOW.get() {
        return (w.phys_base, w.phys_base + w.phys_size);
    }
    let start: u64;
    let end: u64;
    // SAFETY: `_kernel_phys_start` and `_kernel_phys_end` are immutable linker symbols from `pvh.ld`.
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
    // SAFETY: Ring-0 early boot enables `IA32_EFER.NXE` to enforce hardware W^X page protection.
    unsafe {
        Efer::update(|flags| {
            flags.insert(EferFlags::NO_EXECUTE_ENABLE);
        });
    }
    // SAFETY: Ring-0 early boot enables `CR0.WP` so Ring 0 honors read-only page protections.
    unsafe {
        Cr0::update(|flags| {
            flags.insert(Cr0Flags::WRITE_PROTECT);
        });
    }
    let cr3_phys = Cr3::read_phys().as_u64();
    BOOT_CR3_PHYS.store(cr3_phys, Ordering::Release);
    cr3_phys
}

/// Physical address of the active master kernel PML4 (updated when [`finalize_kernel_page_tables`] switches `CR3`).
#[inline]
pub fn boot_cr3_phys() -> u64 {
    BOOT_CR3_PHYS.load(Ordering::Acquire)
}

/// Read the raw 64-bit `CR3` register (including PCID bits `[11:0]` when `CR4.PCIDE = 1`).
#[inline]
pub fn read_cr3_raw() -> u64 {
    Cr3::read_raw()
}

/// Write a raw 64-bit value directly to `CR3` (caller is responsible for valid
/// alignment, PCID `[11:0]`, and bit 63 `NOFLUSH` iff `CR4.PCIDE = 1`).
///
/// # Safety
/// `cr3_val` must reference a valid 4-level PML4 mapping the executing higher-half kernel,
/// and bit 63 (`NOFLUSH`) / non-zero bits `[11:0]` (`PCID`) may only be set when `CR4.PCIDE = 1`.
#[inline]
pub unsafe fn write_cr3_raw(cr3_val: u64) {
    // SAFETY: Caller guarantees `cr3_val` is a valid higher-half PML4 with legal PCID/NOFLUSH bits.
    unsafe {
        asm!("mov cr3, {}", in(reg) cr3_val, options(nostack, preserves_flags));
    }
}

/// Physical address of the hardware PML4 currently loaded in `CR3` (masks off PCID `[11:0]`).
#[inline]
pub fn active_cr3_phys() -> u64 {
    read_cr3_raw() & 0x000F_FFFF_FFFF_F000
}

/// Load a 4 KiB-aligned PML4 physical address directly into `CR3` with PCID 0 and `NOFLUSH = 0`.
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
    // SAFETY: Caller guarantees `cr3_phys` is a valid 4-level PML4 mapping the higher-half kernel.
    unsafe {
        write_cr3_raw(cr3_phys);
    }
}

/// Switch `CR3` back to the master kernel PML4 (`PCID = 0`), setting `NOFLUSH = 1`
/// when `CR4.PCIDE` is active so kernel higher-half TLB entries stay hot.
///
/// # Safety
/// `master_pml4_phys` must be the valid finalized master kernel PML4 physical address.
#[inline]
pub unsafe fn write_cr3_kernel(master_pml4_phys: u64) {
    assert_eq!(
        master_pml4_phys & 0x8000_0000_0000_0FFF,
        0,
        "master PML4 physical address must be 4 KiB-aligned"
    );
    let val = if crate::arch::security::pcide_enabled() {
        master_pml4_phys | (1u64 << 63)
    } else {
        master_pml4_phys
    };
    // SAFETY: Caller guarantees `master_pml4_phys` is the valid finalized master kernel PML4.
    unsafe {
        write_cr3_raw(val);
    }
}

/// Convert a [`Protection`] + [`CacheMode`] pair into exact x86_64 user leaf PTE flags
/// (structural W^X). Rejects `Protection::None` fail-closed so `GUARD` pages are never `PRESENT`.
#[inline]
pub const fn prot_cache_to_x86_flags(
    prot: Protection,
    cache: CacheMode,
) -> Result<PageTableFlags, MemError> {
    let base = match prot {
        Protection::None => return Err(MemError::InvalidProtection),
        Protection::ReadOnly => PageTableFlags::PRESENT
            .union(PageTableFlags::USER_ACCESSIBLE)
            .union(PageTableFlags::NO_EXECUTE),
        Protection::ReadWrite => PageTableFlags::PRESENT
            .union(PageTableFlags::WRITABLE)
            .union(PageTableFlags::USER_ACCESSIBLE)
            .union(PageTableFlags::NO_EXECUTE),
        Protection::ReadExecute => PageTableFlags::PRESENT.union(PageTableFlags::USER_ACCESSIBLE),
    };
    match cache {
        CacheMode::WriteBack => Ok(base),
        CacheMode::StrongUncacheable => Ok(base
            .union(PageTableFlags::NO_CACHE)
            .union(PageTableFlags::WRITE_THROUGH)),
    }
}

/// Convert a [`Protection`] enum into exact x86_64 user leaf PTE flags (`CacheMode::WriteBack`).
#[inline]
pub const fn prot_to_x86_flags(prot: Protection) -> Result<PageTableFlags, MemError> {
    prot_cache_to_x86_flags(prot, CacheMode::WriteBack)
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
    let first = usize::try_from(start_phys / page).unwrap_or(0);
    let last = usize::try_from(end_phys.div_ceil(page)).unwrap_or(usize::MAX);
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

fn collect_boot_reservations(
    boot: &BootInfo,
    kernel_phys_start: u64,
    kernel_phys_end: u64,
) -> ReservedSpans {
    let mut reserved = ReservedSpans::new();
    reserved.push_byte_range(0, 0x0010_0000);
    reserved.push_byte_range(
        kernel_phys_start,
        kernel_phys_end.saturating_sub(kernel_phys_start),
    );
    if boot.source_info_phys != 0 && boot.source_info_len > 0 {
        reserved.push_byte_range(boot.source_info_phys, boot.source_info_len);
    }
    reserved.push_byte_range(boot.memmap_phys_range.0, boot.memmap_phys_range.1);
    reserved.push_byte_range(boot.modlist_phys_range.0, boot.modlist_phys_range.1);
    reserved.push_byte_range(boot.cmdline_phys_range.0, boot.cmdline_phys_range.1);
    for m in boot.modules() {
        reserved.push_byte_range(m.phys_start, m.len);
        reserved.push_byte_range(m.cmdline_phys_range.0, m.cmdline_phys_range.1);
    }
    reserved
}

/// Initialize carved boot allocator tables (`bitmap` + `FrameMeta`) in-place as all-`Reserved`.
///
/// # Safety
/// `[carve_phys, carve_phys + carve_bytes)` must be exclusive usable RAM `< 4 GiB` mapped
/// RW+NX in `PHYS_MAP_BASE`, page-aligned, and permanently reserved for `'static`.
unsafe fn init_carved_allocator_tables(
    carve_phys: u64,
    meta_offset: u64,
    bitmap_words: usize,
    frame_count: usize,
) -> (&'static [AtomicU64], &'static [FrameMeta]) {
    let bitmap_ptr = phys_to_mut_ptr::<AtomicU64>(carve_phys);
    let meta_ptr = phys_to_mut_ptr::<FrameMeta>(carve_phys + meta_offset);
    for w in 0..bitmap_words {
        let dst = bitmap_ptr.wrapping_add(w);
        // SAFETY: `w < bitmap_words` stays within the carved bitmap region.
        unsafe {
            ptr::write(dst, AtomicU64::new(u64::MAX));
        }
    }
    for f in 0..frame_count {
        let dst = meta_ptr.wrapping_add(f);
        // SAFETY: `f < frame_count` stays within the carved `FrameMeta` region.
        unsafe {
            ptr::write(dst, FrameMeta::reserved());
        }
    }
    // SAFETY: All `bitmap_words` entries were initialized above and live for `'static`.
    let bitmap = unsafe { core::slice::from_raw_parts(bitmap_ptr, bitmap_words) };
    // SAFETY: All `frame_count` entries were initialized above and live for `'static`.
    let meta = unsafe { core::slice::from_raw_parts(meta_ptr, frame_count) };
    (bitmap, meta)
}

/// Initialize the global physical [`FrameAllocator`] from platform-neutral [`BootInfo`].
///
/// Dynamically computes `max_usable_ram_phys` across all E820/PVH usable RAM
/// regions (no 256 MiB / `MAX_PHYS_FRAMES` cap), boot-carves contiguous physical
/// frames for `bitmap` + `[FrameMeta; N]` inside `PHYS_MAP_BASE`, seals low 1 MiB,
/// kernel image, PVH metadata, boot modules, and the carved metadata frames
/// themselves as `FrameState::Reserved`, seals phantom tail bits, and publishes
/// `&'static FrameAllocator` via `halos_kmem::OnceInit` (`Release`/`Acquire` per `ADR-0001`).
#[inline(never)]
pub fn init_phys_memory(boot: &BootInfo) -> &'static FrameAllocator {
    PHYS_ALLOC.init(|| {
        let page = FRAME_SIZE as u64;
        let (kernel_phys_start, kernel_phys_end_raw) = kernel_phys_range();
        assert!(
            kernel_phys_start >= 0x0010_0000
                && kernel_phys_end_raw > kernel_phys_start
                && kernel_phys_end_raw < BOOT_DIRECT_MAP_LIMIT,
            "invalid physical kernel bounds: [{kernel_phys_start:#x}, {kernel_phys_end_raw:#x})"
        );
        let kernel_phys_end = align_up_u64(kernel_phys_end_raw, page);
        // Reserve `[kernel_phys_start, kernel_phys_end)` via `ReservedSpans` rather than
        // advancing `min_usable_addr` so UEFI top-down allocations near < 2 GiB never
        // discard usable RAM below `kernel_phys_start` (`QA-036 §3(2)`).
        let min_usable_addr = 0x0010_0000u64;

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
        let Ok(frame_count) = usize::try_from(max_ram / page) else {
            panic!("physical frame count exceeds usize");
        };
        assert!(frame_count > 0, "zero physical frames discovered");

        let mut reserved = collect_boot_reservations(boot, kernel_phys_start, kernel_phys_end);

        let bitmap_words = frame_count.div_ceil(64);
        let bitmap_bytes = checked_mul_or_panic(
            bitmap_words as u64,
            size_of::<AtomicU64>() as u64,
            "bitmap size overflow",
        );
        let meta_offset = align_up_u64(bitmap_bytes, align_of::<FrameMeta>() as u64);
        let meta_bytes = checked_mul_or_panic(
            frame_count as u64,
            size_of::<FrameMeta>() as u64,
            "FrameMeta table size overflow",
        );
        let carve_bytes = align_up_u64(
            checked_add_or_panic(meta_offset, meta_bytes, "allocator metadata carve overflow"),
            page,
        );

        let Some(carve_phys) =
            find_boot_carve_span(boot, min_usable_addr, carve_bytes, reserved.slice())
        else {
            panic!("unable to boot-carve contiguous RAM below 4 GiB for bitmap + [FrameMeta; N]");
        };
        let carve_end = carve_phys + carve_bytes;
        reserved.push_byte_range(carve_phys, carve_bytes);

        // SAFETY: `find_boot_carve_span` guaranteed `[carve_phys, carve_end)` is exclusive usable
        // RAM < 4 GiB mapped RW+NX in `PHYS_MAP_BASE`, and we reserved it above.
        let (bitmap, meta) = unsafe {
            init_carved_allocator_tables(carve_phys, meta_offset, bitmap_words, frame_count)
        };

        for region in boot.usable_regions() {
            let Some(region_end) = region.phys_start.checked_add(region.len) else {
                continue;
            };
            let start = align_up_u64(region.phys_start.max(min_usable_addr), page);
            let end = align_down_u64(region_end.min(max_ram), page);
            if start >= end {
                continue;
            }
            let first_frame = usize::try_from(start / page).unwrap_or(0);
            let last_frame = usize::try_from(end / page).unwrap_or(frame_count);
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

        for &(r_start, r_end) in reserved.slice() {
            seal_range_in_tables(bitmap, meta, frame_count, r_start, r_end);
        }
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
    let Some(frame) = phys_alloc.alloc_frame_from(0, FrameState::KernelStatic) else {
        panic!("out of physical frames while building master kernel page tables");
    };
    let phys = frame.phys_addr();
    // SAFETY: `frame` is a newly allocated, uniquely owned `KernelStatic` frame in `PHYS_MAP_BASE`.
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
    // SAFETY: `table_phys` is a serialized boot/locked kernel page-table frame in `PHYS_MAP_BASE`.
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
        "unaligned kernel VA {va:#x}"
    );
    assert!(
        phys.is_multiple_of(FRAME_SIZE as u64),
        "unaligned kernel PA {phys:#x}"
    );
    let p4 = ((va >> 39) & 0x1FF) as usize;
    let p3 = ((va >> 30) & 0x1FF) as usize;
    let p2 = ((va >> 21) & 0x1FF) as usize;
    let p1 = ((va >> 12) & 0x1FF) as usize;

    let pdpt_phys = kernel_get_or_create_table(phys_alloc, pml4_phys, p4);
    let pdir_phys = kernel_get_or_create_table(phys_alloc, pdpt_phys, p3);
    let ptab_phys = kernel_get_or_create_table(phys_alloc, pdir_phys, p2);

    // SAFETY: `ptab_phys` is a boot/locked kernel leaf page table in `PHYS_MAP_BASE`.
    let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(ptab_phys) };
    assert!(
        pt[p1].is_unused(),
        "overlapping kernel section mapping at VA {va:#x}"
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
        // SAFETY: `pd_phys` is a freshly allocated boot kernel PD table in `PHYS_MAP_BASE`.
        let pd = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pd_phys) };
        pd[p2].set_addr(PhysAddr::new(phys), leaf_2m_flags);
        phys += HUGE_PAGE_2M;
    }
}

fn map_kernel_wx_range(
    master_pml4_phys: u64,
    phys_alloc: &'static FrameAllocator,
    start_va: u64,
    end_va: u64,
    skip_va: Option<u64>,
    flags: PageTableFlags,
) {
    let page = FRAME_SIZE as u64;
    let mut va = start_va;
    while va < end_va {
        if skip_va != Some(va) {
            map_kernel_4k_page(
                master_pml4_phys,
                phys_alloc,
                va,
                kernel_va_to_phys(va),
                flags,
            );
        }
        va += page;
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
#[inline(never)]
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
                "higher-half kernel symbol {sym:#x} must be >= KERNEL_VMA_BASE and 4 KiB aligned"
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
        let readonly_nx_flags = PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE;
        let writable_nx_flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;

        map_kernel_wx_range(master_pml4_phys, phys_alloc, text_start, text_end, None, rx_flags);
        map_kernel_wx_range(
            master_pml4_phys,
            phys_alloc,
            rodata_start,
            rodata_end,
            None,
            readonly_nx_flags,
        );
        map_kernel_wx_range(
            master_pml4_phys,
            phys_alloc,
            data_start,
            data_end,
            Some(guard_va),
            writable_nx_flags,
        );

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
        // SAFETY: `master_pml4_phys` maps the active higher-half kernel image and stacks.
        unsafe {
            Cr3::write_phys(PhysAddr::new(master_pml4_phys));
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
        "MMIO physical base {phys_base:#x} must be 4 KiB aligned"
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

    let next_page = checked_add_or_panic(vm.mmio_next_page, 1, "MMIO window page count overflow");
    assert!(
        next_page < MAX_SINGLE_PML4_WINDOW_PAGES,
        "MMIO window exceeded single PML4 slot"
    );
    let offset = checked_mul_or_panic(vm.mmio_next_page, page, "MMIO window byte offset overflow");
    let va = checked_add_or_panic(MMIO_WINDOW_BASE, offset, "MMIO window virtual address overflow");
    vm.mmio_next_page = next_page;

    let mmio_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    map_kernel_4k_page(master_pml4, phys_alloc, va, phys_base, mmio_flags);
    invlpg(X86VirtAddr::new(va));

    if vm.mmio_cache_len < MAX_MMIO_CACHED {
        let idx = vm.mmio_cache_len;
        vm.mmio_cache[idx] = (phys_base, va);
        vm.mmio_cache_len += 1;
    }
    va
}

/// Map a contiguous physical MMIO span `[phys_base, phys_base + align_up(byte_len, 4096))`
/// into contiguous supervisor virtual pages in [`MMIO_WINDOW_BASE`] (`UC + RW + NX`).
///
/// Idempotent for identical `(phys_base, page_count)` calls.
pub fn map_mmio_range(
    phys_alloc: &'static FrameAllocator,
    phys_base: u64,
    byte_len: usize,
) -> u64 {
    assert!(byte_len > 0, "map_mmio_range requires byte_len > 0");
    let page = FRAME_SIZE as u64;
    assert!(
        phys_base.is_multiple_of(page),
        "MMIO range physical base {phys_base:#x} must be 4 KiB aligned"
    );
    let page_count = (byte_len as u64).div_ceil(page);
    if page_count == 1 {
        return map_mmio_page(phys_alloc, phys_base);
    }

    let master_pml4 = boot_cr3_phys();
    assert!(
        master_pml4 != 0,
        "master kernel PML4 must be finalized before map_mmio_range"
    );

    let mut vm = KERNEL_VM.lock();
    for &(c_phys, c_pages, c_va) in &vm.mmio_range_cache[..vm.mmio_range_cache_len] {
        if c_phys == phys_base && c_pages == page_count {
            return c_va;
        }
    }

    let next_page =
        checked_add_or_panic(vm.mmio_next_page, page_count, "MMIO range page count overflow");
    assert!(
        next_page < MAX_SINGLE_PML4_WINDOW_PAGES,
        "MMIO window exceeded single PML4 slot"
    );
    let base_offset =
        checked_mul_or_panic(vm.mmio_next_page, page, "MMIO window byte offset overflow");
    let base_va =
        checked_add_or_panic(MMIO_WINDOW_BASE, base_offset, "MMIO window virtual address overflow");
    vm.mmio_next_page = next_page;

    let mmio_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    for i in 0..page_count {
        let va = base_va + i * page;
        let pa = phys_base + i * page;
        map_kernel_4k_page(master_pml4, phys_alloc, va, pa, mmio_flags);
        invlpg(X86VirtAddr::new(va));
    }

    if vm.mmio_range_cache_len < MAX_MMIO_RANGES_CACHED {
        let idx = vm.mmio_range_cache_len;
        vm.mmio_range_cache[idx] = (phys_base, page_count, base_va);
        vm.mmio_range_cache_len += 1;
    }
    base_va
}

/// Map or direct-resolve an arbitrary physical address span `[phys, phys + byte_len)`
/// below [`max_phys_addr()`] (lifting the 4 GiB direct-map ceiling for 64-bit ACPI
/// tables and high MMIO structures; `IOMMU-IO-SPEC §2.2`).
pub fn map_phys_window(
    phys_alloc: &'static FrameAllocator,
    phys: u64,
    byte_len: usize,
) -> Option<u64> {
    if byte_len == 0 {
        return None;
    }
    let end = phys.checked_add(byte_len as u64)?;
    if end > max_phys_addr() {
        return None;
    }
    if end <= direct_map_limit() {
        return Some(phys_to_virt(phys));
    }
    let page = FRAME_SIZE as u64;
    let aligned_base = align_down_u64(phys, page);
    let page_off = phys - aligned_base;
    let aligned_end = align_up_u64(end, page);
    let span = usize::try_from(aligned_end.checked_sub(aligned_base)?).ok()?;
    let va_base = map_mmio_range(phys_alloc, aligned_base, span);
    Some(va_base + page_off)
}

/// Repoint the single dedicated boot-time `PCIe` ECAM probe page in [`MMIO_WINDOW_BASE`]
/// to `phys_base` (4 KiB aligned), flushing the local TLB entry via `INVLPG`.
///
/// Allows multi-bus `PCIe` ECAM probing across 0..=255 without permanently consuming
/// thousands of MMIO page-table entries (`IOMMU-IO-SPEC §2.3`). Caller MUST hold
/// `PCI_CFG_LOCK` (boot-time serialized access).
pub fn remap_ecam_probe_page(phys_alloc: &'static FrameAllocator, phys_base: u64) -> u64 {
    let page = FRAME_SIZE as u64;
    assert!(
        phys_base.is_multiple_of(page),
        "ECAM probe physical base {phys_base:#x} must be 4 KiB aligned"
    );
    let master_pml4 = boot_cr3_phys();
    assert!(
        master_pml4 != 0,
        "master kernel PML4 must be finalized before remap_ecam_probe_page"
    );

    let mut vm = KERNEL_VM.lock();
    let va = if vm.ecam_probe_va != 0 {
        vm.ecam_probe_va
    } else {
        let next_page =
            checked_add_or_panic(vm.mmio_next_page, 1, "MMIO window page count overflow");
        assert!(
            next_page < MAX_SINGLE_PML4_WINDOW_PAGES,
            "MMIO window exceeded single PML4 slot"
        );
        let offset =
            checked_mul_or_panic(vm.mmio_next_page, page, "MMIO window byte offset overflow");
        let new_va =
            checked_add_or_panic(MMIO_WINDOW_BASE, offset, "MMIO window virtual address overflow");
        vm.mmio_next_page = next_page;
        vm.ecam_probe_va = new_va;
        new_va
    };

    let p4 = ((va >> 39) & 0x1FF) as usize;
    let p3 = ((va >> 30) & 0x1FF) as usize;
    let p2 = ((va >> 21) & 0x1FF) as usize;
    let p1 = ((va >> 12) & 0x1FF) as usize;
    let pdpt_phys = kernel_get_or_create_table(phys_alloc, master_pml4, p4);
    let pdir_phys = kernel_get_or_create_table(phys_alloc, pdpt_phys, p3);
    let ptab_phys = kernel_get_or_create_table(phys_alloc, pdir_phys, p2);
    // SAFETY: Protected by `KERNEL_VM` + `PCI_CFG_LOCK`; `ptab_phys` is a valid kernel PT frame.
    let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(ptab_phys) };
    let mmio_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    pt[p1].set_addr(PhysAddr::new(phys_base), mmio_flags);
    fence(Ordering::Release);
    invlpg(X86VirtAddr::new(va));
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
    let span_pages = checked_add_or_panic(pages as u64, 1, "kernel stack page count overflow");
    let next_page = checked_add_or_panic(
        vm.kstack_next_page,
        span_pages,
        "kernel stack window page count overflow",
    );
    assert!(
        next_page < MAX_SINGLE_PML4_WINDOW_PAGES,
        "kernel stack window exceeded single PML4 slot"
    );
    let base_offset = checked_mul_or_panic(
        vm.kstack_next_page,
        page,
        "kernel stack window byte offset overflow",
    );
    let guard_va = checked_add_or_panic(
        KERNEL_STACK_WINDOW_BASE,
        base_offset,
        "kernel stack window virtual address overflow",
    );
    let bottom_va =
        checked_add_or_panic(guard_va, page, "kernel stack bottom virtual address overflow");
    let stack_bytes = checked_mul_or_panic(pages as u64, page, "kernel stack byte size overflow");
    let top_va = checked_add_or_panic(
        bottom_va,
        stack_bytes,
        "kernel stack top virtual address overflow",
    );
    vm.kstack_next_page = next_page;

    for i in 0..pages {
        let Some(frame) = phys_alloc.alloc_frame_from(0, FrameState::KernelStatic) else {
            panic!("out of physical frames while allocating guarded kernel stack");
        };
        let phys = frame.phys_addr();
        // SAFETY: `frame` is a newly allocated, uniquely owned `KernelStatic` frame in `PHYS_MAP_BASE`.
        unsafe {
            ptr::write_bytes(phys_to_mut_ptr::<u8>(phys), 0, FRAME_SIZE);
        }
        let _ = frame.leak_static();
        let page_offset =
            checked_mul_or_panic(i as u64, page, "kernel stack page offset overflow");
        let va =
            checked_add_or_panic(bottom_va, page_offset, "kernel stack page virtual address overflow");
        map_kernel_4k_page(master_pml4, phys_alloc, va, phys, rw_nx_flags);
        invlpg(X86VirtAddr::new(va));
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
    // SAFETY: `cr3_phys` is a valid 4 KiB-aligned PML4 frame mapped in `PHYS_MAP_BASE`.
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

    // SAFETY: `cr3_phys` is the finalized master kernel PML4 in `PHYS_MAP_BASE`.
    let pml4 = unsafe { &*phys_to_const_ptr::<PageTable>(cr3_phys) };
    let e4 = &pml4[p4];
    if !e4.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }

    // SAFETY: Present PML4 entry points to a valid `KernelStatic` PDPT frame in `PHYS_MAP_BASE`.
    let pdpt = unsafe { &*phys_to_const_ptr::<PageTable>(e4.addr().as_u64()) };
    let e3 = &pdpt[p3];
    if !e3.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }
    if e3.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Some((e3.addr().as_u64(), e3.flags()));
    }

    // SAFETY: Present non-huge PDPT entry points to a valid `KernelStatic` PD frame.
    let pd = unsafe { &*phys_to_const_ptr::<PageTable>(e3.addr().as_u64()) };
    let e2 = &pd[p2];
    if !e2.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }
    if e2.flags().contains(PageTableFlags::HUGE_PAGE) {
        return Some((e2.addr().as_u64(), e2.flags()));
    }

    // SAFETY: Present non-huge PD entry points to a valid `KernelStatic` PT frame.
    let pt = unsafe { &*phys_to_const_ptr::<PageTable>(e2.addr().as_u64()) };
    let e1 = &pt[p1];
    if !e1.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }
    Some((e1.addr().as_u64(), e1.flags()))
}

/// 4096-bit live PCID occupancy bitmap (`QA-015`).
///
/// Bit `0` (`PCID_IN_USE[0] & 1`) is permanently reserved `1` for the kernel's
/// `master_pml4` (`PCID = 0`). User `X86PublishedRoot`s dynamically claim bits
/// `1..=4095` via [`alloc_pcid`] and release them in [`release_pcid`] strictly
/// AFTER `destroy_published_root`'s synchronous `ever_loaded_cpus` shootdown barrier.
const fn init_pcid_bitmap() -> [AtomicU64; 64] {
    let mut arr = [const { AtomicU64::new(0) }; 64];
    arr[0] = AtomicU64::new(1);
    arr
}

static PCID_IN_USE: [AtomicU64; 64] = init_pcid_bitmap();
static PCID_CURSOR: AtomicU16 = AtomicU16::new(1);
static PCID_GEN: AtomicU64 = AtomicU64::new(1);

const MAX_USER_PCID: u16 = 4095;

/// Allocate a live, globally unique user PCID (`1..=4095`) and its monotonic
/// `pcid_gen`, wrapping past `4095` by bumping `PCID_GEN` (`QA-015`).
fn alloc_pcid() -> Option<(u16, u64)> {
    let start = PCID_CURSOR.load(Ordering::Relaxed).clamp(1, MAX_USER_PCID);
    let mut cand = start;
    for _ in 0..MAX_USER_PCID {
        let word = (cand as usize) / 64;
        let bit = 1u64 << ((cand as usize) % 64);
        let prev = PCID_IN_USE[word].fetch_or(bit, Ordering::Acquire);
        if (prev & bit) == 0 {
            let next = if cand >= MAX_USER_PCID {
                PCID_GEN.fetch_add(1, Ordering::AcqRel);
                1
            } else {
                cand + 1
            };
            PCID_CURSOR.store(next, Ordering::Relaxed);
            let pcid_gen = PCID_GEN.load(Ordering::Acquire);
            return Some((cand, pcid_gen));
        }
        cand = if cand >= MAX_USER_PCID { 1 } else { cand + 1 };
    }
    None
}

/// Release a previously allocated user PCID (`1..=4095`) strictly AFTER its
/// synchronous cross-core shootdown barrier has completed (`QA-015`).
fn release_pcid(pcid: u16) {
    assert!(
        (1..=MAX_USER_PCID).contains(&pcid),
        "attempted to release reserved/invalid PCID {pcid}"
    );
    let word = (pcid as usize) / 64;
    let bit = 1u64 << ((pcid as usize) % 64);
    let prev = PCID_IN_USE[word].fetch_and(!bit, Ordering::Release);
    assert!(
        (prev & bit) != 0,
        "double release of PCID {pcid}"
    );
}

/// Unpublished Ring-0 x86_64 4-level page-table root used strictly during
/// `ConstructAddressSpace` (**0 `CR3` loads, 0 `INVLPG`, 0 IPIs**; `QA-011`).
#[derive(Debug)]
pub struct X86StagingRoot {
    pml4_frame: OwnedPhysFrame,
    pt_head: OwnedFrameChain,
    pt_frame_count: u32,
}

impl X86StagingRoot {
    /// Physical address of the unpublished PML4 frame.
    #[inline]
    pub const fn pml4_phys(&self) -> u64 {
        self.pml4_frame.phys_addr()
    }

    /// Total page-table frames owned by this staging root (PML4 + all intermediate PDPT/PD/PT).
    #[inline]
    pub const fn pt_frame_count(&self) -> u32 {
        self.pt_frame_count
    }

    /// Number of intermediate page-table frames (PDPT + PD + PT) owned by this staging root.
    #[inline]
    pub const fn intermediate_frame_count(&self) -> usize {
        self.pt_head.len() as usize
    }
}

/// Published Ring-0 x86_64 4-level page-table root carrying its live `(pcid, pcid_gen)`,
/// `ever_loaded_cpus` / `active_cpus` bitmasks, and owned page-table frames (`QA-011`, `QA-015`).
#[derive(Debug)]
pub struct X86PublishedRoot {
    pcid: u16,
    pcid_gen: u64,
    ever_loaded_cpus: AtomicU64,
    active_cpus: AtomicU64,
    pml4_frame: OwnedPhysFrame,
    pt_head: OwnedFrameChain,
    pt_frame_count: u32,
}

impl X86PublishedRoot {
    /// Physical address of the hardware PML4 frame suitable for writing into `CR3`.
    #[inline]
    pub const fn pml4_phys(&self) -> u64 {
        self.pml4_frame.phys_addr()
    }

    /// Live user PCID (`1..=4095`) allocated for this published address space.
    #[inline]
    pub const fn pcid(&self) -> u16 {
        self.pcid
    }

    /// Monotonic PCID generation assigned at `publish_root` time.
    #[inline]
    pub const fn pcid_gen(&self) -> u64 {
        self.pcid_gen
    }

    /// Bitmask of logical cores that have ever loaded this root into `CR3`.
    #[inline]
    pub fn ever_loaded_cpus(&self) -> u64 {
        self.ever_loaded_cpus.load(Ordering::Acquire)
    }

    /// Bitmask of logical cores currently executing with this root loaded in `CR3`.
    #[inline]
    pub fn active_cpus(&self) -> u64 {
        self.active_cpus.load(Ordering::Acquire)
    }

    /// Total page-table frames owned by this root (PML4 + all intermediate PDPT/PD/PT).
    #[inline]
    pub const fn pt_frame_count(&self) -> u32 {
        self.pt_frame_count
    }

    /// Number of intermediate page-table frames (PDPT + PD + PT) owned by this root.
    #[inline]
    pub const fn intermediate_frame_count(&self) -> usize {
        self.pt_head.len() as usize
    }

    /// Activate this published root in hardware `CR3` on logical core `core_id` (`QA-015`).
    ///
    /// Strictly `SeqCst`-sets `active_cpus` and `ever_loaded_cpus` BEFORE writing `CR3`.
    /// When `CR4.PCIDE` is active, uses `NOFLUSH = 0` on the core's first entry into this
    /// root (`(prev_ever & bit) == 0`) to guarantee zero stale PCID TLB entries, and
    /// `NOFLUSH = 1` on all subsequent switches on that core.
    ///
    /// # Safety
    /// Caller must be executing on logical core `core_id` and must pair every enter with
    /// [`Self::leave_published_root`] before this root can be destroyed.
    #[inline]
    pub unsafe fn enter_published_root(&self, core_id: usize) {
        assert!(core_id < 64, "core_id {core_id} out of 64-bit CPU mask bounds");
        let bit = 1u64 << core_id;
        self.active_cpus.fetch_or(bit, Ordering::SeqCst);
        let prev_ever = self.ever_loaded_cpus.fetch_or(bit, Ordering::SeqCst);
        let first_entry_on_core = (prev_ever & bit) == 0;
        let cr3_val = if crate::arch::security::pcide_enabled() {
            let noflush = if first_entry_on_core { 0 } else { 1u64 << 63 };
            self.pml4_phys() | u64::from(self.pcid) | noflush
        } else {
            self.pml4_phys()
        };
        // SAFETY: `self.pml4_phys()` is a valid published PML4 mapping the higher-half kernel.
        unsafe {
            write_cr3_raw(cr3_val);
        }
    }

    /// Deactivate this published root on logical core `core_id` by switching `CR3` back
    /// to `master_pml4` BEFORE `Release`-clearing `active_cpus` (`QA-011`, `QA-015`).
    ///
    /// # Safety
    /// Caller must be executing on logical core `core_id`.
    #[inline]
    pub unsafe fn leave_published_root(&self, core_id: usize) {
        assert!(core_id < 64, "core_id {core_id} out of 64-bit CPU mask bounds");
        let master = boot_cr3_phys();
        assert!(master != 0, "master kernel PML4 must be initialized");
        // SAFETY: `master` is the finalized master kernel PML4.
        unsafe {
            write_cr3_kernel(master);
        }
        self.active_cpus
            .fetch_and(!(1u64 << core_id), Ordering::Release);
    }
}

/// Per-CPU Option B `CorePollStack` (`PML4[255]`, `HALOS-MEMORY-SPEC §4.7–§4.8`, `QA-020`).
///
/// Allocates `7 × 4 KiB` static physical frames per online CPU at boot/SMP bring-up:
/// - 3 private page-table frames (`pdpt`, `pd`, `pt`), and
/// - 4 transient stack RAM frames (`stack_frames[0..4]`) mapped exclusively at
///   `[CORE_POLL_STACK_VA, CORE_POLL_STACK_TOP_VA)` (`PT[1..=4]`, `PRESENT | WRITABLE |
///   USER_ACCESSIBLE | NO_EXECUTE`, `GLOBAL = 0`), with `PT[0]` (lower guard
///   `CORE_POLL_GUARD_LOWER_VA`) and `PT[5]` (upper guard `CORE_POLL_STACK_TOP_VA`)
///   permanently NOT PRESENT.
#[derive(Copy, Clone, Debug)]
pub struct CorePollStack {
    pub core_id: u32,
    pub pdpt_phys: u64,
    pub pd_phys: u64,
    pub pt_phys: u64,
    pub stack_frames: [PhysFrameId; CORE_POLL_STACK_PAGES],
}

impl CorePollStack {
    /// Allocate and initialize one per-core `CorePollStack` (`7 × 4 KiB` `KernelStatic` frames).
    pub fn alloc(phys_alloc: &'static FrameAllocator, core_id: u32) -> Self {
        const _: () = {
            assert!(((CORE_POLL_GUARD_LOWER_VA >> 39) & 0x1FF) == CORE_POLL_STACK_PML4_IDX);
            assert!((CORE_POLL_GUARD_LOWER_VA >> 30).trailing_zeros() >= 9);
            assert!((CORE_POLL_GUARD_LOWER_VA >> 21).trailing_zeros() >= 9);
            assert!((CORE_POLL_GUARD_LOWER_VA >> 12).trailing_zeros() >= 9);
            assert!(((CORE_POLL_STACK_VA >> 12) & 0x1FF) == 1);
            assert!(((CORE_POLL_STACK_TOP_VA >> 12) & 0x1FF) == 1 + CORE_POLL_STACK_PAGES);
        };

        let alloc_zeroed = |cid: usize| -> (PhysFrameId, u64) {
            let Some(frame) = phys_alloc.alloc_frame_from(cid, FrameState::KernelStatic) else {
                panic!("out of physical frames while allocating per-CPU CorePollStack");
            };
            let phys = frame.phys_addr();
            let id = PhysFrameId(phys / (FRAME_SIZE as u64));
            // SAFETY: `frame` is a newly allocated, uniquely owned `KernelStatic` frame in `PHYS_MAP_BASE`.
            unsafe {
                ptr::write_bytes(phys_to_mut_ptr::<u8>(phys), 0, FRAME_SIZE);
            }
            let _ = frame.leak_static();
            (id, phys)
        };

        let cid = core_id as usize;
        let (_pdpt_id, pdpt_phys) = alloc_zeroed(cid);
        let (_pdir_id, pdir_phys) = alloc_zeroed(cid);
        let (_ptab_id, ptab_phys) = alloc_zeroed(cid);

        let mut stack_frames = [PhysFrameId(0); CORE_POLL_STACK_PAGES];
        let mut stack_phys = [0u64; CORE_POLL_STACK_PAGES];
        for k in 0..CORE_POLL_STACK_PAGES {
            let (id, phys) = alloc_zeroed(cid);
            stack_frames[k] = id;
            stack_phys[k] = phys;
        }

        let upper_flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;
        let leaf_flags = PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::NO_EXECUTE;

        // SAFETY: `pdpt_phys` is a freshly allocated, uniquely owned `KernelStatic` PDPT frame.
        let pdpt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pdpt_phys) };
        pdpt[0].set_addr(PhysAddr::new(pdir_phys), upper_flags);

        // SAFETY: `pdir_phys` is a freshly allocated, uniquely owned `KernelStatic` PD frame.
        let pd = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pdir_phys) };
        pd[0].set_addr(PhysAddr::new(ptab_phys), upper_flags);

        // SAFETY: `ptab_phys` is a freshly allocated, uniquely owned `KernelStatic` PT frame.
        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(ptab_phys) };
        // PT[0] (lower guard) and PT[5] (upper guard) stay strictly NOT PRESENT.
        for (k, &phys) in stack_phys.iter().enumerate() {
            pt[k + 1].set_addr(PhysAddr::new(phys), leaf_flags);
        }
        fence(Ordering::Release);

        Self {
            core_id,
            pdpt_phys,
            pd_phys: pdir_phys,
            pt_phys: ptab_phys,
            stack_frames,
        }
    }

    /// Snapshot the 4 physical RAM frame IDs for `UserIpcServices.poll_stack` /
    /// `ValidatedUserSlice*::validate_with_poll_stack`.
    #[inline]
    pub const fn active_frames(&self) -> ActivePollStackFrames {
        ActivePollStackFrames {
            frames: self.stack_frames,
        }
    }

    /// Graft this CPU's private `CorePollStack` PDPT into `target_root.pml4[255]`
    /// immediately before entering a `RunningMode::StacklessPolling` poll on this CPU.
    ///
    /// Asserts unconditionally in release builds that `target_root.pml4[255]` is empty
    /// and that `target_root.active_cpus() == 0` (zero cross-core sharing, 0 IPIs).
    ///
    /// # Safety
    /// Caller must hold `KERNEL_STATE` on `self.core_id` and must pair every graft
    /// with [`Self::ungraft_and_scrub`] on every exit path from `StacklessPolling`.
    pub unsafe fn graft(&self, target_root: &X86PublishedRoot) {
        assert_eq!(
            target_root.active_cpus(),
            0,
            "cannot graft CorePollStack onto root active on another CPU (active_cpus={:#x})",
            target_root.active_cpus()
        );
        // SAFETY: Caller holds `KERNEL_STATE` and verified `target_root.active_cpus() == 0`.
        let pml4 = unsafe { &mut *phys_to_mut_ptr::<PageTable>(target_root.pml4_phys()) };
        assert!(
            pml4[CORE_POLL_STACK_PML4_IDX].is_unused(),
            "target_root.pml4[255] must be 0 before grafting CorePollStack (core {})",
            self.core_id
        );
        let flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE;
        pml4[CORE_POLL_STACK_PML4_IDX].set_addr(PhysAddr::new(self.pdpt_phys), flags);
        fence(Ordering::Release);
    }

    /// Unmap `target_root.pml4[255]`, zero every dirty 4 KiB stack page (checking
    /// BOTH hardware `PTE.D` and Ring-0 `PHYS_MAP_BASE` `kernel_dirty_mask` per `QA-020`),
    /// clear `PTE.A | PTE.D`, and flush this CPU's local TLB/paging-structure caches
    /// for `target_root.pcid()` (`0` remote IPIs).
    ///
    /// Returns the number of 4 KiB `CorePollStack` pages scrubbed (`0..=4`).
    ///
    /// # Safety
    /// Caller must be executing on `self.core_id` with `IF = 0` and must have
    /// previously grafted `self` onto `target_root`.
    pub unsafe fn ungraft_and_scrub(
        &self,
        target_root: &X86PublishedRoot,
        kernel_dirty_mask: u8,
    ) -> usize {
        // SAFETY: Caller executes exclusively on `self.core_id` with IF=0 after grafting `self`.
        let pml4 = unsafe { &mut *phys_to_mut_ptr::<PageTable>(target_root.pml4_phys()) };
        let entry = &mut pml4[CORE_POLL_STACK_PML4_IDX];
        assert!(
            entry.flags().contains(PageTableFlags::PRESENT)
                && entry.addr().as_u64() == self.pdpt_phys,
            "target_root.pml4[255] mismatch during ungraft_and_scrub on core {}",
            self.core_id
        );

        // 1. Disconnect PML4[255] with full barrier before scrubbing.
        entry.set_unused();
        fence(Ordering::SeqCst);

        // 2. Inspect hardware PTE.D (`bit 6`) OR Ring-0 `PHYS_MAP_BASE` dirty mask (`QA-020`),
        //    zero every touched 4 KiB frame via `PHYS_MAP_BASE`, and clear `PTE.A | PTE.D`.
        let dirty_bit = PageTableFlags::DIRTY.bits();
        let clear_ad_mask = !(PageTableFlags::ACCESSED.bits() | dirty_bit);
        let pt_raw = phys_to_mut_ptr::<u64>(self.pt_phys);
        let mut scrubbed = 0usize;
        for (k, &frame_id) in self.stack_frames.iter().enumerate() {
            let pte_ptr = pt_raw.wrapping_add(k + 1);
            // SAFETY: `k + 1` is in `1..=4`, pointing to a valid leaf PTE in `self.pt_phys`.
            let raw_pte = unsafe { ptr::read_volatile(pte_ptr) };
            let hw_dirty = (raw_pte & dirty_bit) != 0;
            let kern_dirty = (kernel_dirty_mask & (1u8 << k)) != 0;
            if hw_dirty || kern_dirty {
                let frame_phys = frame_id.0 * (FRAME_SIZE as u64);
                // SAFETY: `PML4[255]` is unmapped; zeroing this CPU's private `CorePollStack` page.
                unsafe {
                    ptr::write_bytes(phys_to_mut_ptr::<u8>(frame_phys), 0, FRAME_SIZE);
                }
                scrubbed += 1;
            }
            let cleaned_pte = raw_pte & clear_ad_mask;
            if cleaned_pte != raw_pte {
                // SAFETY: Clearing `A|D` bits on this CPU's private `CorePollStack` leaf PTE.
                unsafe {
                    ptr::write_volatile(pte_ptr, cleaned_pte);
                }
            }
        }
        fence(Ordering::SeqCst);

        // 3. Local-only TLB & paging-structure cache flush for `target_root.pcid()` (0 IPIs!).
        crate::arch::tlb::flush_local_pcid(target_root.pcid());
        scrubbed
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
        // SAFETY: `frame` is a freshly allocated, uniquely owned `PageTable` frame in `PHYS_MAP_BASE`.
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
    /// frames into `pt_head` and incrementing `pt_frame_count`.
    fn get_or_create_next_table_raw(
        &self,
        pt_head: &mut OwnedFrameChain,
        pt_frame_count: &mut u32,
        table_phys: u64,
        index: usize,
    ) -> Result<u64, MemError> {
        // SAFETY: `table_phys` belongs exclusively to the `&mut` staging/published root.
        let table = unsafe { &mut *phys_to_mut_ptr::<PageTable>(table_phys) };
        let entry = &mut table[index];
        if entry.is_unused() {
            let child_frame = self.alloc_zeroed_table_frame()?;
            let child_phys = child_frame.phys_addr();
            self.frame_alloc.link_frame_chain(pt_head, child_frame, 0);
            *pt_frame_count = pt_frame_count.saturating_add(1);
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
    fn walk_to_leaf_pt_raw(pml4_phys: u64, virt: VirtAddr) -> Result<Option<(u64, usize)>, MemError> {
        let (p4, p3, p2, p1) = Self::table_indices(virt)?;
        // SAFETY: `pml4_phys` is a valid live user PML4 in `PHYS_MAP_BASE`.
        let pml4 = unsafe { &*phys_to_const_ptr::<PageTable>(pml4_phys) };
        let e4 = &pml4[p4];
        if e4.is_unused() || e4.flags().contains(PageTableFlags::HUGE_PAGE) {
            return Ok(None);
        }
        // SAFETY: Present non-huge PML4 entry points to a live user PDPT frame in `PHYS_MAP_BASE`.
        let pdpt = unsafe { &*phys_to_const_ptr::<PageTable>(e4.addr().as_u64()) };
        let e3 = &pdpt[p3];
        if e3.is_unused() || e3.flags().contains(PageTableFlags::HUGE_PAGE) {
            return Ok(None);
        }
        // SAFETY: Present non-huge PDPT entry points to a live user PD frame in `PHYS_MAP_BASE`.
        let pd = unsafe { &*phys_to_const_ptr::<PageTable>(e3.addr().as_u64()) };
        let e2 = &pd[p2];
        if e2.is_unused() || e2.flags().contains(PageTableFlags::HUGE_PAGE) {
            return Ok(None);
        }
        Ok(Some((e2.addr().as_u64(), p1)))
    }

    fn lookup_raw(pml4_phys: u64, virt: VirtAddr) -> Option<(PhysFrameId, Protection)> {
        let (pt_phys, p1) = Self::walk_to_leaf_pt_raw(pml4_phys, virt).ok()??;
        // SAFETY: `walk_to_leaf_pt_raw` validated `pt_phys` is a live leaf PT frame.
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

    fn pt_frames_needed_raw(pml4_phys: u64, virt: VirtAddr) -> u32 {
        let Ok((p4, p3, p2, _p1)) = Self::table_indices(virt) else {
            return 0;
        };
        // SAFETY: `pml4_phys` is a valid live user PML4 in `PHYS_MAP_BASE`.
        let pml4 = unsafe { &*phys_to_const_ptr::<PageTable>(pml4_phys) };
        let e4 = &pml4[p4];
        if e4.is_unused() {
            return 3;
        }
        if e4.flags().contains(PageTableFlags::HUGE_PAGE) {
            return 0;
        }
        // SAFETY: Present non-huge PML4 entry points to a live user PDPT frame.
        let pdpt = unsafe { &*phys_to_const_ptr::<PageTable>(e4.addr().as_u64()) };
        let e3 = &pdpt[p3];
        if e3.is_unused() {
            return 2;
        }
        if e3.flags().contains(PageTableFlags::HUGE_PAGE) {
            return 0;
        }
        // SAFETY: Present non-huge PDPT entry points to a live user PD frame.
        let pd = unsafe { &*phys_to_const_ptr::<PageTable>(e3.addr().as_u64()) };
        let e2 = &pd[p2];
        if e2.is_unused() {
            return 1;
        }
        0
    }

    /// Map a 4 KiB physical `PCIe`/MMIO BAR page into a published Ring-3 address space
    /// with strong-uncacheable user flags (`NOT PRESENT -> PRESENT`, **0 IPIs**).
    ///
    /// Device MMIO physical addresses lie outside RAM `FrameAllocator` bounds and
    /// are unmapped cleanly via [`PageMapper::unmap_published_range`] (never freed to `FrameAllocator`).
    pub fn map_user_mmio_page(
        &mut self,
        root: &mut X86PublishedRoot,
        virt: VirtAddr,
        phys_addr: u64,
    ) -> Result<(), MemError> {
        if !phys_addr.is_multiple_of(FRAME_SIZE as u64) {
            return Err(MemError::UnalignedAddress(virt));
        }
        let (p4, p3, p2, p1) = Self::table_indices(virt)?;
        let pml4_phys = root.pml4_phys();
        let pdpt_phys = self.get_or_create_next_table_raw(
            &mut root.pt_head,
            &mut root.pt_frame_count,
            pml4_phys,
            p4,
        )?;
        let pdir_phys = self.get_or_create_next_table_raw(
            &mut root.pt_head,
            &mut root.pt_frame_count,
            pdpt_phys,
            p3,
        )?;
        let ptab_phys = self.get_or_create_next_table_raw(
            &mut root.pt_head,
            &mut root.pt_frame_count,
            pdir_phys,
            p2,
        )?;

        // SAFETY: `ptab_phys` is exclusively owned by `&mut root` in `PHYS_MAP_BASE`.
        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(ptab_phys) };
        if !pt[p1].is_unused() {
            return Err(MemError::AlreadyMapped(virt));
        }

        let flags = prot_cache_to_x86_flags(Protection::ReadWrite, CacheMode::StrongUncacheable)?;
        pt[p1].set_addr(PhysAddr::new(phys_addr), flags);
        fence(Ordering::Release);
        Ok(())
    }
    /// Clear leaf PTEs for `range` in `root` WITHOUT firing a TLB shootdown IPI,
    /// returning `Some((pcid, ever_loaded_cpus))` if any PTE was cleared so the caller
    /// can execute `tlb::shootdown_pcid_targeted(pcid, ever)` strictly OUTSIDE
    /// `KERNEL_STATE` (`SIMPLIFY-1` / `QA-017`).
    pub fn unmap_published_range_deferred(
        &mut self,
        root: &mut X86PublishedRoot,
        range: PageRange,
    ) -> Result<Option<(u16, u64)>, MemError> {
        let page_count = range.page_count();
        if page_count == 0 {
            return Ok(None);
        }
        let start = range.start.as_usize();
        let end = range.end().as_usize();
        if start < USER_VA_MIN || end > USER_SPACE_VA_LIMIT {
            return Err(MemError::InvalidVirtualAddress(start as u64));
        }

        let mut unmapped = 0u32;
        for i in 0..page_count {
            let va = VirtAddr(start + i * FRAME_SIZE);
            if let Some((pt_phys, p1)) = Self::walk_to_leaf_pt_raw(root.pml4_phys(), va)? {
                // SAFETY: `pt_phys` is owned by `&mut root` and validated by `walk_to_leaf_pt_raw`.
                let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pt_phys) };
                if !pt[p1].is_unused() {
                    pt[p1].set_unused();
                    unmapped = unmapped.saturating_add(1);
                }
            }
        }

        if unmapped > 0 {
            let ever = root.ever_loaded_cpus.load(Ordering::Acquire);
            Ok(Some((root.pcid, ever)))
        } else {
            Ok(None)
        }
    }
}

impl PageMapper for X86PageMapper {
    type StagingRoot = X86StagingRoot;
    type PublishedRoot = X86PublishedRoot;

    fn create_staging_root(&mut self) -> Result<Self::StagingRoot, MemError> {
        let pml4_frame = self.alloc_zeroed_table_frame()?;
        let pml4_phys = pml4_frame.phys_addr();

        let master_phys = boot_cr3_phys();
        assert!(
            master_phys != 0,
            "master kernel PML4 must be initialized before create_staging_root"
        );
        // SAFETY: `master_phys` is the finalized immutable higher-half master kernel PML4.
        let master_pml4 = unsafe { &*phys_to_const_ptr::<PageTable>(master_phys) };
        // SAFETY: `pml4_phys` is the freshly allocated, uniquely owned staging PML4.
        let new_pml4 = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pml4_phys) };
        // Clone ONLY higher-half supervisor kernel entries PML4[256..512]
        // (PML4[384] MMIO & PML4[416] KSTACK PDPTs are already pre-populated in master_pml4);
        // PML4[0..256] stay 100% empty for Ring-3 user space.
        for idx in 256..512 {
            new_pml4[idx] = master_pml4[idx];
        }

        Ok(X86StagingRoot {
            pml4_frame,
            pt_head: OwnedFrameChain::empty(FrameState::PageTable),
            pt_frame_count: 1,
        })
    }

    fn map_staging_page(
        &mut self,
        root: &mut Self::StagingRoot,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
        cache: CacheMode,
    ) -> Result<(), MemError> {
        let flags = prot_cache_to_x86_flags(prot, cache)?;
        let frame_phys = self.validate_frame(frame)?;
        let (p4, p3, p2, p1) = Self::table_indices(virt)?;
        let pml4_phys = root.pml4_phys();

        let pdpt_phys = self.get_or_create_next_table_raw(
            &mut root.pt_head,
            &mut root.pt_frame_count,
            pml4_phys,
            p4,
        )?;
        let pdir_phys = self.get_or_create_next_table_raw(
            &mut root.pt_head,
            &mut root.pt_frame_count,
            pdpt_phys,
            p3,
        )?;
        let ptab_phys = self.get_or_create_next_table_raw(
            &mut root.pt_head,
            &mut root.pt_frame_count,
            pdir_phys,
            p2,
        )?;

        // SAFETY: `ptab_phys` is exclusively owned by unpublished `&mut root`.
        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(ptab_phys) };
        if !pt[p1].is_unused() {
            return Err(MemError::AlreadyMapped(virt));
        }

        // Unpublished staging root: 0 INVLPG, 0 IPIs!
        pt[p1].set_addr(PhysAddr::new(frame_phys), flags);
        Ok(())
    }

    fn lookup_staging(
        &self,
        root: &Self::StagingRoot,
        virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)> {
        Self::lookup_raw(root.pml4_phys(), virt)
    }

    fn destroy_staging_root(&mut self, root: Self::StagingRoot) {
        // Unpublished staging root was NEVER loaded into any CR3: 0 INVLPG, 0 IPIs!
        self.frame_alloc
            .free_frame_chain(root.pt_head, FrameState::PageTable);
        self.frame_alloc
            .free_frame(root.pml4_frame, FrameState::PageTable);
    }

    fn publish_root(
        &mut self,
        staging: Self::StagingRoot,
    ) -> Result<Self::PublishedRoot, (MemError, Self::StagingRoot)> {
        // Guarantee all prior PHYS_MAP_BASE payload and PTE writes are globally visible
        // before any CPU core can load this root into CR3.
        fence(Ordering::Release);

        let Some((pcid, pcid_gen)) = alloc_pcid() else {
            return Err((MemError::MapperCapacityExceeded, staging));
        };

        Ok(X86PublishedRoot {
            pcid,
            pcid_gen,
            ever_loaded_cpus: AtomicU64::new(0),
            active_cpus: AtomicU64::new(0),
            pml4_frame: staging.pml4_frame,
            pt_head: staging.pt_head,
            pt_frame_count: staging.pt_frame_count,
        })
    }

    fn map_published_page(
        &mut self,
        root: &mut Self::PublishedRoot,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
        cache: CacheMode,
    ) -> Result<(), MemError> {
        let flags = prot_cache_to_x86_flags(prot, cache)?;
        let frame_phys = self.validate_frame(frame)?;
        let (p4, p3, p2, p1) = Self::table_indices(virt)?;
        let pml4_phys = root.pml4_phys();

        let pdpt_phys = self.get_or_create_next_table_raw(
            &mut root.pt_head,
            &mut root.pt_frame_count,
            pml4_phys,
            p4,
        )?;
        let pdir_phys = self.get_or_create_next_table_raw(
            &mut root.pt_head,
            &mut root.pt_frame_count,
            pdpt_phys,
            p3,
        )?;
        let ptab_phys = self.get_or_create_next_table_raw(
            &mut root.pt_head,
            &mut root.pt_frame_count,
            pdir_phys,
            p2,
        )?;

        // SAFETY: `ptab_phys` is exclusively owned by `&mut root` in `PHYS_MAP_BASE`.
        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(ptab_phys) };
        if !pt[p1].is_unused() {
            return Err(MemError::AlreadyMapped(virt));
        }

        // NOT PRESENT -> PRESENT transition requires 0 shootdown IPIs on x86_64.
        pt[p1].set_addr(PhysAddr::new(frame_phys), flags);
        fence(Ordering::Release);
        Ok(())
    }

    fn unmap_published_range(
        &mut self,
        root: &mut Self::PublishedRoot,
        range: PageRange,
    ) -> Result<u32, MemError> {
        let page_count = range.page_count();
        if page_count == 0 {
            return Ok(0);
        }
        let start = range.start.as_usize();
        let end = range.end().as_usize();
        if start < USER_VA_MIN || end > USER_SPACE_VA_LIMIT {
            return Err(MemError::InvalidVirtualAddress(start as u64));
        }

        let mut unmapped = 0u32;
        for i in 0..page_count {
            let va = VirtAddr(start + i * FRAME_SIZE);
            if let Some((pt_phys, p1)) = Self::walk_to_leaf_pt_raw(root.pml4_phys(), va)? {
                // SAFETY: `pt_phys` is owned by `&mut root` and validated by `walk_to_leaf_pt_raw`.
                let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pt_phys) };
                if !pt[p1].is_unused() {
                    pt[p1].set_unused();
                    unmapped = unmapped.saturating_add(1);
                }
            }
        }

        if unmapped > 0 {
            let ever = root.ever_loaded_cpus.load(Ordering::Acquire);
            crate::arch::tlb::shootdown_pcid_targeted(root.pcid, ever);
        }
        Ok(unmapped)
    }

    fn lookup_published(
        &self,
        root: &Self::PublishedRoot,
        virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)> {
        Self::lookup_raw(root.pml4_phys(), virt)
    }

    fn destroy_published_root(&mut self, root: Self::PublishedRoot) {
        assert_eq!(
            root.active_cpus.load(Ordering::Acquire),
            0,
            "cannot destroy X86PublishedRoot while active on any CPU (active_cpus={:#x})",
            root.active_cpus.load(Ordering::Acquire)
        );
        assert_ne!(
            active_cr3_phys(),
            root.pml4_phys(),
            "cannot destroy active CR3"
        );
        assert!(
            !is_pml4_entry_present(root.pml4_phys(), CORE_POLL_STACK_PML4_IDX),
            "cannot destroy X86PublishedRoot while CorePollStack PML4[255] is still grafted"
        );

        // At most 1 batched targeted shootdown strictly to ever_loaded_cpus \ {local_cpu}
        // (and 0 flushes / 0 IPIs if ever_loaded_cpus == 0!).
        let ever = root.ever_loaded_cpus.load(Ordering::Acquire);
        crate::arch::tlb::shootdown_pcid_targeted(root.pcid, ever);

        // Free intermediate PDPT/PD/PT frames + PML4 frame strictly BEFORE releasing PCID
        // and before caller frees UserRam frames back to FrameAllocator.
        self.frame_alloc
            .free_frame_chain(root.pt_head, FrameState::PageTable);
        self.frame_alloc
            .free_frame(root.pml4_frame, FrameState::PageTable);

        // Release PCID strictly AFTER synchronous shootdown barrier completes (`QA-015`).
        release_pcid(root.pcid);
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
            let dst = phys_to_mut_ptr::<u8>(phys + offset as u64);
            // SAFETY: `frame` was validated `< direct_map_limit()` and `offset + data.len() <= FRAME_SIZE`.
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
            }
        }
        Ok(())
    }

    fn zero_frame(&mut self, frame: PhysFrameId) -> Result<(), MemError> {
        let phys = self.validate_frame(frame)?;
        let dst = phys_to_mut_ptr::<u8>(phys);
        // SAFETY: `frame` was validated `< direct_map_limit()` and mapped RW in `PHYS_MAP_BASE`.
        unsafe {
            ptr::write_bytes(dst, 0, FRAME_SIZE);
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
            let src = phys_to_const_ptr::<u8>(phys + offset as u64);
            // SAFETY: `frame` was validated `< direct_map_limit()` and `offset + out.len() <= FRAME_SIZE`.
            unsafe {
                ptr::copy_nonoverlapping(src, out.as_mut_ptr(), out.len());
            }
        }
        Ok(())
    }

    fn copy_frame_to_frame(
        &mut self,
        src: PhysFrameId,
        src_off: usize,
        dst: PhysFrameId,
        dst_off: usize,
        len: usize,
    ) -> Result<(), MemError> {
        let src_phys = self.validate_frame(src)?;
        let dst_phys = self.validate_frame(dst)?;
        let src_end = src_off
            .checked_add(len)
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        let dst_end = dst_off
            .checked_add(len)
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        if src_end > FRAME_SIZE || dst_end > FRAME_SIZE {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        if len == 0 {
            return Ok(());
        }
        // Direct PHYS_MAP_BASE copy: 0 CR3 switches, 0 STAC/CLAC!
        let src_ptr = phys_to_const_ptr::<u8>(src_phys + src_off as u64);
        let dst_ptr = phys_to_mut_ptr::<u8>(dst_phys + dst_off as u64);
        if src == dst {
            // SAFETY: Same validated direct-mapped frame; `ptr::copy` handles overlapping spans.
            unsafe {
                ptr::copy(src_ptr, dst_ptr, len);
            }
        } else {
            // SAFETY: Distinct validated direct-mapped frames are non-overlapping.
            unsafe {
                ptr::copy_nonoverlapping(src_ptr, dst_ptr, len);
            }
        }
        Ok(())
    }

    #[inline]
    fn staging_root_frame_count(&self, root: &Self::StagingRoot) -> u32 {
        root.pt_frame_count
    }

    #[inline]
    fn pt_frames_for_staging_page(&self, root: &Self::StagingRoot, virt: VirtAddr) -> u32 {
        Self::pt_frames_needed_raw(root.pml4_phys(), virt)
    }

    #[inline]
    fn published_root_frame_count(&self, root: &Self::PublishedRoot) -> u32 {
        root.pt_frame_count
    }

    #[inline]
    fn pt_frames_for_published_page(&self, root: &Self::PublishedRoot, virt: VirtAddr) -> u32 {
        Self::pt_frames_needed_raw(root.pml4_phys(), virt)
    }
}
