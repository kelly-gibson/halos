//! Real x86_64 4-level hardware `PageMapper` over Xen PVH physical RAM.
//!
//! - Enables `IA32_EFER.NXE` (hardware No-Execute) and `CR0.WP` (Ring-0 Write Protect)
//!   so `Protection::{ReadOnly, ReadWrite, ReadExecute}` maps 1:1 to real x86_64 PTE bits.
//! - Seeds a real [`halos_rt::FrameAllocator`] from the Xen PVH E820/memmap table
//!   (`HVM_MEMMAP_TYPE_RAM`), excluding low 1 MiB, `_kernel_start.._kernel_end`,
//!   `hvm_start_info`, `memmap`, and `modules`.
//! - Implements [`halos_mem::PageMapper`] manipulating genuine 4 KiB-aligned hardware
//!   PML4 / PDPT / PD / PT tables with `invlpg` TLB invalidation and full intermediate
//!   page-table reclamation in `destroy_root`.

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use halos_abi::{FRAME_SIZE, PhysFrame, Protection, VirtAddr};
use halos_mem::{MemError, PageMapper};
use halos_rt::FrameAllocator;
use spin::Once;
use x86_64::PhysAddr;
use x86_64::VirtAddr as X86VirtAddr;
use x86_64::instructions::tlb;
use x86_64::registers::control::{Cr0, Cr0Flags, Cr3};
use x86_64::registers::model_specific::{Efer, EferFlags};
use x86_64::structures::paging::{PageTable, PageTableFlags};

use crate::boot::boot_info::BootInfo;
use crate::boot::pvh_info::HvmStartInfo;

/// Maximum physical frames managed by the boot physical bitmap (65,536 frames = 256 MiB).
pub const MAX_PHYS_FRAMES: usize = 65_536;
const BITMAP_WORDS: usize = MAX_PHYS_FRAMES / 64; // 1024 words = 8 KiB

/// Maximum intermediate page-table frames (PDPT + PD + PT) tracked per `X86PageTableRoot`.
pub const MAX_PT_FRAMES: usize = 64;

/// Start of `PML4[1]` (512 GiB): clean user virtual window disjoint from the 0..4 GiB
/// boot identity map in `PML4[0]`, strictly below `halos_abi::USER_VA_LIMIT` (`0x0000_7FFF_FFFF_F000`).
pub const USER_PML4_1_BASE: usize = 0x0000_0080_0000_0000;

unsafe extern "C" {
    static _kernel_start: u8;
    static _kernel_end: u8;
}

/// Static physical frame bitmap (`1` = reserved/allocated, `0` = free).
/// Initialized to all `1`s so only explicitly discovered free PVH RAM frames are released.
static PHYS_BITMAP: [AtomicU64; BITMAP_WORDS] = [const { AtomicU64::new(u64::MAX) }; BITMAP_WORDS];
static PHYS_HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
static PHYS_ALLOC: Once<FrameAllocator> = Once::new();
static PHYS_INITIALIZED: AtomicBool = AtomicBool::new(false);
static BOOT_CR3_PHYS: AtomicU64 = AtomicU64::new(0);

/// Enable real x86_64 hardware W^X enforcement (`IA32_EFER.NXE = 1`, `CR0.WP = 1`)
/// and record the boot PML4 physical address.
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

/// Physical address of the boot 4 GiB identity-mapped PML4 loaded by `_pvh_start32`.
#[inline]
pub fn boot_cr3_phys() -> u64 {
    BOOT_CR3_PHYS.load(Ordering::Acquire)
}

/// Translate a physical address `< 4 GiB` to its identity-mapped kernel pointer.
#[inline]
fn phys_to_mut_ptr<T>(phys: u64) -> *mut T {
    phys as usize as *mut T
}

#[inline]
fn phys_to_const_ptr<T>(phys: u64) -> *const T {
    phys as usize as *const T
}

/// Convert a [`Protection`] enum into exact x86_64 leaf PTE flags (structural W^X).
#[inline]
pub const fn prot_to_x86_flags(prot: Protection) -> PageTableFlags {
    match prot {
        Protection::ReadOnly => PageTableFlags::PRESENT
            .union(PageTableFlags::USER_ACCESSIBLE)
            .union(PageTableFlags::NO_EXECUTE),
        Protection::ReadWrite => PageTableFlags::PRESENT
            .union(PageTableFlags::WRITABLE)
            .union(PageTableFlags::USER_ACCESSIBLE)
            .union(PageTableFlags::NO_EXECUTE),
        Protection::ReadExecute => PageTableFlags::PRESENT.union(PageTableFlags::USER_ACCESSIBLE),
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

/// Initialize the global physical [`FrameAllocator`] from platform-neutral [`BootInfo`].
///
/// Published via `spin::Once` (`Release`/`Acquire` edge per `ADR-0001` Decision 2).
pub fn init_phys_memory(boot: &BootInfo) -> &'static FrameAllocator {
    PHYS_ALLOC.call_once(|| {
        let kernel_start = (&raw const _kernel_start) as u64;
        let kernel_end = ((&raw const _kernel_end) as u64).div_ceil(FRAME_SIZE as u64)
            * (FRAME_SIZE as u64);

        // Low 1 MiB + entire kernel image stay reserved.
        let min_usable_addr = kernel_end.max(0x0010_0000);
        let max_managed_addr = (MAX_PHYS_FRAMES as u64) * (FRAME_SIZE as u64);

        // Release free frames within usable RAM regions.
        for region in boot.usable_regions() {
            let Some(region_end) = region.phys_start.checked_add(region.len) else {
                continue;
            };
            let start = region
                .phys_start
                .max(min_usable_addr)
                .div_ceil(FRAME_SIZE as u64)
                * (FRAME_SIZE as u64);
            let end = (region_end.min(max_managed_addr) / (FRAME_SIZE as u64))
                * (FRAME_SIZE as u64);
            if start >= end {
                continue;
            }
            let first_frame = (start / (FRAME_SIZE as u64)) as usize;
            let last_frame = (end / (FRAME_SIZE as u64)) as usize;
            for f in first_frame..last_frame {
                let word = f / 64;
                let bit = 1u64 << (f % 64);
                PHYS_BITMAP[word].fetch_and(!bit, Ordering::Relaxed);
            }
        }

        // Re-seal any frames overlapping loader boot info, raw memmap, raw modlist, or boot modules.
        if boot.source_info_phys != 0 {
            seal_phys_range(
                boot.source_info_phys,
                core::mem::size_of::<HvmStartInfo>() as u64,
            );
        }
        let (mm_start, mm_len) = boot.memmap_phys_range;
        seal_phys_range(mm_start, mm_len);
        let (modlist_start, modlist_len) = boot.modlist_phys_range;
        seal_phys_range(modlist_start, modlist_len);
        for m in boot.modules() {
            seal_phys_range(m.phys_start, m.len);
        }

        // Ensure kernel range itself is never clear even if linker symbols fall weirdly.
        seal_phys_range(kernel_start, kernel_end.saturating_sub(kernel_start));

        PHYS_INITIALIZED.store(true, Ordering::Release);
        FrameAllocator::new(&PHYS_BITMAP, MAX_PHYS_FRAMES, &PHYS_HINTS)
    })
}

/// Access the globally published physical [`FrameAllocator`], if initialized.
pub fn phys_frame_allocator() -> Option<&'static FrameAllocator> {
    if !PHYS_INITIALIZED.load(Ordering::Acquire) {
        return None;
    }
    PHYS_ALLOC.r#try()
}

fn seal_phys_range(addr: u64, len: u64) {
    if len == 0 {
        return;
    }
    let end = addr.saturating_add(len);
    let first = (addr / (FRAME_SIZE as u64)) as usize;
    let last = end.div_ceil(FRAME_SIZE as u64) as usize;
    for f in first..last.min(MAX_PHYS_FRAMES) {
        let word = f / 64;
        let bit = 1u64 << (f % 64);
        PHYS_BITMAP[word].fetch_or(bit, Ordering::Relaxed);
    }
}

/// Hardware x86_64 4-level page-table root (owns a real 4 KiB PML4 frame plus all
/// intermediate PDPT/PD/PT frames allocated for this address space).
#[derive(Debug)]
pub struct X86PageTableRoot {
    pml4_frame: PhysFrame,
    pt_frames: [Option<PhysFrame>; MAX_PT_FRAMES],
    pt_count: usize,
    has_kernel_identity: bool,
}

impl X86PageTableRoot {
    /// Physical address of the hardware PML4 frame suitable for writing into `CR3`.
    #[inline]
    pub const fn pml4_phys(&self) -> u64 {
        self.pml4_frame.0 * (FRAME_SIZE as u64)
    }

    /// Number of intermediate page-table frames owned by this root (excluding PML4).
    #[inline]
    pub const fn intermediate_frame_count(&self) -> usize {
        self.pt_count
    }

    fn record_pt_frame(&mut self, frame: PhysFrame) -> Result<(), MemError> {
        if self.pt_count >= MAX_PT_FRAMES {
            return Err(MemError::MapperCapacityExceeded);
        }
        self.pt_frames[self.pt_count] = Some(frame);
        self.pt_count += 1;
        Ok(())
    }
}

/// Real x86_64 4-level hardware [`PageMapper`] backed by PVH physical RAM frames.
pub struct X86PageMapper {
    frame_alloc: &'static FrameAllocator,
    core: usize,
    /// When `true`, `create_root` clones `PML4[0]` (supervisor-only 0..4 GiB identity map)
    /// from the boot PML4 so the root can be loaded directly into `CR3` without triple-faulting.
    clone_kernel_identity: bool,
}

impl X86PageMapper {
    /// Create a hardware mapper backed by `frame_alloc`.
    pub const fn new(
        frame_alloc: &'static FrameAllocator,
        core: usize,
        clone_kernel_identity: bool,
    ) -> Self {
        Self {
            frame_alloc,
            core,
            clone_kernel_identity,
        }
    }

    fn alloc_zeroed_table_frame(&self) -> Result<PhysFrame, MemError> {
        let frame = self
            .frame_alloc
            .alloc_frame_from(self.core)
            .ok_or(MemError::OutOfFrames)?;
        let phys = frame.0 * (FRAME_SIZE as u64);
        unsafe {
            ptr::write_bytes(phys_to_mut_ptr::<u8>(phys), 0, FRAME_SIZE);
        }
        Ok(frame)
    }

    fn validate_frame(&self, frame: PhysFrame) -> Result<u64, MemError> {
        if (frame.0 as usize) >= MAX_PHYS_FRAMES {
            return Err(MemError::InvalidFrame(frame));
        }
        Ok(frame.0 * (FRAME_SIZE as u64))
    }

    #[inline]
    fn table_indices(virt: VirtAddr) -> Result<(usize, usize, usize, usize), MemError> {
        if !virt.0.is_multiple_of(FRAME_SIZE) {
            return Err(MemError::UnalignedAddress(virt));
        }
        let v = virt.0 as u64;
        // Canonical user-space half check (structural CVE-2012-0217 SYSRETQ guard)
        if v >= halos_abi::USER_VA_LIMIT {
            return Err(MemError::InvalidVirtualAddress(v));
        }
        let p4 = ((v >> 39) & 0x1FF) as usize;
        let p3 = ((v >> 30) & 0x1FF) as usize;
        let p2 = ((v >> 21) & 0x1FF) as usize;
        let p1 = ((v >> 12) & 0x1FF) as usize;
        Ok((p4, p3, p2, p1))
    }

    /// Walk or allocate an intermediate page-table level.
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
            if let Err(err) = root.record_pt_frame(child_frame) {
                self.frame_alloc.free_frame(child_frame);
                return Err(err);
            }
            let child_phys = child_frame.0 * (FRAME_SIZE as u64);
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
        if root.has_kernel_identity && p4 == 0 {
            return Ok(None);
        }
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
}

impl PageMapper for X86PageMapper {
    type Root = X86PageTableRoot;

    fn create_root(&mut self) -> Result<Self::Root, MemError> {
        let pml4_frame = self.alloc_zeroed_table_frame()?;
        let pml4_phys = pml4_frame.0 * (FRAME_SIZE as u64);

        if self.clone_kernel_identity {
            let boot_phys = boot_cr3_phys();
            if boot_phys != 0 {
                let boot_pml4 = unsafe { &*phys_to_const_ptr::<PageTable>(boot_phys) };
                let new_pml4 = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pml4_phys) };
                // Clone PML4[0] (0..4 GiB supervisor-only identity map) for Ring-0 access.
                new_pml4[0] = boot_pml4[0].clone();
            }
        }

        Ok(X86PageTableRoot {
            pml4_frame,
            pt_frames: [None; MAX_PT_FRAMES],
            pt_count: 0,
            has_kernel_identity: self.clone_kernel_identity,
        })
    }

    fn destroy_root(&mut self, mut root: Self::Root) {
        // Free every intermediate PDPT/PD/PT frame allocated for this root.
        for slot in &mut root.pt_frames[..root.pt_count] {
            if let Some(frame) = slot.take() {
                self.frame_alloc.free_frame(frame);
            }
        }
        root.pt_count = 0;
        // Free the PML4 frame itself.
        self.frame_alloc.free_frame(root.pml4_frame);
    }

    fn map_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
        frame: PhysFrame,
        prot: Protection,
    ) -> Result<(), MemError> {
        let frame_phys = self.validate_frame(frame)?;
        let (p4, p3, p2, p1) = Self::table_indices(virt)?;
        if root.has_kernel_identity && p4 == 0 {
            return Err(MemError::AlreadyMapped(virt));
        }

        let pdpt_phys = self.get_or_create_next_table(root, root.pml4_phys(), p4)?;
        let pd_phys = self.get_or_create_next_table(root, pdpt_phys, p3)?;
        let pt_phys = self.get_or_create_next_table(root, pd_phys, p2)?;

        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pt_phys) };
        if !pt[p1].is_unused() {
            return Err(MemError::AlreadyMapped(virt));
        }

        pt[p1].set_addr(PhysAddr::new(frame_phys), prot_to_x86_flags(prot));
        tlb::flush(X86VirtAddr::new(virt.0 as u64));
        Ok(())
    }

    fn reseal_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
        prot: Protection,
    ) -> Result<(), MemError> {
        let Some((pt_phys, p1)) = Self::walk_to_leaf_pt(root, virt)? else {
            return Err(MemError::UnmappedAddress(virt));
        };
        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pt_phys) };
        if pt[p1].is_unused() {
            return Err(MemError::UnmappedAddress(virt));
        }
        let addr = pt[p1].addr();
        pt[p1].set_addr(addr, prot_to_x86_flags(prot));
        tlb::flush(X86VirtAddr::new(virt.0 as u64));
        Ok(())
    }

    fn unmap_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
    ) -> Result<Option<PhysFrame>, MemError> {
        let Some((pt_phys, p1)) = Self::walk_to_leaf_pt(root, virt)? else {
            return Ok(None);
        };
        let pt = unsafe { &mut *phys_to_mut_ptr::<PageTable>(pt_phys) };
        if pt[p1].is_unused() {
            return Ok(None);
        }
        let prev_phys = pt[p1].addr().as_u64();
        pt[p1].set_unused();
        tlb::flush(X86VirtAddr::new(virt.0 as u64));
        Ok(Some(PhysFrame(prev_phys / (FRAME_SIZE as u64))))
    }

    fn lookup(&self, root: &Self::Root, virt: VirtAddr) -> Option<(PhysFrame, Protection)> {
        let (pt_phys, p1) = Self::walk_to_leaf_pt(root, virt).ok()??;
        let pt = unsafe { &*phys_to_const_ptr::<PageTable>(pt_phys) };
        let entry = &pt[p1];
        if entry.is_unused() {
            return None;
        }
        let prot = x86_flags_to_prot(entry.flags())?;
        Some((PhysFrame(entry.addr().as_u64() / (FRAME_SIZE as u64)), prot))
    }

    fn write_frame(
        &mut self,
        frame: PhysFrame,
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

    fn zero_frame(&mut self, frame: PhysFrame) -> Result<(), MemError> {
        let phys = self.validate_frame(frame)?;
        unsafe {
            ptr::write_bytes(phys_to_mut_ptr::<u8>(phys), 0, FRAME_SIZE);
        }
        Ok(())
    }

    fn read_frame(
        &self,
        frame: PhysFrame,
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
}
