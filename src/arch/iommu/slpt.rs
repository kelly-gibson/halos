//! 4-Level Hardware IOMMU Second-Level Page Table (`SLPT`) and Guarded `IoVa`
//! Arena Allocator (`IOMMU-IO-SPEC-v0_6_0.md §3.2`).
//!
//! - Supports both **Intel VT-d** 4-level SLPT (`AGAW = 2`, 48-bit IOVA) and
//!   **AMD-Vi** 4-level v1 I/O Page Tables (`Mode = 4`, 48-bit IOVA) with strict
//!   directional `DmaPerm::{DevRead, DevWrite, Bidirectional}` leaf bits.
//! - Issues `clflushopt`/`clflush` + `sfence` on every page-table modification
//!   whenever `coherent == false` (Intel VT-d `ECAP_REG.C == 0`).
//! - Allocates strictly guarded `IoVa`s in `[IOVA_ARENA_BASE + 4096, IOVA_ARENA_END)`
//!   (`>= 4 GiB`, disjoint from `0xFEE0_0000..0xFF00_0000`) with at least one
//!   unmapped 4 KiB guard page before and after every grant.
//! - Tracks every `PML4`/`PDPT`/`PD`/`PT` frame via linear `OwnedPhysFrame` +
//!   `OwnedFrameChain(FrameState::PageTable)` so teardown guarantees `leaked_frames == 0`.

use core::ptr;
use core::sync::atomic::{Ordering, fence};
use halos_abi::{
    DmaPerm, FRAME_SIZE, IOVA_ARENA_BASE, IOVA_ARENA_END, IoVa, MAX_DMA_PAGES_PER_GRANT,
    SyscallStatus,
};
use halos_kmem::{FrameAllocator, FrameState, OwnedFrameChain, OwnedPhysFrame, PhysFrameId};

use crate::arch::paging::{self, direct_map_limit, phys_to_virt};

/// Legacy 32-bit x86 MSI aperture that NO `IommuDomain` SLPT may ever map.
const MSI_APERTURE_START: u64 = 0x0000_0000_FEE0_0000;
const MSI_APERTURE_END: u64 = 0x0000_0000_FF00_0000;

/// Maximum concurrent active guarded `IoVa` grants tracked per `IommuDomain`.
pub const MAX_IOVA_GRANTS_PER_DOMAIN: usize = 64;

/// Hardware page-table entry encoding format.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SlptFormat {
    /// Intel VT-d Second-Level Page Table (`R=bit 0, W=bit 1`).
    Vtd,
    /// AMD-Vi v1 I/O Page Table (`PR=bit 0, NextLevel=bits 11:9, IR=bit 61, IW=bit 62`).
    AmdVi,
}

// Intel VT-d SLPT flags.
const VTD_PTE_READ: u64 = 1 << 0;
const VTD_PTE_WRITE: u64 = 1 << 1;

// AMD-Vi v1 PTE flags.
const AMD_PTE_PRESENT: u64 = 1 << 0;
const AMD_PTE_IR: u64 = 1 << 61;
const AMD_PTE_IW: u64 = 1 << 62;

const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

#[inline]
const fn encode_intermediate_pte(format: SlptFormat, child_phys: u64, next_level: u64) -> u64 {
    let addr = child_phys & PTE_ADDR_MASK;
    match format {
        SlptFormat::Vtd => addr | VTD_PTE_READ | VTD_PTE_WRITE,
        SlptFormat::AmdVi => {
            addr | AMD_PTE_PRESENT | ((next_level & 0x7) << 9) | AMD_PTE_IR | AMD_PTE_IW
        }
    }
}

#[inline]
const fn encode_leaf_pte(format: SlptFormat, frame_phys: u64, perm: DmaPerm) -> u64 {
    let addr = frame_phys & PTE_ADDR_MASK;
    match format {
        SlptFormat::Vtd => match perm {
            DmaPerm::DevRead => addr | VTD_PTE_READ,
            DmaPerm::DevWrite => addr | VTD_PTE_WRITE,
            DmaPerm::Bidirectional => addr | VTD_PTE_READ | VTD_PTE_WRITE,
        },
        SlptFormat::AmdVi => match perm {
            DmaPerm::DevRead => addr | AMD_PTE_PRESENT | AMD_PTE_IR,
            DmaPerm::DevWrite => addr | AMD_PTE_PRESENT | AMD_PTE_IW,
            DmaPerm::Bidirectional => addr | AMD_PTE_PRESENT | AMD_PTE_IR | AMD_PTE_IW,
        },
    }
}

#[inline]
const fn pte_is_present(format: SlptFormat, pte: u64) -> bool {
    match format {
        SlptFormat::Vtd => (pte & (VTD_PTE_READ | VTD_PTE_WRITE)) != 0,
        SlptFormat::AmdVi => (pte & AMD_PTE_PRESENT) != 0,
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct ActiveIovaGrant {
    iova_base: u64,
    page_count: u32,
}

/// Linearly-owned 4-level IOMMU Second-Level Page Table tree (`AGAW = 2`, 48-bit IOVA)
/// paired with a guarded `IoVa` arena allocator.
pub struct SlptTree {
    format: SlptFormat,
    coherent: bool,
    pml4_frame: OwnedPhysFrame,
    pt_head: OwnedFrameChain,
    pt_frame_count: u32,
    next_iova: u64,
    grants: [Option<ActiveIovaGrant>; MAX_IOVA_GRANTS_PER_DOMAIN],
}

impl SlptTree {
    /// Allocate a fresh, empty 4-level SLPT root (`FrameState::PageTable`, 0 mapped IOVAs).
    pub fn new(
        format: SlptFormat,
        coherent: bool,
        frame_alloc: &FrameAllocator,
        owner_tag: u32,
    ) -> Result<Self, SyscallStatus> {
        let pml4_frame = frame_alloc
            .alloc_frame_from(crate::arch::core_id(), FrameState::PageTable)
            .ok_or(SyscallStatus::OutOfMemory)?;
        let phys = pml4_frame.phys_addr();
        assert!(
            phys + (FRAME_SIZE as u64) <= direct_map_limit(),
            "SLPT PML4 frame {phys:#x} outside direct-map"
        );
        let va = phys_to_virt(phys);
        let va_usize = usize::try_from(va).unwrap_or(0);
        // SAFETY: `pml4_frame` is a newly allocated, uniquely owned 4 KiB SLPT frame
        // mapped RW+NX in `PHYS_MAP_BASE`.
        unsafe {
            ptr::write_bytes(va_usize as *mut u8, 0, FRAME_SIZE);
        }
        if coherent {
            fence(Ordering::Release);
        } else {
            paging::clflush_range(va, FRAME_SIZE);
        }
        let _ = owner_tag;
        Ok(Self {
            format,
            coherent,
            pml4_frame,
            pt_head: OwnedFrameChain::empty(FrameState::PageTable),
            pt_frame_count: 1,
            // Leave [IOVA_ARENA_BASE, IOVA_ARENA_BASE + 4096) unmapped as lower guard page!
            next_iova: IOVA_ARENA_BASE + (FRAME_SIZE as u64),
            grants: [None; MAX_IOVA_GRANTS_PER_DOMAIN],
        })
    }

    /// Physical address of the 4 KiB-aligned SLPT PML4 root frame.
    #[inline]
    pub const fn root_phys(&self) -> u64 {
        self.pml4_frame.phys_addr()
    }

    /// Total `FrameState::PageTable` frames currently owned by this SLPT (PML4 + children).
    #[inline]
    pub const fn pt_frame_count(&self) -> u32 {
        self.pt_frame_count
    }

    /// Reserve a guarded `[iova, iova + page_count * 4096)` range in `[IOVA_ARENA_BASE + 4096, IOVA_ARENA_END)`
    /// separated by at least one unmapped 4 KiB guard page on both sides.
    pub fn alloc_guarded_iova(&mut self, page_count: u32) -> Result<IoVa, SyscallStatus> {
        if page_count == 0 || (page_count as usize) > MAX_DMA_PAGES_PER_GRANT {
            return Err(SyscallStatus::InvalidArgument);
        }
        let slot_idx = self
            .grants
            .iter()
            .position(Option::is_none)
            .ok_or(SyscallStatus::CapacityExceeded)?;
        let page = FRAME_SIZE as u64;
        let span = u64::from(page_count)
            .checked_mul(page)
            .ok_or(SyscallStatus::OutOfMemory)?;
        let stride = span.checked_add(page).ok_or(SyscallStatus::OutOfMemory)?;
        let base = self.next_iova;
        let end = base.checked_add(span).ok_or(SyscallStatus::OutOfMemory)?;
        let next = base.checked_add(stride).ok_or(SyscallStatus::OutOfMemory)?;

        // Never allow IOVA overlap with legacy MSI aperture or exceeding IOVA_ARENA_END.
        if base < IOVA_ARENA_BASE + page
            || end > IOVA_ARENA_END
            || (base < MSI_APERTURE_END && MSI_APERTURE_START < end)
        {
            return Err(SyscallStatus::OutOfMemory);
        }

        self.next_iova = next;
        self.grants[slot_idx] = Some(ActiveIovaGrant {
            iova_base: base,
            page_count,
        });
        Ok(IoVa(base))
    }

    /// Release a previously reserved `IoVa` grant slot record.
    pub fn release_iova_record(&mut self, iova: IoVa, page_count: u32) -> bool {
        for slot in &mut self.grants {
            if matches!(slot, Some(g) if g.iova_base == iova.0 && g.page_count == page_count) {
                *slot = None;
                return true;
            }
        }
        false
    }

    #[inline]
    fn read_pte(table_phys: u64, idx: usize) -> u64 {
        let va = usize::try_from(phys_to_virt(table_phys) + (idx as u64) * 8).unwrap_or(0);
        // SAFETY: `table_phys` is a live 4 KiB SLPT page-table frame mapped in `PHYS_MAP_BASE`
        // and `idx < 512`.
        unsafe { ptr::read_volatile(va as *const u64) }
    }

    #[inline]
    fn write_pte(table_phys: u64, idx: usize, val: u64) -> u64 {
        let entry_va = phys_to_virt(table_phys) + (idx as u64) * 8;
        let va = usize::try_from(entry_va).unwrap_or(0);
        // SAFETY: `table_phys` is a uniquely owned 4 KiB SLPT page-table frame mapped RW in
        // `PHYS_MAP_BASE` and `idx < 512`.
        unsafe {
            ptr::write_volatile(va as *mut u64, val);
        }
        entry_va
    }

    fn alloc_child_table(
        &mut self,
        frame_alloc: &FrameAllocator,
        owner_tag: u32,
    ) -> Result<u64, SyscallStatus> {
        let frame = frame_alloc
            .alloc_frame_from(crate::arch::core_id(), FrameState::PageTable)
            .ok_or(SyscallStatus::OutOfMemory)?;
        let phys = frame.phys_addr();
        if phys + (FRAME_SIZE as u64) > direct_map_limit() {
            frame_alloc.free_frame(frame, FrameState::PageTable);
            return Err(SyscallStatus::OutOfMemory);
        }
        let va = phys_to_virt(phys);
        let va_usize = usize::try_from(va).unwrap_or(0);
        // SAFETY: `frame` is a newly allocated, uniquely owned 4 KiB SLPT frame in `PHYS_MAP_BASE`.
        unsafe {
            ptr::write_bytes(va_usize as *mut u8, 0, FRAME_SIZE);
        }
        if self.coherent {
            fence(Ordering::Release);
        } else {
            paging::clflush_range(va, FRAME_SIZE);
        }
        frame_alloc.link_frame_chain(&mut self.pt_head, frame, owner_tag);
        self.pt_frame_count = self.pt_frame_count.saturating_add(1);
        Ok(phys)
    }

    fn get_or_create_child(
        &mut self,
        table_phys: u64,
        idx: usize,
        next_level: u64,
        frame_alloc: &FrameAllocator,
        owner_tag: u32,
    ) -> Result<u64, SyscallStatus> {
        let cur = Self::read_pte(table_phys, idx);
        if pte_is_present(self.format, cur) {
            return Ok(cur & PTE_ADDR_MASK);
        }
        let child_phys = self.alloc_child_table(frame_alloc, owner_tag)?;
        let new_val = encode_intermediate_pte(self.format, child_phys, next_level);
        let entry_va = Self::write_pte(table_phys, idx, new_val);
        if self.coherent {
            fence(Ordering::Release);
        } else {
            paging::clflush_range(entry_va, 8);
        }
        Ok(child_phys)
    }

    /// Map a single 4 KiB `iova` -> `frame` with strict directional `DmaPerm`.
    pub fn map_page(
        &mut self,
        iova: IoVa,
        frame: PhysFrameId,
        perm: DmaPerm,
        frame_alloc: &FrameAllocator,
        owner_tag: u32,
    ) -> Result<(), SyscallStatus> {
        let addr = iova.0;
        let page = FRAME_SIZE as u64;
        if !addr.is_multiple_of(page)
            || !(IOVA_ARENA_BASE..IOVA_ARENA_END).contains(&addr)
            || (MSI_APERTURE_START..MSI_APERTURE_END).contains(&addr)
        {
            return Err(SyscallStatus::InvalidArgument);
        }
        let p4 = ((addr >> 39) & 0x1FF) as usize;
        let p3 = ((addr >> 30) & 0x1FF) as usize;
        let p2 = ((addr >> 21) & 0x1FF) as usize;
        let p1 = ((addr >> 12) & 0x1FF) as usize;

        let pml4_phys = self.pml4_frame.phys_addr();
        let pdpt_phys = self.get_or_create_child(pml4_phys, p4, 3, frame_alloc, owner_tag)?;
        let pdir_phys = self.get_or_create_child(pdpt_phys, p3, 2, frame_alloc, owner_tag)?;
        let ptab_phys = self.get_or_create_child(pdir_phys, p2, 1, frame_alloc, owner_tag)?;

        let cur = Self::read_pte(ptab_phys, p1);
        if pte_is_present(self.format, cur) {
            return Err(SyscallStatus::AlreadyExists);
        }

        let pte = encode_leaf_pte(self.format, frame.byte_addr(), perm);
        let leaf_va = Self::write_pte(ptab_phys, p1, pte);
        if self.coherent {
            fence(Ordering::Release);
        } else {
            paging::clflush_range(leaf_va, 8);
        }
        Ok(())
    }

    /// Map a contiguous guarded `IoVa` range across disjoint `frames`, returning
    /// `(iova_base, new_pt_frames_allocated)`. Rolls back any partial mappings on error.
    pub fn map_guarded_frames(
        &mut self,
        frames: &[PhysFrameId],
        perm: DmaPerm,
        frame_alloc: &FrameAllocator,
        owner_tag: u32,
    ) -> Result<(IoVa, u32), SyscallStatus> {
        let count = u32::try_from(frames.len()).map_err(|_| SyscallStatus::InvalidArgument)?;
        let pt_before = self.pt_frame_count;
        let iova_base = self.alloc_guarded_iova(count)?;
        for (i, &fid) in frames.iter().enumerate() {
            let page_iova = IoVa(iova_base.0 + (i as u64) * (FRAME_SIZE as u64));
            if let Err(err) = self.map_page(page_iova, fid, perm, frame_alloc, owner_tag) {
                if let Ok(mapped_cnt) = u32::try_from(i)
                    && mapped_cnt > 0
                {
                    self.unmap_range(iova_base, mapped_cnt);
                }
                self.release_iova_record(iova_base, count);
                return Err(err);
            }
        }
        Ok((iova_base, self.pt_frame_count.saturating_sub(pt_before)))
    }

    /// Clear `page_count` leaf SLPT PTEs starting at `iova_base` (flushing cache lines
    /// when `!coherent`). Caller MUST execute a hardware IOTLB invalidation barrier
    /// before freeing any physical RAM frames previously referenced by these PTEs!
    pub fn unmap_range(&mut self, iova_base: IoVa, page_count: u32) -> u32 {
        let mut unmapped = 0u32;
        let pml4_phys = self.pml4_frame.phys_addr();
        for i in 0..page_count {
            let addr = iova_base
                .0
                .saturating_add(u64::from(i) * (FRAME_SIZE as u64));
            let p4 = ((addr >> 39) & 0x1FF) as usize;
            let p3 = ((addr >> 30) & 0x1FF) as usize;
            let p2 = ((addr >> 21) & 0x1FF) as usize;
            let p1 = ((addr >> 12) & 0x1FF) as usize;

            let e4 = Self::read_pte(pml4_phys, p4);
            if !pte_is_present(self.format, e4) {
                continue;
            }
            let pdpt_phys = e4 & PTE_ADDR_MASK;
            let e3 = Self::read_pte(pdpt_phys, p3);
            if !pte_is_present(self.format, e3) {
                continue;
            }
            let pdir_phys = e3 & PTE_ADDR_MASK;
            let e2 = Self::read_pte(pdir_phys, p2);
            if !pte_is_present(self.format, e2) {
                continue;
            }
            let ptab_phys = e2 & PTE_ADDR_MASK;
            let e1 = Self::read_pte(ptab_phys, p1);
            if pte_is_present(self.format, e1) {
                let leaf_va = Self::write_pte(ptab_phys, p1, 0u64);
                if !self.coherent {
                    paging::clflush_range(leaf_va, 8);
                }
                unmapped = unmapped.saturating_add(1);
            }
        }
        if self.coherent && unmapped > 0 {
            fence(Ordering::Release);
        }
        let _ = self.release_iova_record(iova_base, page_count);
        unmapped
    }

    /// Look up the translated `(PhysFrameId, DmaPerm)` for `iova` (diagnostic / test audit).
    pub fn lookup(&self, iova: IoVa) -> Option<(PhysFrameId, DmaPerm)> {
        let addr = iova.0;
        let p4 = ((addr >> 39) & 0x1FF) as usize;
        let p3 = ((addr >> 30) & 0x1FF) as usize;
        let p2 = ((addr >> 21) & 0x1FF) as usize;
        let p1 = ((addr >> 12) & 0x1FF) as usize;

        let pml4_phys = self.pml4_frame.phys_addr();
        let e4 = Self::read_pte(pml4_phys, p4);
        if !pte_is_present(self.format, e4) {
            return None;
        }
        let e3 = Self::read_pte(e4 & PTE_ADDR_MASK, p3);
        if !pte_is_present(self.format, e3) {
            return None;
        }
        let e2 = Self::read_pte(e3 & PTE_ADDR_MASK, p2);
        if !pte_is_present(self.format, e2) {
            return None;
        }
        let e1 = Self::read_pte(e2 & PTE_ADDR_MASK, p1);
        if !pte_is_present(self.format, e1) {
            return None;
        }
        let perm = match self.format {
            SlptFormat::Vtd => match ((e1 & VTD_PTE_READ) != 0, (e1 & VTD_PTE_WRITE) != 0) {
                (true, false) => DmaPerm::DevRead,
                (false, true) => DmaPerm::DevWrite,
                (true, true) => DmaPerm::Bidirectional,
                _ => return None,
            },
            SlptFormat::AmdVi => match ((e1 & AMD_PTE_IR) != 0, (e1 & AMD_PTE_IW) != 0) {
                (true, false) => DmaPerm::DevRead,
                (false, true) => DmaPerm::DevWrite,
                (true, true) => DmaPerm::Bidirectional,
                _ => return None,
            },
        };
        Some((PhysFrameId((e1 & PTE_ADDR_MASK) / (FRAME_SIZE as u64)), perm))
    }

    /// Extract the compact 32-byte linear frame-reclamation handles from this
    /// [`SlptTree`], dropping the live `IoVa` grant table immediately so
    /// [`crate::arch::iommu::DetachedIommuDomain`] stays tiny on kernel stacks.
    #[inline]
    pub fn into_reclaim_parts(self) -> SlptReclaimParts {
        SlptReclaimParts {
            pml4_frame: self.pml4_frame,
            pt_head: self.pt_head,
            pt_frame_count: self.pt_frame_count,
        }
    }

    /// Reclaim 100% of intermediate + root `FrameState::PageTable` frames back to
    /// `frame_alloc` (`leaked_frames == 0`).
    ///
    /// Caller MUST guarantee the device's Context Entry / DTE is already cleared
    /// AND a synchronous hardware IOTLB invalidation wait barrier has completed.
    pub fn destroy(self, frame_alloc: &FrameAllocator) -> u32 {
        self.into_reclaim_parts().free_all(frame_alloc)
    }
}

/// Compact linear ownership handle for all `FrameState::PageTable` frames of a
/// detached [`SlptTree`] (~32 bytes; zero `IoVa` grant-table bloat on stacks).
pub struct SlptReclaimParts {
    pml4_frame: OwnedPhysFrame,
    pt_head: OwnedFrameChain,
    pt_frame_count: u32,
}

impl SlptReclaimParts {
    /// Free every intermediate + root SLPT `PageTable` frame back to `frame_alloc`.
    #[inline]
    pub fn free_all(self, frame_alloc: &FrameAllocator) -> u32 {
        let total = self.pt_frame_count;
        frame_alloc.free_frame_chain(self.pt_head, FrameState::PageTable);
        frame_alloc.free_frame(self.pml4_frame, FrameState::PageTable);
        total
    }
}
