//! Hardware-agnostic [`PageMapper`] trait and zero-alloc `#![no_std]`
//! [`SoftwarePageMapper`] implementation.
//!
//! Keeping page-table manipulation and physical-frame byte access behind
//! [`PageMapper`] allows `halos-mem` to enforce `#![forbid(unsafe_code)]` while
//! executing identically in host unit tests, bare-metal QEMU PVH smoke tests
//! (using [`SoftwarePageMapper`]), and real x86-64 MMU kernels (which supply a
//! thin architecture implementation).

use halos_abi::{FRAME_SIZE, PhysFrame, Protection, VirtAddr};

use crate::error::MemError;
use crate::space::USER_VA_LIMIT;

/// Hardware-agnostic interface for page-table root lifecycle, virtual-to-physical
/// page mappings, W^X resealing, and physical frame byte access.
pub trait PageMapper {
    /// Opaque handle representing one address space's top-level page table.
    type Root;

    /// Allocate a fresh, empty, unpublished top-level page table root.
    fn create_root(&mut self) -> Result<Self::Root, MemError>;

    /// Reclaim a top-level page table root after all mapped pages have been unmapped.
    fn destroy_root(&mut self, root: Self::Root);

    /// Map one `FRAME_SIZE`-aligned virtual page `virt` to physical `frame` with
    /// structural W^X protection `prot`.
    fn map_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
        frame: PhysFrame,
        prot: Protection,
    ) -> Result<(), MemError>;

    /// Change the W^X protection on an already-mapped virtual page `virt`
    /// (used to reseal transiently writable segments to `ReadExecute` or `ReadOnly`).
    fn reseal_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
        prot: Protection,
    ) -> Result<(), MemError>;

    /// Unmap the virtual page at `virt`, returning its previously mapped
    /// [`PhysFrame`] if present, or `Ok(None)` if `virt` was not mapped.
    fn unmap_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
    ) -> Result<Option<PhysFrame>, MemError>;

    /// Look up the `(PhysFrame, Protection)` mapped at page-aligned virtual
    /// address `virt`, if any.
    fn lookup(&self, root: &Self::Root, virt: VirtAddr) -> Option<(PhysFrame, Protection)>;

    /// Copy `data` into physical `frame` starting at byte `offset` (`offset + data.len() <= FRAME_SIZE`).
    fn write_frame(
        &mut self,
        frame: PhysFrame,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemError>;

    /// Zero all `FRAME_SIZE` bytes of physical `frame`.
    fn zero_frame(&mut self, frame: PhysFrame) -> Result<(), MemError>;

    /// Read `out.len()` bytes from physical `frame` starting at byte `offset`.
    fn read_frame(
        &self,
        frame: PhysFrame,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), MemError>;
}

/// One virtual-to-physical mapping entry inside [`SoftwareRoot`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SoftwareMapping {
    pub virt: VirtAddr,
    pub frame: PhysFrame,
    pub prot: Protection,
}

/// Fixed-capacity software page-table root for [`SoftwarePageMapper`].
#[derive(Clone, Debug)]
pub struct SoftwareRoot<const MAX_MAPPINGS: usize> {
    id: u64,
    entries: [Option<SoftwareMapping>; MAX_MAPPINGS],
    count: usize,
}

impl<const MAX_MAPPINGS: usize> SoftwareRoot<MAX_MAPPINGS> {
    const fn new(id: u64) -> Self {
        Self {
            id,
            entries: [None; MAX_MAPPINGS],
            count: 0,
        }
    }

    /// Monotonic identifier assigned to this root by [`SoftwarePageMapper::create_root`].
    #[inline]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Number of currently active page mappings in this root.
    #[inline]
    pub const fn mapping_count(&self) -> usize {
        self.count
    }

    /// Returns `true` if no pages are currently mapped in this root.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterate over all currently mapped `(VirtAddr, PhysFrame, Protection)` entries.
    pub fn iter(&self) -> impl Iterator<Item = SoftwareMapping> + '_ {
        self.entries.iter().filter_map(|e| *e)
    }
}

/// Production-quality, zero-allocation, `#![no_std]`, `#![forbid(unsafe_code)]`
/// software page mapper and physical frame store.
///
/// Tracks `MAX_FRAMES` physical 4 KiB frames (`[[u8; FRAME_SIZE]; MAX_FRAMES]`)
/// and up to `MAX_MAPPINGS` virtual-to-physical mappings per [`SoftwareRoot`],
/// enforcing alignment, duplicate-mapping rejection, structural W^X, and root
/// lifecycle accounting for both host tests and bare-metal QEMU PVH kernels.
#[derive(Debug)]
pub struct SoftwarePageMapper<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize> {
    frames: [[u8; FRAME_SIZE]; MAX_FRAMES],
    next_root_id: u64,
    active_roots: usize,
    destroyed_roots: usize,
    leaked_mappings_on_destroy: usize,
}

impl<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize> Default
    for SoftwarePageMapper<MAX_FRAMES, MAX_MAPPINGS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize>
    SoftwarePageMapper<MAX_FRAMES, MAX_MAPPINGS>
{
    /// Create a zero-initialized [`SoftwarePageMapper`].
    ///
    /// `const fn` so it can be placed directly in a bare-metal kernel `static`.
    pub const fn new() -> Self {
        Self {
            frames: [[0u8; FRAME_SIZE]; MAX_FRAMES],
            next_root_id: 1,
            active_roots: 0,
            destroyed_roots: 0,
            leaked_mappings_on_destroy: 0,
        }
    }

    /// Number of live page-table roots currently owned by callers/tables.
    #[inline]
    pub const fn active_roots(&self) -> usize {
        self.active_roots
    }

    /// Total number of roots destroyed so far.
    #[inline]
    pub const fn destroyed_roots(&self) -> usize {
        self.destroyed_roots
    }

    /// Total number of mappings that were still present when `destroy_root` was
    /// called (must remain `0` under clean rollback and bulk teardown).
    #[inline]
    pub const fn leaked_mappings_on_destroy(&self) -> usize {
        self.leaked_mappings_on_destroy
    }

    /// Fill every physical frame byte with `pattern` (useful in tests to verify
    /// that the constructor zeroes every claimed frame and never leaks stale data).
    pub fn fill_all_frames(&mut self, pattern: u8) {
        for frame in &mut self.frames {
            frame.fill(pattern);
        }
    }

    /// Direct read-only view of a physical frame's backing bytes, if in range.
    #[inline]
    pub fn frame_bytes(&self, frame: PhysFrame) -> Option<&[u8; FRAME_SIZE]> {
        let idx = usize::try_from(frame.0).ok()?;
        self.frames.get(idx)
    }

    #[inline]
    fn frame_index(frame: PhysFrame) -> Result<usize, MemError> {
        let idx = usize::try_from(frame.0).map_err(|_| MemError::InvalidFrame(frame))?;
        if idx < MAX_FRAMES {
            Ok(idx)
        } else {
            Err(MemError::InvalidFrame(frame))
        }
    }
}

impl<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize> PageMapper
    for SoftwarePageMapper<MAX_FRAMES, MAX_MAPPINGS>
{
    type Root = SoftwareRoot<MAX_MAPPINGS>;

    fn create_root(&mut self) -> Result<Self::Root, MemError> {
        let id = self.next_root_id;
        self.next_root_id = self.next_root_id.wrapping_add(1);
        self.active_roots += 1;
        Ok(SoftwareRoot::new(id))
    }

    fn destroy_root(&mut self, root: Self::Root) {
        self.leaked_mappings_on_destroy += root.count;
        self.active_roots = self.active_roots.saturating_sub(1);
        self.destroyed_roots += 1;
    }

    fn map_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
        frame: PhysFrame,
        prot: Protection,
    ) -> Result<(), MemError> {
        if !virt.is_page_aligned() {
            return Err(MemError::UnalignedAddress(virt));
        }
        let _ = Self::frame_index(frame)?;

        let mut free_slot: Option<usize> = None;
        for (idx, slot) in root.entries.iter().enumerate() {
            match slot {
                Some(existing) if existing.virt == virt => {
                    return Err(MemError::AlreadyMapped(virt));
                }
                Some(_) => {}
                None => {
                    if free_slot.is_none() {
                        free_slot = Some(idx);
                    }
                }
            }
        }

        let idx = free_slot.ok_or(MemError::MapperCapacityExceeded)?;
        root.entries[idx] = Some(SoftwareMapping { virt, frame, prot });
        root.count += 1;
        Ok(())
    }

    fn reseal_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
        prot: Protection,
    ) -> Result<(), MemError> {
        if !virt.is_page_aligned() {
            return Err(MemError::UnalignedAddress(virt));
        }
        for entry in root.entries.iter_mut().flatten() {
            if entry.virt == virt {
                entry.prot = prot;
                return Ok(());
            }
        }
        Err(MemError::UnmappedAddress(virt))
    }

    fn unmap_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
    ) -> Result<Option<PhysFrame>, MemError> {
        if !virt.is_page_aligned() {
            return Err(MemError::UnalignedAddress(virt));
        }
        for slot in root.entries.iter_mut() {
            if let Some(entry) = slot
                && entry.virt == virt
            {
                let frame = entry.frame;
                *slot = None;
                root.count -= 1;
                return Ok(Some(frame));
            }
        }
        Ok(None)
    }

    fn lookup(&self, root: &Self::Root, virt: VirtAddr) -> Option<(PhysFrame, Protection)> {
        if !virt.is_page_aligned() {
            return None;
        }
        for entry in root.entries.iter().flatten() {
            if entry.virt == virt {
                return Some((entry.frame, entry.prot));
            }
        }
        None
    }

    fn write_frame(
        &mut self,
        frame: PhysFrame,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemError> {
        let idx = Self::frame_index(frame)?;
        let end = offset
            .checked_add(data.len())
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        if end > FRAME_SIZE {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        self.frames[idx][offset..end].copy_from_slice(data);
        Ok(())
    }

    fn zero_frame(&mut self, frame: PhysFrame) -> Result<(), MemError> {
        let idx = Self::frame_index(frame)?;
        self.frames[idx].fill(0);
        Ok(())
    }

    fn read_frame(
        &self,
        frame: PhysFrame,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), MemError> {
        let idx = Self::frame_index(frame)?;
        let end = offset
            .checked_add(out.len())
            .ok_or(MemError::FrameOffsetOutOfBounds)?;
        if end > FRAME_SIZE {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        out.copy_from_slice(&self.frames[idx][offset..end]);
        Ok(())
    }
}

/// Align `addr` down to the containing `FRAME_SIZE` page boundary.
#[inline]
pub(crate) const fn page_floor_u64(addr: u64) -> u64 {
    addr & !((FRAME_SIZE as u64) - 1)
}

/// Align `addr` up to the next `FRAME_SIZE` page boundary without wrapping.
#[inline]
pub(crate) const fn page_ceil_u64(addr: u64) -> Option<u64> {
    let mask = (FRAME_SIZE as u64) - 1;
    match addr.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Two-phase, page-boundary-aware checked write into a mapped address space.
///
/// **Phase 1** validates that every virtual page spanned by `[va, va + data.len())`
/// is mapped with a writable [`Protection`] BEFORE a single byte is written.
/// **Phase 2** splits `data` across page boundaries and copies each chunk into
/// the backing physical frames via [`PageMapper::write_frame`].
pub fn write_virt_bytes<M: PageMapper>(
    mapper: &mut M,
    root: &M::Root,
    va: u64,
    data: &[u8],
) -> Result<(), MemError> {
    if data.is_empty() {
        return Ok(());
    }
    let len_u64 = u64::try_from(data.len()).map_err(|_| MemError::AddressOverflow)?;
    let end = va.checked_add(len_u64).ok_or(MemError::AddressOverflow)?;
    if end > USER_VA_LIMIT as u64 {
        return Err(MemError::InvalidVirtualAddress(va));
    }

    // Phase 1: Validate all destination pages before mutating any byte.
    let mut cursor = va;
    let mut src_off = 0usize;
    while cursor < end {
        let page_va = page_floor_u64(cursor);
        let page_off = (cursor - page_va) as usize;
        let span_len = (FRAME_SIZE - page_off).min(data.len() - src_off);
        let virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let (_frame, prot) = mapper
            .lookup(root, virt)
            .ok_or(MemError::UnmappedAddress(VirtAddr(cursor as usize)))?;
        if !prot.permits_write() {
            return Err(MemError::WriteToNonWritablePage(virt));
        }
        cursor += span_len as u64;
        src_off += span_len;
    }

    // Phase 2: All destination pages are mapped and writable; commit byte chunks.
    let mut cursor = va;
    let mut src_off = 0usize;
    while cursor < end {
        let page_va = page_floor_u64(cursor);
        let page_off = (cursor - page_va) as usize;
        let span_len = (FRAME_SIZE - page_off).min(data.len() - src_off);
        let virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let (frame, _prot) = mapper
            .lookup(root, virt)
            .ok_or(MemError::UnmappedAddress(VirtAddr(cursor as usize)))?;
        mapper.write_frame(frame, page_off, &data[src_off..src_off + span_len])?;
        cursor += span_len as u64;
        src_off += span_len;
    }

    Ok(())
}

/// Page-boundary-aware checked read from a mapped address space.
///
/// Validates that every virtual page spanned by `[va, va + out.len())` is
/// mapped before copying bytes out into `out`.
pub fn read_virt_bytes<M: PageMapper>(
    mapper: &M,
    root: &M::Root,
    va: u64,
    out: &mut [u8],
) -> Result<(), MemError> {
    if out.is_empty() {
        return Ok(());
    }
    let len_u64 = u64::try_from(out.len()).map_err(|_| MemError::AddressOverflow)?;
    let end = va.checked_add(len_u64).ok_or(MemError::AddressOverflow)?;
    if end > USER_VA_LIMIT as u64 {
        return Err(MemError::InvalidVirtualAddress(va));
    }

    // Phase 1: Validate all source pages are mapped before writing into `out`.
    let mut cursor = va;
    let mut dst_off = 0usize;
    while cursor < end {
        let page_va = page_floor_u64(cursor);
        let page_off = (cursor - page_va) as usize;
        let span_len = (FRAME_SIZE - page_off).min(out.len() - dst_off);
        let virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let _ = mapper
            .lookup(root, virt)
            .ok_or(MemError::UnmappedAddress(VirtAddr(cursor as usize)))?;
        cursor += span_len as u64;
        dst_off += span_len;
    }

    // Phase 2: Copy bytes across page boundaries.
    let mut cursor = va;
    let mut dst_off = 0usize;
    while cursor < end {
        let page_va = page_floor_u64(cursor);
        let page_off = (cursor - page_va) as usize;
        let span_len = (FRAME_SIZE - page_off).min(out.len() - dst_off);
        let virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let (frame, _prot) = mapper
            .lookup(root, virt)
            .ok_or(MemError::UnmappedAddress(VirtAddr(cursor as usize)))?;
        mapper.read_frame(frame, page_off, &mut out[dst_off..dst_off + span_len])?;
        cursor += span_len as u64;
        dst_off += span_len;
    }

    Ok(())
}
