//! Zero-`STAC`/`CLAC`, zero-`CR3`-switch Ring-0 ↔ Ring-3 user-memory copy helpers
//! operating strictly through the higher-half physical direct-map (`PHYS_MAP_BASE`)
//! over [`ValidatedUserSlice`], [`ValidatedUserSliceMut`], and [`ParkedUserSliceMut`]
//! (`HALOS-MEMORY-SPEC-v0_6_0.md §4.5`, `ARCH-QA-LOG QA-013`).
//!
//! Because every slice is pre-validated against `ProcessMemory.regions` (`RegionBacking::Ram`,
//! single-region, non-`MmioBar`, non-`Guard`, non-`DmaPinned`, PTE-permission checked),
//! Ring-0 copies directly via `PHYS_MAP_BASE` without touching user VAs, without toggling
//! `RFLAGS.AC` (`STAC`/`CLAC`), without switching `CR3`, and without `#PF` fixup tables.

use core::ptr;

use halos_abi::FRAME_SIZE;
use halos_kmem::PhysFrameId;
use halos_mem::{MemError, PageMapper, ParkedUserSliceMut, ValidatedUserSlice, ValidatedUserSliceMut};

use crate::arch::paging::{self, X86PageMapper};

#[inline]
fn frame_phys_checked(frame: PhysFrameId, offset: usize, len: usize) -> Result<u64, MemError> {
    let end = offset
        .checked_add(len)
        .ok_or(MemError::FrameOffsetOutOfBounds)?;
    if end > FRAME_SIZE {
        return Err(MemError::FrameOffsetOutOfBounds);
    }
    let phys = frame
        .checked_byte_addr()
        .ok_or(MemError::InvalidFrame(frame))?;
    let end_phys = phys
        .checked_add(end as u64)
        .ok_or(MemError::AddressOverflow)?;
    if end_phys > paging::direct_map_limit() {
        return Err(MemError::InvalidFrame(frame));
    }
    Ok(phys + offset as u64)
}

/// Copy `src.len()` bytes from a validated Ring-3 [`ValidatedUserSlice`] into kernel
/// buffer `dst[..src.len()]` directly via `PHYS_MAP_BASE` (`0` `CR3` switches, `0` `STAC`/`CLAC`).
pub fn copy_from_validated(
    src: &ValidatedUserSlice<'_>,
    dst: &mut [u8],
) -> Result<usize, MemError> {
    src.copy_to_kernel_with(dst, MemError::FrameBufferTooSmall, |frame, off, out| {
        if out.is_empty() {
            return Ok(());
        }
        let phys = frame_phys_checked(frame, off, out.len())?;
        let src_va = usize::try_from(paging::phys_to_virt(phys))
            .map_err(|_| MemError::AddressOverflow)?;
        // SAFETY: `phys..phys+out.len()` is a validated `RegionBacking::Ram` frame
        // within `direct_map_limit()`, mapped RW+NX in `PHYS_MAP_BASE`, disjoint from kernel `out`.
        unsafe {
            ptr::copy_nonoverlapping(src_va as *const u8, out.as_mut_ptr(), out.len());
        }
        Ok(())
    })
}

/// Copy `src.len()` bytes from kernel slice `src` into a validated Ring-3
/// [`ValidatedUserSliceMut`] starting at offset `0` via `PHYS_MAP_BASE`.
pub fn copy_to_validated(
    dst: &ValidatedUserSliceMut<'_>,
    src: &[u8],
) -> Result<usize, MemError> {
    dst.copy_from_kernel_with(src, MemError::FrameBufferTooSmall, |frame, off, data| {
        if data.is_empty() {
            return Ok(());
        }
        let phys = frame_phys_checked(frame, off, data.len())?;
        let dst_va = usize::try_from(paging::phys_to_virt(phys))
            .map_err(|_| MemError::AddressOverflow)?;
        // SAFETY: `phys..phys+data.len()` is a validated writable `RegionBacking::Ram`
        // frame within `direct_map_limit()`, mapped RW+NX in `PHYS_MAP_BASE`.
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), dst_va as *mut u8, data.len());
        }
        Ok(())
    })
}

/// Copy `src` into a validated Ring-3 [`ValidatedUserSliceMut`] starting at byte
/// offset `dst_offset` directly via `PHYS_MAP_BASE` (e.g. streaming `TRACE_SESSION_DRAIN`
/// records without intermediate kernel buffers).
pub fn copy_to_validated_at(
    dst: &ValidatedUserSliceMut<'_>,
    dst_offset: usize,
    src: &[u8],
) -> Result<usize, MemError> {
    let end = dst_offset
        .checked_add(src.len())
        .ok_or(MemError::AddressOverflow)?;
    if end > dst.len() {
        return Err(MemError::FrameBufferTooSmall);
    }
    if src.is_empty() {
        return Ok(0);
    }

    let mut skip = dst_offset;
    let mut written = 0usize;
    for chunk in dst.chunks() {
        if written >= src.len() {
            break;
        }
        let chunk_len = chunk.len as usize;
        if skip >= chunk_len {
            skip -= chunk_len;
            continue;
        }
        let avail = chunk_len - skip;
        let step = avail.min(src.len() - written);
        let phys = frame_phys_checked(chunk.frame, (chunk.offset as usize) + skip, step)?;
        let dst_va = usize::try_from(paging::phys_to_virt(phys))
            .map_err(|_| MemError::AddressOverflow)?;
        let src_slice = &src[written..written + step];
        // SAFETY: `phys..phys+step` lies within a validated writable `RegionBacking::Ram`
        // frame covered by `PHYS_MAP_BASE`, disjoint from kernel `src_slice`.
        unsafe {
            ptr::copy_nonoverlapping(src_slice.as_ptr(), dst_va as *mut u8, step);
        }
        skip = 0;
        written += step;
    }
    Ok(written)
}

/// Copy `src` from kernel memory into an owned [`ParkedUserSliceMut`] via `PHYS_MAP_BASE`.
pub fn copy_to_parked(dst: &ParkedUserSliceMut, src: &[u8]) -> Result<usize, MemError> {
    dst.copy_from_kernel_with(src, MemError::FrameBufferTooSmall, |frame, off, data| {
        if data.is_empty() {
            return Ok(());
        }
        let phys = frame_phys_checked(frame, off, data.len())?;
        let dst_va = usize::try_from(paging::phys_to_virt(phys))
            .map_err(|_| MemError::AddressOverflow)?;
        // SAFETY: `phys..phys+data.len()` lies inside a pinned parked process's
        // validated writable `RegionBacking::Ram` frame mapped in `PHYS_MAP_BASE`.
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), dst_va as *mut u8, data.len());
        }
        Ok(())
    })
}

/// Zero-allocation, zero-`CR3`-switch direct copy from `src` ([`ValidatedUserSlice`])
/// into `dst` ([`ValidatedUserSliceMut`]) via `X86PageMapper::copy_frame_to_frame`.
pub fn copy_validated_to_validated(
    mapper: &mut X86PageMapper,
    src: &ValidatedUserSlice<'_>,
    dst: &ValidatedUserSliceMut<'_>,
) -> Result<usize, MemError> {
    halos_mem::copy_user_to_user_mut(mapper, src, dst)
}

/// Zero-allocation, zero-`CR3`-switch direct copy from `src` ([`ValidatedUserSlice`])
/// into a parked receiver's `dst` ([`ParkedUserSliceMut`]) via `X86PageMapper::copy_frame_to_frame`.
pub fn copy_validated_to_parked(
    mapper: &mut X86PageMapper,
    src: &ValidatedUserSlice<'_>,
    dst: &ParkedUserSliceMut,
) -> Result<usize, MemError> {
    halos_mem::copy_user_to_user(mapper, src, dst)
}

/// Read `out.len()` bytes from a single physical frame at `offset` via `X86PageMapper`.
#[inline]
pub fn read_phys_frame(
    mapper: &X86PageMapper,
    frame: PhysFrameId,
    offset: usize,
    out: &mut [u8],
) -> Result<(), MemError> {
    mapper.read_frame(frame, offset, out)
}
