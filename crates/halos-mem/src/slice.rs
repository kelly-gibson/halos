//! Non-contiguous, `#![forbid(unsafe_code)]`, `PHYS_MAP_BASE`-backed user memory
//! slices (`ValidatedUserSlice<'space>`, `ValidatedUserSliceMut<'space>`, and
//! `ParkedUserSliceMut`) (`HALOS-MEMORY-SPEC-v0_6_0.md §4.5`, `ARCH-QA-LOG QA-013`).
//!
//! # Structural Guarantees (`QA-013`)
//! - **Non-Contiguous Scatter-Gather:** Splits `[va, va + len)` at every 4 KiB
//!   page boundary into up to [`MAX_VALIDATED_SLICE_PAGES`] (`20`) physical
//!   [`PhysSliceChunk`] spans (`64 KiB` + straddle = max `17` pages).
//! - **Single-Region `RegionBacking::Ram` Enforcement:** For `len > 0`, `[va, end)`
//!   MUST lie wholly inside a **single** `Region` in `ProcessMemory.regions` with
//!   `RegionBacking::Ram` and `permits_read()` / `permits_write()`, structurally
//!   rejecting `Guard`, `MmioBar`, `DmaPinned`, `IoQueuePool`, `TopologyState`,
//!   unmapped gaps, and cross-region straddles.
//! - **Zero-Length Cleanliness (`len == 0`):** Succeeds with `0` chunks without
//!   touching unmapped VAs (supporting Rust `&[]` `NonNull::dangling() == 0x1`
//!   and `0x0`), provided `va < USER_SPACE_VA_LIMIT` and `va` does not fall inside
//!   any `MmioBar` or `Guard` region.
//! - **Zero-`CR3`-Switch, Zero-`STAC`/`CLAC` Copy:** Copies directly through
//!   [`PageMapper`] (`PHYS_MAP_BASE` in Ring 0; safe slice arrays under Miri)
//!   or caller-supplied `phys_read`/`phys_write` callbacks.

use core::marker::PhantomData;

use halos_abi::{
    CORE_POLL_STACK_PAGES, CORE_POLL_STACK_TOP_VA, CORE_POLL_STACK_VA, Epoch, FRAME_SIZE,
    ProcessId, RegionBacking, VirtAddr,
};
use halos_kmem::PhysFrameId;

use crate::error::MemError;
use crate::mapper::{PageMapper, page_floor_u64};
use crate::space::{ProcessMemory, USER_SPACE_VA_LIMIT, USER_VA_MIN};

/// Active per-CPU Option B `CorePollStack` backing frames (`PML4[255]`,
/// `0x0000_7F80_0000_1000..0x0000_7F80_0000_5000`) passed into synchronous
/// syscall slice validation while a stackless process is actively running on
/// the local core (`HALOS-MEMORY-SPEC §4.5`, `QA-018` §4).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ActivePollStackFrames {
    pub frames: [PhysFrameId; CORE_POLL_STACK_PAGES],
}

/// Maximum 4 KiB physical page spans carried by one validated user slice.
///
/// Covers `64 KiB` Tier-B IPC buffers even when straddling two misaligned
/// boundary pages (`17` pages max; `20` provides clean headroom).
pub const MAX_VALIDATED_SLICE_PAGES: usize = 20;

/// Single 4 KiB-bounded physical byte span resolved from a `RegionBacking::Ram`
/// user virtual page (`QA-013`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct PhysSliceChunk {
    pub frame: PhysFrameId,
    pub offset: u16,
    pub len: u16,
}

/// Normative alias for [`PhysSliceChunk`].
pub type PhysSpan = PhysSliceChunk;

/// Proof that user virtual byte range `[va, va + len)` lies wholly within a
/// single readable [`RegionBacking::Ram`] region (or is a safe zero-length slice),
/// pre-resolved into non-contiguous 4 KiB [`PhysSliceChunk`] spans.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ValidatedUserSlice<'space> {
    va: VirtAddr,
    total_len: usize,
    chunk_count: u8,
    chunks: [PhysSliceChunk; MAX_VALIDATED_SLICE_PAGES],
    _borrow: PhantomData<&'space ()>,
}

/// Proof that user virtual byte range `[va, va + len)` lies wholly within a
/// single writable [`RegionBacking::Ram`] region (or is a safe zero-length slice),
/// pre-resolved into non-contiguous 4 KiB [`PhysSliceChunk`] spans.
///
/// Borrows `&'space ProcessMemory` (shared borrow) per `QA-013` rule 2 so
/// multi-output syscalls (`EndpointRecv` `(dst_payload, dst_meta)`,
/// `TRACE_SESSION_DRAIN` `(dst_buf, out_missed)`) can validate two output slices
/// simultaneously and assert disjointness via [`Self::overlaps`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ValidatedUserSliceMut<'space> {
    owner_pid: ProcessId,
    owner_epoch: Epoch,
    va: VirtAddr,
    total_len: usize,
    chunk_count: u8,
    from_poll_stack: bool,
    chunks: [PhysSliceChunk; MAX_VALIDATED_SLICE_PAGES],
    _borrow: PhantomData<&'space ()>,
}

/// Owned, zero-`transmute` parked destination slice stored directly inside
/// `ProcessSlotState::ParkedRecv` while the owning process's `LiveProcBody`
/// remains pinned in its `ProcessTable` slot (`QA-013` rule 2).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ParkedUserSliceMut {
    owner_pid: ProcessId,
    owner_epoch: Epoch,
    va: VirtAddr,
    total_len: usize,
    chunk_count: u8,
    chunks: [PhysSliceChunk; MAX_VALIDATED_SLICE_PAGES],
}

#[inline]
const fn ranges_overlap(va_a: usize, len_a: usize, va_b: usize, len_b: usize) -> bool {
    if len_a == 0 || len_b == 0 {
        return false;
    }
    let end_a = va_a.saturating_add(len_a);
    let end_b = va_b.saturating_add(len_b);
    va_a < end_b && va_b < end_a
}

fn resolve_poll_stack_chunks<R>(
    mem: &ProcessMemory<R>,
    va_u64: u64,
    end_u64: u64,
    len: usize,
    poll_stack: Option<&ActivePollStackFrames>,
) -> Result<([PhysSliceChunk; MAX_VALIDATED_SLICE_PAGES], u8, bool), MemError> {
    let mut chunks = [PhysSliceChunk::default(); MAX_VALIDATED_SLICE_PAGES];
    let Some(active_ps) = poll_stack else {
        return Err(MemError::InvalidVirtualAddress(va_u64));
    };
    if !mem.is_stackless() {
        return Err(MemError::InvalidVirtualAddress(va_u64));
    }
    let ps_start = CORE_POLL_STACK_VA as u64;
    let ps_top = CORE_POLL_STACK_TOP_VA as u64;
    if len == 0 {
        if va_u64 >= ps_start && va_u64 < ps_top {
            return Ok((chunks, 0, true));
        }
        return Err(MemError::InvalidVirtualAddress(va_u64));
    }
    if va_u64 < ps_start || end_u64 > ps_top {
        return Err(MemError::InvalidVirtualAddress(va_u64));
    }

    let mut cursor = va_u64;
    let mut remaining = len;
    let mut count = 0usize;
    while remaining > 0 {
        let page_va = page_floor_u64(cursor);
        let page_idx = usize::try_from((page_va - ps_start) / FRAME_SIZE as u64)
            .map_err(|_| MemError::AddressOverflow)?;
        let page_off =
            usize::try_from(cursor - page_va).map_err(|_| MemError::AddressOverflow)?;
        let span_len = (FRAME_SIZE - page_off).min(remaining);
        chunks[count] = PhysSliceChunk {
            frame: active_ps.frames[page_idx],
            offset: u16::try_from(page_off).map_err(|_| MemError::AddressOverflow)?,
            len: u16::try_from(span_len).map_err(|_| MemError::AddressOverflow)?,
        };
        count += 1;
        cursor += span_len as u64;
        remaining -= span_len;
    }
    let count_u8 = u8::try_from(count).map_err(|_| MemError::SliceTooLarge)?;
    Ok((chunks, count_u8, true))
}

fn resolve_ram_chunks<R, M: PageMapper<PublishedRoot = R>>(
    mem: &ProcessMemory<R>,
    mapper: &M,
    va: VirtAddr,
    len: usize,
    require_write: bool,
    poll_stack: Option<&ActivePollStackFrames>,
) -> Result<([PhysSliceChunk; MAX_VALIDATED_SLICE_PAGES], u8, bool), MemError> {
    let va_usize = va.as_usize();
    let va_u64 = va_usize as u64;
    let len_u64 = u64::try_from(len).map_err(|_| MemError::AddressOverflow)?;
    let end_u64 = va_u64.checked_add(len_u64).ok_or(MemError::AddressOverflow)?;

    // Option B `CorePollStack` synchronous slice resolution (`HALOS-MEMORY §4.5`, `QA-018` §4):
    // Any VA touching `>= USER_SPACE_VA_LIMIT` (`PML4[255]`) is valid IF AND ONLY IF:
    // 1. `poll_stack.is_some()` (caller is actively executing a stackless poll on this core),
    // 2. `mem.is_stackless()`, AND
    // 3. `[va, va + len)` lies WHOLLY within `[CORE_POLL_STACK_VA, CORE_POLL_STACK_TOP_VA)`
    //    (rejecting lower guard `0x7F80_0000_0000..0x1000`, upper guard `>= 0x5000`,
    //    cross-boundary straddles, and `len == 0` inside either guard page!).
    if va_u64 >= USER_SPACE_VA_LIMIT as u64 || end_u64 > USER_SPACE_VA_LIMIT as u64 {
        return resolve_poll_stack_chunks(mem, va_u64, end_u64, len, poll_stack);
    }

    let mut chunks = [PhysSliceChunk::default(); MAX_VALIDATED_SLICE_PAGES];

    // `QA-013` rule 3: `len == 0` succeeds with 0 chunks (allowing Rust `&[]`
    // dangling pointers like `0x1` or `0x0`) provided `va` does not point into
    // any `MmioBar` or `Guard` region.
    if len == 0 {
        for reg in mem.regions_iter() {
            if reg.contains_addr(va)
                && matches!(
                    reg.backing,
                    RegionBacking::MmioBar { .. } | RegionBacking::Guard
                )
            {
                return Err(MemError::NonRamSliceAccess);
            }
        }
        return Ok((chunks, 0, false));
    }

    if va_usize < USER_VA_MIN {
        return Err(MemError::InvalidVirtualAddress(va_u64));
    }
    let end_usize = usize::try_from(end_u64).map_err(|_| MemError::AddressOverflow)?;

    // Locate a SINGLE Region covering the entire `[va, end)` interval.
    let mut covering_reg = None;
    let mut touched_non_ram = false;
    let mut touched_ram_count = 0usize;
    for reg in mem.regions_iter() {
        let r_start = reg.pages.start.as_usize();
        let r_end = reg.pages.end().as_usize();
        if va_usize >= r_start && end_usize <= r_end {
            covering_reg = Some(reg);
            break;
        }
        if va_usize < r_end && r_start < end_usize {
            if reg.is_ram() {
                touched_ram_count += 1;
            } else {
                touched_non_ram = true;
            }
        }
    }

    let Some(reg) = covering_reg else {
        return if touched_non_ram || touched_ram_count >= 2 {
            Err(MemError::NonRamSliceAccess)
        } else {
            Err(MemError::UnmappedAddress(va))
        };
    };

    if !reg.is_ram() {
        return Err(MemError::NonRamSliceAccess);
    }
    if require_write {
        if !reg.prot.permits_write() {
            return Err(MemError::WriteToNonWritablePage(va));
        }
    } else if !reg.prot.permits_read() {
        return Err(MemError::InvalidProtection);
    }

    let first_page = page_floor_u64(va_u64);
    let last_page = page_floor_u64(end_u64 - 1);
    let page_span = ((last_page - first_page) / FRAME_SIZE as u64) + 1;
    if page_span > MAX_VALIDATED_SLICE_PAGES as u64 {
        return Err(MemError::SliceTooLarge);
    }

    let mut cursor = va_u64;
    let mut remaining = len;
    let mut count = 0usize;
    while remaining > 0 {
        let page_va = page_floor_u64(cursor);
        let page_off =
            usize::try_from(cursor - page_va).map_err(|_| MemError::AddressOverflow)?;
        let span_len = (FRAME_SIZE - page_off).min(remaining);
        let page_virt = VirtAddr(usize::try_from(page_va).map_err(|_| MemError::AddressOverflow)?);
        let cursor_va = VirtAddr(usize::try_from(cursor).map_err(|_| MemError::AddressOverflow)?);
        let (frame, pte_prot) = mapper
            .lookup_published(&mem.space.root, page_virt)
            .ok_or(MemError::UnmappedAddress(cursor_va))?;

        if require_write {
            if !pte_prot.permits_write() {
                return Err(MemError::WriteToNonWritablePage(page_virt));
            }
        } else if !pte_prot.permits_read() {
            return Err(MemError::InvalidProtection);
        }

        chunks[count] = PhysSliceChunk {
            frame,
            offset: u16::try_from(page_off).map_err(|_| MemError::AddressOverflow)?,
            len: u16::try_from(span_len).map_err(|_| MemError::AddressOverflow)?,
        };
        count += 1;
        cursor += span_len as u64;
        remaining -= span_len;
    }

    let count_u8 = u8::try_from(count).map_err(|_| MemError::SliceTooLarge)?;
    Ok((chunks, count_u8, false))
}

impl<'space> ValidatedUserSlice<'space> {
    /// Construct a validated read-only user slice from `mem` and `mapper`
    /// (persistent process regions only; `PML4[255]` rejected).
    #[inline]
    pub fn validate<R, M: PageMapper<PublishedRoot = R>>(
        mem: &'space ProcessMemory<R>,
        mapper: &M,
        va: VirtAddr,
        len: usize,
    ) -> Result<Self, MemError> {
        Self::validate_with_poll_stack(mem, mapper, va, len, None)
    }

    /// Construct a validated read-only user slice from `mem` and `mapper`,
    /// optionally resolving slices wholly inside the active core-local Option B
    /// `CorePollStack` (`[CORE_POLL_STACK_VA, CORE_POLL_STACK_TOP_VA)`) when
    /// `poll_stack.is_some() && mem.is_stackless()` (`QA-018` §4).
    pub fn validate_with_poll_stack<R, M: PageMapper<PublishedRoot = R>>(
        mem: &'space ProcessMemory<R>,
        mapper: &M,
        va: VirtAddr,
        len: usize,
        poll_stack: Option<&ActivePollStackFrames>,
    ) -> Result<Self, MemError> {
        let (chunks, chunk_count, _) =
            resolve_ram_chunks(mem, mapper, va, len, false, poll_stack)?;
        Ok(Self {
            va,
            total_len: len,
            chunk_count,
            chunks,
            _borrow: PhantomData,
        })
    }

    /// Original user virtual start address.
    #[inline]
    pub const fn va(&self) -> VirtAddr {
        self.va
    }

    /// Total validated byte length.
    #[inline]
    pub const fn len(&self) -> usize {
        self.total_len
    }

    /// Returns `true` if `len() == 0`.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Number of 4 KiB physical page spans (`0..=MAX_VALIDATED_SLICE_PAGES`).
    #[inline]
    pub const fn chunk_count(&self) -> usize {
        self.chunk_count as usize
    }

    /// Active slice of resolved physical spans.
    #[inline]
    pub fn chunks(&self) -> &[PhysSliceChunk] {
        &self.chunks[..self.chunk_count as usize]
    }

    /// Copy all validated user bytes into `dst` using a custom `phys_read`
    /// callback (e.g. Ring-0 `PHYS_MAP_BASE` `slice::copy_from_slice` or host
    /// test memory), returning total bytes copied.
    ///
    /// Fails with `Err(on_short_dst)` if `dst.len() < self.len()`.
    pub fn copy_to_kernel_with<E>(
        &self,
        dst: &mut [u8],
        short_dst_err: E,
        mut phys_read: impl FnMut(PhysFrameId, usize, &mut [u8]) -> Result<(), E>,
    ) -> Result<usize, E> {
        if dst.len() < self.total_len {
            return Err(short_dst_err);
        }
        let mut off = 0usize;
        for chunk in self.chunks() {
            let n = chunk.len as usize;
            phys_read(chunk.frame, chunk.offset as usize, &mut dst[off..off + n])?;
            off += n;
        }
        Ok(off)
    }

    /// Copy all validated user bytes into `dst` via `mapper.read_frame`.
    pub fn copy_to_slice<M: PageMapper>(
        &self,
        mapper: &M,
        dst: &mut [u8],
    ) -> Result<usize, MemError> {
        self.copy_to_kernel_with(dst, MemError::FrameBufferTooSmall, |frame, off, out| {
            mapper.read_frame(frame, off, out)
        })
    }

    /// Copy all validated user bytes into consecutive 4 KiB destination physical
    /// frames (`dst_frames`, e.g., `OwnedIpcPayload::TierBBulk` `FrameState::IpcBulk`
    /// frames) with 0 `CR3` switches and 0 `STAC`/`CLAC`.
    pub fn copy_to_frames<M: PageMapper>(
        &self,
        mapper: &mut M,
        dst_frames: &[PhysFrameId],
    ) -> Result<usize, MemError> {
        if self.total_len == 0 {
            return Ok(0);
        }
        let needed = self.total_len.div_ceil(FRAME_SIZE);
        if dst_frames.len() < needed {
            return Err(MemError::FrameBufferTooSmall);
        }
        let mut dst_frame_idx = 0usize;
        let mut dst_off = 0usize;
        let mut total = 0usize;
        for chunk in self.chunks() {
            let mut src_off = chunk.offset as usize;
            let mut rem = chunk.len as usize;
            while rem > 0 {
                let avail = FRAME_SIZE - dst_off;
                let step = rem.min(avail);
                mapper.copy_frame_to_frame(
                    chunk.frame,
                    src_off,
                    dst_frames[dst_frame_idx],
                    dst_off,
                    step,
                )?;
                src_off += step;
                dst_off += step;
                rem -= step;
                total += step;
                if dst_off == FRAME_SIZE {
                    dst_frame_idx += 1;
                    dst_off = 0;
                }
            }
        }
        Ok(total)
    }
}

impl<'space> ValidatedUserSliceMut<'space> {
    /// Construct a validated writable user slice from `mem` and `mapper`
    /// (persistent process regions only; `PML4[255]` rejected).
    #[inline]
    pub fn validate<R, M: PageMapper<PublishedRoot = R>>(
        mem: &'space ProcessMemory<R>,
        mapper: &M,
        va: VirtAddr,
        len: usize,
    ) -> Result<Self, MemError> {
        Self::validate_with_poll_stack(mem, mapper, va, len, None)
    }

    /// Construct a validated writable user slice from `mem` and `mapper`,
    /// optionally resolving slices wholly inside the active core-local Option B
    /// `CorePollStack` (`QA-018` §4). Slices resolved from `CorePollStack`
    /// are marked `from_poll_stack = true` and CANNOT be parked via
    /// [`Self::try_into_parked`].
    pub fn validate_with_poll_stack<R, M: PageMapper<PublishedRoot = R>>(
        mem: &'space ProcessMemory<R>,
        mapper: &M,
        va: VirtAddr,
        len: usize,
        poll_stack: Option<&ActivePollStackFrames>,
    ) -> Result<Self, MemError> {
        let (chunks, chunk_count, from_poll_stack) =
            resolve_ram_chunks(mem, mapper, va, len, true, poll_stack)?;
        Ok(Self {
            owner_pid: mem.pid,
            owner_epoch: mem.epoch,
            va,
            total_len: len,
            chunk_count,
            from_poll_stack,
            chunks,
            _borrow: PhantomData,
        })
    }

    /// Returns `true` iff this slice points into the ephemeral core-local
    /// `CorePollStack` window (`PML4[255]`) and therefore cannot be parked.
    #[inline]
    pub const fn is_from_poll_stack(&self) -> bool {
        self.from_poll_stack
    }

    /// Owning process identifier.
    #[inline]
    pub const fn owner_pid(&self) -> ProcessId {
        self.owner_pid
    }

    /// Owning process generation epoch.
    #[inline]
    pub const fn owner_epoch(&self) -> Epoch {
        self.owner_epoch
    }

    /// Original user virtual start address.
    #[inline]
    pub const fn va(&self) -> VirtAddr {
        self.va
    }

    /// Total validated writable byte capacity.
    #[inline]
    pub const fn len(&self) -> usize {
        self.total_len
    }

    /// Returns `true` if `len() == 0`.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Number of 4 KiB physical page spans (`0..=MAX_VALIDATED_SLICE_PAGES`).
    #[inline]
    pub const fn chunk_count(&self) -> usize {
        self.chunk_count as usize
    }

    /// Active slice of resolved writable physical spans.
    #[inline]
    pub fn chunks(&self) -> &[PhysSliceChunk] {
        &self.chunks[..self.chunk_count as usize]
    }

    /// Returns `true` if `self` and `other` overlap in virtual address space
    /// (zero-length slices never overlap; `QA-013` rule 2).
    #[inline]
    pub const fn overlaps(&self, other: &Self) -> bool {
        ranges_overlap(
            self.va.as_usize(),
            self.total_len,
            other.va.as_usize(),
            other.total_len,
        )
    }

    /// Fallibly convert into an owned [`ParkedUserSliceMut`] for storage inside
    /// `ProcessSlotState::ParkedRecv` (`QA-013`, `QA-018` §4).
    ///
    /// Rejects any slice resolved from the ephemeral per-core `CorePollStack`
    /// (`PML4[255]`) with [`MemError::CorePollStackCannotPark`]
    /// (`SyscallStatus::InvalidArgument`) so a parked blocking receive can NEVER
    /// hold dangling physical frames belonging to a core's poll stack.
    #[inline]
    pub const fn try_into_parked(self) -> Result<ParkedUserSliceMut, MemError> {
        if self.from_poll_stack {
            return Err(MemError::CorePollStackCannotPark);
        }
        Ok(ParkedUserSliceMut {
            owner_pid: self.owner_pid,
            owner_epoch: self.owner_epoch,
            va: self.va,
            total_len: self.total_len,
            chunk_count: self.chunk_count,
            chunks: self.chunks,
        })
    }

    /// Copy `src` into this validated writable user slice via a custom
    /// `phys_write` callback, failing cleanly if `src.len() > self.len()`.
    pub fn copy_from_kernel_with<E>(
        &self,
        src: &[u8],
        short_dst_err: E,
        phys_write: impl FnMut(PhysFrameId, usize, &[u8]) -> Result<(), E>,
    ) -> Result<usize, E> {
        copy_slice_into_chunks(self.chunks(), self.total_len, src, short_dst_err, phys_write)
    }

    /// Copy `src` into this validated writable user slice via `mapper.write_frame`.
    pub fn copy_from_slice<M: PageMapper>(
        &self,
        mapper: &mut M,
        src: &[u8],
    ) -> Result<usize, MemError> {
        self.copy_from_kernel_with(src, MemError::FrameBufferTooSmall, |frame, off, data| {
            mapper.write_frame(frame, off, data)
        })
    }

    /// Copy `len` bytes from consecutive 4 KiB source physical frames
    /// (`src_frames`, e.g., `OwnedIpcPayload::TierBBulk`) into this user slice
    /// via `mapper.copy_frame_to_frame` (0 `CR3` switches).
    pub fn copy_from_frames<M: PageMapper>(
        &self,
        mapper: &mut M,
        src_frames: &[PhysFrameId],
        len: usize,
    ) -> Result<usize, MemError> {
        copy_frames_into_chunks(mapper, src_frames, len, self.chunks(), self.total_len)
    }
}

impl ParkedUserSliceMut {
    /// Owning process identifier.
    #[inline]
    pub const fn owner_pid(&self) -> ProcessId {
        self.owner_pid
    }

    /// Owning process generation epoch.
    #[inline]
    pub const fn owner_epoch(&self) -> Epoch {
        self.owner_epoch
    }

    /// Original user virtual start address.
    #[inline]
    pub const fn va(&self) -> VirtAddr {
        self.va
    }

    /// Total writable byte capacity.
    #[inline]
    pub const fn len(&self) -> usize {
        self.total_len
    }

    /// Returns `true` if `len() == 0`.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Number of 4 KiB physical page spans.
    #[inline]
    pub const fn chunk_count(&self) -> usize {
        self.chunk_count as usize
    }

    /// Active slice of resolved writable physical spans.
    #[inline]
    pub fn chunks(&self) -> &[PhysSliceChunk] {
        &self.chunks[..self.chunk_count as usize]
    }

    /// Returns `true` if `self` and `other` overlap in virtual address space.
    #[inline]
    pub const fn overlaps(&self, other: &Self) -> bool {
        ranges_overlap(
            self.va.as_usize(),
            self.total_len,
            other.va.as_usize(),
            other.total_len,
        )
    }

    /// Copy `src` into this parked writable user slice via a custom `phys_write`
    /// callback.
    pub fn copy_from_kernel_with<E>(
        &self,
        src: &[u8],
        short_dst_err: E,
        phys_write: impl FnMut(PhysFrameId, usize, &[u8]) -> Result<(), E>,
    ) -> Result<usize, E> {
        copy_slice_into_chunks(self.chunks(), self.total_len, src, short_dst_err, phys_write)
    }

    /// Copy `src` into this parked writable user slice via `mapper.write_frame`.
    pub fn copy_from_slice<M: PageMapper>(
        &self,
        mapper: &mut M,
        src: &[u8],
    ) -> Result<usize, MemError> {
        self.copy_from_kernel_with(src, MemError::FrameBufferTooSmall, |frame, off, data| {
            mapper.write_frame(frame, off, data)
        })
    }

    /// Copy `len` bytes from consecutive 4 KiB source physical frames into this
    /// parked user slice via `mapper.copy_frame_to_frame`.
    pub fn copy_from_frames<M: PageMapper>(
        &self,
        mapper: &mut M,
        src_frames: &[PhysFrameId],
        len: usize,
    ) -> Result<usize, MemError> {
        copy_frames_into_chunks(mapper, src_frames, len, self.chunks(), self.total_len)
    }
}

/// Zero-allocation, zero-`CR3`-switch direct cross-address-space scatter-gather
/// copy from `src` (`ValidatedUserSlice`) into parked `dst` (`ParkedUserSliceMut`)
/// via `mapper.copy_frame_to_frame` (`HALOS-MEMORY §4.5`, `EXEC-MODEL §3.4`, `QA-013`).
pub fn copy_user_to_user<M: PageMapper>(
    mapper: &mut M,
    src: &ValidatedUserSlice<'_>,
    dst: &ParkedUserSliceMut,
) -> Result<usize, MemError> {
    copy_chunks_to_chunks(mapper, src.chunks(), src.len(), dst.chunks(), dst.len())
}

/// Zero-allocation, zero-`CR3`-switch direct cross-address-space scatter-gather
/// copy from `src` (`ValidatedUserSlice`) into `dst` (`ValidatedUserSliceMut`).
pub fn copy_user_to_user_mut<M: PageMapper>(
    mapper: &mut M,
    src: &ValidatedUserSlice<'_>,
    dst: &ValidatedUserSliceMut<'_>,
) -> Result<usize, MemError> {
    copy_chunks_to_chunks(mapper, src.chunks(), src.len(), dst.chunks(), dst.len())
}

fn copy_slice_into_chunks<E>(
    chunks: &[PhysSliceChunk],
    dst_cap: usize,
    src: &[u8],
    short_dst_err: E,
    mut phys_write: impl FnMut(PhysFrameId, usize, &[u8]) -> Result<(), E>,
) -> Result<usize, E> {
    if src.len() > dst_cap {
        return Err(short_dst_err);
    }
    let mut off = 0usize;
    let total = src.len();
    for chunk in chunks {
        if off >= total {
            break;
        }
        let step = (chunk.len as usize).min(total - off);
        phys_write(chunk.frame, chunk.offset as usize, &src[off..off + step])?;
        off += step;
    }
    Ok(off)
}

fn copy_frames_into_chunks<M: PageMapper>(
    mapper: &mut M,
    src_frames: &[PhysFrameId],
    len: usize,
    dst_chunks: &[PhysSliceChunk],
    dst_cap: usize,
) -> Result<usize, MemError> {
    if len > dst_cap {
        return Err(MemError::FrameBufferTooSmall);
    }
    if len == 0 {
        return Ok(0);
    }
    let needed = len.div_ceil(FRAME_SIZE);
    if src_frames.len() < needed {
        return Err(MemError::FrameBufferTooSmall);
    }
    let mut src_frame_idx = 0usize;
    let mut src_off = 0usize;
    let mut copied = 0usize;
    for chunk in dst_chunks {
        if copied >= len {
            break;
        }
        let mut dst_off = chunk.offset as usize;
        let mut chunk_rem = (chunk.len as usize).min(len - copied);
        while chunk_rem > 0 {
            let src_avail = FRAME_SIZE - src_off;
            let step = chunk_rem.min(src_avail);
            mapper.copy_frame_to_frame(
                src_frames[src_frame_idx],
                src_off,
                chunk.frame,
                dst_off,
                step,
            )?;
            src_off += step;
            dst_off += step;
            chunk_rem -= step;
            copied += step;
            if src_off == FRAME_SIZE {
                src_frame_idx += 1;
                src_off = 0;
            }
        }
    }
    Ok(copied)
}

fn copy_chunks_to_chunks<M: PageMapper>(
    mapper: &mut M,
    src_chunks: &[PhysSliceChunk],
    src_len: usize,
    dst_chunks: &[PhysSliceChunk],
    dst_cap: usize,
) -> Result<usize, MemError> {
    if src_len > dst_cap {
        return Err(MemError::FrameBufferTooSmall);
    }
    if src_len == 0 {
        return Ok(0);
    }
    let mut si = 0usize;
    let mut s_pos = 0usize;
    let mut di = 0usize;
    let mut d_pos = 0usize;
    let mut copied = 0usize;

    while copied < src_len {
        let sc = src_chunks[si];
        let dc = dst_chunks[di];
        let s_rem = (sc.len as usize) - s_pos;
        let d_rem = (dc.len as usize) - d_pos;
        let step = s_rem.min(d_rem).min(src_len - copied);
        mapper.copy_frame_to_frame(
            sc.frame,
            (sc.offset as usize) + s_pos,
            dc.frame,
            (dc.offset as usize) + d_pos,
            step,
        )?;
        s_pos += step;
        d_pos += step;
        copied += step;
        if s_pos == sc.len as usize {
            si += 1;
            s_pos = 0;
        }
        if d_pos == dc.len as usize {
            di += 1;
            d_pos = 0;
        }
    }
    Ok(copied)
}
