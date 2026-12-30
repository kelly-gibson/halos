//! Bounds-checked, alignment-checked volatile MMIO & DMA memory wrappers for
//! HALOS v0.6.0 Ring-3 drivers (`IOMMU-IO-SPEC-v0_6_0.md §6`, `QA-027 §3`).
//!
//! All raw volatile pointer dereferences are confined strictly inside this
//! module under `#![deny(unsafe_op_in_unsafe_fn)]` with **unconditional
//! release-mode** bounds and alignment verification (zero `debug_assert!`-only
//! guards), allowing `crates/halos-virtio` and downstream driver protocol logic
//! to stay `#![forbid(unsafe_code)]` and 100% Miri-verified.

use core::ptr::NonNull;
use core::sync::atomic::{Ordering, fence};

#[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
use halos_abi::{
    DmaGrantInfo, FRAME_SIZE, IoQueueSetupInfo, MAX_PCI_BAR_BYTES, PciBarMapInfo,
};
use halos_abi::{DmaPerm, IoVa};

/// Error returned by bounds-checked / alignment-checked [`MmioRegion`] and
/// [`DmaRegion`] operations.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum IoMemError {
    /// Requested byte range `[offset, offset + width)` exceeds the mapped region.
    OutOfBounds,
    /// Target pointer address (`base + offset`) does not satisfy natural alignment.
    Unaligned,
    /// Region base address, page alignment, or byte span is invalid.
    InvalidBase,
}

#[inline]
fn validate_span(base: NonNull<u8>, total_len: usize, offset: usize, width: usize) -> Result<*mut u8, IoMemError> {
    let end = offset.checked_add(width).ok_or(IoMemError::OutOfBounds)?;
    if end > total_len {
        return Err(IoMemError::OutOfBounds);
    }
    // SAFETY: `offset <= end <= total_len`, where `total_len` is the verified
    // byte span of the live allocation/mapping rooted at `base`.
    Ok(unsafe { base.as_ptr().add(offset) })
}

#[inline]
fn validate_aligned_ptr<T>(
    base: NonNull<u8>,
    total_len: usize,
    offset: usize,
) -> Result<*mut T, IoMemError> {
    let width = core::mem::size_of::<T>();
    let align = core::mem::align_of::<T>();
    let ptr = validate_span(base, total_len, offset, width)?;
    if (ptr.addr() & (align - 1)) != 0 {
        return Err(IoMemError::Unaligned);
    }
    Ok(ptr.cast::<T>())
}

/// Linear, non-`Copy`, bounds-checked, alignment-checked Ring-3 `PCIe` MMIO BAR
/// accessor (`QA-027 §3`).
///
/// Every register access uses `core::ptr::{read_volatile, write_volatile}` after
/// unconditional release-mode bounds and alignment verification.
#[derive(Debug)]
pub struct MmioRegion {
    base: NonNull<u8>,
    len: usize,
}

impl MmioRegion {
    /// Construct an [`MmioRegion`] over a caller-verified non-null volatile mapping.
    ///
    /// # Safety
    /// `[base, base + len)` MUST remain a valid, mapped, device-memory or
    /// host-emulated region for the entire lifetime this [`MmioRegion`] is used.
    #[inline]
    pub unsafe fn from_raw_parts(base: NonNull<u8>, len: usize) -> Result<Self, IoMemError> {
        if len == 0 || base.addr().get().checked_add(len).is_none() {
            return Err(IoMemError::InvalidBase);
        }
        Ok(Self { base, len })
    }

    /// Construct an [`MmioRegion`] from a kernel-returned [`PciBarMapInfo`]
    /// (`cap_invoke::IO_MAP_MMIO = 0x10`).
    ///
    /// Prefer the safe linear wrapper [`crate::syscall_io_map_mmio_region`] in
    /// Ring-3 drivers.
    ///
    /// # Safety
    /// - `info` MUST have been returned by a live `cap_invoke::IO_MAP_MMIO`
    ///   syscall in the current address space (not forged or stale).
    /// - `[info.mmio_base_va, info.mmio_base_va + info.bar_size)` MUST remain
    ///   mapped as `RegionBacking::MmioBar` for the entire lifetime of the
    ///   returned [`MmioRegion`].
    /// - The caller MUST NOT construct duplicate [`MmioRegion`] handles over a
    ///   BAR mapping that may be unmapped while any handle remains live.
    #[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
    #[inline]
    pub unsafe fn from_bar_map_info(info: &PciBarMapInfo) -> Result<Self, IoMemError> {
        if info.mmio_base_va == 0
            || (info.mmio_base_va & ((FRAME_SIZE as u64) - 1)) != 0
            || info.bar_size < FRAME_SIZE as u64
            || info.bar_size > MAX_PCI_BAR_BYTES
        {
            return Err(IoMemError::InvalidBase);
        }
        let len = usize::try_from(info.bar_size).map_err(|_| IoMemError::InvalidBase)?;
        let addr = usize::try_from(info.mmio_base_va).map_err(|_| IoMemError::InvalidBase)?;
        let ptr = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(addr))
            .ok_or(IoMemError::InvalidBase)?;
        // SAFETY: Caller guarantees `IO_MAP_MMIO` mapped `[mmio_base_va,
        // mmio_base_va + bar_size)` into this process's `CR3` for the lifetime
        // of the returned region.
        unsafe { Self::from_raw_parts(ptr, len) }
    }

    /// Mapped byte span of this MMIO region.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if `self.len() == 0` (always `false` for constructed regions).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Base virtual address integer (for diagnostics only).
    #[inline]
    pub fn base_addr(&self) -> usize {
        self.base.addr().get()
    }

    /// Full memory ordering barrier for MMIO / DMA handoff.
    #[inline]
    pub fn fence_io(&self) {
        fence(Ordering::SeqCst);
    }

    /// Volatile 8-bit MMIO read at byte `offset`.
    #[inline]
    pub fn read_u8(&self, offset: usize) -> Result<u8, IoMemError> {
        let ptr = validate_aligned_ptr::<u8>(self.base, self.len, offset)?;
        // SAFETY: Bounds and alignment verified above.
        Ok(unsafe { ptr.read_volatile() })
    }

    /// Volatile 8-bit MMIO write at byte `offset`.
    #[inline]
    pub fn write_u8(&self, offset: usize, val: u8) -> Result<(), IoMemError> {
        let ptr = validate_aligned_ptr::<u8>(self.base, self.len, offset)?;
        // SAFETY: Bounds and alignment verified above.
        unsafe { ptr.write_volatile(val) };
        Ok(())
    }

    /// Volatile 16-bit little-endian MMIO read at 2-byte aligned `offset`.
    #[inline]
    pub fn read_u16(&self, offset: usize) -> Result<u16, IoMemError> {
        let ptr = validate_aligned_ptr::<u16>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 2-byte alignment verified above.
        Ok(u16::from_le(unsafe { ptr.read_volatile() }))
    }

    /// Volatile 16-bit little-endian MMIO write at 2-byte aligned `offset`.
    #[inline]
    pub fn write_u16(&self, offset: usize, val: u16) -> Result<(), IoMemError> {
        let ptr = validate_aligned_ptr::<u16>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 2-byte alignment verified above.
        unsafe { ptr.write_volatile(val.to_le()) };
        Ok(())
    }

    /// Volatile 32-bit little-endian MMIO read at 4-byte aligned `offset`.
    #[inline]
    pub fn read_u32(&self, offset: usize) -> Result<u32, IoMemError> {
        let ptr = validate_aligned_ptr::<u32>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 4-byte alignment verified above.
        Ok(u32::from_le(unsafe { ptr.read_volatile() }))
    }

    /// Volatile 32-bit little-endian MMIO write at 4-byte aligned `offset`.
    #[inline]
    pub fn write_u32(&self, offset: usize, val: u32) -> Result<(), IoMemError> {
        let ptr = validate_aligned_ptr::<u32>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 4-byte alignment verified above.
        unsafe { ptr.write_volatile(val.to_le()) };
        Ok(())
    }

    /// Volatile 64-bit little-endian MMIO read at 8-byte aligned `offset`.
    #[inline]
    pub fn read_u64(&self, offset: usize) -> Result<u64, IoMemError> {
        let ptr = validate_aligned_ptr::<u64>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 8-byte alignment verified above.
        Ok(u64::from_le(unsafe { ptr.read_volatile() }))
    }

    /// Volatile 64-bit little-endian MMIO write at 8-byte aligned `offset`.
    #[inline]
    pub fn write_u64(&self, offset: usize, val: u64) -> Result<(), IoMemError> {
        let ptr = validate_aligned_ptr::<u64>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 8-byte alignment verified above.
        unsafe { ptr.write_volatile(val.to_le()) };
        Ok(())
    }

    /// Split low/high 32-bit volatile MMIO read for `VirtIO` 1.2 64-bit registers.
    #[inline]
    pub fn read_u64_lo_hi(&self, offset: usize) -> Result<u64, IoMemError> {
        let hi_off = offset.checked_add(4).ok_or(IoMemError::OutOfBounds)?;
        let lo = self.read_u32(offset)?;
        let hi = self.read_u32(hi_off)?;
        Ok((u64::from(hi) << 32) | u64::from(lo))
    }

    /// Split low/high 32-bit volatile MMIO write for `VirtIO` 1.2 64-bit registers.
    #[inline]
    pub fn write_u64_lo_hi(&self, offset: usize, val: u64) -> Result<(), IoMemError> {
        let hi_off = offset.checked_add(4).ok_or(IoMemError::OutOfBounds)?;
        let le = val.to_le_bytes();
        let lo = u32::from_le_bytes([le[0], le[1], le[2], le[3]]);
        let hi = u32::from_le_bytes([le[4], le[5], le[6], le[7]]);
        self.write_u32(offset, lo)?;
        self.write_u32(hi_off, hi)
    }
}

/// Linear, non-`Copy`, bounds-checked, alignment-checked Ring-3 DMA /
/// `IoQueuePool` buffer wrapper (`QA-027 §3`).
///
/// Uses volatile reads/writes so concurrent device DMA mutations cannot trigger
/// Rust data-race UB or LLVM load-hoisting on shared virtqueue rings or data
/// frames. Non-`Copy`/`!Clone` linearity ensures [`crate::syscall_io_free_dma_region`]
/// consumes the sole handle before unmapping the backing pages.
#[derive(Debug)]
pub struct DmaRegion {
    base: NonNull<u8>,
    len: usize,
    iova: IoVa,
    region_id: Option<u64>,
    perm: DmaPerm,
}

impl DmaRegion {
    /// Construct a [`DmaRegion`] over a caller-verified DMA / pool buffer.
    ///
    /// # Safety
    /// - `[base, base + len)` MUST remain a valid, mapped writable RAM region
    ///   for the entire lifetime this [`DmaRegion`] is used.
    /// - `region_id` MUST be `Some(id)` ONLY when `id` is a live kernel
    ///   `cap_invoke::IO_ALLOC_DMA` grant owned exclusively by this [`DmaRegion`],
    ///   and `None` for `IoQueuePool` or host-backed test regions.
    #[inline]
    pub unsafe fn from_raw_parts(
        base: NonNull<u8>,
        len: usize,
        iova: IoVa,
        region_id: Option<u64>,
        perm: DmaPerm,
    ) -> Result<Self, IoMemError> {
        if len == 0 || base.addr().get().checked_add(len).is_none() {
            return Err(IoMemError::InvalidBase);
        }
        Ok(Self {
            base,
            len,
            iova,
            region_id,
            perm,
        })
    }

    /// Construct a [`DmaRegion`] from a kernel-returned [`DmaGrantInfo`]
    /// (`cap_invoke::IO_ALLOC_DMA = 0x11`).
    ///
    /// Prefer the safe linear wrapper [`crate::syscall_io_alloc_dma_region`] in
    /// Ring-3 drivers.
    ///
    /// # Safety
    /// - `grant` MUST have been returned by a live `cap_invoke::IO_ALLOC_DMA`
    ///   syscall in the current address space and MUST NOT have been freed via
    ///   `cap_invoke::IO_FREE_DMA`.
    /// - Caller MUST construct at most ONE [`DmaRegion`] per `grant.region_id`
    ///   so linear reclamation via [`crate::syscall_io_free_dma_region`] cannot
    ///   leave dangling aliases.
    #[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
    #[inline]
    pub unsafe fn from_dma_grant(grant: &DmaGrantInfo) -> Result<Self, IoMemError> {
        let len = usize::try_from(grant.byte_len).map_err(|_| IoMemError::InvalidBase)?;
        if grant.user_va == 0
            || (grant.user_va & ((FRAME_SIZE as u64) - 1)) != 0
            || len == 0
            || (len & (FRAME_SIZE - 1)) != 0
            || grant.iova.0 == 0
        {
            return Err(IoMemError::InvalidBase);
        }
        let addr = usize::try_from(grant.user_va).map_err(|_| IoMemError::InvalidBase)?;
        let ptr = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(addr))
            .ok_or(IoMemError::InvalidBase)?;
        // SAFETY: Caller guarantees `grant` is an un-freed `IO_ALLOC_DMA` mapping
        // owned exclusively by this linear `DmaRegion`.
        unsafe { Self::from_raw_parts(ptr, len, grant.iova, Some(grant.region_id), grant.perm) }
    }

    /// Construct a [`DmaRegion`] wrapping the zero-copy `RegionBacking::IoQueuePool`
    /// returned by `cap_invoke::IO_QUEUE_SETUP (0x16)`.
    ///
    /// Prefer the safe linear wrapper [`crate::syscall_io_queue_setup_region`] in
    /// Ring-3 drivers.
    ///
    /// # Safety
    /// - `info` MUST have been returned by a live `cap_invoke::IO_QUEUE_SETUP`
    ///   syscall in the current address space.
    /// - `[info.pool_user_va, info.pool_user_va + info.pool_byte_len)` MUST remain
    ///   mapped as `RegionBacking::IoQueuePool` for the entire lifetime of the
    ///   returned [`DmaRegion`].
    #[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
    #[inline]
    pub unsafe fn from_io_queue_pool(info: &IoQueueSetupInfo) -> Result<Self, IoMemError> {
        let len = usize::try_from(info.pool_byte_len).map_err(|_| IoMemError::InvalidBase)?;
        if info.pool_user_va == 0
            || (info.pool_user_va & ((FRAME_SIZE as u64) - 1)) != 0
            || len == 0
            || (len & (FRAME_SIZE - 1)) != 0
        {
            return Err(IoMemError::InvalidBase);
        }
        let addr = usize::try_from(info.pool_user_va).map_err(|_| IoMemError::InvalidBase)?;
        let ptr = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(addr))
            .ok_or(IoMemError::InvalidBase)?;
        // SAFETY: Caller guarantees `IO_QUEUE_SETUP` mapped `[pool_user_va,
        // pool_user_va + pool_byte_len)` into this process's `CR3`. `region_id`
        // is `None` so `syscall_io_free_dma_region` rejects freeing an IoQueuePool.
        unsafe { Self::from_raw_parts(ptr, len, IoVa(0), None, DmaPerm::Bidirectional) }
    }

    /// Mapped byte span of this DMA/pool region.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if `self.len() == 0` (always `false` for constructed regions).
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Opaque IOMMU [`IoVa`] base (`IoVa(0)` for mediated `IoQueuePool` buffers).
    #[inline]
    pub const fn iova(&self) -> IoVa {
        self.iova
    }

    /// Compute the bounds-checked sub-range [`IoVa`] at `[offset, offset + span)`.
    #[inline]
    pub fn iova_at(&self, offset: usize, span: usize) -> Result<IoVa, IoMemError> {
        let end = offset.checked_add(span).ok_or(IoMemError::OutOfBounds)?;
        if end > self.len {
            return Err(IoMemError::OutOfBounds);
        }
        let addr = self
            .iova
            .0
            .checked_add(offset as u64)
            .ok_or(IoMemError::OutOfBounds)?;
        Ok(IoVa(addr))
    }

    /// Kernel `RegionId` (`Some(id)` for `IO_ALLOC_DMA` grants; `None` for
    /// `IoQueuePool` or host-emulated buffers).
    #[inline]
    pub const fn region_id(&self) -> Option<u64> {
        self.region_id
    }

    /// Linearly consume this [`DmaRegion`] and extract its kernel `RegionId`.
    #[cfg(all(feature = "user-syscall", target_arch = "x86_64"))]
    #[inline]
    pub(crate) const fn into_region_id(self) -> Option<u64> {
        self.region_id
    }

    /// Hardware IOMMU directional permission ([`DmaPerm`]).
    #[inline]
    pub const fn perm(&self) -> DmaPerm {
        self.perm
    }

    /// Volatile 8-bit read at byte `offset`.
    #[inline]
    pub fn read_u8(&self, offset: usize) -> Result<u8, IoMemError> {
        let ptr = validate_aligned_ptr::<u8>(self.base, self.len, offset)?;
        // SAFETY: Bounds verified above.
        Ok(unsafe { ptr.read_volatile() })
    }

    /// Volatile 8-bit write at byte `offset`.
    #[inline]
    pub fn write_u8(&self, offset: usize, val: u8) -> Result<(), IoMemError> {
        let ptr = validate_aligned_ptr::<u8>(self.base, self.len, offset)?;
        // SAFETY: Bounds verified above.
        unsafe { ptr.write_volatile(val) };
        Ok(())
    }

    /// Volatile 16-bit little-endian read at 2-byte aligned `offset`.
    #[inline]
    pub fn read_u16(&self, offset: usize) -> Result<u16, IoMemError> {
        let ptr = validate_aligned_ptr::<u16>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 2-byte alignment verified above.
        Ok(u16::from_le(unsafe { ptr.read_volatile() }))
    }

    /// Volatile 16-bit little-endian write at 2-byte aligned `offset`.
    #[inline]
    pub fn write_u16(&self, offset: usize, val: u16) -> Result<(), IoMemError> {
        let ptr = validate_aligned_ptr::<u16>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 2-byte alignment verified above.
        unsafe { ptr.write_volatile(val.to_le()) };
        Ok(())
    }

    /// Volatile 32-bit little-endian read at 4-byte aligned `offset`.
    #[inline]
    pub fn read_u32(&self, offset: usize) -> Result<u32, IoMemError> {
        let ptr = validate_aligned_ptr::<u32>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 4-byte alignment verified above.
        Ok(u32::from_le(unsafe { ptr.read_volatile() }))
    }

    /// Volatile 32-bit little-endian write at 4-byte aligned `offset`.
    #[inline]
    pub fn write_u32(&self, offset: usize, val: u32) -> Result<(), IoMemError> {
        let ptr = validate_aligned_ptr::<u32>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 4-byte alignment verified above.
        unsafe { ptr.write_volatile(val.to_le()) };
        Ok(())
    }

    /// Volatile 64-bit little-endian read at 8-byte aligned `offset`.
    #[inline]
    pub fn read_u64(&self, offset: usize) -> Result<u64, IoMemError> {
        let ptr = validate_aligned_ptr::<u64>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 8-byte alignment verified above.
        Ok(u64::from_le(unsafe { ptr.read_volatile() }))
    }

    /// Volatile 64-bit little-endian write at 8-byte aligned `offset`.
    #[inline]
    pub fn write_u64(&self, offset: usize, val: u64) -> Result<(), IoMemError> {
        let ptr = validate_aligned_ptr::<u64>(self.base, self.len, offset)?;
        // SAFETY: Bounds and 8-byte alignment verified above.
        unsafe { ptr.write_volatile(val.to_le()) };
        Ok(())
    }

    /// Volatile byte-slice copy out of `[offset, offset + dst.len())`.
    pub fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), IoMemError> {
        let base = validate_span(self.base, self.len, offset, dst.len())?;
        for (i, byte) in dst.iter_mut().enumerate() {
            // SAFETY: `offset + i < self.len` verified by `validate_span`.
            let ptr = unsafe { base.add(i) };
            // SAFETY: `ptr` points within the live DMA buffer.
            *byte = unsafe { ptr.read_volatile() };
        }
        Ok(())
    }

    /// Volatile byte-slice copy into `[offset, offset + src.len())`.
    pub fn write_bytes(&self, offset: usize, src: &[u8]) -> Result<(), IoMemError> {
        let base = validate_span(self.base, self.len, offset, src.len())?;
        for (i, &byte) in src.iter().enumerate() {
            // SAFETY: `offset + i < self.len` verified by `validate_span`.
            let ptr = unsafe { base.add(i) };
            // SAFETY: `ptr` points within the live DMA buffer.
            unsafe { ptr.write_volatile(byte) };
        }
        Ok(())
    }

    /// Volatile zero-fill of `[offset, offset + len)`.
    pub fn zero_range(&self, offset: usize, len: usize) -> Result<(), IoMemError> {
        let base = validate_span(self.base, self.len, offset, len)?;
        for i in 0..len {
            // SAFETY: `offset + i < self.len` verified by `validate_span`.
            let ptr = unsafe { base.add(i) };
            // SAFETY: `ptr` points within the live DMA buffer.
            unsafe { ptr.write_volatile(0) };
        }
        Ok(())
    }
}

/// Safe, strict-provenance scoped host helper binding a mutable byte slice as
/// a non-`Copy` [`MmioRegion`] for Miri-verified unit tests without `unsafe` in
/// callers. Because [`MmioRegion`] is neither `Copy` nor `Clone`, `&MmioRegion`
/// cannot escape the closure scope.
pub fn with_host_mmio<R>(
    backing: &mut [u8],
    f: impl FnOnce(&MmioRegion) -> R,
) -> Result<R, IoMemError> {
    let ptr = NonNull::new(backing.as_mut_ptr()).ok_or(IoMemError::InvalidBase)?;
    // SAFETY: `backing` is exclusively borrowed for the full duration of `f`
    // and the non-`Copy` `region` cannot escape this scope.
    let region = unsafe { MmioRegion::from_raw_parts(ptr, backing.len()) }?;
    Ok(f(&region))
}

/// Safe, strict-provenance scoped host helper binding a mutable byte slice as
/// a non-`Copy` [`DmaRegion`] for Miri-verified unit tests without `unsafe` in
/// callers. Because [`DmaRegion`] is neither `Copy` nor `Clone`, `&DmaRegion`
/// cannot escape the closure scope.
pub fn with_host_dma<R>(
    backing: &mut [u8],
    iova: IoVa,
    perm: DmaPerm,
    f: impl FnOnce(&DmaRegion) -> R,
) -> Result<R, IoMemError> {
    let ptr = NonNull::new(backing.as_mut_ptr()).ok_or(IoMemError::InvalidBase)?;
    // SAFETY: `backing` is exclusively borrowed for the full duration of `f`
    // and the non-`Copy` `region` cannot escape this scope (`region_id = None`).
    let region = unsafe { DmaRegion::from_raw_parts(ptr, backing.len(), iova, None, perm) }?;
    Ok(f(&region))
}
