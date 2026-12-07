//! Pure `#![forbid(unsafe_code)]` VirtIO 1.2 Split Virtqueue (§2.7) engine.
//!
//! Manages descriptor allocation, chained scatter-gather submission, wrapping
//! `u16` available/used ring indices, out-of-order completion reclamation,
//! cycle-safe descriptor chain freeing, and `VIRTIO_RING_F_EVENT_IDX` doorbell
//! suppression over any [`DmaBufferOps`] backing.

use halos_abi::{IoVa, MAX_IO_QUEUE_CHAIN_SEGS, MAX_IO_QUEUE_SIZE};

use crate::transport::{DmaBufferOps, VirtioError};

/// Maximum power-of-two descriptors per split virtqueue (`256`).
pub const MAX_SPLIT_VQ_SIZE: usize = MAX_IO_QUEUE_SIZE as usize;

/// Byte size of one VirtIO 1.2 `virtq_desc` entry (`addr: u64, len: u32, flags: u16, next: u16`).
pub const VIRTQ_DESC_SIZE: usize = 16;

/// `virtq_desc.flags`: descriptor continues via `next`.
pub const VRING_DESC_F_NEXT: u16 = 1;
/// `virtq_desc.flags`: buffer is device-writable (`DevWrite`; otherwise `DevRead`).
pub const VRING_DESC_F_WRITE: u16 = 2;
/// `virtq_desc.flags`: buffer contains a list of indirect descriptors (unused by HALOS).
pub const VRING_DESC_F_INDIRECT: u16 = 4;

/// `virtq_avail.flags`: driver advises device not to send interrupts.
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;
/// `virtq_used.flags`: device advises driver not to send notifications.
pub const VRING_USED_F_NO_NOTIFY: u16 = 1;

/// Standard VirtIO 1.2 §2.7.7 `vring_need_event` helper for `VIRTIO_RING_F_EVENT_IDX`.
#[inline]
pub const fn vring_need_event(event_idx: u16, new_idx: u16, old_idx: u16) -> bool {
    new_idx.wrapping_sub(event_idx).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)
}

/// Byte offsets of the Descriptor, Available, and Used tables relative to a
/// queue's ring DMA base (`VirtIO 1.2 §2.7`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SplitVqLayout {
    pub queue_size: u16,
    pub desc_off: usize,
    pub avail_off: usize,
    pub used_off: usize,
    pub total_bytes: usize,
}

impl SplitVqLayout {
    /// Compute the naturally aligned split-virtqueue ring layout for `queue_size`
    /// (must be a power of two in `2..=MAX_SPLIT_VQ_SIZE`).
    pub const fn compute(queue_size: u16) -> Result<Self, VirtioError> {
        let q = queue_size as usize;
        if q < 2 || q > MAX_SPLIT_VQ_SIZE || !q.is_power_of_two() {
            return Err(VirtioError::InvalidQueueSize);
        }
        let desc_off = 0usize;
        let desc_bytes = q * VIRTQ_DESC_SIZE;
        let avail_off = desc_bytes;
        // avail: flags(2) + idx(2) + ring[q](2*q) + used_event(2)
        let avail_bytes = 6 + 2 * q;
        let used_off = (avail_off + avail_bytes + 3) & !3;
        // used: flags(2) + idx(2) + ring[q](8*q) + avail_event(2)
        let used_bytes = 6 + 8 * q;
        let total_bytes = (used_off + used_bytes + 15) & !15;
        Ok(Self {
            queue_size,
            desc_off,
            avail_off,
            used_off,
            total_bytes,
        })
    }
}

/// Single scatter-gather segment submitted to [`SplitVirtqueue::push_chain`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SplitVqBuffer {
    /// Opaque IOMMU [`IoVa`] of this segment.
    pub iova: IoVa,
    /// Non-zero byte length of this segment.
    pub len: u32,
    /// `true` for device-writable (`VRING_DESC_F_WRITE`), `false` for device-readable.
    pub dev_write: bool,
}

/// Completed descriptor chain reclaimed by [`SplitVirtqueue::pop_used`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SplitVqCompletion {
    pub cookie: u64,
    pub bytes_written: u32,
}

/// Pure `#![forbid(unsafe_code)]` VirtIO 1.2 Split Virtqueue state machine.
#[derive(Debug)]
pub struct SplitVirtqueue {
    layout: SplitVqLayout,
    ring_base_off: usize,
    notify_off: u16,
    event_idx: bool,
    free_head: u16,
    num_free: u16,
    avail_idx: u16,
    last_used_idx: u16,
    next_free: [u16; MAX_SPLIT_VQ_SIZE],
    desc_chain_next: [Option<u16>; MAX_SPLIT_VQ_SIZE],
    in_flight_cookies: [Option<u64>; MAX_SPLIT_VQ_SIZE],
    in_flight_writable_bytes: [u32; MAX_SPLIT_VQ_SIZE],
}

impl SplitVirtqueue {
    /// Create a new [`SplitVirtqueue`] at byte offset `ring_base_off` inside a
    /// ring [`DmaBufferOps`] region.
    pub fn new(
        queue_size: u16,
        ring_base_off: usize,
        notify_off: u16,
        event_idx: bool,
    ) -> Result<Self, VirtioError> {
        if (ring_base_off & 15) != 0 {
            return Err(VirtioError::InvalidArgument);
        }
        let layout = SplitVqLayout::compute(queue_size)?;
        let mut next_free = [0u16; MAX_SPLIT_VQ_SIZE];
        let q = queue_size as usize;
        for (i, slot) in next_free.iter_mut().enumerate().take(q) {
            *slot = if i + 1 < q { (i + 1) as u16 } else { u16::MAX };
        }
        Ok(Self {
            layout,
            ring_base_off,
            notify_off,
            event_idx,
            free_head: 0,
            num_free: queue_size,
            avail_idx: 0,
            last_used_idx: 0,
            next_free,
            desc_chain_next: [None; MAX_SPLIT_VQ_SIZE],
            in_flight_cookies: [None; MAX_SPLIT_VQ_SIZE],
            in_flight_writable_bytes: [0; MAX_SPLIT_VQ_SIZE],
        })
    }

    /// Ring layout metadata for this queue.
    #[inline]
    pub const fn layout(&self) -> SplitVqLayout {
        self.layout
    }

    /// Number of descriptors in this ring (power of two `2..=256`).
    #[inline]
    pub const fn queue_size(&self) -> u16 {
        self.layout.queue_size
    }

    /// Base byte offset of this queue inside its ring DMA buffer.
    #[inline]
    pub const fn ring_base_off(&self) -> usize {
        self.ring_base_off
    }

    /// Hardware `queue_notify_off` read from `COMMON_CFG`.
    #[inline]
    pub const fn notify_off(&self) -> u16 {
        self.notify_off
    }

    /// Number of currently free descriptors.
    #[inline]
    pub const fn num_free(&self) -> u16 {
        self.num_free
    }

    /// Current wrapping driver available index.
    #[inline]
    pub const fn avail_idx(&self) -> u16 {
        self.avail_idx
    }

    /// Current wrapping last-consumed device used index.
    #[inline]
    pub const fn last_used_idx(&self) -> u16 {
        self.last_used_idx
    }

    /// Compute the three hardware `IoVa`s `(desc_iova, avail_iova, used_iova)`
    /// to program into VirtIO `COMMON_CFG`.
    pub fn ring_iovas(&self, ring: &impl DmaBufferOps) -> Result<(IoVa, IoVa, IoVa), VirtioError> {
        let end = self
            .ring_base_off
            .checked_add(self.layout.total_bytes)
            .ok_or(VirtioError::OutOfBounds)?;
        if end > ring.len() {
            return Err(VirtioError::OutOfBounds);
        }
        let base = ring.iova().0;
        let desc = base
            .checked_add((self.ring_base_off + self.layout.desc_off) as u64)
            .ok_or(VirtioError::OutOfBounds)?;
        let avail = base
            .checked_add((self.ring_base_off + self.layout.avail_off) as u64)
            .ok_or(VirtioError::OutOfBounds)?;
        let used = base
            .checked_add((self.ring_base_off + self.layout.used_off) as u64)
            .ok_or(VirtioError::OutOfBounds)?;
        Ok((IoVa(desc), IoVa(avail), IoVa(used)))
    }

    /// Zero all ring tables and enable device completion interrupts (`avail.flags = 0`).
    pub fn init_ring_memory(&self, ring: &mut impl DmaBufferOps) -> Result<(), VirtioError> {
        let end = self
            .ring_base_off
            .checked_add(self.layout.total_bytes)
            .ok_or(VirtioError::OutOfBounds)?;
        if end > ring.len() {
            return Err(VirtioError::OutOfBounds);
        }
        ring.zero_range(self.ring_base_off, self.layout.total_bytes)?;
        // Interrupts enabled (avail.flags = 0); used_event = 0 when EVENT_IDX active.
        ring.write_u16(self.ring_base_off + self.layout.avail_off, 0)?;
        ring.fence_release();
        Ok(())
    }

    /// Allocate descriptors for `bufs` (`1..=MAX_IO_QUEUE_CHAIN_SEGS`), populate
    /// `virtq_desc` and `virtq_avail`, and advance `avail.idx` with a `Release`
    /// fence. Returns `(head_desc_idx, old_avail_idx)`.
    pub fn push_chain(
        &mut self,
        ring: &mut impl DmaBufferOps,
        cookie: u64,
        bufs: &[SplitVqBuffer],
    ) -> Result<(u16, u16), VirtioError> {
        if bufs.is_empty() || bufs.len() > MAX_IO_QUEUE_CHAIN_SEGS {
            return Err(VirtioError::InvalidArgument);
        }
        let ring_end = self
            .ring_base_off
            .checked_add(self.layout.total_bytes)
            .ok_or(VirtioError::OutOfBounds)?;
        if ring_end > ring.len() {
            return Err(VirtioError::OutOfBounds);
        }
        let mut writable_bytes = 0u32;
        for b in bufs {
            if b.len == 0 || b.iova.0 == 0 {
                return Err(VirtioError::InvalidArgument);
            }
            if b.dev_write {
                writable_bytes = writable_bytes
                    .checked_add(b.len)
                    .ok_or(VirtioError::OutOfBounds)?;
            }
        }
        if usize::from(self.num_free) < bufs.len() {
            return Err(VirtioError::NoFreeDescriptors);
        }

        // Pre-allocate exact chain indices from the free list so failure cannot half-link.
        let mut indices = [0u16; MAX_IO_QUEUE_CHAIN_SEGS];
        for slot in indices.iter_mut().take(bufs.len()) {
            let idx = self.free_head;
            if idx as usize >= self.layout.queue_size as usize {
                return Err(VirtioError::TransportFault);
            }
            self.free_head = self.next_free[idx as usize];
            self.num_free -= 1;
            *slot = idx;
        }

        let head = indices[0];
        let desc_base = self.ring_base_off + self.layout.desc_off;
        for i in 0..bufs.len() {
            let idx = indices[i];
            let has_next = i + 1 < bufs.len();
            let next_idx = if has_next { indices[i + 1] } else { 0 };
            let mut flags = 0u16;
            if bufs[i].dev_write {
                flags |= VRING_DESC_F_WRITE;
            }
            if has_next {
                flags |= VRING_DESC_F_NEXT;
            }
            let off = desc_base + usize::from(idx) * VIRTQ_DESC_SIZE;
            ring.write_u64(off, bufs[i].iova.0)?;
            ring.write_u32(off + 8, bufs[i].len)?;
            ring.write_u16(off + 12, flags)?;
            ring.write_u16(off + 14, next_idx)?;
            self.desc_chain_next[idx as usize] = if has_next { Some(next_idx) } else { None };
        }

        self.in_flight_cookies[head as usize] = Some(cookie);
        self.in_flight_writable_bytes[head as usize] = writable_bytes;

        let old_avail = self.avail_idx;
        let ring_slot = usize::from(old_avail & (self.layout.queue_size - 1));
        let avail_base = self.ring_base_off + self.layout.avail_off;
        ring.write_u16(avail_base + 4 + ring_slot * 2, head)?;
        ring.fence_release();
        let new_avail = old_avail.wrapping_add(1);
        ring.write_u16(avail_base + 2, new_avail)?;
        self.avail_idx = new_avail;
        Ok((head, old_avail))
    }

    /// Determine whether the driver should ring the hardware doorbell after
    /// advancing `avail.idx` from `old_avail_idx` to `self.avail_idx`.
    pub fn needs_notify(
        &self,
        ring: &impl DmaBufferOps,
        old_avail_idx: u16,
    ) -> Result<bool, VirtioError> {
        ring.fence_full();
        let used_base = self.ring_base_off + self.layout.used_off;
        if self.event_idx {
            let avail_event_off = used_base + 4 + usize::from(self.layout.queue_size) * 8;
            let avail_event = ring.read_u16(avail_event_off)?;
            Ok(vring_need_event(avail_event, self.avail_idx, old_avail_idx))
        } else {
            let used_flags = ring.read_u16(used_base)?;
            Ok((used_flags & VRING_USED_F_NO_NOTIFY) == 0)
        }
    }

    /// Pop the next completed descriptor chain from `virtq_used`, reclaiming
    /// its descriptor chain cleanly back onto the free list.
    ///
    /// Rejects out-of-bounds or duplicate/unissued device completion IDs with
    /// [`VirtioError::InvalidDeviceCompletion`] fail-closed.
    pub fn pop_used(
        &mut self,
        ring: &mut impl DmaBufferOps,
    ) -> Result<Option<SplitVqCompletion>, VirtioError> {
        let ring_end = self
            .ring_base_off
            .checked_add(self.layout.total_bytes)
            .ok_or(VirtioError::OutOfBounds)?;
        if ring_end > ring.len() {
            return Err(VirtioError::OutOfBounds);
        }
        let used_base = self.ring_base_off + self.layout.used_off;
        let device_used_idx = ring.read_u16(used_base + 2)?;
        if device_used_idx == self.last_used_idx {
            return Ok(None);
        }
        // Reject rogue device `used.idx` jumps beyond currently outstanding chains.
        let used_delta = device_used_idx.wrapping_sub(self.last_used_idx);
        let outstanding = self.avail_idx.wrapping_sub(self.last_used_idx);
        if used_delta > outstanding {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        ring.fence_acquire();

        let q_mask = self.layout.queue_size - 1;
        let slot = usize::from(self.last_used_idx & q_mask);
        let elem_off = used_base + 4 + slot * 8;
        let raw_id = ring.read_u32(elem_off)?;
        let bytes_written = ring.read_u32(elem_off + 4)?;

        let head = u16::try_from(raw_id).map_err(|_| VirtioError::InvalidDeviceCompletion)?;
        if head >= self.layout.queue_size {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        let Some(cookie) = self.in_flight_cookies[head as usize] else {
            return Err(VirtioError::InvalidDeviceCompletion);
        };
        if bytes_written > self.in_flight_writable_bytes[head as usize] {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        self.in_flight_cookies[head as usize] = None;
        self.in_flight_writable_bytes[head as usize] = 0;

        // Reclaim descriptors using our driver-owned `desc_chain_next` shadow
        // table (never trusting potentially device-tampered ring descriptor memory!).
        let mut cur = Some(head);
        let mut steps = 0usize;
        while let Some(idx) = cur {
            if steps >= self.layout.queue_size as usize {
                return Err(VirtioError::InvalidDeviceCompletion);
            }
            steps += 1;
            let next = self.desc_chain_next[idx as usize].take();
            self.next_free[idx as usize] = self.free_head;
            self.free_head = idx;
            self.num_free += 1;
            cur = next;
        }

        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        if self.event_idx {
            // Update `avail.used_event` so the device interrupts on the next completion.
            let used_event_off =
                self.ring_base_off + self.layout.avail_off + 4 + usize::from(self.layout.queue_size) * 2;
            ring.write_u16(used_event_off, self.last_used_idx)?;
            ring.fence_full();
        }

        Ok(Some(SplitVqCompletion {
            cookie,
            bytes_written,
        }))
    }
}
