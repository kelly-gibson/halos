//! Firecracker / vIOMMU-less `MicroVM` Kernel-Mediated Paravirtual `IoQueue`
//! Subsystem (`IOMMU-IO-SPEC-v0_6_0.md §4, §6.2–§6.3`, `QA-028 §4`).
//!
//! Confines `VirtIO` 1.2 `COMMON_CFG` and hardware Split Virtqueue descriptor rings
//! strictly inside Ring 0 while keeping 100% of device protocol logic in Ring 3:
//! - `IO_QUEUE_SETUP (0x16)`: allocates `1..=64` zeroed `FrameState::IoQueuePool`
//!   frames mapped RW+NX into driver `ProcessMemory.regions`, strips
//!   `VIRTIO_RING_F_INDIRECT_DESC`, negotiates `VIRTIO_F_VERSION_1` (plus
//!   `VIRTIO_F_ACCESS_PLATFORM` and a kernel-owned `IommuDomain` when
//!   `iommu::is_active()` per `QA-028 §4`), programs `1..=4` kernel Split
//!   Virtqueues, optionally auto-binds `CAP_IRQ`, and returns `IoQueueSetupInfo`
//!   with `RAX = pool_user_va`.
//! - `IO_QUEUE_SUBMIT (0x17)`: reads variable-length `IoQueueChainWire` batches
//!   via `ValidatedUserSlice`, fail-closed bounds-checks every `(pool_offset, byte_len, buf_flags)`
//!   against `pool_byte_len`, translates offsets to physical/IOVA descriptors
//!   (auto-splitting cross-page segments in Firecracker physical mode), updates
//!   `VirtqDesc`/`VirtqAvail`, and rings supervisor `NOTIFY_CFG` doorbell.
//! - `IO_QUEUE_COMPLETE (0x18)`: drains completed `VirtqUsed` entries into Ring-3
//!   `IoQueueCqe` slice and frees descriptor slots.
//! - Deterministic `reclaim_io_queue` teardown (`leaked_frames == 0`).

use core::ptr;
use core::sync::atomic::{Ordering, fence};
use halos_abi::{
    CapSlot, DmaPerm, EndpointId, Epoch, FRAME_SIZE, IO_BUF_FLAG_DEV_READ, IO_BUF_FLAG_DEV_WRITE,
    IO_QUEUE_CHAIN_HEADER_WIRE_SIZE, IO_QUEUE_CQE_WIRE_SIZE, IO_QUEUE_SETUP_INFO_WIRE_SIZE,
    IO_QUEUE_SETUP_REQ_WIRE_SIZE, IO_SUBMIT_FLAG_NO_DOORBELL, IoQueueBufSeg, IoQueueChainHeader,
    IoQueueChainWire, IoQueueCqe, IoQueueSetupInfo, IoQueueSetupReq, IoVa,
    MAX_IO_QUEUE_CHAIN_SEGS, MAX_IO_QUEUE_CQE_BATCH, MAX_IO_QUEUE_POOL_PAGES, MAX_IO_QUEUE_SIZE,
    MAX_IO_QUEUE_SUBMIT_CHAINS, MAX_IO_QUEUES_PER_DEV, MAX_REGIONS, NonZeroEpoch, PageRange,
    PciBdf, ProcessId, Protection, RegionId, SyscallStatus, VIRTIO_F_ACCESS_PLATFORM,
    VIRTIO_F_IN_ORDER, VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC, VirtAddr, WireCodec,
    WireReader, WireWriter,
};
use halos_cap::{DomainHandle, DomainTable, EndpointHandle};
use halos_kmem::{FrameAllocator, FrameState, OwnedFrameChain, OwnedPhysFrame, PhysFrameId};
use halos_mem::{CacheMode, PageMapper, ProcessMemory, Region};

use crate::arch::iommu;
use crate::arch::paging::{X86PageMapper, X86PublishedRoot, direct_map_limit, phys_to_virt};
use crate::arch::pci::{self, VirtioPciCaps};
use crate::arch::uaccess;
use crate::kernel::io_caps::{
    DeferredIoReclaim, IoResetRecord, WORST_CASE_SLPT_GRANT_PT_FRAMES,
    validate_io_user_read, validate_io_user_write,
};
use crate::kernel::irq;
use crate::serial::IrqSpinLock;

/// Maximum concurrent kernel-mediated `IoQueue` devices.
pub const MAX_IO_QUEUE_DEVICES: usize = 8;

// VirtIO 1.2 `common_cfg` offsets.
const COMMON_DEV_FEAT_SEL: usize = 0x00;
const COMMON_DEV_FEAT: usize = 0x04;
const COMMON_DRV_FEAT_SEL: usize = 0x08;
const COMMON_DRV_FEAT: usize = 0x0C;
const COMMON_NUM_QUEUES: usize = 0x12;
const COMMON_DEVICE_STATUS: usize = 0x14;
const COMMON_QUEUE_SELECT: usize = 0x16;
const COMMON_QUEUE_SIZE: usize = 0x18;
const COMMON_QUEUE_MSIX_VEC: usize = 0x1A;
const COMMON_QUEUE_ENABLE: usize = 0x1C;
const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1E;
const COMMON_QUEUE_DESC_LO: usize = 0x20;
const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
const COMMON_QUEUE_DEVICE_LO: usize = 0x30;

const VIRTIO_STATUS_ACK: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
const VIRTIO_STATUS_FAILED: u8 = 128;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;

/// Device-specific non-transport feature bits (`0..24` and `50..63`) + permitted
/// transport bits (`VERSION_1`, `IN_ORDER`). Always strips `VIRTIO_RING_F_INDIRECT_DESC (28)`.
const KERNEL_SAFE_BASE_FEATURES: u64 =
    0x00FF_FFFFu64 | (0x3FFFu64 << 50) | VIRTIO_F_VERSION_1 | VIRTIO_F_IN_ORDER;

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

/// Compact 64-byte stack handle for 3 allocated ring frames before installing
/// in-place inside `.bss` [`IO_QUEUE_TABLE`].
struct AllocVqFrames {
    queue_size: u16,
    notify_off: u16,
    desc_frame: OwnedPhysFrame,
    avail_frame: OwnedPhysFrame,
    used_frame: OwnedPhysFrame,
    desc_dev_addr: u64,
    avail_dev_addr: u64,
    used_dev_addr: u64,
}

/// Error metadata returned when [`AllocVqFrames::alloc`] fails cleanly without
/// dropping any [`OwnedPhysFrame`] or freeing any frame still mapped in an active SLPT.
struct AllocVqError {
    status: SyscallStatus,
    /// Number of vring frames (`0..=2`) already mapped in SLPT and therefore pushed
    /// into `deferred_io` for post-IOTLB-flush reclamation instead of immediate free.
    deferred_vring_frames: u32,
    /// Exact number of new SLPT PT frames retained in `iommu_domain_id`.
    slpt_pt_added: u32,
}

/// Parameters for [`AllocVqFrames::alloc`] (keeps argument count compact).
struct AllocVqParams<'a> {
    bdf: PciBdf,
    dom: DomainHandle,
    queue_size: u16,
    notify_off: u16,
    iommu_domain_id: Option<u16>,
    owner_tag: u32,
    frame_alloc: &'static FrameAllocator,
    deferred_io: &'a mut DeferredIoReclaim,
}

impl AllocVqFrames {
    fn alloc_zero_frame(
        owner_tag: u32,
        frame_alloc: &'static FrameAllocator,
    ) -> Result<OwnedPhysFrame, SyscallStatus> {
        let f = frame_alloc
            .alloc_frame_from(crate::arch::core_id(), FrameState::IoQueuePool)
            .ok_or(SyscallStatus::OutOfMemory)?;
        let phys = f.phys_addr();
        if phys + (FRAME_SIZE as u64) > direct_map_limit() {
            let mut c = OwnedFrameChain::empty(FrameState::IoQueuePool);
            frame_alloc.link_frame_chain(&mut c, f, owner_tag);
            frame_alloc.transition_frame_chain_state(
                &mut c,
                FrameState::IoQueuePool,
                FrameState::UserRam,
            );
            frame_alloc.free_frame_chain(c, FrameState::UserRam);
            return Err(SyscallStatus::OutOfMemory);
        }
        let dst = usize::try_from(phys_to_virt(phys)).unwrap_or(0) as *mut u8;
        // SAFETY: `phys + FRAME_SIZE <= direct_map_limit()` is checked above and `f` is uniquely owned.
        unsafe {
            ptr::write_bytes(dst, 0, FRAME_SIZE);
        }
        Ok(f)
    }

    fn map_iommu_vring(
        did: u16,
        params: &mut AllocVqParams<'_>,
        frames: (OwnedPhysFrame, OwnedPhysFrame, OwnedPhysFrame),
        pt_before: u32,
    ) -> Result<(OwnedPhysFrame, OwnedPhysFrame, OwnedPhysFrame, u64, u64, u64), AllocVqError> {
        let (desc_frame, avail_frame, used_frame) = frames;
        let frame_alloc = params.frame_alloc;
        let owner_tag = params.owner_tag;

        let (d_iova, _pt1) = match iommu::map_dma_grant(
            did,
            &[desc_frame.id()],
            DmaPerm::DevRead,
            owner_tag,
            frame_alloc,
        ) {
            Ok(pair) => pair,
            Err(status) => {
                free_ioqueue_single_frame(desc_frame, frame_alloc);
                free_ioqueue_single_frame(avail_frame, frame_alloc);
                free_ioqueue_single_frame(used_frame, frame_alloc);
                let slpt_pt_added =
                    iommu::domain_slpt_frame_count(did).saturating_sub(pt_before);
                return Err(AllocVqError {
                    status,
                    deferred_vring_frames: 0,
                    slpt_pt_added,
                });
            }
        };
        let (a_iova, _pt2) = match iommu::map_dma_grant(
            did,
            &[avail_frame.id()],
            DmaPerm::DevRead,
            owner_tag,
            frame_alloc,
        ) {
            Ok(pair) => pair,
            Err(status) => {
                if let Some((d_id, u_idx)) = iommu::unmap_dma_grant_phase1(params.bdf, d_iova, 1) {
                    params.deferred_io.push_iotlb_flush(d_id, u_idx);
                }
                let mut mapped = OwnedFrameChain::empty(FrameState::IoQueuePool);
                frame_alloc.link_frame_chain(&mut mapped, desc_frame, owner_tag);
                frame_alloc.transition_frame_chain_state(
                    &mut mapped,
                    FrameState::IoQueuePool,
                    FrameState::UserRam,
                );
                params.deferred_io.push_dma_chain(params.dom, mapped, frame_alloc);
                free_ioqueue_single_frame(avail_frame, frame_alloc);
                free_ioqueue_single_frame(used_frame, frame_alloc);
                let slpt_pt_added =
                    iommu::domain_slpt_frame_count(did).saturating_sub(pt_before);
                return Err(AllocVqError {
                    status,
                    deferred_vring_frames: 1,
                    slpt_pt_added,
                });
            }
        };
        // VirtIO-PCI devices both read (e.g. `used->flags` / `used->idx`
        // during interrupt delivery) and write the split used ring, so
        // mapping `used_frame` `DevWrite`-only causes a VT-d read fault.
        let (u_iova, _pt3) = match iommu::map_dma_grant(
            did,
            &[used_frame.id()],
            DmaPerm::Bidirectional,
            owner_tag,
            frame_alloc,
        ) {
            Ok(pair) => pair,
            Err(status) => {
                if let Some((d_id, u_idx)) = iommu::unmap_dma_grant_phase1(params.bdf, d_iova, 1) {
                    params.deferred_io.push_iotlb_flush(d_id, u_idx);
                }
                if let Some((d_id, u_idx)) = iommu::unmap_dma_grant_phase1(params.bdf, a_iova, 1) {
                    params.deferred_io.push_iotlb_flush(d_id, u_idx);
                }
                let mut mapped = OwnedFrameChain::empty(FrameState::IoQueuePool);
                frame_alloc.link_frame_chain(&mut mapped, desc_frame, owner_tag);
                frame_alloc.link_frame_chain(&mut mapped, avail_frame, owner_tag);
                frame_alloc.transition_frame_chain_state(
                    &mut mapped,
                    FrameState::IoQueuePool,
                    FrameState::UserRam,
                );
                params.deferred_io.push_dma_chain(params.dom, mapped, frame_alloc);
                free_ioqueue_single_frame(used_frame, frame_alloc);
                let slpt_pt_added =
                    iommu::domain_slpt_frame_count(did).saturating_sub(pt_before);
                return Err(AllocVqError {
                    status,
                    deferred_vring_frames: 2,
                    slpt_pt_added,
                });
            }
        };
        Ok((desc_frame, avail_frame, used_frame, d_iova.0, a_iova.0, u_iova.0))
    }

    fn alloc(mut params: AllocVqParams<'_>) -> Result<(Self, u32), AllocVqError> {
        let frame_alloc = params.frame_alloc;
        let owner_tag = params.owner_tag;
        let desc_frame = Self::alloc_zero_frame(owner_tag, frame_alloc).map_err(|status| {
            AllocVqError {
                status,
                deferred_vring_frames: 0,
                slpt_pt_added: 0,
            }
        })?;
        let avail_frame = match Self::alloc_zero_frame(owner_tag, frame_alloc) {
            Ok(f) => f,
            Err(status) => {
                free_ioqueue_single_frame(desc_frame, frame_alloc);
                return Err(AllocVqError {
                    status,
                    deferred_vring_frames: 0,
                    slpt_pt_added: 0,
                });
            }
        };
        let used_frame = match Self::alloc_zero_frame(owner_tag, frame_alloc) {
            Ok(f) => f,
            Err(status) => {
                free_ioqueue_single_frame(desc_frame, frame_alloc);
                free_ioqueue_single_frame(avail_frame, frame_alloc);
                return Err(AllocVqError {
                    status,
                    deferred_vring_frames: 0,
                    slpt_pt_added: 0,
                });
            }
        };

        let pt_before = params
            .iommu_domain_id
            .map_or(0, iommu::domain_slpt_frame_count);
        let (desc_frame, avail_frame, used_frame, desc_dev_addr, avail_dev_addr, used_dev_addr) =
            if let Some(did) = params.iommu_domain_id {
                Self::map_iommu_vring(
                    did,
                    &mut params,
                    (desc_frame, avail_frame, used_frame),
                    pt_before,
                )?
            } else {
                let d_pa = desc_frame.phys_addr();
                let a_pa = avail_frame.phys_addr();
                let u_pa = used_frame.phys_addr();
                (desc_frame, avail_frame, used_frame, d_pa, a_pa, u_pa)
            };
        let slpt_pt_added = params
            .iommu_domain_id
            .map_or(0, |did| iommu::domain_slpt_frame_count(did).saturating_sub(pt_before));

        Ok((
            Self {
                queue_size: params.queue_size,
                notify_off: params.notify_off,
                desc_frame,
                avail_frame,
                used_frame,
                desc_dev_addr,
                avail_dev_addr,
                used_dev_addr,
            },
            slpt_pt_added,
        ))
    }

    fn link_into_chain(self, chain: &mut OwnedFrameChain, frame_alloc: &FrameAllocator) {
        frame_alloc.link_frame_chain(chain, self.desc_frame, 0);
        frame_alloc.link_frame_chain(chain, self.avail_frame, 0);
        frame_alloc.link_frame_chain(chain, self.used_frame, 0);
    }
}

struct KernelSplitVq {
    active: bool,
    queue_size: u16,
    notify_off: u16,
    desc_frame: Option<OwnedPhysFrame>,
    avail_frame: Option<OwnedPhysFrame>,
    used_frame: Option<OwnedPhysFrame>,
    free_head: u16,
    num_free: u16,
    next_free: [u16; MAX_IO_QUEUE_SIZE as usize],
    in_flight: [bool; MAX_IO_QUEUE_SIZE as usize],
    cookies: [u64; MAX_IO_QUEUE_SIZE as usize],
    avail_idx: u16,
    last_used_idx: u16,
}

impl KernelSplitVq {
    const fn empty() -> Self {
        Self {
            active: false,
            queue_size: 0,
            notify_off: 0,
            desc_frame: None,
            avail_frame: None,
            used_frame: None,
            free_head: 0,
            num_free: 0,
            next_free: [0; MAX_IO_QUEUE_SIZE as usize],
            in_flight: [false; MAX_IO_QUEUE_SIZE as usize],
            cookies: [0; MAX_IO_QUEUE_SIZE as usize],
            avail_idx: 0,
            last_used_idx: 0,
        }
    }

    fn install_in_place(&mut self, alloc: AllocVqFrames) {
        self.active = true;
        self.queue_size = alloc.queue_size;
        self.notify_off = alloc.notify_off;
        self.desc_frame = Some(alloc.desc_frame);
        self.avail_frame = Some(alloc.avail_frame);
        self.used_frame = Some(alloc.used_frame);
        self.free_head = 0;
        self.num_free = alloc.queue_size;
        for i in 0..(alloc.queue_size as usize) {
            self.next_free[i] = if i + 1 < (alloc.queue_size as usize) {
                u16::try_from(i + 1).unwrap_or(u16::MAX)
            } else {
                u16::MAX
            };
            self.in_flight[i] = false;
            self.cookies[i] = 0;
        }
        self.avail_idx = 0;
        self.last_used_idx = 0;
    }

    fn take_frames(&mut self) -> Option<(OwnedPhysFrame, OwnedPhysFrame, OwnedPhysFrame)> {
        self.active = false;
        let d = self.desc_frame.take()?;
        let a = self.avail_frame.take()?;
        let u = self.used_frame.take()?;
        Some((d, a, u))
    }

    #[inline]
    fn desc_phys(&self) -> Option<u64> {
        self.desc_frame.as_ref().map(OwnedPhysFrame::phys_addr)
    }

    #[inline]
    fn avail_phys(&self) -> Option<u64> {
        self.avail_frame.as_ref().map(OwnedPhysFrame::phys_addr)
    }

    #[inline]
    fn used_phys(&self) -> Option<u64> {
        self.used_frame.as_ref().map(OwnedPhysFrame::phys_addr)
    }

    fn alloc_desc(&mut self) -> Option<u16> {
        if self.num_free == 0 || self.free_head >= self.queue_size {
            return None;
        }
        let id = self.free_head;
        self.free_head = self.next_free[id as usize];
        self.num_free -= 1;
        Some(id)
    }

    fn free_desc_chain(&mut self, head: u16) {
        let Some(desc_phys) = self.desc_phys() else {
            return;
        };
        let desc_table = usize::try_from(phys_to_virt(desc_phys)).unwrap_or(0) as *const VirtqDesc;
        let mut cur = head;
        let mut steps = 0u16;
        while cur < self.queue_size && steps < self.queue_size {
            let entry_ptr = desc_table.wrapping_add(usize::from(cur));
            // SAFETY: `cur < self.queue_size <= MAX_IO_QUEUE_SIZE` fits within the 4 KiB
            // direct-mapped descriptor table frame owned by `self.desc_frame`.
            let d = unsafe { ptr::read_volatile(entry_ptr) };
            let has_next = (d.flags & VIRTQ_DESC_F_NEXT) != 0;
            let next_id = d.next;
            self.next_free[cur as usize] = self.free_head;
            self.free_head = cur;
            self.num_free += 1;
            steps += 1;
            if !has_next {
                break;
            }
            cur = next_id;
        }
    }

    fn push_chain(
        &mut self,
        cookie: u64,
        descs: &[(u64, u32, bool)],
    ) -> Result<(), SyscallStatus> {
        if descs.is_empty() || descs.len() > (self.num_free as usize) {
            return Err(SyscallStatus::CapacityExceeded);
        }
        let desc_phys = self.desc_phys().ok_or(SyscallStatus::InvalidState)?;
        let avail_phys = self.avail_phys().ok_or(SyscallStatus::InvalidState)?;
        let desc_table = usize::try_from(phys_to_virt(desc_phys)).unwrap_or(0) as *mut VirtqDesc;
        let mut ids = [0u16; 32];
        if descs.len() > ids.len() {
            return Err(SyscallStatus::CapacityExceeded);
        }
        for slot in ids.iter_mut().take(descs.len()) {
            *slot = self.alloc_desc().ok_or(SyscallStatus::CapacityExceeded)?;
        }
        let head = ids[0];
        for (i, &(addr, len, dev_write)) in descs.iter().enumerate() {
            let mut flags = if dev_write { VIRTQ_DESC_F_WRITE } else { 0 };
            let next = if i + 1 < descs.len() {
                flags |= VIRTQ_DESC_F_NEXT;
                ids[i + 1]
            } else {
                0
            };
            let entry_ptr = desc_table.wrapping_add(usize::from(ids[i]));
            // SAFETY: `ids[i] < self.queue_size <= MAX_IO_QUEUE_SIZE` fits within the 4 KiB
            // direct-mapped descriptor table frame owned by `self.desc_frame`.
            unsafe {
                ptr::write_volatile(
                    entry_ptr,
                    VirtqDesc {
                        addr,
                        len,
                        flags,
                        next,
                    },
                );
            }
        }
        self.in_flight[head as usize] = true;
        self.cookies[head as usize] = cookie;

        let avail_va = usize::try_from(phys_to_virt(avail_phys)).unwrap_or(0);
        let ring_slot = (self.avail_idx % self.queue_size) as usize;
        let ring_ptr = (avail_va + 4 + ring_slot * 2) as *mut u16;
        // SAFETY: `ring_slot < self.queue_size <= MAX_IO_QUEUE_SIZE` fits within the 4 KiB
        // direct-mapped avail ring frame owned by `self.avail_frame`.
        unsafe {
            ptr::write_volatile(ring_ptr, head);
        }
        fence(Ordering::Release);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        let idx_ptr = (avail_va + 2) as *mut u16;
        // SAFETY: Offset `2` (`avail.idx`) is 2-byte aligned inside the direct-mapped avail frame.
        unsafe {
            ptr::write_volatile(idx_ptr, self.avail_idx);
        }
        fence(Ordering::SeqCst);
        Ok(())
    }

    fn pop_used(&mut self) -> Option<IoQueueCqe> {
        let used_phys = self.used_phys()?;
        let used_va = usize::try_from(phys_to_virt(used_phys)).unwrap_or(0);
        fence(Ordering::Acquire);
        let idx_ptr = (used_va + 2) as *const u16;
        // SAFETY: Offset `2` (`used.idx`) is 2-byte aligned inside the direct-mapped used frame.
        let hw_used_idx = unsafe { ptr::read_volatile(idx_ptr) };
        if hw_used_idx == self.last_used_idx {
            return None;
        }
        let slot = (self.last_used_idx % self.queue_size) as usize;
        let elem_ptr =
            (used_va + 4 + slot * core::mem::size_of::<VirtqUsedElem>()) as *const VirtqUsedElem;
        // SAFETY: `slot < self.queue_size <= MAX_IO_QUEUE_SIZE` fits inside the 4 KiB used frame.
        let elem = unsafe { ptr::read_volatile(elem_ptr) };
        self.last_used_idx = self.last_used_idx.wrapping_add(1);

        let Ok(head) = u16::try_from(elem.id) else {
            return None;
        };
        if head >= self.queue_size || !self.in_flight[head as usize] {
            return None;
        }
        self.in_flight[head as usize] = false;
        let cookie = self.cookies[head as usize];
        self.cookies[head as usize] = 0;
        self.free_desc_chain(head);
        Some(IoQueueCqe {
            req_cookie: cookie,
            bytes_written: elem.len,
            status: 0,
        })
    }
}

fn free_ioqueue_single_frame(frame: OwnedPhysFrame, frame_alloc: &FrameAllocator) {
    let mut chain = OwnedFrameChain::empty(FrameState::IoQueuePool);
    frame_alloc.link_frame_chain(&mut chain, frame, 0);
    frame_alloc.transition_frame_chain_state(
        &mut chain,
        FrameState::IoQueuePool,
        FrameState::UserRam,
    );
    frame_alloc.free_frame_chain(chain, FrameState::UserRam);
}

#[inline]
const fn largest_pow2_le(n: u16) -> Option<u16> {
    if n < 2 {
        return None;
    }
    let mut p = 1u16;
    while p <= (n >> 1) {
        p <<= 1;
    }
    Some(p)
}

#[inline]
fn common_read8(va: u64, off: usize) -> u8 {
    let ptr = usize::try_from(va).unwrap_or(0).wrapping_add(off) as *const u8;
    // SAFETY: Caller passes a valid kernel-mapped VirtIO MMIO `common_cfg` base and offset.
    unsafe { ptr::read_volatile(ptr) }
}
#[inline]
fn common_write8(va: u64, off: usize, val: u8) {
    let ptr = usize::try_from(va).unwrap_or(0).wrapping_add(off) as *mut u8;
    // SAFETY: Caller passes a valid kernel-mapped VirtIO MMIO `common_cfg` base and offset.
    unsafe { ptr::write_volatile(ptr, val) }
}
#[inline]
fn common_read16(va: u64, off: usize) -> u16 {
    let ptr = usize::try_from(va).unwrap_or(0).wrapping_add(off) as *const u16;
    // SAFETY: Caller passes a valid aligned kernel-mapped VirtIO MMIO `common_cfg` register.
    unsafe { ptr::read_volatile(ptr) }
}
#[inline]
fn common_write16(va: u64, off: usize, val: u16) {
    let ptr = usize::try_from(va).unwrap_or(0).wrapping_add(off) as *mut u16;
    // SAFETY: Caller passes a valid aligned kernel-mapped VirtIO MMIO `common_cfg` register.
    unsafe { ptr::write_volatile(ptr, val) }
}
#[inline]
fn common_read32(va: u64, off: usize) -> u32 {
    let ptr = usize::try_from(va).unwrap_or(0).wrapping_add(off) as *const u32;
    // SAFETY: Caller passes a valid aligned kernel-mapped VirtIO MMIO `common_cfg` register.
    unsafe { ptr::read_volatile(ptr) }
}
#[inline]
fn common_write32(va: u64, off: usize, val: u32) {
    let ptr = usize::try_from(va).unwrap_or(0).wrapping_add(off) as *mut u32;
    // SAFETY: Caller passes a valid aligned kernel-mapped VirtIO MMIO `common_cfg` register.
    unsafe { ptr::write_volatile(ptr, val) }
}
#[inline]
fn common_write64(va: u64, off: usize, val: u64) {
    let lo = u32::try_from(val & 0xFFFF_FFFF).unwrap_or(0);
    let hi = u32::try_from(val >> 32).unwrap_or(0);
    common_write32(va, off, lo);
    common_write32(va, off + 4, hi);
}

struct IoQueueDeviceSlot {
    active: bool,
    bdf: PciBdf,
    owner_pid: Option<ProcessId>,
    owner_epoch: Epoch,
    owner_domain: Option<DomainHandle>,
    grant_epoch: NonZeroEpoch,
    virtio: Option<VirtioPciCaps>,
    pool_byte_len: u32,
    pool_page_count: usize,
    pool_frames: [PhysFrameId; MAX_IO_QUEUE_POOL_PAGES],
    pool_iova_base: Option<IoVa>,
    iommu_domain_id: Option<u16>,
    queue_count: u16,
    queues: [KernelSplitVq; MAX_IO_QUEUES_PER_DEV],
}

impl IoQueueDeviceSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            bdf: PciBdf {
                segment: 0,
                bus: 0,
                dev_func: 0,
            },
            owner_pid: None,
            owner_epoch: Epoch::INITIAL,
            owner_domain: None,
            grant_epoch: NonZeroEpoch::INITIAL,
            virtio: None,
            pool_byte_len: 0,
            pool_page_count: 0,
            pool_frames: [PhysFrameId(0); MAX_IO_QUEUE_POOL_PAGES],
            pool_iova_base: None,
            iommu_domain_id: None,
            queue_count: 0,
            queues: [const { KernelSplitVq::empty() }; MAX_IO_QUEUES_PER_DEV],
        }
    }
}

struct IoQueueTable {
    slots: [IoQueueDeviceSlot; MAX_IO_QUEUE_DEVICES],
}

impl IoQueueTable {
    fn find_idx_by_bdf(&self, bdf: PciBdf) -> Option<usize> {
        self.slots
            .iter()
            .position(|d| d.active && d.bdf == bdf)
    }

    fn find_idx_by_bdf_and_grant(&self, bdf: PciBdf, grant_epoch: NonZeroEpoch) -> Option<usize> {
        self.slots
            .iter()
            .position(|d| d.active && d.bdf == bdf && d.grant_epoch == grant_epoch)
    }

    fn alloc_idx(&self) -> Option<usize> {
        self.slots.iter().position(|d| !d.active)
    }
}

static IO_QUEUE_TABLE: IrqSpinLock<IoQueueTable> = IrqSpinLock::new(IoQueueTable {
    slots: [const { IoQueueDeviceSlot::empty() }; MAX_IO_QUEUE_DEVICES],
});

/// Returns `true` if any active paravirtual `IoQueue` device slot exists.
pub fn has_active_devices() -> bool {
    IO_QUEUE_TABLE.lock().slots.iter().any(|d| d.active)
}

/// Returns `true` if `bdf` is currently claimed by an active `IoQueue` device.
pub fn is_bdf_active(bdf: PciBdf) -> bool {
    IO_QUEUE_TABLE.lock().find_idx_by_bdf(bdf).is_some()
}

/// Verify that `bdf` is active in `IO_QUEUE_TABLE` and owned by `(pid, epoch, grant_epoch)`
/// (`NEW-MF-1`; used by `IO_BIND_IRQ` and `IO_ACK_IRQ`).
pub fn verify_active_grant(
    bdf: PciBdf,
    pid: ProcessId,
    epoch: Epoch,
    grant_epoch: NonZeroEpoch,
) -> Result<(), SyscallStatus> {
    let table = IO_QUEUE_TABLE.lock();
    let idx = table
        .find_idx_by_bdf(bdf)
        .ok_or(SyscallStatus::InvalidState)?;
    let dev = &table.slots[idx];
    if dev.owner_pid != Some(pid) || dev.owner_epoch != epoch || dev.grant_epoch != grant_epoch {
        return Err(SyscallStatus::PermissionDenied);
    }
    Ok(())
}

/// Look up the owning `(ProcessId, Epoch)` for `bdf` if bound to an active `IoQueue`.
pub fn owner_of_bdf(bdf: PciBdf) -> Option<(ProcessId, Epoch)> {
    IO_QUEUE_TABLE
        .lock()
        .slots
        .iter()
        .find(|d| d.active && d.bdf == bdf)
        .and_then(|d| d.owner_pid.map(|pid| (pid, d.owner_epoch)))
}

/// Program `COMMON_QUEUE_MSIX_VEC = irq_src_idx` on an active `IoQueue` device after
/// an explicit `cap_invoke::IO_BIND_IRQ (0x13)` call.
pub fn attach_msix_vector(bdf: PciBdf, irq_src_idx: u16) {
    let table = IO_QUEUE_TABLE.lock();
    if let Some(idx) = table.find_idx_by_bdf(bdf) {
        let dev = &table.slots[idx];
        if irq_src_idx < dev.queue_count
            && let Some(vc) = dev.virtio
            && vc.kernel_common_va != 0
        {
            let cva = vc.kernel_common_va;
            common_write16(cva, COMMON_QUEUE_SELECT, irq_src_idx);
            common_write16(cva, COMMON_QUEUE_MSIX_VEC, irq_src_idx);
            fence(Ordering::SeqCst);
        }
    }
}

fn validate_setup_request(
    bdf: PciBdf,
    grant_epoch: NonZeroEpoch,
    user_ptrs: (u64, usize, u64, usize),
    notify_ep_resolved: Option<(EndpointHandle, EndpointId)>,
    mem: &ProcessMemory<X86PublishedRoot>,
    mapper: &X86PageMapper,
) -> Result<(IoQueueSetupReq, pci::PciFunctionDesc, VirtioPciCaps), SyscallStatus> {
    let (req_ptr, req_len, out_ptr, out_cap) = user_ptrs;
    if req_len != IO_QUEUE_SETUP_REQ_WIRE_SIZE {
        return Err(SyscallStatus::InvalidArgument);
    }
    if out_cap < IO_QUEUE_SETUP_INFO_WIRE_SIZE {
        return Err(SyscallStatus::CapacityExceeded);
    }
    let req_slice = validate_io_user_read(mem, mapper, req_ptr, IO_QUEUE_SETUP_REQ_WIRE_SIZE)?;
    let mut req_wire = [0u8; IO_QUEUE_SETUP_REQ_WIRE_SIZE];
    uaccess::copy_from_validated(&req_slice, &mut req_wire)
        .map_err(|_| SyscallStatus::InvalidArgument)?;
    let req = IoQueueSetupReq::decode_exact(&req_wire)
        .map_err(|_| SyscallStatus::InvalidArgument)?;

    if req.pool_pages == 0
        || (req.pool_pages as usize) > MAX_IO_QUEUE_POOL_PAGES
        || req.queue_count == 0
        || (req.queue_count as usize) > MAX_IO_QUEUES_PER_DEV
        || req.flags != 0
        || req.reserved != 0
    {
        return Err(SyscallStatus::InvalidArgument);
    }
    if req.notify_ep_slot != u32::MAX
        && (!CapSlot(req.notify_ep_slot).is_valid() || notify_ep_resolved.is_none())
    {
        return Err(SyscallStatus::InvalidCapability);
    }
    let _ = validate_io_user_write(mem, mapper, out_ptr, IO_QUEUE_SETUP_INFO_WIRE_SIZE)?;

    let desc = pci::find_by_bdf(bdf).ok_or(SyscallStatus::NotFound)?;
    if !desc.is_virtio_modern() {
        return Err(SyscallStatus::PermissionDenied);
    }
    let vc = desc.virtio.ok_or(SyscallStatus::NotFound)?;
    if vc.kernel_common_va == 0 || vc.kernel_notify_va == 0 {
        return Err(SyscallStatus::NotFound);
    }
    {
        let table = IO_QUEUE_TABLE.lock();
        if let Some(existing_idx) = table.find_idx_by_bdf(bdf) {
            if table.slots[existing_idx].grant_epoch != grant_epoch {
                return Err(SyscallStatus::PermissionDenied);
            }
            return Err(SyscallStatus::AlreadyExists);
        }
        if table.alloc_idx().is_none() {
            return Err(SyscallStatus::CapacityExceeded);
        }
    }
    let region_limit = MAX_REGIONS.min(mem.max_regions() as usize);
    if mem.region_count() >= region_limit {
        return Err(SyscallStatus::CapacityExceeded);
    }
    Ok((req, desc, vc))
}

fn alloc_and_map_pool_pages(
    pid: ProcessId,
    range: PageRange,
    pool_pages: usize,
    pool_frames: &mut [PhysFrameId; MAX_IO_QUEUE_POOL_PAGES],
    mem: &mut ProcessMemory<X86PublishedRoot>,
    domains: &mut DomainTable,
    hw: (&mut X86PageMapper, &'static FrameAllocator, &mut DeferredIoReclaim),
) -> Result<OwnedFrameChain, SyscallStatus> {
    let (mapper, frame_alloc, deferred_io) = hw;
    let dom = mem.domain;
    let owner_tag = u32::try_from(pid.get()).unwrap_or(u32::MAX);
    let mut pool_chain = OwnedFrameChain::empty(FrameState::IoQueuePool);
    let mut mapped_pages = 0usize;
    let mut alloc_err: Option<SyscallStatus> = None;

    for (i, pf_slot) in pool_frames.iter_mut().enumerate().take(pool_pages) {
        let va = VirtAddr(range.start.as_usize() + i * FRAME_SIZE);
        let needed_pt = mapper.pt_frames_for_published_page(&mem.space.root, va);
        let Some(pre_charge) = 1u32.checked_add(needed_pt) else {
            alloc_err = Some(SyscallStatus::OutOfMemory);
            break;
        };
        if let Err(err) = domains.charge_frames(dom, pre_charge) {
            alloc_err = Some(err.to_syscall_status());
            break;
        }
        let Some(frame) =
            frame_alloc.alloc_frame_from(crate::arch::core_id(), FrameState::IoQueuePool)
        else {
            domains.credit_frames(dom, pre_charge);
            alloc_err = Some(SyscallStatus::OutOfMemory);
            break;
        };
        let fid = frame.id();
        let phys = frame.phys_addr();
        if phys + (FRAME_SIZE as u64) > direct_map_limit() {
            free_ioqueue_single_frame(frame, frame_alloc);
            domains.credit_frames(dom, pre_charge);
            alloc_err = Some(SyscallStatus::OutOfMemory);
            break;
        }
        let pt_before = mapper.published_root_frame_count(&mem.space.root);
        let ok = mapper.zero_frame(fid).is_ok()
            && mapper
                .map_published_page(
                    &mut mem.space.root,
                    va,
                    fid,
                    Protection::ReadWrite,
                    CacheMode::WriteBack,
                )
                .is_ok();
        let pt_after = mapper.published_root_frame_count(&mem.space.root);
        let actual_pt = pt_after.saturating_sub(pt_before);
        if !ok {
            free_ioqueue_single_frame(frame, frame_alloc);
            domains.credit_frames(dom, pre_charge.saturating_sub(actual_pt));
            mem.record_charged_frames(actual_pt);
            alloc_err = Some(SyscallStatus::OutOfMemory);
            break;
        }
        if actual_pt < needed_pt {
            domains.credit_frames(dom, needed_pt - actual_pt);
        } else if actual_pt > needed_pt && domains.charge_frames(dom, actual_pt - needed_pt).is_err() {
            // Defensive accounting adjustment; `needed_pt` is already an upper bound.
        }
        mem.record_charged_frames(1 + actual_pt);
        frame_alloc.link_frame_chain(&mut pool_chain, frame, owner_tag);
        *pf_slot = fid;
        mapped_pages += 1;
    }

    if let Some(err) = alloc_err {
        if mapped_pages > 0
            && let Some(prefix) = PageRange::new(range.start, mapped_pages * FRAME_SIZE)
            && let Ok(Some((pcid, ever))) =
                mapper.unmap_published_range_deferred(&mut mem.space.root, prefix)
        {
            deferred_io.push_shootdown(pcid, ever);
        }
        let count = pool_chain.len();
        if count > 0 {
            frame_alloc.transition_frame_chain_state(
                &mut pool_chain,
                FrameState::IoQueuePool,
                FrameState::UserRam,
            );
            mem.record_credited_frames(count);
            deferred_io.push_dma_chain(dom, pool_chain, frame_alloc);
        }
        return Err(err);
    }
    Ok(pool_chain)
}

fn attach_ioqueue_iommu_pool(
    bdf: PciBdf,
    pid: ProcessId,
    dom: DomainHandle,
    pool_frames: &[PhysFrameId],
    domains: &mut DomainTable,
    frame_alloc: &'static FrameAllocator,
    iommu_domain_id: &mut Option<u16>,
) -> Result<Option<IoVa>, SyscallStatus> {
    const ROOT_SLPT_PRECHARGE: u32 = 1;
    if !iommu::is_active() {
        return Ok(None);
    }
    let owner_tag = u32::try_from(pid.get()).unwrap_or(u32::MAX);
    domains
        .charge_frames(dom, ROOT_SLPT_PRECHARGE)
        .map_err(halos_cap::CapError::to_syscall_status)?;
    let (did, init_pt) = match iommu::attach_device_domain(bdf, owner_tag, frame_alloc) {
        Ok(pair) => pair,
        Err(err) => {
            domains.credit_frames(dom, ROOT_SLPT_PRECHARGE);
            return Err(err);
        }
    };
    if init_pt < ROOT_SLPT_PRECHARGE {
        domains.credit_frames(dom, ROOT_SLPT_PRECHARGE - init_pt);
    }
    *iommu_domain_id = Some(did);

    domains
        .charge_frames(dom, WORST_CASE_SLPT_GRANT_PT_FRAMES)
        .map_err(halos_cap::CapError::to_syscall_status)?;
    let pt_before = iommu::domain_slpt_frame_count(did);
    let (iova, map_pt) = match iommu::map_dma_grant(
        did,
        pool_frames,
        DmaPerm::Bidirectional,
        owner_tag,
        frame_alloc,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            let actual_added = iommu::domain_slpt_frame_count(did).saturating_sub(pt_before);
            if actual_added < WORST_CASE_SLPT_GRANT_PT_FRAMES {
                domains.credit_frames(dom, WORST_CASE_SLPT_GRANT_PT_FRAMES - actual_added);
            }
            return Err(err);
        }
    };
    let actual_added = iommu::domain_slpt_frame_count(did)
        .saturating_sub(pt_before)
        .max(map_pt);
    if actual_added < WORST_CASE_SLPT_GRANT_PT_FRAMES {
        domains.credit_frames(dom, WORST_CASE_SLPT_GRANT_PT_FRAMES - actual_added);
    }
    Ok(Some(iova))
}

fn negotiate_virtio_common_cfg(
    cva: u64,
    req: &IoQueueSetupReq,
) -> Result<(u8, u64), SyscallStatus> {
    let mut status = VIRTIO_STATUS_ACK;
    common_write8(cva, COMMON_DEVICE_STATUS, status);
    status |= VIRTIO_STATUS_DRIVER;
    common_write8(cva, COMMON_DEVICE_STATUS, status);

    common_write32(cva, COMMON_DEV_FEAT_SEL, 0);
    let lo = common_read32(cva, COMMON_DEV_FEAT);
    common_write32(cva, COMMON_DEV_FEAT_SEL, 1);
    let hi = common_read32(cva, COMMON_DEV_FEAT);
    let dev_feats = (u64::from(hi) << 32) | u64::from(lo);

    if (dev_feats & VIRTIO_F_VERSION_1) == 0 {
        common_write8(cva, COMMON_DEVICE_STATUS, status | VIRTIO_STATUS_FAILED);
        return Err(SyscallStatus::PermissionDenied);
    }

    let mut allow_mask = KERNEL_SAFE_BASE_FEATURES & !VIRTIO_RING_F_INDIRECT_DESC;
    if iommu::is_active() {
        allow_mask |= VIRTIO_F_ACCESS_PLATFORM;
    } else {
        allow_mask &= !VIRTIO_F_ACCESS_PLATFORM;
    }
    let mut desired = (req.requested_features | VIRTIO_F_VERSION_1) & allow_mask;
    if iommu::is_active() && (dev_feats & VIRTIO_F_ACCESS_PLATFORM) != 0 {
        desired |= VIRTIO_F_ACCESS_PLATFORM;
    }
    let negotiated = dev_feats & desired;

    common_write32(cva, COMMON_DRV_FEAT_SEL, 0);
    let neg_lo = u32::try_from(negotiated & 0xFFFF_FFFF).unwrap_or(0);
    let neg_hi = u32::try_from(negotiated >> 32).unwrap_or(0);
    common_write32(cva, COMMON_DRV_FEAT, neg_lo);
    common_write32(cva, COMMON_DRV_FEAT_SEL, 1);
    common_write32(cva, COMMON_DRV_FEAT, neg_hi);

    status |= VIRTIO_STATUS_FEATURES_OK;
    common_write8(cva, COMMON_DEVICE_STATUS, status);
    fence(Ordering::SeqCst);
    if (common_read8(cva, COMMON_DEVICE_STATUS) & VIRTIO_STATUS_FEATURES_OK) == 0 {
        common_write8(cva, COMMON_DEVICE_STATUS, status | VIRTIO_STATUS_FAILED);
        return Err(SyscallStatus::InvalidArgument);
    }
    if common_read16(cva, COMMON_NUM_QUEUES) < req.queue_count {
        common_write8(cva, COMMON_DEVICE_STATUS, status | VIRTIO_STATUS_FAILED);
        return Err(SyscallStatus::InvalidArgument);
    }
    Ok((status, negotiated))
}

struct ProgramVqsConfig<'a> {
    bdf: PciBdf,
    pid: ProcessId,
    dom: DomainHandle,
    cva: u64,
    req: &'a IoQueueSetupReq,
    max_desc_grant: u16,
    auto_msix: bool,
    iommu_domain_id: Option<u16>,
}

fn program_kernel_vqs(
    cfg: &ProgramVqsConfig<'_>,
    domains: &mut DomainTable,
    hw: (&'static FrameAllocator, &mut DeferredIoReclaim),
    queues: &mut [Option<AllocVqFrames>; MAX_IO_QUEUES_PER_DEV],
    actual_queue_sizes: &mut [u16; MAX_IO_QUEUES_PER_DEV],
) -> Result<(), SyscallStatus> {
    const WORST_CASE_VQ_SLPT_PT_FRAMES: u32 = 9;
    let (frame_alloc, deferred_io) = hw;
    let grant_cap = cfg.max_desc_grant.min(MAX_IO_QUEUE_SIZE);
    let owner_tag = u32::try_from(cfg.pid.get()).unwrap_or(u32::MAX);

    for q_idx in 0..cfg.req.queue_count {
        common_write16(cfg.cva, COMMON_QUEUE_SELECT, q_idx);
        let hw_max = common_read16(cfg.cva, COMMON_QUEUE_SIZE);
        let req_sz = if cfg.req.queue_sizes[q_idx as usize] == 0 {
            grant_cap
        } else {
            cfg.req.queue_sizes[q_idx as usize].min(grant_cap)
        };
        let actual_sz =
            largest_pow2_le(req_sz.min(hw_max)).ok_or(SyscallStatus::InvalidArgument)?;
        let notify_off = common_read16(cfg.cva, COMMON_QUEUE_NOTIFY_OFF);
        let slpt_pre = if cfg.iommu_domain_id.is_some() {
            WORST_CASE_VQ_SLPT_PT_FRAMES
        } else {
            0
        };
        domains
            .charge_frames(cfg.dom, 3 + slpt_pre)
            .map_err(halos_cap::CapError::to_syscall_status)?;

        let (vq, pt_added) = match AllocVqFrames::alloc(AllocVqParams {
            bdf: cfg.bdf,
            dom: cfg.dom,
            queue_size: actual_sz,
            notify_off,
            iommu_domain_id: cfg.iommu_domain_id,
            owner_tag,
            frame_alloc,
            deferred_io,
        }) {
            Ok(pair) => pair,
            Err(err) => {
                let credit_now = 3u32
                    .saturating_sub(err.deferred_vring_frames)
                    .saturating_add(slpt_pre.saturating_sub(err.slpt_pt_added));
                if credit_now > 0 {
                    domains.credit_frames(cfg.dom, credit_now);
                }
                return Err(err.status);
            }
        };
        if pt_added < slpt_pre {
            domains.credit_frames(cfg.dom, slpt_pre - pt_added);
        }

        common_write16(cfg.cva, COMMON_QUEUE_SIZE, actual_sz);
        if cfg.auto_msix {
            common_write16(cfg.cva, COMMON_QUEUE_MSIX_VEC, q_idx);
        }
        common_write64(cfg.cva, COMMON_QUEUE_DESC_LO, vq.desc_dev_addr);
        common_write64(cfg.cva, COMMON_QUEUE_DRIVER_LO, vq.avail_dev_addr);
        common_write64(cfg.cva, COMMON_QUEUE_DEVICE_LO, vq.used_dev_addr);
        fence(Ordering::SeqCst);
        common_write16(cfg.cva, COMMON_QUEUE_ENABLE, 1);

        actual_queue_sizes[q_idx as usize] = actual_sz;
        queues[q_idx as usize] = Some(vq);
    }
    Ok(())
}

fn rollback_setup_failure(
    bdf: PciBdf,
    dom: DomainHandle,
    iommu_domain_id: Option<u16>,
    pool_region_id: RegionId,
    queues: [Option<AllocVqFrames>; MAX_IO_QUEUES_PER_DEV],
    mem: &mut ProcessMemory<X86PublishedRoot>,
    hw: (&mut X86PageMapper, &FrameAllocator, &mut DeferredIoReclaim),
) {
    let (mapper, frame_alloc, deferred_io) = hw;
    let _ = irq::unbind_all_for_bdf(bdf);
    let hw_reset_ok = pci::reset_device(bdf, false);
    let detached_iommu = if iommu_domain_id.is_some() {
        iommu::detach_device_domain_phase1(bdf)
    } else {
        None
    };
    let reset_ok = detached_iommu.is_some() || hw_reset_ok;
    if let Some(detached) = detached_iommu {
        deferred_io.push_detached_domain(dom, detached);
    }
    let mut vring_chain = OwnedFrameChain::empty(FrameState::IoQueuePool);
    for q in queues.into_iter().flatten() {
        q.link_into_chain(&mut vring_chain, frame_alloc);
    }
    if !vring_chain.is_empty() {
        if reset_ok {
            frame_alloc.transition_frame_chain_state(
                &mut vring_chain,
                FrameState::IoQueuePool,
                FrameState::UserRam,
            );
            deferred_io.push_dma_chain(dom, vring_chain, frame_alloc);
        } else {
            frame_alloc.transition_frame_chain_state(
                &mut vring_chain,
                FrameState::IoQueuePool,
                FrameState::VmmResetQuarantined,
            );
            let _ = vring_chain.leak_quarantined();
        }
    }
    if let Some(mut detached_reg) = mem.detach_region(pool_region_id) {
        if let Ok(Some((pcid, ever))) =
            mapper.unmap_published_range_deferred(&mut mem.space.root, detached_reg.pages)
        {
            deferred_io.push_shootdown(pcid, ever);
        }
        if let Some(mut c) = detached_reg.take_frames() {
            let count = c.len();
            if reset_ok {
                frame_alloc.transition_frame_chain_state(
                    &mut c,
                    FrameState::IoQueuePool,
                    FrameState::UserRam,
                );
                mem.record_credited_frames(count);
                deferred_io.push_dma_chain(dom, c, frame_alloc);
            } else {
                frame_alloc.transition_frame_chain_state(
                    &mut c,
                    FrameState::IoQueuePool,
                    FrameState::VmmResetQuarantined,
                );
                let _ = c.leak_quarantined();
            }
        }
    }
}

struct InstalledIoQueueSlot {
    bdf: PciBdf,
    pid: ProcessId,
    epoch: Epoch,
    dom: DomainHandle,
    grant_epoch: NonZeroEpoch,
    vc: VirtioPciCaps,
    pool_bytes_u32: u32,
    pool_pages: usize,
    pool_frames: [PhysFrameId; MAX_IO_QUEUE_POOL_PAGES],
    pool_iova_base: Option<IoVa>,
    iommu_domain_id: Option<u16>,
    queue_count: u16,
    queues: [Option<AllocVqFrames>; MAX_IO_QUEUES_PER_DEV],
}

fn commit_io_queue_slot(
    slot_data: InstalledIoQueueSlot,
) -> Result<(), [Option<AllocVqFrames>; MAX_IO_QUEUES_PER_DEV]> {
    let mut table = IO_QUEUE_TABLE.lock();
    let Some(slot_idx) = table.alloc_idx() else {
        return Err(slot_data.queues);
    };
    let dst = &mut table.slots[slot_idx];
    dst.active = true;
    dst.bdf = slot_data.bdf;
    dst.owner_pid = Some(slot_data.pid);
    dst.owner_epoch = slot_data.epoch;
    dst.owner_domain = Some(slot_data.dom);
    dst.grant_epoch = slot_data.grant_epoch;
    dst.virtio = Some(slot_data.vc);
    dst.pool_byte_len = slot_data.pool_bytes_u32;
    dst.pool_page_count = slot_data.pool_pages;
    dst.pool_frames = slot_data.pool_frames;
    dst.pool_iova_base = slot_data.pool_iova_base;
    dst.iommu_domain_id = slot_data.iommu_domain_id;
    dst.queue_count = slot_data.queue_count;
    for (i, q_opt) in slot_data.queues.into_iter().enumerate() {
        if let Some(alloc) = q_opt {
            dst.queues[i].install_in_place(alloc);
        }
    }
    Ok(())
}

struct ConfigureIoQueueState<'a> {
    iommu_domain_id: &'a mut Option<u16>,
    pool_iova_base: &'a mut Option<IoVa>,
    queues: &'a mut [Option<AllocVqFrames>; MAX_IO_QUEUES_PER_DEV],
    mapper: &'a X86PageMapper,
    frame_alloc: &'static FrameAllocator,
    deferred_io: &'a mut DeferredIoReclaim,
}

fn configure_device_and_write_info(
    owner: (ProcessId, Epoch, PciBdf, u16),
    pool_meta: (u64, u32, RegionId, &[PhysFrameId]),
    req: &IoQueueSetupReq,
    dev_caps: (&pci::PciFunctionDesc, VirtioPciCaps, u64),
    notify_ep_resolved: Option<(EndpointHandle, EndpointId)>,
    mem_dom: (&ProcessMemory<X86PublishedRoot>, &mut DomainTable),
    state: &mut ConfigureIoQueueState<'_>,
) -> Result<(), SyscallStatus> {
    let (pid, epoch, bdf, max_desc_grant) = owner;
    let (pool_user_va, pool_bytes_u32, pool_region_id, pool_frames) = pool_meta;
    let (desc, vc, out_ptr) = dev_caps;
    let (mem, domains) = mem_dom;
    let dom = mem.domain;

    *state.pool_iova_base = attach_ioqueue_iommu_pool(
        bdf,
        pid,
        dom,
        pool_frames,
        domains,
        state.frame_alloc,
        state.iommu_domain_id,
    )?;
    let cva = vc.kernel_common_va;
    let (mut status, negotiated) = negotiate_virtio_common_cfg(cva, req)?;

    let auto_msix = if let Some((ep_h, ep_id)) = notify_ep_resolved {
        for q_idx in 0..req.queue_count {
            let q_u8 = u8::try_from(q_idx).unwrap_or(0);
            let _ = irq::bind_irq(bdf, q_idx, (pid, epoch), (ep_h, ep_id, q_u8))?;
        }
        desc.msix.is_some()
    } else {
        false
    };

    let mut actual_queue_sizes = [0u16; MAX_IO_QUEUES_PER_DEV];
    program_kernel_vqs(
        &ProgramVqsConfig {
            bdf,
            pid,
            dom,
            cva,
            req,
            max_desc_grant,
            auto_msix,
            iommu_domain_id: *state.iommu_domain_id,
        },
        domains,
        (state.frame_alloc, state.deferred_io),
        state.queues,
        &mut actual_queue_sizes,
    )?;

    let info = IoQueueSetupInfo {
        negotiated_features: negotiated,
        pool_user_va,
        pool_byte_len: pool_bytes_u32,
        pool_region_id: u32::from(pool_region_id.0),
        actual_queue_sizes,
    };
    let mut out_wire = [0u8; IO_QUEUE_SETUP_INFO_WIRE_SIZE];
    info.encode_to_slice(&mut out_wire)
        .map_err(|_| SyscallStatus::InvalidArgument)?;
    let out_slice =
        validate_io_user_write(mem, state.mapper, out_ptr, IO_QUEUE_SETUP_INFO_WIRE_SIZE)?;
    uaccess::copy_to_validated(&out_slice, &out_wire)
        .map_err(|_| SyscallStatus::InvalidArgument)?;

    status |= VIRTIO_STATUS_DRIVER_OK;
    common_write8(cva, COMMON_DEVICE_STATUS, status);
    fence(Ordering::SeqCst);
    if !pci::set_bus_master(bdf, true) {
        return Err(SyscallStatus::InvalidState);
    }
    Ok(())
}

fn attach_ioqueue_pool_region(
    epoch: Epoch,
    bdf: PciBdf,
    range: PageRange,
    pool_chain: OwnedFrameChain,
    mem: &mut ProcessMemory<X86PublishedRoot>,
    hw: (&mut X86PageMapper, &FrameAllocator, &mut DeferredIoReclaim),
) -> Result<RegionId, SyscallStatus> {
    let (mapper, frame_alloc, deferred_io) = hw;
    let dom = mem.domain;
    let pool_region = Region::new_io_queue_pool(RegionId(0), epoch, range, bdf, pool_chain);
    match mem.attach_region(pool_region) {
        Ok(id) => Ok(id),
        Err((_, mut reg)) => {
            if let Ok(Some((pcid, ever))) =
                mapper.unmap_published_range_deferred(&mut mem.space.root, range)
            {
                deferred_io.push_shootdown(pcid, ever);
            }
            if let Some(mut c) = reg.take_frames() {
                let count = c.len();
                frame_alloc.transition_frame_chain_state(
                    &mut c,
                    FrameState::IoQueuePool,
                    FrameState::UserRam,
                );
                mem.record_credited_frames(count);
                deferred_io.push_dma_chain(dom, c, frame_alloc);
            }
            Err(SyscallStatus::CapacityExceeded)
        }
    }
}

/// Execute `cap_invoke::IO_QUEUE_SETUP (0x16)` (`IOMMU-IO-SPEC §4.2, §6.2–§6.3`, `QA-028 §4`).
pub fn setup_io_queue(
    owner: (ProcessId, Epoch, PciBdf, u16, NonZeroEpoch),
    user_ptrs: (u64, usize, u64, usize),
    notify_ep_resolved: Option<(EndpointHandle, EndpointId)>,
    mem: &mut ProcessMemory<X86PublishedRoot>,
    domains: &mut DomainTable,
    hw: (&mut X86PageMapper, &'static FrameAllocator, &mut DeferredIoReclaim),
) -> Result<u64, SyscallStatus> {
    let (pid, epoch, bdf, max_desc_grant, grant_epoch) = owner;
    let (_, _, out_ptr, _) = user_ptrs;
    let (mapper, frame_alloc, deferred_io) = hw;

    let (req, desc, vc) =
        validate_setup_request(bdf, grant_epoch, user_ptrs, notify_ep_resolved, mem, mapper)?;

    let pool_pages = req.pool_pages as usize;
    let pool_bytes = pool_pages * FRAME_SIZE;
    let pool_bytes_u32 = u32::try_from(pool_bytes).map_err(|_| SyscallStatus::InvalidArgument)?;
    let range = mem
        .reserve_non_overlapping(pool_bytes)
        .ok_or(SyscallStatus::OutOfMemory)?;
    let pool_user_va = range.start.as_usize() as u64;
    let dom = mem.domain;

    if !pci::reset_device(bdf, false) {
        return Err(SyscallStatus::InvalidState);
    }

    let mut pool_frames = [PhysFrameId(0); MAX_IO_QUEUE_POOL_PAGES];
    let pool_chain = alloc_and_map_pool_pages(
        pid,
        range,
        pool_pages,
        &mut pool_frames,
        mem,
        domains,
        (mapper, frame_alloc, deferred_io),
    )?;
    let pool_region_id = attach_ioqueue_pool_region(
        epoch,
        bdf,
        range,
        pool_chain,
        mem,
        (mapper, frame_alloc, deferred_io),
    )?;

    let mut iommu_domain_id: Option<u16> = None;
    let mut pool_iova_base: Option<IoVa> = None;
    let mut queues: [Option<AllocVqFrames>; MAX_IO_QUEUES_PER_DEV] =
        [const { None }; MAX_IO_QUEUES_PER_DEV];

    let mut cfg_state = ConfigureIoQueueState {
        iommu_domain_id: &mut iommu_domain_id,
        pool_iova_base: &mut pool_iova_base,
        queues: &mut queues,
        mapper,
        frame_alloc,
        deferred_io,
    };
    let cfg_res = configure_device_and_write_info(
        (pid, epoch, bdf, max_desc_grant),
        (
            pool_user_va,
            pool_bytes_u32,
            pool_region_id,
            &pool_frames[..pool_pages],
        ),
        &req,
        (&desc, vc, out_ptr),
        notify_ep_resolved,
        (mem, domains),
        &mut cfg_state,
    );
    if let Err(err) = cfg_res {
        rollback_setup_failure(
            bdf,
            dom,
            iommu_domain_id,
            pool_region_id,
            queues,
            mem,
            (mapper, frame_alloc, deferred_io),
        );
        return Err(err);
    }

    let slot_data = InstalledIoQueueSlot {
        bdf,
        pid,
        epoch,
        dom,
        grant_epoch,
        vc,
        pool_bytes_u32,
        pool_pages,
        pool_frames,
        pool_iova_base,
        iommu_domain_id,
        queue_count: req.queue_count,
        queues,
    };
    if let Err(returned_queues) = commit_io_queue_slot(slot_data) {
        rollback_setup_failure(
            bdf,
            dom,
            iommu_domain_id,
            pool_region_id,
            returned_queues,
            mem,
            (mapper, frame_alloc, deferred_io),
        );
        return Err(SyscallStatus::CapacityExceeded);
    }

    Ok(pool_user_va)
}

fn decode_submit_chains(
    chains_ptr: u64,
    chain_count: usize,
    parsed_chains: &mut [IoQueueChainWire; MAX_IO_QUEUE_SUBMIT_CHAINS],
    mem: &ProcessMemory<X86PublishedRoot>,
    mapper: &X86PageMapper,
) -> Result<(), SyscallStatus> {
    let mut cur_va = chains_ptr;
    for dst_chain in parsed_chains.iter_mut().take(chain_count) {
        let hdr_slice =
            validate_io_user_read(mem, mapper, cur_va, IO_QUEUE_CHAIN_HEADER_WIRE_SIZE)?;
        let mut hdr_buf = [0u8; IO_QUEUE_CHAIN_HEADER_WIRE_SIZE];
        uaccess::copy_from_validated(&hdr_slice, &mut hdr_buf)
            .map_err(|_| SyscallStatus::InvalidArgument)?;
        let hdr = IoQueueChainHeader::decode_exact(&hdr_buf)
            .map_err(|_| SyscallStatus::InvalidArgument)?;
        let seg_count = usize::from(hdr.seg_count);
        if seg_count == 0 || seg_count > MAX_IO_QUEUE_CHAIN_SEGS {
            return Err(SyscallStatus::InvalidArgument);
        }
        let segs_bytes = seg_count * 12;
        let seg_va = cur_va
            .checked_add(IO_QUEUE_CHAIN_HEADER_WIRE_SIZE as u64)
            .ok_or(SyscallStatus::InvalidArgument)?;
        let seg_slice = validate_io_user_read(mem, mapper, seg_va, segs_bytes)?;
        let mut seg_buf = [0u8; MAX_IO_QUEUE_CHAIN_SEGS * 12];
        uaccess::copy_from_validated(&seg_slice, &mut seg_buf[..segs_bytes])
            .map_err(|_| SyscallStatus::InvalidArgument)?;
        let mut r = WireReader::new(&seg_buf[..segs_bytes]);
        let mut segs = [IoQueueBufSeg::default(); MAX_IO_QUEUE_CHAIN_SEGS];
        for seg in &mut segs[..seg_count] {
            *seg = IoQueueBufSeg::decode(&mut r).map_err(|_| SyscallStatus::InvalidArgument)?;
        }
        *dst_chain = IoQueueChainWire { header: hdr, segs };
        cur_va = seg_va
            .checked_add(segs_bytes as u64)
            .ok_or(SyscallStatus::InvalidArgument)?;
    }
    Ok(())
}

fn count_submit_descriptors(
    chains: &[IoQueueChainWire],
    pool_len: u32,
    has_iova: bool,
) -> Result<usize, SyscallStatus> {
    let mut total = 0usize;
    for chain in chains {
        let segs = chain.active_segs().ok_or(SyscallStatus::InvalidArgument)?;
        for seg in segs {
            if seg.byte_len == 0 {
                return Err(SyscallStatus::InvalidArgument);
            }
            let end = seg
                .pool_offset
                .checked_add(seg.byte_len)
                .ok_or(SyscallStatus::InvalidArgument)?;
            if end > pool_len {
                return Err(SyscallStatus::PermissionDenied);
            }
            if seg.buf_flags != IO_BUF_FLAG_DEV_READ && seg.buf_flags != IO_BUF_FLAG_DEV_WRITE {
                return Err(SyscallStatus::InvalidArgument);
            }
            if has_iova {
                total += 1;
            } else {
                let first_pg = (seg.pool_offset as usize) / FRAME_SIZE;
                let last_pg = ((end - 1) as usize) / FRAME_SIZE;
                total += (last_pg - first_pg) + 1;
            }
        }
    }
    Ok(total)
}

fn push_submit_chain(
    vq: &mut KernelSplitVq,
    chain: &IoQueueChainWire,
    pool_iova: Option<IoVa>,
    pool_frames: &[PhysFrameId],
    pool_page_count: usize,
) -> Result<(), SyscallStatus> {
    let segs = chain.active_segs().ok_or(SyscallStatus::InvalidArgument)?;
    let mut flat_descs = [(0u64, 0u32, false); 32];
    let mut flat_len = 0usize;

    for seg in segs {
        let dev_write = seg.buf_flags == IO_BUF_FLAG_DEV_WRITE;
        if let Some(iova_base) = pool_iova {
            if flat_len >= flat_descs.len() {
                return Err(SyscallStatus::CapacityExceeded);
            }
            flat_descs[flat_len] = (
                iova_base.0 + u64::from(seg.pool_offset),
                seg.byte_len,
                dev_write,
            );
            flat_len += 1;
        } else {
            let mut rem = seg.byte_len as usize;
            let mut off = seg.pool_offset as usize;
            while rem > 0 {
                if flat_len >= flat_descs.len() {
                    return Err(SyscallStatus::CapacityExceeded);
                }
                let pg_idx = off / FRAME_SIZE;
                let pg_off = off % FRAME_SIZE;
                if pg_idx >= pool_page_count {
                    return Err(SyscallStatus::PermissionDenied);
                }
                let chunk = rem.min(FRAME_SIZE - pg_off);
                let chunk_u32 =
                    u32::try_from(chunk).map_err(|_| SyscallStatus::InvalidArgument)?;
                let phys = pool_frames[pg_idx].byte_addr() + (pg_off as u64);
                flat_descs[flat_len] = (phys, chunk_u32, dev_write);
                flat_len += 1;
                off += chunk;
                rem -= chunk;
            }
        }
    }
    vq.push_chain(chain.header.req_cookie, &flat_descs[..flat_len])
}

/// Execute `cap_invoke::IO_QUEUE_SUBMIT (0x17)` (`IOMMU-IO-SPEC §4.2, §6.2–§6.3`).
pub fn submit_io_queue(
    owner: (ProcessId, Epoch, PciBdf, NonZeroEpoch),
    args: (u64, u64, u64, u64),
    mem: &ProcessMemory<X86PublishedRoot>,
    mapper: &X86PageMapper,
) -> Result<u64, SyscallStatus> {
    let (pid, epoch, bdf, grant_epoch) = owner;
    let (queue_idx_raw, chains_ptr, chain_count_raw, flags) = args;

    if (flags & !IO_SUBMIT_FLAG_NO_DOORBELL) != 0 {
        return Err(SyscallStatus::InvalidArgument);
    }
    let queue_idx = u16::try_from(queue_idx_raw).map_err(|_| SyscallStatus::InvalidArgument)?;
    let chain_count =
        usize::try_from(chain_count_raw).map_err(|_| SyscallStatus::InvalidArgument)?;
    if chain_count == 0 || chain_count > MAX_IO_QUEUE_SUBMIT_CHAINS {
        return Err(SyscallStatus::InvalidArgument);
    }

    let mut parsed_chains = [IoQueueChainWire {
        header: IoQueueChainHeader::default(),
        segs: [IoQueueBufSeg::default(); MAX_IO_QUEUE_CHAIN_SEGS],
    }; MAX_IO_QUEUE_SUBMIT_CHAINS];
    decode_submit_chains(chains_ptr, chain_count, &mut parsed_chains, mem, mapper)?;

    let mut table = IO_QUEUE_TABLE.lock();
    let idx = table
        .find_idx_by_bdf(bdf)
        .ok_or(SyscallStatus::InvalidState)?;
    let dev = &mut table.slots[idx];
    if dev.owner_pid != Some(pid) || dev.owner_epoch != epoch || dev.grant_epoch != grant_epoch {
        return Err(SyscallStatus::PermissionDenied);
    }
    if queue_idx >= dev.queue_count {
        return Err(SyscallStatus::InvalidArgument);
    }
    let vc = dev.virtio.ok_or(SyscallStatus::InvalidState)?;
    let pool_len = dev.pool_byte_len;
    let pool_iova = dev.pool_iova_base;
    let pool_frames = dev.pool_frames;
    let pool_page_count = dev.pool_page_count;
    let notify_va = vc.kernel_notify_va;
    let notify_mult = vc.notify_off_multiplier;

    let total_descs_needed =
        count_submit_descriptors(&parsed_chains[..chain_count], pool_len, pool_iova.is_some())?;

    let vq = &mut dev.queues[queue_idx as usize];
    if !vq.active {
        return Err(SyscallStatus::InvalidState);
    }
    if total_descs_needed > (vq.num_free as usize) {
        return Err(SyscallStatus::CapacityExceeded);
    }

    for chain in &parsed_chains[..chain_count] {
        push_submit_chain(vq, chain, pool_iova, &pool_frames, pool_page_count)?;
    }

    // Ring supervisor `NOTIFY_CFG` doorbell unless `IO_SUBMIT_FLAG_NO_DOORBELL` is set.
    if (flags & IO_SUBMIT_FLAG_NO_DOORBELL) == 0 {
        let doorbell = usize::try_from(notify_va)
            .unwrap_or(0)
            .wrapping_add((vq.notify_off as usize) * (notify_mult as usize));
        fence(Ordering::SeqCst);
        // SAFETY: `notify_va + notify_off * notify_off_multiplier` points to the kernel-mapped
        // VirtIO MMIO doorbell register verified at PCI capability discovery.
        unsafe {
            ptr::write_volatile(doorbell as *mut u16, queue_idx);
        }
    }

    Ok(chain_count as u64)
}

/// Execute `cap_invoke::IO_QUEUE_COMPLETE (0x18)` (`IOMMU-IO-SPEC §6.2–§6.3`).
pub fn complete_io_queue(
    owner: (ProcessId, Epoch, PciBdf, NonZeroEpoch),
    args: (u64, u64, u64),
    mem: &ProcessMemory<X86PublishedRoot>,
    mapper: &X86PageMapper,
) -> Result<u64, SyscallStatus> {
    let (pid, epoch, bdf, grant_epoch) = owner;
    let (queue_idx_raw, out_cqe_ptr, max_cqes_raw) = args;
    let queue_idx = u16::try_from(queue_idx_raw).map_err(|_| SyscallStatus::InvalidArgument)?;
    let max_cqes = usize::try_from(max_cqes_raw).map_err(|_| SyscallStatus::InvalidArgument)?;
    if max_cqes == 0 || max_cqes > MAX_IO_QUEUE_CQE_BATCH {
        return Err(SyscallStatus::InvalidArgument);
    }
    let out_bytes = max_cqes * IO_QUEUE_CQE_WIRE_SIZE;
    let out_slice = validate_io_user_write(mem, mapper, out_cqe_ptr, out_bytes)?;

    let mut cqes = [IoQueueCqe::default(); MAX_IO_QUEUE_CQE_BATCH];
    let drained = {
        let mut table = IO_QUEUE_TABLE.lock();
        let idx = table
            .find_idx_by_bdf(bdf)
            .ok_or(SyscallStatus::InvalidState)?;
        let dev = &mut table.slots[idx];
        if dev.owner_pid != Some(pid) || dev.owner_epoch != epoch || dev.grant_epoch != grant_epoch
        {
            return Err(SyscallStatus::PermissionDenied);
        }
        if queue_idx >= dev.queue_count {
            return Err(SyscallStatus::InvalidArgument);
        }
        let vq = &mut dev.queues[queue_idx as usize];
        if !vq.active {
            return Err(SyscallStatus::InvalidState);
        }
        let mut n = 0usize;
        while n < max_cqes {
            match vq.pop_used() {
                Some(cqe) => {
                    cqes[n] = cqe;
                    n += 1;
                }
                None => break,
            }
        }
        n
    };

    if drained > 0 {
        let mut wire = [0u8; MAX_IO_QUEUE_CQE_BATCH * IO_QUEUE_CQE_WIRE_SIZE];
        let mut w = WireWriter::new(&mut wire[..drained * IO_QUEUE_CQE_WIRE_SIZE]);
        for cqe in &cqes[..drained] {
            cqe.encode(&mut w).map_err(|_| SyscallStatus::InvalidArgument)?;
        }
        uaccess::copy_to_validated_at(&out_slice, 0, w.written())
            .map_err(|_| SyscallStatus::InvalidArgument)?;
    }

    Ok(drained as u64)
}

/// Detachment outcome returned by [`halt_and_detach_by_grant`] and [`halt_and_detach_for_process`].
///
/// Strictly lock-safe under `KERNEL_STATE` (`IF = 0`; `MF-6`): never executes
/// synchronous QI / Command-Buffer wait spins inline; returns any `UserRam`-transitioned
/// kernel vring chain and [`iommu::DetachedIommuDomain`] for strictly ordered outside-lock
/// reclamation (`flush_and_free_outside_lock` FIRST, then vring & `IoQueuePool` RAM frees).
pub struct IoQueueDetachOutcome {
    pub reset: IoResetRecord,
    pub vring_chain: Option<(DomainHandle, OwnedFrameChain)>,
    pub detached_iommu: Option<(DomainHandle, iommu::DetachedIommuDomain)>,
}

struct ExtractedIoQueueSlot {
    bdf: PciBdf,
    owner_pid: ProcessId,
    owner_epoch: Epoch,
    owner_domain: DomainHandle,
    iommu_domain_id: Option<u16>,
    vq_triples: [Option<(OwnedPhysFrame, OwnedPhysFrame, OwnedPhysFrame)>; MAX_IO_QUEUES_PER_DEV],
}

fn extract_slot_in_place(slot: &mut IoQueueDeviceSlot) -> Option<ExtractedIoQueueSlot> {
    slot.active = false;
    let mut triples: [Option<(OwnedPhysFrame, OwnedPhysFrame, OwnedPhysFrame)>;
        MAX_IO_QUEUES_PER_DEV] = [const { None }; MAX_IO_QUEUES_PER_DEV];
    for (i, q) in slot.queues.iter_mut().enumerate() {
        if q.active {
            triples[i] = q.take_frames();
        }
    }
    let bdf = slot.bdf;
    let owner_pid = slot.owner_pid.take();
    let owner_epoch = slot.owner_epoch;
    let owner_domain = slot.owner_domain.take();
    let iommu_domain_id = slot.iommu_domain_id;
    slot.virtio = None;
    slot.grant_epoch = NonZeroEpoch::INITIAL;
    slot.iommu_domain_id = None;
    slot.pool_iova_base = None;
    slot.queue_count = 0;
    Some(ExtractedIoQueueSlot {
        bdf,
        owner_pid: owner_pid?,
        owner_epoch,
        owner_domain: owner_domain?,
        iommu_domain_id,
        vq_triples: triples,
    })
}

fn finalize_extracted_slot(
    mut ext: ExtractedIoQueueSlot,
    frame_alloc: &FrameAllocator,
) -> IoQueueDetachOutcome {
    let _ = irq::unbind_all_for_bdf(ext.bdf);
    pci::quiesce_interrupts(ext.bdf);
    let hw_reset_ok = pci::reset_device(ext.bdf, false);

    // MF-6: Phase-1 Context Entry / DTE clear only (ZERO QI/Command-Buffer wait spin under
    // `KERNEL_STATE`). `DeferredIoReclaim::reclaim_outside_lock` flushes IOTLB + frees SLPT
    // strictly BEFORE freeing `vring_chain` and `IoQueuePool` frames!
    let detached_iommu = if ext.iommu_domain_id.is_some() {
        iommu::detach_device_domain_phase1(ext.bdf).map(|d| (ext.owner_domain, d))
    } else {
        None
    };

    let safe_to_free = detached_iommu.is_some() || hw_reset_ok;
    let mut chain = OwnedFrameChain::empty(FrameState::IoQueuePool);
    for triple_slot in &mut ext.vq_triples {
        if let Some((d, a, u)) = triple_slot.take() {
            frame_alloc.link_frame_chain(&mut chain, d, 0);
            frame_alloc.link_frame_chain(&mut chain, a, 0);
            frame_alloc.link_frame_chain(&mut chain, u, 0);
        }
    }
    let vring_chain = if chain.is_empty() {
        None
    } else if safe_to_free {
        frame_alloc.transition_frame_chain_state(
            &mut chain,
            FrameState::IoQueuePool,
            FrameState::UserRam,
        );
        Some((ext.owner_domain, chain))
    } else {
        frame_alloc.transition_frame_chain_state(
            &mut chain,
            FrameState::IoQueuePool,
            FrameState::VmmResetQuarantined,
        );
        let _ = chain.leak_quarantined();
        None
    };

    IoQueueDetachOutcome {
        reset: IoResetRecord {
            bdf: ext.bdf,
            pid: ext.owner_pid,
            epoch: ext.owner_epoch,
            reset_ok: safe_to_free,
            is_io_queue: true,
        },
        vring_chain,
        detached_iommu,
    }
}

/// Generation-bound Phase-1 quiesce (`NEW-MF-1` / `MF-6`): unbinds IRQs, clears
/// `BUS_MASTER = 0`, resets `VirtIO` hardware, and clears IOMMU Context Entry
/// STRICTLY iff an active `IO_QUEUE_TABLE` slot matches BOTH `bdf` AND `grant_epoch`.
///
/// If no active slot matches `(bdf, grant_epoch)` (unactivated grant, already detached
/// by `pre_halt_process_io`, or unwound duplicate mint), returns `None` immediately as
/// a pure O(1) NO-OP without touching hardware or any active owner!
pub fn halt_and_detach_by_grant(
    bdf: PciBdf,
    grant_epoch: NonZeroEpoch,
    frame_alloc: &FrameAllocator,
) -> Option<IoQueueDetachOutcome> {
    let ext = {
        let mut table = IO_QUEUE_TABLE.lock();
        let idx = table.find_idx_by_bdf_and_grant(bdf, grant_epoch)?;
        extract_slot_in_place(&mut table.slots[idx])?
    };
    Some(finalize_extracted_slot(ext, frame_alloc))
}

/// Phase-1 quiesce every active `IO_QUEUE_TABLE` entry owned by `(pid, epoch)`,
/// extracting one slot at a time so Ring-0 stack usage stays O(1) (`MF-5` / `NEW-MF-2`).
pub fn halt_and_detach_for_process(
    pid: ProcessId,
    epoch: Epoch,
    frame_alloc: &FrameAllocator,
    mut on_outcome: impl FnMut(IoQueueDetachOutcome),
) {
    for _ in 0..MAX_IO_QUEUE_DEVICES {
        let ext = {
            let mut table = IO_QUEUE_TABLE.lock();
            let Some(idx) = table
                .slots
                .iter()
                .position(|s| s.active && s.owner_pid == Some(pid) && s.owner_epoch == epoch)
            else {
                break;
            };
            extract_slot_in_place(&mut table.slots[idx])
        };
        if let Some(ext) = ext {
            on_outcome(finalize_extracted_slot(ext, frame_alloc));
        }
    }
}

/// Returns `true` iff `bdf` currently has an active entry in `IO_QUEUE_TABLE`.
#[cfg(test)]
pub fn is_active_for_bdf(bdf: PciBdf) -> bool {
    IO_QUEUE_TABLE.lock().find_idx_by_bdf(bdf).is_some()
}
