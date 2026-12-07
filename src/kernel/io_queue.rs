//! Firecracker / vIOMMU-less MicroVM Kernel-Mediated Paravirtual `IoQueue`
//! Subsystem (`IOMMU-IO-SPEC-v0_6_0.md §4, §6.2–§6.3`, `QA-028 §4`).
//!
//! Confines VirtIO 1.2 `COMMON_CFG` and hardware Split Virtqueue descriptor rings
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
    fn alloc(params: AllocVqParams<'_>) -> Result<(Self, u32), AllocVqError> {
        let AllocVqParams {
            bdf,
            dom,
            queue_size,
            notify_off,
            iommu_domain_id,
            owner_tag,
            frame_alloc,
            deferred_io,
        } = params;
        let alloc_zero = || -> Result<OwnedPhysFrame, SyscallStatus> {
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
            unsafe {
                ptr::write_bytes(phys_to_virt(phys) as usize as *mut u8, 0, FRAME_SIZE);
            }
            Ok(f)
        };

        let desc_frame = alloc_zero().map_err(|status| AllocVqError {
            status,
            deferred_vring_frames: 0,
            slpt_pt_added: 0,
        })?;
        let avail_frame = match alloc_zero() {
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
        let used_frame = match alloc_zero() {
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

        let pt_before = iommu_domain_id.map_or(0, iommu::domain_slpt_frame_count);
        let (desc_dev_addr, avail_dev_addr, used_dev_addr) = if let Some(did) = iommu_domain_id {
            let (d_iova, _pt1) = match iommu::map_dma_grant(
                did,
                &[desc_frame.id()],
                DmaPerm::DevRead,
                owner_tag,
                frame_alloc,
            ) {
                Ok(pair) => pair,
                Err(status) => {
                    // None of the 3 vring frames was mapped into SLPT; safe to free immediately.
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
                    // MF-1: `desc_frame` IS already mapped in SLPT! Unmap phase-1 and defer
                    // its free strictly until AFTER hardware IOTLB invalidation outside lock!
                    if let Some((d_id, u_idx)) = iommu::unmap_dma_grant_phase1(bdf, d_iova, 1) {
                        deferred_io.push_iotlb_flush(d_id, u_idx);
                    }
                    let mut mapped = OwnedFrameChain::empty(FrameState::IoQueuePool);
                    frame_alloc.link_frame_chain(&mut mapped, desc_frame, owner_tag);
                    frame_alloc.transition_frame_chain_state(
                        &mut mapped,
                        FrameState::IoQueuePool,
                        FrameState::UserRam,
                    );
                    deferred_io.push_dma_chain(dom, mapped, frame_alloc);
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
                    // MF-1: Both `desc_frame` and `avail_frame` are mapped in SLPT! Unmap
                    // phase-1 and defer their frees strictly until AFTER IOTLB invalidation!
                    if let Some((d_id, u_idx)) = iommu::unmap_dma_grant_phase1(bdf, d_iova, 1) {
                        deferred_io.push_iotlb_flush(d_id, u_idx);
                    }
                    if let Some((d_id, u_idx)) = iommu::unmap_dma_grant_phase1(bdf, a_iova, 1) {
                        deferred_io.push_iotlb_flush(d_id, u_idx);
                    }
                    let mut mapped = OwnedFrameChain::empty(FrameState::IoQueuePool);
                    frame_alloc.link_frame_chain(&mut mapped, desc_frame, owner_tag);
                    frame_alloc.link_frame_chain(&mut mapped, avail_frame, owner_tag);
                    frame_alloc.transition_frame_chain_state(
                        &mut mapped,
                        FrameState::IoQueuePool,
                        FrameState::UserRam,
                    );
                    deferred_io.push_dma_chain(dom, mapped, frame_alloc);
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
            (d_iova.0, a_iova.0, u_iova.0)
        } else {
            (
                desc_frame.phys_addr(),
                avail_frame.phys_addr(),
                used_frame.phys_addr(),
            )
        };
        let slpt_pt_added = iommu_domain_id
            .map_or(0, |did| iommu::domain_slpt_frame_count(did).saturating_sub(pt_before));

        Ok((
            Self {
                queue_size,
                notify_off,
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
                (i + 1) as u16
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
    fn desc_phys(&self) -> u64 {
        self.desc_frame.as_ref().expect("active vq desc_frame").phys_addr()
    }

    #[inline]
    fn avail_phys(&self) -> u64 {
        self.avail_frame.as_ref().expect("active vq avail_frame").phys_addr()
    }

    #[inline]
    fn used_phys(&self) -> u64 {
        self.used_frame.as_ref().expect("active vq used_frame").phys_addr()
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
        let desc_table = phys_to_virt(self.desc_phys()) as usize as *const VirtqDesc;
        let mut cur = head;
        let mut steps = 0u16;
        while cur < self.queue_size && steps < self.queue_size {
            let d = unsafe { ptr::read_volatile(desc_table.add(cur as usize)) };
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
        let desc_table = phys_to_virt(self.desc_phys()) as usize as *mut VirtqDesc;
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
            unsafe {
                ptr::write_volatile(
                    desc_table.add(ids[i] as usize),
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

        let avail_va = phys_to_virt(self.avail_phys()) as usize;
        let ring_slot = (self.avail_idx % self.queue_size) as usize;
        unsafe {
            ptr::write_volatile((avail_va + 4 + ring_slot * 2) as *mut u16, head);
            fence(Ordering::Release);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            ptr::write_volatile((avail_va + 2) as *mut u16, self.avail_idx);
        }
        fence(Ordering::SeqCst);
        Ok(())
    }

    fn pop_used(&mut self) -> Option<IoQueueCqe> {
        let used_va = phys_to_virt(self.used_phys()) as usize;
        fence(Ordering::Acquire);
        let hw_used_idx = unsafe { ptr::read_volatile((used_va + 2) as *const u16) };
        if hw_used_idx == self.last_used_idx {
            return None;
        }
        let slot = (self.last_used_idx % self.queue_size) as usize;
        let elem_ptr = (used_va + 4 + slot * core::mem::size_of::<VirtqUsedElem>()) as *const VirtqUsedElem;
        let elem = unsafe { ptr::read_volatile(elem_ptr) };
        self.last_used_idx = self.last_used_idx.wrapping_add(1);

        let head = elem.id as u16;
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
    unsafe { ptr::read_volatile((va as usize + off) as *const u8) }
}
#[inline]
fn common_write8(va: u64, off: usize, val: u8) {
    unsafe { ptr::write_volatile((va as usize + off) as *mut u8, val) }
}
#[inline]
fn common_read16(va: u64, off: usize) -> u16 {
    unsafe { ptr::read_volatile((va as usize + off) as *const u16) }
}
#[inline]
fn common_write16(va: u64, off: usize, val: u16) {
    unsafe { ptr::write_volatile((va as usize + off) as *mut u16, val) }
}
#[inline]
fn common_read32(va: u64, off: usize) -> u32 {
    unsafe { ptr::read_volatile((va as usize + off) as *const u32) }
}
#[inline]
fn common_write32(va: u64, off: usize, val: u32) {
    unsafe { ptr::write_volatile((va as usize + off) as *mut u32, val) }
}
#[inline]
fn common_write64(va: u64, off: usize, val: u64) {
    common_write32(va, off, val as u32);
    common_write32(va, off + 4, (val >> 32) as u32);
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
    const fn new() -> Self {
        Self {
            slots: [const { IoQueueDeviceSlot::empty() }; MAX_IO_QUEUE_DEVICES],
        }
    }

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

static IO_QUEUE_TABLE: IrqSpinLock<IoQueueTable> = IrqSpinLock::new(IoQueueTable::new());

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

/// Execute `cap_invoke::IO_QUEUE_SETUP (0x16)` (`IOMMU-IO-SPEC §4.2, §6.2–§6.3`, `QA-028 §4`).
#[allow(clippy::too_many_lines)]
pub fn setup_io_queue(
    owner: (ProcessId, Epoch, PciBdf, u16, NonZeroEpoch),
    user_ptrs: (u64, usize, u64, usize),
    notify_ep_resolved: Option<(EndpointHandle, EndpointId)>,
    mem: &mut ProcessMemory<X86PublishedRoot>,
    domains: &mut DomainTable,
    hw: (&mut X86PageMapper, &'static FrameAllocator, &mut DeferredIoReclaim),
) -> Result<u64, SyscallStatus> {
    let (pid, epoch, bdf, max_desc_grant, grant_epoch) = owner;
    let (req_ptr, req_len, out_ptr, out_cap) = user_ptrs;
    let (mapper, frame_alloc, deferred_io) = hw;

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
    if req.notify_ep_slot != u32::MAX && !CapSlot(req.notify_ep_slot).is_valid() {
        return Err(SyscallStatus::InvalidCapability);
    }
    if req.notify_ep_slot != u32::MAX && notify_ep_resolved.is_none() {
        return Err(SyscallStatus::InvalidCapability);
    }

    // Pre-validate output buffer before mutating hardware or page tables.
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

    let pool_pages = req.pool_pages as usize;
    let pool_bytes = pool_pages * FRAME_SIZE;
    let range = mem
        .reserve_non_overlapping(pool_bytes)
        .ok_or(SyscallStatus::OutOfMemory)?;
    let pool_user_va = range.start.as_usize() as u64;
    let dom = mem.domain;

    // Reset hardware cleanly BEFORE configuring queues.
    if !pci::reset_device(bdf, false) {
        return Err(SyscallStatus::InvalidState);
    }

    // 1. Allocate `pool_pages` zeroed `FrameState::IoQueuePool` frames & map into Ring 3.
    let mut pool_frames = [PhysFrameId(0); MAX_IO_QUEUE_POOL_PAGES];
    let mut pool_chain = OwnedFrameChain::empty(FrameState::IoQueuePool);
    let mut mapped_pages = 0usize;
    let mut total_pt_charged = 0u32;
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
        } else if actual_pt > needed_pt {
            let _ = domains.charge_frames(dom, actual_pt - needed_pt);
        }
        total_pt_charged = total_pt_charged.saturating_add(actual_pt);
        mem.record_charged_frames(1 + actual_pt);
        frame_alloc.link_frame_chain(&mut pool_chain, frame, pid.get() as u32);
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

    let pool_region = Region::new_io_queue_pool(RegionId(0), epoch, range, bdf, pool_chain);
    let pool_region_id = match mem.attach_region(pool_region) {
        Ok(id) => id,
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
            return Err(SyscallStatus::CapacityExceeded);
        }
    };

    // Helper closure for full rollback of pool region + IOMMU + queues on setup failure.
    let mut iommu_domain_id: Option<u16> = None;
    let mut pool_iova_base: Option<IoVa> = None;
    let mut queues: [Option<AllocVqFrames>; MAX_IO_QUEUES_PER_DEV] =
        [const { None }; MAX_IO_QUEUES_PER_DEV];
    let mut actual_queue_sizes = [0u16; MAX_IO_QUEUES_PER_DEV];

    let setup_result: Result<u64, SyscallStatus> = (|| {
        // 2. QA-028 §4 Active-IOMMU Interop: if hardware IOMMU is active, bind a kernel-owned
        //    IommuDomain for `bdf` and map `IoQueuePool` + kernel virtqueues strictly into it.
        //    MF-1: Pre-charge worst-case SLPT frames BEFORE every allocation so quota exhaustion
        //    never underflows `DomainPolicy.max_memory_frames`!
        if iommu::is_active() {
            const ROOT_SLPT_PRECHARGE: u32 = 1;
            domains
                .charge_frames(dom, ROOT_SLPT_PRECHARGE)
                .map_err(|e| e.to_syscall_status())?;
            let (did, init_pt) = match iommu::attach_device_domain(
                bdf,
                pid.get() as u32,
                frame_alloc,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    domains.credit_frames(dom, ROOT_SLPT_PRECHARGE);
                    return Err(err);
                }
            };
            if init_pt < ROOT_SLPT_PRECHARGE {
                domains.credit_frames(dom, ROOT_SLPT_PRECHARGE - init_pt);
            }
            iommu_domain_id = Some(did);

            domains
                .charge_frames(dom, WORST_CASE_SLPT_GRANT_PT_FRAMES)
                .map_err(|e| e.to_syscall_status())?;
            let pt_before = iommu::domain_slpt_frame_count(did);
            let (iova, map_pt) = match iommu::map_dma_grant(
                did,
                &pool_frames[..pool_pages],
                DmaPerm::Bidirectional,
                pid.get() as u32,
                frame_alloc,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    let actual_added =
                        iommu::domain_slpt_frame_count(did).saturating_sub(pt_before);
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
            pool_iova_base = Some(iova);
        }

        // 3. VirtIO 1.2 feature negotiation (`COMMON_CFG`), strictly stripping `INDIRECT_DESC`.
        let cva = vc.kernel_common_va;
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
        common_write32(cva, COMMON_DRV_FEAT, negotiated as u32);
        common_write32(cva, COMMON_DRV_FEAT_SEL, 1);
        common_write32(cva, COMMON_DRV_FEAT, (negotiated >> 32) as u32);

        status |= VIRTIO_STATUS_FEATURES_OK;
        common_write8(cva, COMMON_DEVICE_STATUS, status);
        fence(Ordering::SeqCst);
        if (common_read8(cva, COMMON_DEVICE_STATUS) & VIRTIO_STATUS_FEATURES_OK) == 0 {
            common_write8(cva, COMMON_DEVICE_STATUS, status | VIRTIO_STATUS_FAILED);
            return Err(SyscallStatus::InvalidArgument);
        }

        let hw_queues = common_read16(cva, COMMON_NUM_QUEUES);
        if hw_queues < req.queue_count {
            common_write8(cva, COMMON_DEVICE_STATUS, status | VIRTIO_STATUS_FAILED);
            return Err(SyscallStatus::InvalidArgument);
        }

        // 4. Optional auto-bind of `CAP_IRQ` when `notify_ep_slot != u32::MAX` (`QA-028 §4`).
        let auto_msix = if let Some((ep_h, ep_id)) = notify_ep_resolved {
            for q_idx in 0..req.queue_count {
                let _ = irq::bind_irq(bdf, q_idx, (pid, epoch), (ep_h, ep_id, q_idx as u8))?;
            }
            desc.msix.is_some()
        } else {
            false
        };

        // 5. Allocate & program `1..=queue_count` kernel Split Virtqueues.
        let grant_cap = max_desc_grant.min(MAX_IO_QUEUE_SIZE);
        for q_idx in 0..req.queue_count {
            common_write16(cva, COMMON_QUEUE_SELECT, q_idx);
            let hw_max = common_read16(cva, COMMON_QUEUE_SIZE);
            let req_sz = if req.queue_sizes[q_idx as usize] == 0 {
                grant_cap
            } else {
                req.queue_sizes[q_idx as usize].min(grant_cap)
            };
            let actual_sz = largest_pow2_le(req_sz.min(hw_max))
                .ok_or(SyscallStatus::InvalidArgument)?;
            let notify_off = common_read16(cva, COMMON_QUEUE_NOTIFY_OFF);

            // MF-1: Pre-charge 3 ring frames (`desc`, `avail`, `used`) + worst-case SLPT
            // PT frames (3 separate 1-page maps × 3 levels = 9) BEFORE `AllocVqFrames::alloc`
            // so NO `?` can ever drop an `OwnedPhysFrame` on the stack!
            const WORST_CASE_VQ_SLPT_PT_FRAMES: u32 = 9;
            let slpt_pre = if iommu_domain_id.is_some() {
                WORST_CASE_VQ_SLPT_PT_FRAMES
            } else {
                0
            };
            domains
                .charge_frames(dom, 3 + slpt_pre)
                .map_err(|e| e.to_syscall_status())?;

            let (vq, pt_added) = match AllocVqFrames::alloc(AllocVqParams {
                bdf,
                dom,
                queue_size: actual_sz,
                notify_off,
                iommu_domain_id,
                owner_tag: pid.get() as u32,
                frame_alloc,
                deferred_io,
            }) {
                Ok(pair) => pair,
                Err(err) => {
                    let credit_now = 3u32
                        .saturating_sub(err.deferred_vring_frames)
                        .saturating_add(slpt_pre.saturating_sub(err.slpt_pt_added));
                    if credit_now > 0 {
                        domains.credit_frames(dom, credit_now);
                    }
                    return Err(err.status);
                }
            };
            if pt_added < slpt_pre {
                domains.credit_frames(dom, slpt_pre - pt_added);
            }

            common_write16(cva, COMMON_QUEUE_SIZE, actual_sz);
            if auto_msix {
                common_write16(cva, COMMON_QUEUE_MSIX_VEC, q_idx);
            }
            common_write64(cva, COMMON_QUEUE_DESC_LO, vq.desc_dev_addr);
            common_write64(cva, COMMON_QUEUE_DRIVER_LO, vq.avail_dev_addr);
            common_write64(cva, COMMON_QUEUE_DEVICE_LO, vq.used_dev_addr);
            fence(Ordering::SeqCst);
            common_write16(cva, COMMON_QUEUE_ENABLE, 1);

            actual_queue_sizes[q_idx as usize] = actual_sz;
            queues[q_idx as usize] = Some(vq);
        }

        // 6. Write 32-byte `IoQueueSetupInfo` to Ring 3 BEFORE asserting `DRIVER_OK` & `BUS_MASTER`.
        let info = IoQueueSetupInfo {
            negotiated_features: negotiated,
            pool_user_va,
            pool_byte_len: pool_bytes as u32,
            pool_region_id: pool_region_id.0 as u32,
            actual_queue_sizes,
        };
        let mut out_wire = [0u8; IO_QUEUE_SETUP_INFO_WIRE_SIZE];
        info.encode_to_slice(&mut out_wire)
            .map_err(|_| SyscallStatus::InvalidArgument)?;
        let out_slice = validate_io_user_write(mem, mapper, out_ptr, IO_QUEUE_SETUP_INFO_WIRE_SIZE)?;
        uaccess::copy_to_validated(&out_slice, &out_wire)
            .map_err(|_| SyscallStatus::InvalidArgument)?;

        // 7. Activate hardware (`DRIVER_OK` + `PCI_CMD_BUS_MASTER = 1`).
        status |= VIRTIO_STATUS_DRIVER_OK;
        common_write8(cva, COMMON_DEVICE_STATUS, status);
        fence(Ordering::SeqCst);
        if !pci::set_bus_master(bdf, true) {
            return Err(SyscallStatus::InvalidState);
        }

        Ok(negotiated)
    })();

    let _negotiated_features = match setup_result {
        Ok(f) => f,
        Err(err) => {
            let _ = irq::unbind_all_for_bdf(bdf);
            let hw_reset_ok = pci::reset_device(bdf, false);
            // MF-6: NEVER run synchronous QI / Command-Buffer flush under `KERNEL_STATE`;
            // defer detached IOMMU domain + vring & pool frames into `deferred_io` so
            // `reclaim_outside_lock` flushes IOTLB + frees SLPT strictly BEFORE freeing RAM!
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
            return Err(err);
        }
    };

    let mut table = IO_QUEUE_TABLE.lock();
    let slot_idx = table
        .alloc_idx()
        .expect("IO_QUEUE_TABLE slot pre-checked under KERNEL_STATE");
    let dst = &mut table.slots[slot_idx];
    dst.active = true;
    dst.bdf = bdf;
    dst.owner_pid = Some(pid);
    dst.owner_epoch = epoch;
    dst.owner_domain = Some(dom);
    dst.grant_epoch = grant_epoch;
    dst.virtio = Some(vc);
    dst.pool_byte_len = pool_bytes as u32;
    dst.pool_page_count = pool_pages;
    dst.pool_frames = pool_frames;
    dst.pool_iova_base = pool_iova_base;
    dst.iommu_domain_id = iommu_domain_id;
    dst.queue_count = req.queue_count;
    for (i, q_opt) in queues.into_iter().enumerate() {
        if let Some(alloc) = q_opt {
            dst.queues[i].install_in_place(alloc);
        }
    }

    Ok(pool_user_va)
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
    let chain_count = usize::try_from(chain_count_raw).map_err(|_| SyscallStatus::InvalidArgument)?;
    if chain_count == 0 || chain_count > MAX_IO_QUEUE_SUBMIT_CHAINS {
        return Err(SyscallStatus::InvalidArgument);
    }

    // 1. Safely decode all `chain_count` variable-length `IoQueueChainWire` records
    //    from Ring-3 RAM via `ValidatedUserSlice` before locking `IO_QUEUE_TABLE`.
    let mut parsed_chains = [IoQueueChainWire {
        header: IoQueueChainHeader::default(),
        segs: [IoQueueBufSeg::default(); MAX_IO_QUEUE_CHAIN_SEGS],
    }; MAX_IO_QUEUE_SUBMIT_CHAINS];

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

    // 2. Validate every segment strictly within `IoQueuePool` bounds and stage descriptors.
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

    // Validate all chains & compute exact descriptor count upfront (atomic batch check).
    let mut total_descs_needed = 0usize;
    for chain in &parsed_chains[..chain_count] {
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
            if pool_iova.is_some() {
                total_descs_needed += 1;
            } else {
                let first_pg = (seg.pool_offset as usize) / FRAME_SIZE;
                let last_pg = ((end - 1) as usize) / FRAME_SIZE;
                total_descs_needed += (last_pg - first_pg) + 1;
            }
        }
    }

    let vq = &mut dev.queues[queue_idx as usize];
    if !vq.active {
        return Err(SyscallStatus::InvalidState);
    }
    if total_descs_needed > (vq.num_free as usize) {
        return Err(SyscallStatus::CapacityExceeded);
    }

    for chain in &parsed_chains[..chain_count] {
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
                    iova_base.0 + (seg.pool_offset as u64),
                    seg.byte_len,
                    dev_write,
                );
                flat_len += 1;
            } else {
                // Firecracker / vIOMMU-less physical mode: split across non-contiguous 4 KiB pool frames.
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
                    let phys = pool_frames[pg_idx].byte_addr() + (pg_off as u64);
                    flat_descs[flat_len] = (phys, chunk as u32, dev_write);
                    flat_len += 1;
                    off += chunk;
                    rem -= chunk;
                }
            }
        }
        vq.push_chain(chain.header.req_cookie, &flat_descs[..flat_len])?;
    }

    // Ring supervisor `NOTIFY_CFG` doorbell unless `IO_SUBMIT_FLAG_NO_DOORBELL` is set.
    if (flags & IO_SUBMIT_FLAG_NO_DOORBELL) == 0 {
        let doorbell =
            (notify_va as usize) + (vq.notify_off as usize) * (notify_mult as usize);
        fence(Ordering::SeqCst);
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
    let vring_chain = if !chain.is_empty() {
        if safe_to_free {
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
        }
    } else {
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
/// `BUS_MASTER = 0`, resets VirtIO hardware, and clears IOMMU Context Entry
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
    loop {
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
