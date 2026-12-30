//! Unified `#![forbid(unsafe_code)]` `VirtIO` 1.2 Transport Abstraction
//! (`IOMMU-IO-SPEC-v0_6_0.md §4, §7`, `ARCH-QA-LOG QA-027 §3`).
//!
//! Both [`DeviceIoTransport`] (direct IOMMU `PCIe` MMIO + opaque `IoVa` Split
//! Virtqueues) and [`IoQueueTransport`] (Firecracker kernel-mediated
//! `IO_QUEUE_SETUP`/`SUBMIT`/`COMPLETE` + `CAP_IRQ`) implement the identical
//! [`VirtqueueTransport`] trait so all `VirtIO` 1.2 drivers (`blk`, `console`,
//! `rng`, `net`) run unmodified across VT-d/AMD-Vi/virtio-iommu and Firecracker.

use core::sync::atomic::{Ordering, fence};

use halos_abi::{
    DmaPerm, FRAME_SIZE, IO_BUF_FLAG_DEV_READ, IO_BUF_FLAG_DEV_WRITE, IoQueueBufSeg,
    IoQueueChainWire, IoQueueCqe, IoQueueSetupInfo, IoQueueSetupReq, IoVa,
    MAX_IO_QUEUE_CHAIN_SEGS, MAX_IO_QUEUE_POOL_PAGES, MAX_IO_QUEUES_PER_DEV, PciBarMapInfo,
    SyscallStatus, VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1, VIRTIO_RING_F_EVENT_IDX,
};

use crate::split_vq::{MAX_SPLIT_VQ_SIZE, SplitVirtqueue, SplitVqBuffer, SplitVqLayout};

/// Maximum number of `VirtIO` 1.2 split virtqueues managed by direct `PCIe`
/// [`DeviceIoTransport`] (supports multiport `VirtIO` Console up to port 2:
/// `(0,1)` port 0, `(2,3)` control, `(4,5)` port 1 `"halos.htrace.v2"`, `(6,7)` port 2).
pub const MAX_VIRTIO_PCI_QUEUES: usize = 8;

/// Maximum retry iterations for atomic multi-byte `DEVICE_CFG` reads using
/// `COMMON_CONFIG_GENERATION` (`VirtIO 1.2 §2.4, §4.1.4.3`).
const MAX_CONFIG_GEN_RETRIES: usize = 16;

// ── VirtIO 1.2 Device Status Bits (§2.1) ──

pub const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
pub const VIRTIO_STATUS_DRIVER: u8 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u8 = 8;
pub const VIRTIO_STATUS_DEVICE_NEEDS_RESET: u8 = 64;
pub const VIRTIO_STATUS_FAILED: u8 = 128;

/// Sentinel MSI-X vector index meaning "no vector assigned" (`VirtIO 1.2 §4.1.4.3`).
pub const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

// ── VirtIO 1.2 Modern PCI Common Configuration Offsets (§4.1.4.3) ──

pub const COMMON_DEV_FEAT_SEL: usize = 0x00;
pub const COMMON_DEV_FEAT: usize = 0x04;
pub const COMMON_DRV_FEAT_SEL: usize = 0x08;
pub const COMMON_DRV_FEAT: usize = 0x0C;
pub const COMMON_MSIX_CONFIG: usize = 0x10;
pub const COMMON_NUM_QUEUES: usize = 0x12;
pub const COMMON_DEVICE_STATUS: usize = 0x14;
pub const COMMON_CONFIG_GENERATION: usize = 0x15;
pub const COMMON_QUEUE_SELECT: usize = 0x16;
pub const COMMON_QUEUE_SIZE: usize = 0x18;
pub const COMMON_QUEUE_MSIX_VEC: usize = 0x1A;
pub const COMMON_QUEUE_ENABLE: usize = 0x1C;
pub const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1E;
pub const COMMON_QUEUE_DESC_LO: usize = 0x20;
pub const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
pub const COMMON_QUEUE_DEVICE_LO: usize = 0x30;

/// Unified error type across `VirtIO` 1.2 transports, split virtqueues, and drivers.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum VirtioError {
    InvalidArgument,
    InvalidQueueSize,
    UnsupportedFeature,
    FeaturesRejected,
    DeviceNeedsReset,
    DeviceFailed,
    QueueFull,
    NoFreeDescriptors,
    BufferTooSmall,
    OutOfBounds,
    InvalidDeviceCompletion,
    IoError(u32),
    Syscall(SyscallStatus),
    TransportFault,
    InvalidConfig,
}

/// Directional DMA buffer selector enforced end-to-end across both transports.
///
/// - Under [`DeviceIoTransport`]: `DevRead` maps exclusively to a `DmaPerm::DevRead`
///   (`SLPT: R=1, W=0`) IOMMU grant, and `DevWrite` maps exclusively to a
///   `DmaPerm::DevWrite` (`SLPT: R=0, W=1`) IOMMU grant.
/// - Under [`IoQueueTransport`]: `DevRead` and `DevWrite` map to disjoint halves of
///   `RegionBacking::IoQueuePool` and emit `IO_BUF_FLAG_DEV_READ` /
///   `IO_BUF_FLAG_DEV_WRITE` on [`IoQueueBufSeg`].
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum BufDir {
    /// Device reads guest memory (`SLPT: R=1, W=0`).
    DevRead,
    /// Device writes guest memory (`SLPT: R=0, W=1`).
    DevWrite,
}

/// One buffer segment referenced by a transport-agnostic `VirtIO` driver.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct TransportBuf {
    pub dir: BufDir,
    pub offset: u32,
    pub len: u32,
}

/// Pure safe MMIO register access trait implemented by `halos_rt::MmioRegion`
/// in Ring 3 or an in-memory mock device in host tests.
pub trait VirtioMmioOps {
    fn read_u8(&self, offset: usize) -> Result<u8, VirtioError>;
    fn write_u8(&mut self, offset: usize, val: u8) -> Result<(), VirtioError>;
    fn read_u16(&self, offset: usize) -> Result<u16, VirtioError>;
    fn write_u16(&mut self, offset: usize, val: u16) -> Result<(), VirtioError>;
    fn read_u32(&self, offset: usize) -> Result<u32, VirtioError>;
    fn write_u32(&mut self, offset: usize, val: u32) -> Result<(), VirtioError>;
    fn write_u64_lo_hi(&mut self, offset: usize, val: u64) -> Result<(), VirtioError>;
    fn fence_io(&self);
}

/// Pure safe DMA / pool memory access trait implemented by `halos_rt::DmaRegion`
/// in Ring 3 or an in-memory mock RAM buffer in host tests.
pub trait DmaBufferOps {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn iova(&self) -> IoVa;
    fn perm(&self) -> DmaPerm;
    fn read_u16(&self, offset: usize) -> Result<u16, VirtioError>;
    fn write_u16(&mut self, offset: usize, val: u16) -> Result<(), VirtioError>;
    fn read_u32(&self, offset: usize) -> Result<u32, VirtioError>;
    fn write_u32(&mut self, offset: usize, val: u32) -> Result<(), VirtioError>;
    fn read_u64(&self, offset: usize) -> Result<u64, VirtioError>;
    fn write_u64(&mut self, offset: usize, val: u64) -> Result<(), VirtioError>;
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), VirtioError>;
    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), VirtioError>;
    fn zero_range(&mut self, offset: usize, len: usize) -> Result<(), VirtioError>;
    fn fence_acquire(&self);
    fn fence_release(&self);
    fn fence_full(&self);
}

impl<D: DmaBufferOps> DmaBufferOps for Option<D> {
    #[inline]
    fn len(&self) -> usize {
        self.as_ref().map_or(0, D::len)
    }

    #[inline]
    fn iova(&self) -> IoVa {
        self.as_ref().map_or(IoVa(0), D::iova)
    }

    #[inline]
    fn perm(&self) -> DmaPerm {
        self.as_ref().map_or(DmaPerm::DevRead, D::perm)
    }

    #[inline]
    fn read_u16(&self, offset: usize) -> Result<u16, VirtioError> {
        self.as_ref()
            .ok_or(VirtioError::InvalidConfig)?
            .read_u16(offset)
    }

    #[inline]
    fn write_u16(&mut self, offset: usize, val: u16) -> Result<(), VirtioError> {
        self.as_mut()
            .ok_or(VirtioError::InvalidConfig)?
            .write_u16(offset, val)
    }

    #[inline]
    fn read_u32(&self, offset: usize) -> Result<u32, VirtioError> {
        self.as_ref()
            .ok_or(VirtioError::InvalidConfig)?
            .read_u32(offset)
    }

    #[inline]
    fn write_u32(&mut self, offset: usize, val: u32) -> Result<(), VirtioError> {
        self.as_mut()
            .ok_or(VirtioError::InvalidConfig)?
            .write_u32(offset, val)
    }

    #[inline]
    fn read_u64(&self, offset: usize) -> Result<u64, VirtioError> {
        self.as_ref()
            .ok_or(VirtioError::InvalidConfig)?
            .read_u64(offset)
    }

    #[inline]
    fn write_u64(&mut self, offset: usize, val: u64) -> Result<(), VirtioError> {
        self.as_mut()
            .ok_or(VirtioError::InvalidConfig)?
            .write_u64(offset, val)
    }

    #[inline]
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), VirtioError> {
        match self {
            Some(d) => d.read_bytes(offset, dst),
            None if dst.is_empty() => Ok(()),
            None => Err(VirtioError::InvalidConfig),
        }
    }

    #[inline]
    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), VirtioError> {
        match self {
            Some(d) => d.write_bytes(offset, src),
            None if src.is_empty() => Ok(()),
            None => Err(VirtioError::InvalidConfig),
        }
    }

    #[inline]
    fn zero_range(&mut self, offset: usize, len: usize) -> Result<(), VirtioError> {
        match self {
            Some(d) => d.zero_range(offset, len),
            None if len == 0 => Ok(()),
            None => Err(VirtioError::InvalidConfig),
        }
    }

    #[inline]
    fn fence_acquire(&self) {
        if let Some(d) = self {
            d.fence_acquire();
        }
    }

    #[inline]
    fn fence_release(&self) {
        if let Some(d) = self {
            d.fence_release();
        }
    }

    #[inline]
    fn fence_full(&self) {
        if let Some(d) = self {
            d.fence_full();
        }
    }
}

/// Event-driven interrupt waiter hook (`OpSelector::EndpointWait` +
/// `cap_invoke::IO_ACK_IRQ` in Ring 3; deterministic device pump in tests).
///
/// Guarantees **ZERO** 50M-spin MMIO polling loops anywhere in `halos-virtio`.
pub trait IrqWaiter {
    fn wait_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError>;
    fn ack_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError>;
}

/// Kernel-mediated `IoQueue` syscall backend (`0x16..=0x19`) paired with its
/// mapped `RegionBacking::IoQueuePool` buffer.
pub trait IoQueueOps {
    fn setup(&mut self, req: &IoQueueSetupReq) -> Result<IoQueueSetupInfo, VirtioError>;
    fn submit(
        &mut self,
        queue_idx: u16,
        chains: &[IoQueueChainWire],
        flags: u64,
    ) -> Result<usize, VirtioError>;
    fn complete(
        &mut self,
        queue_idx: u16,
        out_cqes: &mut [IoQueueCqe],
    ) -> Result<usize, VirtioError>;
    fn read_device_cfg(&self, offset: u16, dst: &mut [u8]) -> Result<(), VirtioError>;
    fn pool_len(&self) -> usize;
    fn read_pool(&self, offset: usize, dst: &mut [u8]) -> Result<(), VirtioError>;
    fn write_pool(&mut self, offset: usize, src: &[u8]) -> Result<(), VirtioError>;
}

/// Unified transport trait consumed by all `VirtIO` 1.2 device drivers (`blk`,
/// `console`, `rng`, `net`) across both IOMMU `DeviceIo` and Firecracker `IoQueue`.
pub trait VirtqueueTransport {
    /// Final negotiated 64-bit `VirtIO` 1.2 feature set.
    fn negotiated_features(&self) -> u64;
    /// Active queue count (`1..=MAX_IO_QUEUES_PER_DEV`).
    fn queue_count(&self) -> u16;
    /// Negotiated descriptor ring size for `queue_idx`, or `None` if absent.
    fn queue_size(&self, queue_idx: u16) -> Option<u16>;
    /// Read read-only `VirtIO` `DEVICE_CFG` bytes starting at `offset`.
    fn read_device_cfg(&self, offset: u16, dst: &mut [u8]) -> Result<(), VirtioError>;
    /// Available byte capacity of the `DevRead` or `DevWrite` data region.
    fn buf_capacity(&self, dir: BufDir) -> u32;
    /// Write bytes into the driver's directional DMA/pool buffer.
    fn write_buf(&mut self, dir: BufDir, offset: u32, src: &[u8]) -> Result<(), VirtioError>;
    /// Read bytes out of the driver's directional DMA/pool buffer.
    fn read_buf(&self, dir: BufDir, offset: u32, dst: &mut [u8]) -> Result<(), VirtioError>;
    /// Submit one scatter-gather chain tagged with `cookie` on `queue_idx`.
    fn submit_chain(
        &mut self,
        queue_idx: u16,
        cookie: u64,
        bufs: &[TransportBuf],
    ) -> Result<(), VirtioError>;
    /// Drain completed [`IoQueueCqe`] entries from `queue_idx` without spinning.
    fn poll_completions(
        &mut self,
        queue_idx: u16,
        out: &mut [IoQueueCqe],
    ) -> Result<usize, VirtioError>;
    /// Block event-driven on `CAP_IRQ` (`EndpointWait` + `IO_ACK_IRQ`) for `irq_src_idx`.
    fn wait_for_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError>;
    /// Directly acknowledge / unmask `CAP_IRQ` for `irq_src_idx` without calling
    /// blocking `wait_for_irq` (for multiplexed `EndpointWait(client_ep | irq_ep)` loops).
    fn ack_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError>;
}

// ── Transport 1: Direct IOMMU PCIe `DeviceIoTransport` ────────────────────

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct BarWindow {
    bar_idx: u8,
    offset: usize,
}

fn resolve_window(
    bar0: &PciBarMapInfo,
    bar1: Option<&PciBarMapInfo>,
    pick: impl Fn(&PciBarMapInfo) -> u32,
) -> Option<BarWindow> {
    let off0 = pick(bar0);
    if off0 != u32::MAX {
        return Some(BarWindow {
            bar_idx: 0,
            offset: off0 as usize,
        });
    }
    if let Some(b1) = bar1 {
        let off1 = pick(b1);
        if off1 != u32::MAX {
            return Some(BarWindow {
                bar_idx: 1,
                offset: off1 as usize,
            });
        }
    }
    None
}

/// Configuration parameters for [`DeviceIoTransport::init`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DeviceIoConfig {
    /// Driver-desired device & transport feature bits (`VIRTIO_F_VERSION_1` is
    /// always added automatically; `VIRTIO_F_ACCESS_PLATFORM` is negotiated
    /// automatically whenever offered by the device).
    pub requested_features: u64,
    /// When `true`, fail closed with [`VirtioError::UnsupportedFeature`] unless
    /// the device offers `VIRTIO_F_ACCESS_PLATFORM` (bit 33, IOMMU compliance).
    pub require_access_platform: bool,
    /// Number of queues to configure (`1..=MAX_VIRTIO_PCI_QUEUES`).
    pub queue_count: u16,
    /// Desired maximum ring size per queue (clamped down to device max & `MAX_SPLIT_VQ_SIZE`).
    pub max_queue_sizes: [u16; MAX_VIRTIO_PCI_QUEUES],
    /// MSI-X vector index per queue (`VIRTIO_MSI_NO_VECTOR` for `INTx` fallback).
    pub queue_msix_vectors: [u16; MAX_VIRTIO_PCI_QUEUES],
    /// MSI-X vector index for config change notifications (`VIRTIO_MSI_NO_VECTOR` if unused).
    pub config_msix_vector: u16,
}

impl DeviceIoConfig {
    /// Helper creating a standard config for `queue_count` queues of `queue_size`
    /// descriptors with MSI-X vectors `0..queue_count`.
    pub const fn standard(requested_features: u64, queue_count: u16, queue_size: u16) -> Self {
        let mut sizes = [0u16; MAX_VIRTIO_PCI_QUEUES];
        let mut vecs = [VIRTIO_MSI_NO_VECTOR; MAX_VIRTIO_PCI_QUEUES];
        let mut i: u16 = 0;
        while (i as usize) < MAX_VIRTIO_PCI_QUEUES {
            if i < queue_count {
                sizes[i as usize] = queue_size;
                vecs[i as usize] = i;
            }
            i += 1;
        }
        Self {
            requested_features,
            require_access_platform: false,
            queue_count,
            max_queue_sizes: sizes,
            queue_msix_vectors: vecs,
            config_msix_vector: VIRTIO_MSI_NO_VECTOR,
        }
    }
}

#[derive(Debug)]
struct PciQueueBank {
    q0: Option<SplitVirtqueue>,
    q1: Option<SplitVirtqueue>,
    q2: Option<SplitVirtqueue>,
    q3: Option<SplitVirtqueue>,
    q4: Option<SplitVirtqueue>,
    q5: Option<SplitVirtqueue>,
    q6: Option<SplitVirtqueue>,
    q7: Option<SplitVirtqueue>,
}

impl PciQueueBank {
    const fn empty() -> Self {
        Self {
            q0: None,
            q1: None,
            q2: None,
            q3: None,
            q4: None,
            q5: None,
            q6: None,
            q7: None,
        }
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<&SplitVirtqueue> {
        match idx {
            0 => self.q0.as_ref(),
            1 => self.q1.as_ref(),
            2 => self.q2.as_ref(),
            3 => self.q3.as_ref(),
            4 => self.q4.as_ref(),
            5 => self.q5.as_ref(),
            6 => self.q6.as_ref(),
            7 => self.q7.as_ref(),
            _ => None,
        }
    }

    #[inline]
    fn get_mut(&mut self, idx: usize) -> Option<&mut SplitVirtqueue> {
        match idx {
            0 => self.q0.as_mut(),
            1 => self.q1.as_mut(),
            2 => self.q2.as_mut(),
            3 => self.q3.as_mut(),
            4 => self.q4.as_mut(),
            5 => self.q5.as_mut(),
            6 => self.q6.as_mut(),
            7 => self.q7.as_mut(),
            _ => None,
        }
    }

    #[inline]
    fn set(&mut self, idx: usize, vq: SplitVirtqueue) -> Result<(), VirtioError> {
        match idx {
            0 => self.q0 = Some(vq),
            1 => self.q1 = Some(vq),
            2 => self.q2 = Some(vq),
            3 => self.q3 = Some(vq),
            4 => self.q4 = Some(vq),
            5 => self.q5 = Some(vq),
            6 => self.q6 = Some(vq),
            7 => self.q7 = Some(vq),
            _ => return Err(VirtioError::InvalidArgument),
        }
        Ok(())
    }
}

#[inline]
fn mark_device_failed<M: VirtioMmioOps>(mmio: &mut M, common: usize, status: u8) {
    if mmio
        .write_u8(common + COMMON_DEVICE_STATUS, status | VIRTIO_STATUS_FAILED)
        .is_err()
    {}
}

#[inline]
const fn u64_lo_hi(v: u64) -> (u32, u32) {
    let le = v.to_le_bytes();
    (
        u32::from_le_bytes([le[0], le[1], le[2], le[3]]),
        u32::from_le_bytes([le[4], le[5], le[6], le[7]]),
    )
}

fn negotiate_pci_features<M: VirtioMmioOps>(
    common_mmio: &mut M,
    common: usize,
    cfg: &DeviceIoConfig,
) -> Result<(u8, u64), VirtioError> {
    common_mmio.write_u8(common + COMMON_DEVICE_STATUS, 0)?;
    common_mmio.fence_io();
    if common_mmio.read_u8(common + COMMON_DEVICE_STATUS)? != 0 {
        return Err(VirtioError::DeviceNeedsReset);
    }
    let mut status = VIRTIO_STATUS_ACKNOWLEDGE;
    common_mmio.write_u8(common + COMMON_DEVICE_STATUS, status)?;
    status |= VIRTIO_STATUS_DRIVER;
    common_mmio.write_u8(common + COMMON_DEVICE_STATUS, status)?;

    common_mmio.write_u32(common + COMMON_DEV_FEAT_SEL, 0)?;
    let dev_feat_lo = common_mmio.read_u32(common + COMMON_DEV_FEAT)?;
    common_mmio.write_u32(common + COMMON_DEV_FEAT_SEL, 1)?;
    let dev_feat_hi = common_mmio.read_u32(common + COMMON_DEV_FEAT)?;
    let dev_features = (u64::from(dev_feat_hi) << 32) | u64::from(dev_feat_lo);

    if (dev_features & VIRTIO_F_VERSION_1) == 0 {
        mark_device_failed(common_mmio, common, status);
        return Err(VirtioError::UnsupportedFeature);
    }
    if cfg.require_access_platform && (dev_features & VIRTIO_F_ACCESS_PLATFORM) == 0 {
        mark_device_failed(common_mmio, common, status);
        return Err(VirtioError::UnsupportedFeature);
    }

    let desired = cfg.requested_features | VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM;
    let negotiated = dev_features & desired;
    let (neg_lo, neg_hi) = u64_lo_hi(negotiated);

    common_mmio.write_u32(common + COMMON_DRV_FEAT_SEL, 0)?;
    common_mmio.write_u32(common + COMMON_DRV_FEAT, neg_lo)?;
    common_mmio.write_u32(common + COMMON_DRV_FEAT_SEL, 1)?;
    common_mmio.write_u32(common + COMMON_DRV_FEAT, neg_hi)?;

    status |= VIRTIO_STATUS_FEATURES_OK;
    common_mmio.write_u8(common + COMMON_DEVICE_STATUS, status)?;
    common_mmio.fence_io();
    let readback = common_mmio.read_u8(common + COMMON_DEVICE_STATUS)?;
    if (readback & VIRTIO_STATUS_FEATURES_OK) == 0 {
        mark_device_failed(common_mmio, common, status);
        return Err(VirtioError::FeaturesRejected);
    }
    Ok((status, negotiated))
}

fn configure_pci_queues<M: VirtioMmioOps, R: DmaBufferOps>(
    common_mmio: &mut M,
    common: usize,
    ring_dma: &mut R,
    cfg: &DeviceIoConfig,
    negotiated: u64,
) -> Result<PciQueueBank, VirtioError> {
    if cfg.config_msix_vector != VIRTIO_MSI_NO_VECTOR {
        common_mmio.write_u16(common + COMMON_MSIX_CONFIG, cfg.config_msix_vector)?;
        if common_mmio.read_u16(common + COMMON_MSIX_CONFIG)? == VIRTIO_MSI_NO_VECTOR {
            return Err(VirtioError::TransportFault);
        }
    }

    let device_num_queues = common_mmio.read_u16(common + COMMON_NUM_QUEUES)?;
    if device_num_queues < cfg.queue_count {
        return Err(VirtioError::InvalidConfig);
    }

    let event_idx = (negotiated & VIRTIO_RING_F_EVENT_IDX) != 0;
    let max_vq_u16 = u16::try_from(MAX_SPLIT_VQ_SIZE).map_err(|_| VirtioError::InvalidQueueSize)?;
    let mut queues = PciQueueBank::empty();
    let mut ring_cursor = 0usize;

    for q_idx in 0..usize::from(cfg.queue_count) {
        let q_idx_u16 = u16::try_from(q_idx).map_err(|_| VirtioError::InvalidArgument)?;
        common_mmio.write_u16(common + COMMON_QUEUE_SELECT, q_idx_u16)?;
        let hw_max = common_mmio.read_u16(common + COMMON_QUEUE_SIZE)?;
        if hw_max < 2 {
            return Err(VirtioError::InvalidQueueSize);
        }
        let req_max = cfg.max_queue_sizes[q_idx].min(hw_max).min(max_vq_u16);
        let q_size = largest_power_of_two_le(req_max).ok_or(VirtioError::InvalidQueueSize)?;
        let layout = SplitVqLayout::compute(q_size)?;
        let notify_off = common_mmio.read_u16(common + COMMON_QUEUE_NOTIFY_OFF)?;

        let vq = SplitVirtqueue::new(q_size, ring_cursor, notify_off, event_idx)?;
        vq.init_ring_memory(ring_dma)?;
        let (desc_iova, avail_iova, used_iova) = vq.ring_iovas(ring_dma)?;

        common_mmio.write_u16(common + COMMON_QUEUE_SIZE, q_size)?;
        if cfg.queue_msix_vectors[q_idx] != VIRTIO_MSI_NO_VECTOR {
            common_mmio.write_u16(common + COMMON_QUEUE_MSIX_VEC, cfg.queue_msix_vectors[q_idx])?;
            if common_mmio.read_u16(common + COMMON_QUEUE_MSIX_VEC)? == VIRTIO_MSI_NO_VECTOR {
                return Err(VirtioError::TransportFault);
            }
        }
        common_mmio.write_u64_lo_hi(common + COMMON_QUEUE_DESC_LO, desc_iova.0)?;
        common_mmio.write_u64_lo_hi(common + COMMON_QUEUE_DRIVER_LO, avail_iova.0)?;
        common_mmio.write_u64_lo_hi(common + COMMON_QUEUE_DEVICE_LO, used_iova.0)?;
        common_mmio.fence_io();
        common_mmio.write_u16(common + COMMON_QUEUE_ENABLE, 1)?;

        ring_cursor = ring_cursor
            .checked_add(layout.total_bytes)
            .ok_or(VirtioError::OutOfBounds)?;
        queues.set(q_idx, vq)?;
    }
    Ok(queues)
}

/// Direct `VirtIO` 1.2 Modern `PCIe` MMIO + Hardware IOMMU `IoVa` Split Virtqueue
/// transport (`IOMMU-IO-SPEC §3, §7`), supporting up to 2 mapped Memory BARs
/// and up to [`MAX_VIRTIO_PCI_QUEUES`] (8) split virtqueues.
///
/// Enforces strictly separate directional DMA buffers:
/// - `ring_dma`: `DmaPerm::Bidirectional` (`VirtqDesc`, `VirtqAvail`, `VirtqUsed`)
/// - `dev_read_dma`: `DmaPerm::DevRead` (`SLPT: R=1, W=0`, or `Option::None` for `DevWrite`-only devices)
/// - `dev_write_dma`: `DmaPerm::DevWrite` (`SLPT: R=0, W=1`, or `Option::None` for `DevRead`-only devices)
#[derive(Debug)]
pub struct DeviceIoTransport<M, R, DR, DW, W> {
    bar0_info: PciBarMapInfo,
    bar0: M,
    bar1_info: Option<PciBarMapInfo>,
    bar1: Option<M>,
    common_win: BarWindow,
    notify_win: BarWindow,
    notify_off_multiplier: u32,
    isr_win: Option<BarWindow>,
    device_win: Option<BarWindow>,
    ring_dma: R,
    dev_read_dma: DR,
    dev_write_dma: DW,
    waiter: W,
    negotiated_features: u64,
    queue_count: u16,
    queues: PciQueueBank,
}

impl<M, R, DR, DW, W> DeviceIoTransport<M, R, DR, DW, W>
where
    M: VirtioMmioOps,
    R: DmaBufferOps,
    DR: DmaBufferOps,
    DW: DmaBufferOps,
    W: IrqWaiter,
{
    /// Single-BAR convenience wrapper around [`Self::init_multi_bar`].
    pub fn init(
        bar0: (PciBarMapInfo, M),
        ring_dma: R,
        dev_read_dma: DR,
        dev_write_dma: DW,
        waiter: W,
        cfg: DeviceIoConfig,
    ) -> Result<Self, VirtioError> {
        Self::init_multi_bar(bar0, None, ring_dma, dev_read_dma, dev_write_dma, waiter, cfg)
    }

    /// Perform full `VirtIO` 1.2 §3.1.1 initialization across 1 or 2 mapped `PCIe`
    /// Memory BARs (`bar0` + optional `bar1`).
    pub fn init_multi_bar(
        bar0: (PciBarMapInfo, M),
        bar1: Option<(PciBarMapInfo, M)>,
        mut ring_dma: R,
        dev_read_dma: DR,
        dev_write_dma: DW,
        waiter: W,
        cfg: DeviceIoConfig,
    ) -> Result<Self, VirtioError> {
        let qcount = usize::from(cfg.queue_count);
        if qcount == 0 || qcount > MAX_VIRTIO_PCI_QUEUES {
            return Err(VirtioError::InvalidArgument);
        }

        if ring_dma.is_empty() || ring_dma.perm() != DmaPerm::Bidirectional {
            return Err(VirtioError::InvalidConfig);
        }
        if !dev_read_dma.is_empty() && dev_read_dma.perm() != DmaPerm::DevRead {
            return Err(VirtioError::InvalidConfig);
        }
        if !dev_write_dma.is_empty() && dev_write_dma.perm() != DmaPerm::DevWrite {
            return Err(VirtioError::InvalidConfig);
        }

        let (bar0_info, mut bar0_mmio) = bar0;
        let (bar1_info, mut bar1_mmio) = match bar1 {
            Some((info, mmio)) => (Some(info), Some(mmio)),
            None => (None, None),
        };

        let common_win = resolve_window(&bar0_info, bar1_info.as_ref(), |b| b.common_cfg_off)
            .ok_or(VirtioError::InvalidConfig)?;
        let notify_win = resolve_window(&bar0_info, bar1_info.as_ref(), |b| b.notify_cfg_off)
            .ok_or(VirtioError::InvalidConfig)?;
        let notify_off_multiplier = if notify_win.bar_idx == 0 {
            bar0_info.notify_off_multiplier
        } else {
            bar1_info
                .as_ref()
                .ok_or(VirtioError::InvalidConfig)?
                .notify_off_multiplier
        };
        let isr_win = resolve_window(&bar0_info, bar1_info.as_ref(), |b| b.isr_cfg_off);
        let device_win = resolve_window(&bar0_info, bar1_info.as_ref(), |b| b.device_cfg_off);

        let common = common_win.offset;
        let common_mmio: &mut M = if common_win.bar_idx == 0 {
            &mut bar0_mmio
        } else {
            bar1_mmio.as_mut().ok_or(VirtioError::InvalidConfig)?
        };

        let (mut status, negotiated) = negotiate_pci_features(common_mmio, common, &cfg)?;
        let queues = match configure_pci_queues(common_mmio, common, &mut ring_dma, &cfg, negotiated)
        {
            Ok(q) => q,
            Err(err) => {
                mark_device_failed(common_mmio, common, status);
                return Err(err);
            }
        };

        status |= VIRTIO_STATUS_DRIVER_OK;
        common_mmio.write_u8(common + COMMON_DEVICE_STATUS, status)?;
        common_mmio.fence_io();

        Ok(Self {
            bar0_info,
            bar0: bar0_mmio,
            bar1_info,
            bar1: bar1_mmio,
            common_win,
            notify_win,
            notify_off_multiplier,
            isr_win,
            device_win,
            ring_dma,
            dev_read_dma,
            dev_write_dma,
            waiter,
            negotiated_features: negotiated,
            queue_count: cfg.queue_count,
            queues,
        })
    }

    #[inline]
    fn bar_ref(&self, bar_idx: u8) -> Result<&M, VirtioError> {
        if bar_idx == 0 {
            Ok(&self.bar0)
        } else {
            self.bar1.as_ref().ok_or(VirtioError::InvalidConfig)
        }
    }

    #[inline]
    fn bar_mut(&mut self, bar_idx: u8) -> Result<&mut M, VirtioError> {
        if bar_idx == 0 {
            Ok(&mut self.bar0)
        } else {
            self.bar1.as_mut().ok_or(VirtioError::InvalidConfig)
        }
    }

    /// Borrow BAR 0 MMIO adapter (for diagnostics or tests).
    #[inline]
    pub fn mmio(&self) -> &M {
        &self.bar0
    }

    /// Borrow optional BAR 1 MMIO adapter.
    #[inline]
    pub fn bar1(&self) -> Option<&M> {
        self.bar1.as_ref()
    }

    /// BAR 0 metadata.
    #[inline]
    pub const fn bar0_info(&self) -> &PciBarMapInfo {
        &self.bar0_info
    }

    /// Optional BAR 1 metadata.
    #[inline]
    pub const fn bar1_info(&self) -> Option<&PciBarMapInfo> {
        self.bar1_info.as_ref()
    }

    /// Borrow the underlying IRQ waiter (e.g. for mock test assertions).
    #[inline]
    pub fn waiter(&self) -> &W {
        &self.waiter
    }

    /// Mutably borrow the underlying IRQ waiter.
    #[inline]
    pub fn waiter_mut(&mut self) -> &mut W {
        &mut self.waiter
    }

    /// Read the `VirtIO` `DEVICE_STATUS` register.
    #[inline]
    pub fn device_status(&self) -> Result<u8, VirtioError> {
        let bar = self.bar_ref(self.common_win.bar_idx)?;
        bar.read_u8(self.common_win.offset + COMMON_DEVICE_STATUS)
    }

    /// Read the `VirtIO` `ISR_CFG` status byte (clears legacy `INTx` line on read).
    #[inline]
    pub fn read_isr_status(&self) -> Result<u8, VirtioError> {
        let win = self.isr_win.ok_or(VirtioError::InvalidConfig)?;
        let bar = self.bar_ref(win.bar_idx)?;
        bar.read_u8(win.offset)
    }

    fn resolve_iova(&self, buf: TransportBuf) -> Result<SplitVqBuffer, VirtioError> {
        if buf.len == 0 {
            return Err(VirtioError::InvalidArgument);
        }
        let off = buf.offset as usize;
        let len = buf.len as usize;
        let end = off.checked_add(len).ok_or(VirtioError::OutOfBounds)?;
        match buf.dir {
            BufDir::DevRead => {
                if end > self.dev_read_dma.len() {
                    return Err(VirtioError::OutOfBounds);
                }
                let addr = self
                    .dev_read_dma
                    .iova()
                    .0
                    .checked_add(u64::from(buf.offset))
                    .ok_or(VirtioError::OutOfBounds)?;
                Ok(SplitVqBuffer {
                    iova: IoVa(addr),
                    len: buf.len,
                    dev_write: false,
                })
            }
            BufDir::DevWrite => {
                if end > self.dev_write_dma.len() {
                    return Err(VirtioError::OutOfBounds);
                }
                let addr = self
                    .dev_write_dma
                    .iova()
                    .0
                    .checked_add(u64::from(buf.offset))
                    .ok_or(VirtioError::OutOfBounds)?;
                Ok(SplitVqBuffer {
                    iova: IoVa(addr),
                    len: buf.len,
                    dev_write: true,
                })
            }
        }
    }
}

impl<M, R, DR, DW, W> VirtqueueTransport for DeviceIoTransport<M, R, DR, DW, W>
where
    M: VirtioMmioOps,
    R: DmaBufferOps,
    DR: DmaBufferOps,
    DW: DmaBufferOps,
    W: IrqWaiter,
{
    #[inline]
    fn negotiated_features(&self) -> u64 {
        self.negotiated_features
    }

    #[inline]
    fn queue_count(&self) -> u16 {
        self.queue_count
    }

    #[inline]
    fn queue_size(&self, queue_idx: u16) -> Option<u16> {
        let idx = usize::from(queue_idx);
        self.queues.get(idx).map(SplitVirtqueue::queue_size)
    }

    fn read_device_cfg(&self, offset: u16, dst: &mut [u8]) -> Result<(), VirtioError> {
        let dev_win = self.device_win.ok_or(VirtioError::InvalidConfig)?;
        let dev_bar = self.bar_ref(dev_win.bar_idx)?;
        let base = dev_win
            .offset
            .checked_add(usize::from(offset))
            .ok_or(VirtioError::OutOfBounds)?;
        if dst.is_empty() {
            return Ok(());
        }
        if dst.len() == 1 {
            dst[0] = dev_bar.read_u8(base)?;
            return Ok(());
        }

        // VirtIO 1.2 §2.4 / §4.1.4.3 atomic multi-byte DEVICE_CFG snapshot via
        // `COMMON_CONFIG_GENERATION` bounded retry loop.
        let common_bar = self.bar_ref(self.common_win.bar_idx)?;
        let gen_off = self.common_win.offset + COMMON_CONFIG_GENERATION;
        for _ in 0..MAX_CONFIG_GEN_RETRIES {
            let gen_before = common_bar.read_u8(gen_off)?;
            fence(Ordering::Acquire);
            for (i, byte) in dst.iter_mut().enumerate() {
                let off = base.checked_add(i).ok_or(VirtioError::OutOfBounds)?;
                *byte = dev_bar.read_u8(off)?;
            }
            fence(Ordering::Acquire);
            let gen_after = common_bar.read_u8(gen_off)?;
            if gen_before == gen_after {
                return Ok(());
            }
        }
        Err(VirtioError::DeviceFailed)
    }

    #[inline]
    fn buf_capacity(&self, dir: BufDir) -> u32 {
        let len = match dir {
            BufDir::DevRead => self.dev_read_dma.len(),
            BufDir::DevWrite => self.dev_write_dma.len(),
        };
        u32::try_from(len).unwrap_or(u32::MAX)
    }

    fn write_buf(&mut self, dir: BufDir, offset: u32, src: &[u8]) -> Result<(), VirtioError> {
        match dir {
            BufDir::DevRead => self.dev_read_dma.write_bytes(offset as usize, src),
            BufDir::DevWrite => self.dev_write_dma.write_bytes(offset as usize, src),
        }
    }

    fn read_buf(&self, dir: BufDir, offset: u32, dst: &mut [u8]) -> Result<(), VirtioError> {
        match dir {
            BufDir::DevRead => self.dev_read_dma.read_bytes(offset as usize, dst),
            BufDir::DevWrite => self.dev_write_dma.read_bytes(offset as usize, dst),
        }
    }

    fn submit_chain(
        &mut self,
        queue_idx: u16,
        cookie: u64,
        bufs: &[TransportBuf],
    ) -> Result<(), VirtioError> {
        if bufs.is_empty() || bufs.len() > MAX_IO_QUEUE_CHAIN_SEGS {
            return Err(VirtioError::InvalidArgument);
        }
        let q_idx = usize::from(queue_idx);
        if q_idx >= usize::from(self.queue_count) {
            return Err(VirtioError::InvalidArgument);
        }

        let mut vq_bufs = [SplitVqBuffer {
            iova: IoVa(0),
            len: 0,
            dev_write: false,
        }; MAX_IO_QUEUE_CHAIN_SEGS];
        for (dst, &b) in vq_bufs.iter_mut().zip(bufs.iter()) {
            *dst = self.resolve_iova(b)?;
        }

        let vq = self
            .queues
            .get_mut(q_idx)
            .ok_or(VirtioError::InvalidConfig)?;
        let (_head, old_avail) = vq.push_chain(&mut self.ring_dma, cookie, &vq_bufs[..bufs.len()])?;
        if vq.needs_notify(&self.ring_dma, old_avail)? {
            let stride = usize::from(vq.notify_off())
                .checked_mul(self.notify_off_multiplier as usize)
                .ok_or(VirtioError::OutOfBounds)?;
            let doorbell_off = self
                .notify_win
                .offset
                .checked_add(stride)
                .ok_or(VirtioError::OutOfBounds)?;
            let notify_bar = self.bar_mut(self.notify_win.bar_idx)?;
            notify_bar.fence_io();
            notify_bar.write_u16(doorbell_off, queue_idx)?;
        }
        Ok(())
    }

    fn poll_completions(
        &mut self,
        queue_idx: u16,
        out: &mut [IoQueueCqe],
    ) -> Result<usize, VirtioError> {
        let q_idx = usize::from(queue_idx);
        let vq = self
            .queues
            .get_mut(q_idx)
            .ok_or(VirtioError::InvalidArgument)?;
        let mut count = 0usize;
        while count < out.len() {
            match vq.pop_used(&mut self.ring_dma)? {
                Some(c) => {
                    out[count] = IoQueueCqe {
                        req_cookie: c.cookie,
                        bytes_written: c.bytes_written,
                        status: 0,
                    };
                    count += 1;
                }
                None => break,
            }
        }
        Ok(count)
    }

    fn wait_for_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError> {
        self.waiter.wait_irq(irq_src_idx)?;
        self.waiter.ack_irq(irq_src_idx)
    }

    fn ack_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError> {
        self.waiter.ack_irq(irq_src_idx)
    }
}

// ── Transport 2: Paravirtual Firecracker `IoQueueTransport` ───────────────

/// Configuration parameters for [`IoQueueTransport::init`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct IoQueueConfig {
    /// Setup request passed to `cap_invoke::IO_QUEUE_SETUP (0x16)`.
    pub setup_req: IoQueueSetupReq,
    /// Byte size reserved at the front of `IoQueuePool` for `BufDir::DevRead`.
    /// The remainder `[dev_read_bytes..pool_byte_len)` is reserved for `BufDir::DevWrite`.
    pub dev_read_bytes: u32,
}

/// Paravirtual Firecracker kernel-mediated `IoQueue` transport (`0x16..=0x19`
/// + `CAP_IRQ`; `IOMMU-IO-SPEC §4, §7`).
#[derive(Debug)]
pub struct IoQueueTransport<Q, W> {
    ops: Q,
    waiter: W,
    info: IoQueueSetupInfo,
    queue_count: u16,
    dev_read_len: u32,
    dev_write_base: u32,
    dev_write_len: u32,
}

impl<Q, W> IoQueueTransport<Q, W>
where
    Q: IoQueueOps,
    W: IrqWaiter,
{
    /// Invoke `IO_QUEUE_SETUP (0x16)` and partition `RegionBacking::IoQueuePool`
    /// into disjoint `DevRead` and `DevWrite` regions.
    pub fn init(mut ops: Q, waiter: W, cfg: IoQueueConfig) -> Result<Self, VirtioError> {
        let qcount = cfg.setup_req.queue_count;
        if qcount == 0 || usize::from(qcount) > MAX_IO_QUEUES_PER_DEV {
            return Err(VirtioError::InvalidArgument);
        }
        if cfg.setup_req.pool_pages == 0
            || (cfg.setup_req.pool_pages as usize) > MAX_IO_QUEUE_POOL_PAGES
        {
            return Err(VirtioError::InvalidArgument);
        }
        let info = ops.setup(&cfg.setup_req)?;
        if (info.negotiated_features & VIRTIO_F_VERSION_1) == 0 {
            return Err(VirtioError::UnsupportedFeature);
        }
        let max_pool_bytes = u32::try_from(MAX_IO_QUEUE_POOL_PAGES * FRAME_SIZE)
            .map_err(|_| VirtioError::InvalidConfig)?;
        let pool_len = info.pool_byte_len;
        if pool_len == 0
            || pool_len > max_pool_bytes
            || (pool_len as usize) > ops.pool_len()
            || cfg.dev_read_bytes > pool_len
        {
            return Err(VirtioError::InvalidConfig);
        }
        for &qsz in info.actual_queue_sizes.iter().take(usize::from(qcount)) {
            if qsz < 2 {
                return Err(VirtioError::InvalidQueueSize);
            }
        }
        let dev_write_base = cfg.dev_read_bytes;
        let dev_write_len = pool_len - cfg.dev_read_bytes;
        Ok(Self {
            ops,
            waiter,
            info,
            queue_count: qcount,
            dev_read_len: cfg.dev_read_bytes,
            dev_write_base,
            dev_write_len,
        })
    }

    /// Borrow the setup metadata returned by `IO_QUEUE_SETUP`.
    #[inline]
    pub const fn setup_info(&self) -> &IoQueueSetupInfo {
        &self.info
    }

    /// Borrow the underlying [`IoQueueOps`] adapter.
    #[inline]
    pub fn ops(&self) -> &Q {
        &self.ops
    }

    /// Borrow the underlying [`IrqWaiter`].
    #[inline]
    pub fn waiter(&self) -> &W {
        &self.waiter
    }

    fn resolve_pool_offset(&self, dir: BufDir, offset: u32, len: u32) -> Result<u32, VirtioError> {
        let end = offset.checked_add(len).ok_or(VirtioError::OutOfBounds)?;
        match dir {
            BufDir::DevRead => {
                if end > self.dev_read_len {
                    return Err(VirtioError::OutOfBounds);
                }
                Ok(offset)
            }
            BufDir::DevWrite => {
                if end > self.dev_write_len {
                    return Err(VirtioError::OutOfBounds);
                }
                self.dev_write_base
                    .checked_add(offset)
                    .ok_or(VirtioError::OutOfBounds)
            }
        }
    }
}

impl<Q, W> VirtqueueTransport for IoQueueTransport<Q, W>
where
    Q: IoQueueOps,
    W: IrqWaiter,
{
    #[inline]
    fn negotiated_features(&self) -> u64 {
        self.info.negotiated_features
    }

    #[inline]
    fn queue_count(&self) -> u16 {
        self.queue_count
    }

    #[inline]
    fn queue_size(&self, queue_idx: u16) -> Option<u16> {
        let idx = usize::from(queue_idx);
        if idx < usize::from(self.queue_count) {
            Some(self.info.actual_queue_sizes[idx])
        } else {
            None
        }
    }

    fn read_device_cfg(&self, offset: u16, dst: &mut [u8]) -> Result<(), VirtioError> {
        self.ops.read_device_cfg(offset, dst)
    }

    #[inline]
    fn buf_capacity(&self, dir: BufDir) -> u32 {
        match dir {
            BufDir::DevRead => self.dev_read_len,
            BufDir::DevWrite => self.dev_write_len,
        }
    }

    fn write_buf(&mut self, dir: BufDir, offset: u32, src: &[u8]) -> Result<(), VirtioError> {
        let len = u32::try_from(src.len()).map_err(|_| VirtioError::OutOfBounds)?;
        let pool_off = self.resolve_pool_offset(dir, offset, len)?;
        self.ops.write_pool(pool_off as usize, src)
    }

    fn read_buf(&self, dir: BufDir, offset: u32, dst: &mut [u8]) -> Result<(), VirtioError> {
        let len = u32::try_from(dst.len()).map_err(|_| VirtioError::OutOfBounds)?;
        let pool_off = self.resolve_pool_offset(dir, offset, len)?;
        self.ops.read_pool(pool_off as usize, dst)
    }

    fn submit_chain(
        &mut self,
        queue_idx: u16,
        cookie: u64,
        bufs: &[TransportBuf],
    ) -> Result<(), VirtioError> {
        if bufs.is_empty()
            || bufs.len() > MAX_IO_QUEUE_CHAIN_SEGS
            || queue_idx >= self.queue_count
        {
            return Err(VirtioError::InvalidArgument);
        }
        let mut segs = [IoQueueBufSeg::default(); MAX_IO_QUEUE_CHAIN_SEGS];
        for (dst, &b) in segs.iter_mut().zip(bufs.iter()) {
            if b.len == 0 {
                return Err(VirtioError::InvalidArgument);
            }
            let pool_offset = self.resolve_pool_offset(b.dir, b.offset, b.len)?;
            let buf_flags = match b.dir {
                BufDir::DevRead => IO_BUF_FLAG_DEV_READ,
                BufDir::DevWrite => IO_BUF_FLAG_DEV_WRITE,
            };
            *dst = IoQueueBufSeg {
                pool_offset,
                byte_len: b.len,
                buf_flags,
            };
        }
        let chain = IoQueueChainWire::new(cookie, &segs[..bufs.len()])
            .ok_or(VirtioError::InvalidArgument)?;
        let submitted = self.ops.submit(queue_idx, &[chain], 0)?;
        if submitted != 1 {
            return Err(VirtioError::TransportFault);
        }
        Ok(())
    }

    fn poll_completions(
        &mut self,
        queue_idx: u16,
        out: &mut [IoQueueCqe],
    ) -> Result<usize, VirtioError> {
        if queue_idx >= self.queue_count {
            return Err(VirtioError::InvalidArgument);
        }
        self.ops.complete(queue_idx, out)
    }

    fn wait_for_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError> {
        self.waiter.wait_irq(irq_src_idx)?;
        self.waiter.ack_irq(irq_src_idx)
    }

    fn ack_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError> {
        self.waiter.ack_irq(irq_src_idx)
    }
}

// ── Runtime-Selectable Unified Transport Enum ─────────────────────────────

/// Runtime-selectable transport wrapper enabling a single Ring-3 driver ELF
/// to choose [`DeviceIoTransport`] (IOMMU `PCIe`) or [`IoQueueTransport`]
/// (Firecracker paravirtual) at startup without monomorphization duplication.
#[derive(Debug)]
pub enum AnyVirtioTransport<D, Q> {
    DeviceIo(D),
    IoQueue(Q),
}

impl<D, Q> VirtqueueTransport for AnyVirtioTransport<D, Q>
where
    D: VirtqueueTransport,
    Q: VirtqueueTransport,
{
    #[inline]
    fn negotiated_features(&self) -> u64 {
        match self {
            Self::DeviceIo(t) => t.negotiated_features(),
            Self::IoQueue(t) => t.negotiated_features(),
        }
    }

    #[inline]
    fn queue_count(&self) -> u16 {
        match self {
            Self::DeviceIo(t) => t.queue_count(),
            Self::IoQueue(t) => t.queue_count(),
        }
    }

    #[inline]
    fn queue_size(&self, queue_idx: u16) -> Option<u16> {
        match self {
            Self::DeviceIo(t) => t.queue_size(queue_idx),
            Self::IoQueue(t) => t.queue_size(queue_idx),
        }
    }

    #[inline]
    fn read_device_cfg(&self, offset: u16, dst: &mut [u8]) -> Result<(), VirtioError> {
        match self {
            Self::DeviceIo(t) => t.read_device_cfg(offset, dst),
            Self::IoQueue(t) => t.read_device_cfg(offset, dst),
        }
    }

    #[inline]
    fn buf_capacity(&self, dir: BufDir) -> u32 {
        match self {
            Self::DeviceIo(t) => t.buf_capacity(dir),
            Self::IoQueue(t) => t.buf_capacity(dir),
        }
    }

    #[inline]
    fn write_buf(&mut self, dir: BufDir, offset: u32, src: &[u8]) -> Result<(), VirtioError> {
        match self {
            Self::DeviceIo(t) => t.write_buf(dir, offset, src),
            Self::IoQueue(t) => t.write_buf(dir, offset, src),
        }
    }

    #[inline]
    fn read_buf(&self, dir: BufDir, offset: u32, dst: &mut [u8]) -> Result<(), VirtioError> {
        match self {
            Self::DeviceIo(t) => t.read_buf(dir, offset, dst),
            Self::IoQueue(t) => t.read_buf(dir, offset, dst),
        }
    }

    #[inline]
    fn submit_chain(
        &mut self,
        queue_idx: u16,
        cookie: u64,
        bufs: &[TransportBuf],
    ) -> Result<(), VirtioError> {
        match self {
            Self::DeviceIo(t) => t.submit_chain(queue_idx, cookie, bufs),
            Self::IoQueue(t) => t.submit_chain(queue_idx, cookie, bufs),
        }
    }

    #[inline]
    fn poll_completions(
        &mut self,
        queue_idx: u16,
        out: &mut [IoQueueCqe],
    ) -> Result<usize, VirtioError> {
        match self {
            Self::DeviceIo(t) => t.poll_completions(queue_idx, out),
            Self::IoQueue(t) => t.poll_completions(queue_idx, out),
        }
    }

    #[inline]
    fn wait_for_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError> {
        match self {
            Self::DeviceIo(t) => t.wait_for_irq(irq_src_idx),
            Self::IoQueue(t) => t.wait_for_irq(irq_src_idx),
        }
    }

    #[inline]
    fn ack_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError> {
        match self {
            Self::DeviceIo(t) => t.ack_irq(irq_src_idx),
            Self::IoQueue(t) => t.ack_irq(irq_src_idx),
        }
    }
}

#[inline]
const fn largest_power_of_two_le(n: u16) -> Option<u16> {
    if n < 2 {
        return None;
    }
    let mut p = 1u16;
    while p <= (n >> 1) {
        p <<= 1;
    }
    Some(p)
}
