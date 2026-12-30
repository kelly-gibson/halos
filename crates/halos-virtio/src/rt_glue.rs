//! Shared Ring-3 `halos-rt` -> `halos-virtio` hardware transport adapters
//! (opt-in via `feature = "rt"`, zero `unsafe`, zero external crates).
//!
//! Eliminates duplicated `RtMmio`, `RtDma`, `RtIrqWaiter`, `RtIoQueue`, and
//! `map_virtio_bars` boilerplate across `services/virtio-{blk,console,rng,net}`.

use core::sync::atomic::{Ordering, fence};

use halos_abi::{
    CapSlot, DmaPerm, IoQueueChainWire, IoQueueCqe, IoQueueSetupInfo, IoQueueSetupReq, IoVa,
    PciBarMapInfo,
};
use halos_rt::{
    DeviceIoRole, DmaRegion, EndpointRecvRole, IoMemError, IoQueueRole, MmioRegion, TypedSlot,
    syscall_endpoint_wait, syscall_io_ack_irq, syscall_io_map_mmio_region,
    syscall_io_queue_complete, syscall_io_queue_setup_region, syscall_io_queue_submit,
    syscall_io_read_device_cfg, trap_invalid_poll,
};

use crate::transport::{
    COMMON_NUM_QUEUES, DmaBufferOps, IoQueueOps, IrqWaiter, VirtioError, VirtioMmioOps,
};

#[inline]
fn map_mem_err(err: IoMemError) -> VirtioError {
    match err {
        IoMemError::OutOfBounds => VirtioError::OutOfBounds,
        IoMemError::Unaligned | IoMemError::InvalidBase => VirtioError::InvalidConfig,
    }
}

/// Safe [`VirtioMmioOps`] adapter backed by a Ring-3 [`MmioRegion`].
pub struct RtMmio(pub MmioRegion);

impl VirtioMmioOps for RtMmio {
    fn read_u8(&self, offset: usize) -> Result<u8, VirtioError> {
        self.0.read_u8(offset).map_err(map_mem_err)
    }
    fn write_u8(&mut self, offset: usize, val: u8) -> Result<(), VirtioError> {
        self.0.write_u8(offset, val).map_err(map_mem_err)
    }
    fn read_u16(&self, offset: usize) -> Result<u16, VirtioError> {
        self.0.read_u16(offset).map_err(map_mem_err)
    }
    fn write_u16(&mut self, offset: usize, val: u16) -> Result<(), VirtioError> {
        self.0.write_u16(offset, val).map_err(map_mem_err)
    }
    fn read_u32(&self, offset: usize) -> Result<u32, VirtioError> {
        self.0.read_u32(offset).map_err(map_mem_err)
    }
    fn write_u32(&mut self, offset: usize, val: u32) -> Result<(), VirtioError> {
        self.0.write_u32(offset, val).map_err(map_mem_err)
    }
    fn write_u64_lo_hi(&mut self, offset: usize, val: u64) -> Result<(), VirtioError> {
        self.0.write_u64_lo_hi(offset, val).map_err(map_mem_err)
    }
    fn fence_io(&self) {
        self.0.fence_io();
    }
}

/// Safe [`DmaBufferOps`] adapter backed by a Ring-3 [`DmaRegion`].
pub struct RtDma(pub DmaRegion);

impl DmaBufferOps for RtDma {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn iova(&self) -> IoVa {
        self.0.iova()
    }
    fn perm(&self) -> DmaPerm {
        self.0.perm()
    }
    fn read_u16(&self, offset: usize) -> Result<u16, VirtioError> {
        self.0.read_u16(offset).map_err(map_mem_err)
    }
    fn write_u16(&mut self, offset: usize, val: u16) -> Result<(), VirtioError> {
        self.0.write_u16(offset, val).map_err(map_mem_err)
    }
    fn read_u32(&self, offset: usize) -> Result<u32, VirtioError> {
        self.0.read_u32(offset).map_err(map_mem_err)
    }
    fn write_u32(&mut self, offset: usize, val: u32) -> Result<(), VirtioError> {
        self.0.write_u32(offset, val).map_err(map_mem_err)
    }
    fn read_u64(&self, offset: usize) -> Result<u64, VirtioError> {
        self.0.read_u64(offset).map_err(map_mem_err)
    }
    fn write_u64(&mut self, offset: usize, val: u64) -> Result<(), VirtioError> {
        self.0.write_u64(offset, val).map_err(map_mem_err)
    }
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), VirtioError> {
        self.0.read_bytes(offset, dst).map_err(map_mem_err)
    }
    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), VirtioError> {
        self.0.write_bytes(offset, src).map_err(map_mem_err)
    }
    fn zero_range(&mut self, offset: usize, len: usize) -> Result<(), VirtioError> {
        self.0.zero_range(offset, len).map_err(map_mem_err)
    }
    fn fence_acquire(&self) {
        fence(Ordering::Acquire);
    }
    fn fence_release(&self) {
        fence(Ordering::Release);
    }
    fn fence_full(&self) {
        fence(Ordering::SeqCst);
    }
}

/// Safe [`IrqWaiter`] adapter blocking strictly via `OpSelector::EndpointWait`
/// and acknowledging hardware IRQs via `IO_ACK_IRQ`.
pub struct RtIrqWaiter {
    pub io_slot: CapSlot,
    pub notify_ep: TypedSlot<EndpointRecvRole>,
}

impl RtIrqWaiter {
    #[inline]
    pub const fn new(io_slot: CapSlot, notify_ep: TypedSlot<EndpointRecvRole>) -> Self {
        Self { io_slot, notify_ep }
    }
}

impl IrqWaiter for RtIrqWaiter {
    fn wait_irq(&mut self, _irq_src_idx: u16) -> Result<(), VirtioError> {
        syscall_endpoint_wait(self.notify_ep.slot_bit(), u64::MAX)
            .map(|_| ())
            .map_err(VirtioError::Syscall)
    }

    fn ack_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError> {
        syscall_io_ack_irq(self.io_slot, irq_src_idx).map_err(VirtioError::Syscall)
    }
}

/// Safe [`IoQueueOps`] adapter backed by `IO_QUEUE_SETUP`/`SUBMIT`/`COMPLETE`
/// and `IO_READ_DEVICE_CFG` syscalls.
pub struct RtIoQueue {
    slot: TypedSlot<IoQueueRole>,
    pool: Option<DmaRegion>,
}

impl RtIoQueue {
    #[inline]
    pub const fn new(slot: TypedSlot<IoQueueRole>) -> Self {
        Self { slot, pool: None }
    }
}

impl IoQueueOps for RtIoQueue {
    fn setup(&mut self, req: &IoQueueSetupReq) -> Result<IoQueueSetupInfo, VirtioError> {
        let (info, region) =
            syscall_io_queue_setup_region(self.slot, req).map_err(VirtioError::Syscall)?;
        self.pool = Some(region);
        Ok(info)
    }

    fn submit(
        &mut self,
        queue_idx: u16,
        chains: &[IoQueueChainWire],
        flags: u64,
    ) -> Result<usize, VirtioError> {
        syscall_io_queue_submit(self.slot, queue_idx, chains, flags).map_err(VirtioError::Syscall)
    }

    fn complete(
        &mut self,
        queue_idx: u16,
        out_cqes: &mut [IoQueueCqe],
    ) -> Result<usize, VirtioError> {
        syscall_io_queue_complete(self.slot, queue_idx, out_cqes).map_err(VirtioError::Syscall)
    }

    fn read_device_cfg(&self, offset: u16, dst: &mut [u8]) -> Result<(), VirtioError> {
        let copied = syscall_io_read_device_cfg(self.slot.slot(), offset, dst)
            .map_err(VirtioError::Syscall)?;
        if copied != dst.len() {
            return Err(VirtioError::TransportFault);
        }
        Ok(())
    }

    fn pool_len(&self) -> usize {
        self.pool.as_ref().map_or(0, DmaRegion::len)
    }

    fn read_pool(&self, offset: usize, dst: &mut [u8]) -> Result<(), VirtioError> {
        self.pool
            .as_ref()
            .ok_or(VirtioError::InvalidConfig)?
            .read_bytes(offset, dst)
            .map_err(map_mem_err)
    }

    fn write_pool(&mut self, offset: usize, src: &[u8]) -> Result<(), VirtioError> {
        self.pool
            .as_ref()
            .ok_or(VirtioError::InvalidConfig)?
            .write_bytes(offset, src)
            .map_err(map_mem_err)
    }
}

/// Returns `true` iff `info` advertises at least one `VirtIO` 1.2 PCI capability.
#[inline]
pub const fn has_virtio_caps(info: &PciBarMapInfo) -> bool {
    info.common_cfg_off != u32::MAX
        || info.notify_cfg_off != u32::MAX
        || info.isr_cfg_off != u32::MAX
        || info.device_cfg_off != u32::MAX
}

/// Probe and map up to 2 `VirtIO` 1.2 `PCIe` MMIO BARs (`0..6`) for `device_io_slot`.
pub fn map_virtio_bars(
    device_io_slot: TypedSlot<DeviceIoRole>,
) -> ((PciBarMapInfo, RtMmio), Option<(PciBarMapInfo, RtMmio)>) {
    let mut bar0: Option<(PciBarMapInfo, RtMmio)> = None;
    let mut bar1: Option<(PciBarMapInfo, RtMmio)> = None;

    for bar_idx in 0u8..6 {
        let Ok((info, region)) = syscall_io_map_mmio_region(device_io_slot, bar_idx) else {
            continue;
        };
        if !has_virtio_caps(&info) {
            continue;
        }
        if bar0.is_none() {
            bar0 = Some((info, RtMmio(region)));
        } else if bar1.is_none() {
            bar1 = Some((info, RtMmio(region)));
            break;
        }
    }
    let Some(first) = bar0 else {
        trap_invalid_poll()
    };
    (first, bar1)
}

/// Safely read `COMMON_NUM_QUEUES` (`common_cfg_off + 0x12`) across mapped
/// `VirtIO` 1.2 `PCIe` BARs (`bar0`, optional `bar1`) without assuming
/// `COMMON_CFG` sits at offset `0` of `bar0` (`QA-037 §4`).
pub fn probe_virtio_num_queues(
    bar0: &(PciBarMapInfo, RtMmio),
    bar1: Option<&(PciBarMapInfo, RtMmio)>,
) -> Result<u16, VirtioError> {
    let common_bar = if bar0.0.common_cfg_off != u32::MAX {
        bar0
    } else if let Some(b1) = bar1
        && b1.0.common_cfg_off != u32::MAX
    {
        b1
    } else {
        return Err(VirtioError::InvalidConfig);
    };
    let base = usize::try_from(common_bar.0.common_cfg_off)
        .map_err(|_| VirtioError::InvalidConfig)?;
    let off = base
        .checked_add(COMMON_NUM_QUEUES)
        .ok_or(VirtioError::OutOfBounds)?;
    common_bar.1.read_u16(off)
}
