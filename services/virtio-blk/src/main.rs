//! Unprivileged Ring-3 HALOS **VirtIO 1.2 PCIe Block Driver** (`services/virtio-blk`).
//!
//! Runs strictly in Ring 3 inside its own isolated `CR3` and `DomainId` with
//! ZERO kernel privilege. Obtains its PCIe MMIO BAR via `cap_invoke::IO_MAP_MMIO`
//! (`IoClass::MMIO`) and its 3 zeroed 4 KiB DMA frames via `cap_invoke::IO_ALLOC_DMA`
//! (`IoClass::DMA`), initializes VirtIO 1.0/1.2 Modern split virtqueue 0 strictly
//! from user space, and serves real 4 KiB block `Read`/`Write`/`Flush`/`Capacity`
//! requests over copy-only Tier-A/Tier-B IPC.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{Ordering, fence};

use halos_abi::syscall::cap_invoke;
use halos_abi::{
    BLK_BLOCK_SIZE, BLK_REQ_HEADER_WIRE_SIZE, BLK_REQ_TAG, BLK_RESP_HEADER_WIRE_SIZE, BLK_RESP_TAG,
    BlkOp, BlkReqHeader, BlkRespHeader, CapSlot, DMA_GRANT_INFO_WIRE_SIZE, DmaGrantInfo, DmaPerm,
    HandleKind, IoClass, PCI_BAR_MAP_INFO_WIRE_SIZE, PciBarMapInfo, RecvMode, SyscallStatus,
    TraceLevel, TraceRecord, WireCodec,
};
use halos_rt::{
    ClaimOnceStatic, DeviceIoRole, EndpointRecvRole, EndpointSendRole, TYPED_SLOT_HEAP, TypedSlot,
    find_handle_nth, parse_stackful_auxv, syscall_cap_invoke, syscall_cap_invoke5, syscall_exit,
    syscall_recv, syscall_send, syscall_trace, syscall_yield,
};

/// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`) & typed capability slots:
/// - Slot 0: `HeapGrant` (`ReadWrite`)
/// - Slot 1: `BLK_REQ_EP` (`EndpointRecv`)
/// - Slot 2: `BLK_REPLY_EP` (`EndpointSend`)
/// - Slot 3: `DeviceIo` (`IoClass::MMIO | IoClass::DMA`)
const SLOT_BLK_REQ: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_BLK_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
const SLOT_DEVICE_IO: TypedSlot<DeviceIoRole> = TypedSlot::new(CapSlot(3));

halos_rt::halos_note_stackful!(16);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_BLK_REQ.default_spec(),
    SLOT_BLK_REPLY.default_spec(),
    SLOT_DEVICE_IO.spec(IoClass::MMIO.0 | IoClass::DMA.0, 0),
]);
halos_rt::halos_entry_stackful!(virtio_blk_main);

// Structured trace IDs for VirtIO-blk driver telemetry.
const TRACE_VBLK_READY: u32 = 0x7001;
const TRACE_VBLK_IO_ERR: u32 = 0x70EE;
#[cfg(feature = "fault-injection")]
const TRACE_VBLK_FAULT_TRIGGER: u32 = 0x70FF;

// VirtIO 1.2 status bits (§2.1).
const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

// VirtIO feature bits.
const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9; // feature word 0
const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0; // bit 32 -> feature word 1 bit 0

// VirtIO common_cfg register offsets (§4.1.4.3).
const COMMON_DEV_FEAT_SEL: usize = 0x00;
const COMMON_DEV_FEAT: usize = 0x04;
const COMMON_DRV_FEAT_SEL: usize = 0x08;
const COMMON_DRV_FEAT: usize = 0x0C;
const COMMON_MSIX_CONFIG: usize = 0x10;
const COMMON_DEVICE_STATUS: usize = 0x14;
const COMMON_CONFIG_GENERATION: usize = 0x15;
const COMMON_QUEUE_SELECT: usize = 0x16;
const COMMON_QUEUE_SIZE: usize = 0x18;
const COMMON_QUEUE_MSIX_VEC: usize = 0x1A;
const COMMON_QUEUE_ENABLE: usize = 0x1C;
const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1E;
const COMMON_QUEUE_DESC_LO: usize = 0x20;
const COMMON_QUEUE_DESC_HI: usize = 0x24;
const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
const COMMON_QUEUE_DRIVER_HI: usize = 0x2C;
const COMMON_QUEUE_DEVICE_LO: usize = 0x30;
const COMMON_QUEUE_DEVICE_HI: usize = 0x34;

const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

// VirtIO split virtqueue constants (§2.7).
const QUEUE_SIZE: u16 = 16;
const VQ_DESC_OFF: usize = 0x000; // 16 * 16 = 256 bytes
const VQ_AVAIL_OFF: usize = 0x100; // 2 + 2 + 32 + 2 = 38 bytes
const VQ_USED_OFF: usize = 0x200; // 2 + 2 + 128 + 2 = 134 bytes

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;
const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

// VirtIO block request types (§5.2.6).
const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_S_OK: u8 = 0;

// Request header + status byte layout inside DMA page 1.
const REQ_HDR_OFF: usize = 0x000;
const REQ_STATUS_OFF: usize = 0x040;

const IPC_MSG_MAX: usize = BLK_REQ_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE;

static REQ_BUF: ClaimOnceStatic<[u8; IPC_MSG_MAX]> = ClaimOnceStatic::new([0u8; IPC_MSG_MAX]);
static RESP_BUF: ClaimOnceStatic<[u8; IPC_MSG_MAX]> = ClaimOnceStatic::new([0u8; IPC_MSG_MAX]);

#[repr(C)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE as usize],
    used_event: u16,
}

#[repr(C)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QUEUE_SIZE as usize],
    avail_event: u16,
}

#[repr(C)]
struct VirtioBlkReqHdr {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

#[inline]
unsafe fn mmio_read_u8(base: usize, off: usize) -> u8 {
    unsafe { ptr::read_volatile((base + off) as *const u8) }
}

#[inline]
unsafe fn mmio_write_u8(base: usize, off: usize, val: u8) {
    unsafe { ptr::write_volatile((base + off) as *mut u8, val) }
}

#[inline]
unsafe fn mmio_read_u16(base: usize, off: usize) -> u16 {
    unsafe { ptr::read_volatile((base + off) as *const u16) }
}

#[inline]
unsafe fn mmio_write_u16(base: usize, off: usize, val: u16) {
    unsafe { ptr::write_volatile((base + off) as *mut u16, val) }
}

#[inline]
unsafe fn mmio_read_u32(base: usize, off: usize) -> u32 {
    unsafe { ptr::read_volatile((base + off) as *const u32) }
}

#[inline]
unsafe fn mmio_write_u32(base: usize, off: usize, val: u32) {
    unsafe { ptr::write_volatile((base + off) as *mut u32, val) }
}

fn alloc_dma_page(io_slot: TypedSlot<DeviceIoRole>) -> DmaGrantInfo {
    let mut wire = [0u8; DMA_GRANT_INFO_WIRE_SIZE];
    if syscall_cap_invoke5(
        io_slot.slot(),
        cap_invoke::IO_ALLOC_DMA,
        1,
        DmaPerm::Bidirectional as u64,
        wire.as_mut_ptr() as usize as u64,
        wire.len() as u64,
    )
    .is_err()
    {
        unsafe { asm!("ud2", options(noreturn)) }
    }
    match DmaGrantInfo::decode_exact(&wire) {
        Ok(info) => info,
        Err(_) => unsafe { asm!("ud2", options(noreturn)) },
    }
}

struct VirtioBlkDevice {
    common_va: usize,
    doorbell_va: usize,
    vq_va: usize,
    req_va: usize,
    req_iova: u64,
    data_va: usize,
    data_iova: u64,
    avail_idx: u16,
    capacity_blocks: u64,
    has_flush: bool,
}

impl VirtioBlkDevice {
    fn init(io_slot: TypedSlot<DeviceIoRole>) -> Self {
        let mut pci_wire = [0u8; PCI_BAR_MAP_INFO_WIRE_SIZE];
        let mut mapped = false;
        for bar_idx in 0u64..6 {
            if syscall_cap_invoke(
                io_slot.slot(),
                cap_invoke::IO_MAP_MMIO,
                bar_idx,
                pci_wire.as_mut_ptr() as usize as u64,
                pci_wire.len() as u64,
            )
            .is_ok()
            {
                mapped = true;
                break;
            }
        }
        if !mapped {
            unsafe { asm!("ud2", options(noreturn)) }
        }
        let pci = match PciBarMapInfo::decode_exact(&pci_wire) {
            Ok(p) => p,
            Err(_) => unsafe { asm!("ud2", options(noreturn)) },
        };

        // Strictly validate MMIO BAR capability offsets before forming any MMIO pointers (`[MF-7]`).
        if pci.mmio_base_va.checked_add(pci.bar_size).is_none()
            || (pci.common_cfg_off as u64)
                .checked_add(0x38)
                .is_none_or(|end| end > pci.bar_size)
            || (pci.device_cfg_off as u64)
                .checked_add(8)
                .is_none_or(|end| end > pci.bar_size)
        {
            unsafe { asm!("ud2", options(noreturn)) }
        }

        let vq_dma = alloc_dma_page(io_slot);
        let req_dma = alloc_dma_page(io_slot);
        let data_dma = alloc_dma_page(io_slot);

        let common = (pci.mmio_base_va + pci.common_cfg_off as u64) as usize;
        let device_cfg = (pci.mmio_base_va + pci.device_cfg_off as u64) as usize;

        unsafe {
            // 1. Reset device and verify hardware read-back `0` (`[MF-7]`).
            mmio_write_u8(common, COMMON_DEVICE_STATUS, 0);
            fence(Ordering::SeqCst);
            for _ in 0..10_000 {
                if mmio_read_u8(common, COMMON_DEVICE_STATUS) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            if mmio_read_u8(common, COMMON_DEVICE_STATUS) != 0 {
                asm!("ud2", options(noreturn));
            }

            // 2. ACKNOWLEDGE | DRIVER.
            mmio_write_u8(common, COMMON_DEVICE_STATUS, VIRTIO_STATUS_ACKNOWLEDGE);
            mmio_write_u8(
                common,
                COMMON_DEVICE_STATUS,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            );

            // 3. Negotiate features (`VIRTIO_F_VERSION_1` + `VIRTIO_BLK_F_FLUSH`).
            mmio_write_u32(common, COMMON_DEV_FEAT_SEL, 0);
            let feat_lo = mmio_read_u32(common, COMMON_DEV_FEAT);
            mmio_write_u32(common, COMMON_DEV_FEAT_SEL, 1);
            let feat_hi = mmio_read_u32(common, COMMON_DEV_FEAT);
            if (feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
                asm!("ud2", options(noreturn));
            }
            let has_flush = (feat_lo & VIRTIO_BLK_F_FLUSH) != 0;
            let driver_feat_lo = if has_flush { VIRTIO_BLK_F_FLUSH } else { 0 };

            mmio_write_u32(common, COMMON_DRV_FEAT_SEL, 0);
            mmio_write_u32(common, COMMON_DRV_FEAT, driver_feat_lo);
            mmio_write_u32(common, COMMON_DRV_FEAT_SEL, 1);
            mmio_write_u32(common, COMMON_DRV_FEAT, VIRTIO_F_VERSION_1_HI);

            // 4. FEATURES_OK & readback verification.
            let features_status =
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
            mmio_write_u8(common, COMMON_DEVICE_STATUS, features_status);
            fence(Ordering::SeqCst);
            if (mmio_read_u8(common, COMMON_DEVICE_STATUS) & VIRTIO_STATUS_FEATURES_OK) == 0 {
                asm!("ud2", options(noreturn));
            }

            // Disable MSI-X vectors (pure Ring-3 polling).
            mmio_write_u16(common, COMMON_MSIX_CONFIG, VIRTIO_MSI_NO_VECTOR);

            // 5. Configure VirtQueue 0 inside single 4 KiB DMA page (`vq_dma`).
            mmio_write_u16(common, COMMON_QUEUE_SELECT, 0);
            let max_q = mmio_read_u16(common, COMMON_QUEUE_SIZE);
            if max_q < QUEUE_SIZE {
                asm!("ud2", options(noreturn));
            }
            mmio_write_u16(common, COMMON_QUEUE_SIZE, QUEUE_SIZE);
            mmio_write_u16(common, COMMON_QUEUE_MSIX_VEC, VIRTIO_MSI_NO_VECTOR);
            let notify_off = mmio_read_u16(common, COMMON_QUEUE_NOTIFY_OFF);

            // Bounds-check computed doorbell offset against `pci.bar_size` (`[MF-7]`).
            let Some(notify_scaled) = (notify_off as u64).checked_mul(pci.notify_off_multiplier as u64)
            else {
                asm!("ud2", options(noreturn));
            };
            let Some(notify_rel) = (pci.notify_cfg_off as u64).checked_add(notify_scaled) else {
                asm!("ud2", options(noreturn));
            };
            if notify_rel.checked_add(2).is_none_or(|end| end > pci.bar_size) {
                asm!("ud2", options(noreturn));
            }
            let doorbell_va = (pci.mmio_base_va + notify_rel) as usize;

            let desc_iova = vq_dma.iova.0 + VQ_DESC_OFF as u64;
            let avail_iova = vq_dma.iova.0 + VQ_AVAIL_OFF as u64;
            let used_iova = vq_dma.iova.0 + VQ_USED_OFF as u64;

            mmio_write_u32(common, COMMON_QUEUE_DESC_LO, desc_iova as u32);
            mmio_write_u32(common, COMMON_QUEUE_DESC_HI, (desc_iova >> 32) as u32);
            mmio_write_u32(common, COMMON_QUEUE_DRIVER_LO, avail_iova as u32);
            mmio_write_u32(common, COMMON_QUEUE_DRIVER_HI, (avail_iova >> 32) as u32);
            mmio_write_u32(common, COMMON_QUEUE_DEVICE_LO, used_iova as u32);
            mmio_write_u32(common, COMMON_QUEUE_DEVICE_HI, (used_iova >> 32) as u32);

            let avail_ptr = (vq_dma.user_va as usize + VQ_AVAIL_OFF) as *mut VirtqAvail;
            ptr::write_volatile(&raw mut (*avail_ptr).flags, VRING_AVAIL_F_NO_INTERRUPT);

            mmio_write_u16(common, COMMON_QUEUE_ENABLE, 1);

            // 6. DRIVER_OK!
            mmio_write_u8(
                common,
                COMMON_DEVICE_STATUS,
                features_status | VIRTIO_STATUS_DRIVER_OK,
            );
            fence(Ordering::SeqCst);

            // 7. Read 64-bit disk capacity using VirtIO 1.2 §2.5.1 config_generation retry loop (`[MF-7]`).
            let capacity_sectors = {
                let mut sectors = 0u64;
                let mut stable = false;
                for _ in 0..100 {
                    let gen1 = mmio_read_u8(common, COMMON_CONFIG_GENERATION);
                    fence(Ordering::SeqCst);
                    let cap_lo = mmio_read_u32(device_cfg, 0x00) as u64;
                    let cap_hi = mmio_read_u32(device_cfg, 0x04) as u64;
                    fence(Ordering::SeqCst);
                    let gen2 = mmio_read_u8(common, COMMON_CONFIG_GENERATION);
                    if gen1 == gen2 {
                        sectors = cap_lo | (cap_hi << 32);
                        stable = true;
                        break;
                    }
                }
                if !stable {
                    asm!("ud2", options(noreturn));
                }
                sectors
            };
            let capacity_blocks = capacity_sectors / 8;

            let _ = syscall_trace(&TraceRecord::new(
                TRACE_VBLK_READY,
                TraceLevel::Info,
                0,
                &[
                    capacity_blocks,
                    ((pci.vendor_id as u64) << 16) | (pci.device_id as u64),
                    vq_dma.iova.0,
                    data_dma.iova.0,
                ],
            ));

            Self {
                common_va: common,
                doorbell_va,
                vq_va: vq_dma.user_va as usize,
                req_va: req_dma.user_va as usize,
                req_iova: req_dma.iova.0,
                data_va: data_dma.user_va as usize,
                data_iova: data_dma.iova.0,
                avail_idx: 0,
                capacity_blocks,
                has_flush,
            }
        }
    }

    fn submit_and_wait(&mut self, req_type: u32, sector: u64, with_data: bool, write_to_dev: bool) -> bool {
        unsafe {
            let hdr_ptr = (self.req_va + REQ_HDR_OFF) as *mut VirtioBlkReqHdr;
            ptr::write_volatile(
                hdr_ptr,
                VirtioBlkReqHdr {
                    req_type,
                    reserved: 0,
                    sector,
                },
            );

            let status_ptr = (self.req_va + REQ_STATUS_OFF) as *mut u8;
            ptr::write_volatile(status_ptr, 0xFFu8);

            let descs = (self.vq_va + VQ_DESC_OFF) as *mut VirtqDesc;
            // Descriptor 0: 16-byte VirtioBlkReqHdr (device reads).
            ptr::write_volatile(
                descs.add(0),
                VirtqDesc {
                    addr: self.req_iova + REQ_HDR_OFF as u64,
                    len: 16,
                    flags: VRING_DESC_F_NEXT,
                    next: 1,
                },
            );

            if with_data {
                // Descriptor 1: 4096-byte data DMA buffer.
                let data_flags = if write_to_dev {
                    VRING_DESC_F_NEXT
                } else {
                    VRING_DESC_F_NEXT | VRING_DESC_F_WRITE
                };
                ptr::write_volatile(
                    descs.add(1),
                    VirtqDesc {
                        addr: self.data_iova,
                        len: BLK_BLOCK_SIZE as u32,
                        flags: data_flags,
                        next: 2,
                    },
                );
                // Descriptor 2: 1-byte device-writable status.
                ptr::write_volatile(
                    descs.add(2),
                    VirtqDesc {
                        addr: self.req_iova + REQ_STATUS_OFF as u64,
                        len: 1,
                        flags: VRING_DESC_F_WRITE,
                        next: 0,
                    },
                );
            } else {
                // Flush: 2-descriptor chain (header -> status).
                ptr::write_volatile(
                    descs.add(1),
                    VirtqDesc {
                        addr: self.req_iova + REQ_STATUS_OFF as u64,
                        len: 1,
                        flags: VRING_DESC_F_WRITE,
                        next: 0,
                    },
                );
            }

            let avail = (self.vq_va + VQ_AVAIL_OFF) as *mut VirtqAvail;
            let ring_slot = (self.avail_idx % QUEUE_SIZE) as usize;
            ptr::write_volatile(&raw mut (*avail).ring[ring_slot], 0u16);
            fence(Ordering::SeqCst);

            let next_idx = self.avail_idx.wrapping_add(1);
            ptr::write_volatile(&raw mut (*avail).idx, next_idx);
            self.avail_idx = next_idx;
            fence(Ordering::SeqCst);

            // Ring queue 0 doorbell!
            ptr::write_volatile(self.doorbell_va as *mut u16, 0u16);
            fence(Ordering::SeqCst);

            // Poll `used.idx` until device completes request.
            let used = (self.vq_va + VQ_USED_OFF) as *const VirtqUsed;
            for iter in 0..50_000_000u32 {
                let u_idx = ptr::read_volatile(&raw const (*used).idx);
                if u_idx == next_idx {
                    fence(Ordering::SeqCst);
                    let status = ptr::read_volatile(status_ptr);
                    return status == VIRTIO_BLK_S_OK;
                }
                if (iter & 0xFFFF) == 0xFFFF {
                    let _ = syscall_yield();
                } else {
                    core::hint::spin_loop();
                }
            }
            // Timeout: immediately stop hardware DMA via device_status = 0 and trap
            // so Sentinel-Core cleanly isolates and restarts the driver (`[MF-7]`).
            mmio_write_u8(self.common_va, COMMON_DEVICE_STATUS, 0);
            fence(Ordering::SeqCst);
            asm!("ud2", options(noreturn));
        }
    }

    fn read_block(&mut self, block_idx: u64, dst: &mut [u8]) -> bool {
        if block_idx >= self.capacity_blocks || dst.len() != BLK_BLOCK_SIZE {
            return false;
        }
        if !self.submit_and_wait(VIRTIO_BLK_T_IN, block_idx * 8, true, false) {
            return false;
        }
        unsafe {
            ptr::copy_nonoverlapping(self.data_va as *const u8, dst.as_mut_ptr(), BLK_BLOCK_SIZE);
        }
        true
    }

    fn write_block(&mut self, block_idx: u64, src: &[u8]) -> bool {
        if block_idx >= self.capacity_blocks || src.len() != BLK_BLOCK_SIZE {
            return false;
        }
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), self.data_va as *mut u8, BLK_BLOCK_SIZE);
        }
        self.submit_and_wait(VIRTIO_BLK_T_OUT, block_idx * 8, true, true)
    }

    fn flush(&mut self) -> bool {
        if !self.has_flush {
            return true;
        }
        self.submit_and_wait(VIRTIO_BLK_T_FLUSH, 0, false, false)
    }
}

fn send_header_only(reply_ep: TypedSlot<EndpointSendRole>, status: u32, capacity_blocks: u64) {
    let mut hdr_buf = [0u8; BLK_RESP_HEADER_WIRE_SIZE];
    let resp = BlkRespHeader {
        status,
        capacity_blocks,
    };
    if resp.encode_to_slice(&mut hdr_buf).is_ok() {
        let _ = syscall_send(reply_ep.slot(), BLK_RESP_TAG, &hdr_buf, None, 0);
    }
}

extern "C" fn virtio_blk_main(initial_sp: *const u64) -> ! {
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let Some(req_ep_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(reply_ep_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    if req_ep_raw != SLOT_BLK_REQ.slot() || reply_ep_raw != SLOT_BLK_REPLY.slot() {
        unsafe { asm!("ud2", options(noreturn)) }
    }
    let req_ep = SLOT_BLK_REQ;
    let reply_ep = SLOT_BLK_REPLY;

    let mut dev = VirtioBlkDevice::init(SLOT_DEVICE_IO);

    let req_buf = REQ_BUF.claim_or_abort().into_mut();
    let resp_buf = RESP_BUF.claim_or_abort().into_mut();

    loop {
        let meta = match syscall_recv(req_ep.slot(), RecvMode::Blocking, req_buf) {
            Ok(m) => m,
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => syscall_exit(0),
            Err(_) => {
                let _ = syscall_yield();
                continue;
            }
        };
        let tag = meta.tag;
        let len = meta.len as usize;
        if tag != BLK_REQ_TAG || len < BLK_REQ_HEADER_WIRE_SIZE {
            send_header_only(reply_ep, 1, dev.capacity_blocks);
            continue;
        }
        let Ok(req) = BlkReqHeader::decode_exact(&req_buf[..BLK_REQ_HEADER_WIRE_SIZE]) else {
            send_header_only(reply_ep, 2, dev.capacity_blocks);
            continue;
        };
        if !matches!(req.op, BlkOp::Write) && len != BLK_REQ_HEADER_WIRE_SIZE {
            send_header_only(reply_ep, 4, dev.capacity_blocks);
            continue;
        }

        match req.op {
            BlkOp::Capacity => {
                send_header_only(reply_ep, 0, dev.capacity_blocks);
            }
            BlkOp::Read => {
                if dev.read_block(
                    req.block_idx,
                    &mut resp_buf[BLK_RESP_HEADER_WIRE_SIZE..BLK_RESP_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE],
                ) {
                    let hdr = BlkRespHeader {
                        status: 0,
                        capacity_blocks: dev.capacity_blocks,
                    };
                    if hdr
                        .encode_to_slice(&mut resp_buf[..BLK_RESP_HEADER_WIRE_SIZE])
                        .is_ok()
                    {
                        let _ = syscall_send(
                            reply_ep.slot(),
                            BLK_RESP_TAG,
                            &resp_buf[..BLK_RESP_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE],
                            None,
                            0,
                        );
                    }
                } else {
                    let _ = syscall_trace(&TraceRecord::new(
                        TRACE_VBLK_IO_ERR,
                        TraceLevel::Error,
                        0,
                        &[1, req.block_idx, dev.capacity_blocks, 0],
                    ));
                    send_header_only(reply_ep, 3, dev.capacity_blocks);
                }
            }
            BlkOp::Write => {
                if len != BLK_REQ_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE {
                    send_header_only(reply_ep, 4, dev.capacity_blocks);
                    continue;
                }
                let ok = dev.write_block(
                    req.block_idx,
                    &req_buf[BLK_REQ_HEADER_WIRE_SIZE..BLK_REQ_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE],
                );
                if ok {
                    send_header_only(reply_ep, 0, dev.capacity_blocks);
                } else {
                    let _ = syscall_trace(&TraceRecord::new(
                        TRACE_VBLK_IO_ERR,
                        TraceLevel::Error,
                        0,
                        &[2, req.block_idx, dev.capacity_blocks, 0],
                    ));
                    send_header_only(reply_ep, 5, dev.capacity_blocks);
                }
            }
            BlkOp::Flush => {
                let ok = dev.flush();
                send_header_only(reply_ep, if ok { 0 } else { 6 }, dev.capacity_blocks);
            }
            #[cfg(feature = "fault-injection")]
            BlkOp::FaultTrigger => {
                halos_abi::mark_fault_injection_active();
                let _ = syscall_trace(&TraceRecord::new(
                    TRACE_VBLK_FAULT_TRIGGER,
                    TraceLevel::Warn,
                    0,
                    &[req.block_idx, dev.capacity_blocks, 0, 0],
                ));
                // M4 Exit Gate #2: Deliberate Ring-3 driver `#UD` crash.
                unsafe { asm!("ud2", options(noreturn)) }
            }
        }
    }
}
