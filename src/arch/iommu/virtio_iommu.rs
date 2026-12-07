//! Paravirtual `virtio-iommu` (`PCI 0x1AF4:0x1057`) Supervisor Driver
//! (`IOMMU-IO-SPEC-v0_6_0.md §3.1.3`).
//!
//! Negotiates VirtIO 1.2 + `VIRTIO_IOMMU_F_MAP_UNMAP` / `VIRTIO_IOMMU_F_DOMAIN_RANGE`
//! / `VIRTIO_IOMMU_F_BYPASS_CONFIG` (`bypass = 0` default-deny), owns a private
//! kernel `requestq` Split Virtqueue, and issues synchronous `ATTACH`, `DETACH`,
//! `MAP`, and `UNMAP` commands.

use core::ptr;
use core::sync::atomic::{Ordering, fence};
use halos_abi::{DmaPerm, FRAME_SIZE, IoVa, PciBdf, SyscallStatus, VIRTIO_F_VERSION_1};
use halos_kmem::{FrameAllocator, FrameState, PhysFrameId};

use crate::arch::paging::phys_to_virt;
use crate::arch::pci::{self, PciFunctionDesc};
use crate::arch::{self, idt};

// VirtIO 1.2 `common_cfg` offsets.
const COMMON_DEV_FEAT_SEL: usize = 0x00;
const COMMON_DEV_FEAT: usize = 0x04;
const COMMON_DRV_FEAT_SEL: usize = 0x08;
const COMMON_DRV_FEAT: usize = 0x0C;
const COMMON_DEVICE_STATUS: usize = 0x14;
const COMMON_QUEUE_SELECT: usize = 0x16;
const COMMON_QUEUE_SIZE: usize = 0x18;
const COMMON_QUEUE_ENABLE: usize = 0x1C;
const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1E;
const COMMON_QUEUE_DESC_LO: usize = 0x20;
const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
const COMMON_QUEUE_DEVICE_LO: usize = 0x30;

// VirtIO device status bits.
const STATUS_ACK: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;

// `virtio-iommu` feature bits (VirtIO 1.2 §5.13.3).
const VIRTIO_IOMMU_F_INPUT_RANGE: u64 = 1 << 0;
const VIRTIO_IOMMU_F_DOMAIN_RANGE: u64 = 1 << 1;
const VIRTIO_IOMMU_F_MAP_UNMAP: u64 = 1 << 2;
const VIRTIO_IOMMU_F_BYPASS_CONFIG: u64 = 1 << 6;

// `virtio-iommu` request types (VirtIO 1.2 §5.13.6).
const VIRTIO_IOMMU_T_ATTACH: u8 = 1;
const VIRTIO_IOMMU_T_DETACH: u8 = 2;
const VIRTIO_IOMMU_T_MAP: u8 = 3;
const VIRTIO_IOMMU_T_UNMAP: u8 = 4;

const VIRTIO_IOMMU_S_OK: u8 = 0;

/// VirtIO 1.2 §5.13.4: offset of `bypass: u8` inside `struct virtio_iommu_config`.
pub const VIRTIO_IOMMU_CFG_BYPASS_OFF: usize = 0x24;

/// VirtIO 1.2 §5.13.6: offset of `status: u8` inside `struct virtio_iommu_req_tail`.
pub const VIRTIO_IOMMU_REQ_TAIL_STATUS_OFF: usize = 0;

/// Canonical VirtIO 1.2 §5.13.4 `struct virtio_iommu_config` layout.
#[repr(C)]
pub struct VirtioIommuConfig {
    pub page_size_mask: u64,
    pub input_range_start: u64,
    pub input_range_end: u64,
    pub domain_range_start: u32,
    pub domain_range_end: u32,
    pub probe_size: u32,
    pub bypass: u8,
    pub reserved: [u8; 3],
}

/// Canonical VirtIO 1.2 §5.13.6 `struct virtio_iommu_req_tail` layout.
#[repr(C)]
pub struct VirtioIommuReqTail {
    pub status: u8,
    pub reserved: [u8; 3],
}

const _: () = {
    assert!(core::mem::offset_of!(VirtioIommuConfig, bypass) == VIRTIO_IOMMU_CFG_BYPASS_OFF);
    assert!(core::mem::size_of::<VirtioIommuConfig>() == 0x28);
    assert!(
        core::mem::offset_of!(VirtioIommuReqTail, status) == VIRTIO_IOMMU_REQ_TAIL_STATUS_OFF
    );
    assert!(core::mem::size_of::<VirtioIommuReqTail>() == 4);
};

const VIRTIO_IOMMU_MAP_F_READ: u32 = 1 << 0;
const VIRTIO_IOMMU_MAP_F_WRITE: u32 = 1 << 1;

// Split virtqueue descriptor flags.
const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;

const REQ_QUEUE_SIZE: u16 = 16;

#[repr(C)]
#[derive(Copy, Clone)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

pub struct VirtioIommuDriver {
    bdf: PciBdf,
    common_va: u64,
    notify_va: u64,
    notify_mult: u32,
    notify_off: u16,
    ring_phys: u64,
    cmd_buf_phys: u64,
    avail_idx: u16,
    last_used_idx: u16,
}

impl VirtioIommuDriver {
    #[inline]
    fn common_read8(&self, off: usize) -> u8 {
        unsafe { ptr::read_volatile((self.common_va as usize + off) as *const u8) }
    }
    #[inline]
    fn common_write8(&self, off: usize, v: u8) {
        unsafe { ptr::write_volatile((self.common_va as usize + off) as *mut u8, v) }
    }
    #[inline]
    fn common_read16(&self, off: usize) -> u16 {
        unsafe { ptr::read_volatile((self.common_va as usize + off) as *const u16) }
    }
    #[inline]
    fn common_write16(&self, off: usize, v: u16) {
        unsafe { ptr::write_volatile((self.common_va as usize + off) as *mut u16, v) }
    }
    #[inline]
    fn common_read32(&self, off: usize) -> u32 {
        unsafe { ptr::read_volatile((self.common_va as usize + off) as *const u32) }
    }
    #[inline]
    fn common_write32(&self, off: usize, v: u32) {
        unsafe { ptr::write_volatile((self.common_va as usize + off) as *mut u32, v) }
    }
    #[inline]
    fn common_write64(&self, off: usize, v: u64) {
        self.common_write32(off, v as u32);
        self.common_write32(off + 4, (v >> 32) as u32);
    }

    pub fn init(
        desc: PciFunctionDesc,
        phys_alloc: &'static FrameAllocator,
    ) -> Result<Self, &'static str> {
        let vc = desc
            .virtio
            .ok_or("virtio-iommu missing VirtIO 1.2 PCI capabilities")?;
        if vc.kernel_common_va == 0 || vc.kernel_notify_va == 0 {
            return Err("virtio-iommu supervisor MMIO unmapped");
        }

        let ring_frame = phys_alloc
            .alloc_frame_from(0, FrameState::KernelStatic)
            .ok_or("out of frames for virtio-iommu requestq")?;
        let ring_phys = ring_frame.phys_addr();
        unsafe {
            ptr::write_bytes(phys_to_virt(ring_phys) as usize as *mut u8, 0, FRAME_SIZE);
        }
        let _ = ring_frame.leak_static();

        let cmd_frame = phys_alloc
            .alloc_frame_from(0, FrameState::KernelStatic)
            .ok_or("out of frames for virtio-iommu cmd buffer")?;
        let cmd_buf_phys = cmd_frame.phys_addr();
        unsafe {
            ptr::write_bytes(phys_to_virt(cmd_buf_phys) as usize as *mut u8, 0, FRAME_SIZE);
        }
        let _ = cmd_frame.leak_static();

        let mut drv = Self {
            bdf: desc.bdf,
            common_va: vc.kernel_common_va,
            notify_va: vc.kernel_notify_va,
            notify_mult: vc.notify_off_multiplier,
            notify_off: 0,
            ring_phys,
            cmd_buf_phys,
            avail_idx: 0,
            last_used_idx: 0,
        };

        // Enable Memory Space & Bus Master for the supervisor virtio-iommu device itself.
        let _ = pci::set_bus_master(desc.bdf, true);

        // 1. Reset & ACKNOWLEDGE | DRIVER.
        drv.common_write8(COMMON_DEVICE_STATUS, 0);
        fence(Ordering::SeqCst);
        drv.common_write8(COMMON_DEVICE_STATUS, STATUS_ACK);
        drv.common_write8(COMMON_DEVICE_STATUS, STATUS_ACK | STATUS_DRIVER);

        // 2. Negotiate features (`VERSION_1 | MAP_UNMAP`).
        drv.common_write32(COMMON_DEV_FEAT_SEL, 0);
        let lo = drv.common_read32(COMMON_DEV_FEAT);
        drv.common_write32(COMMON_DEV_FEAT_SEL, 1);
        let hi = drv.common_read32(COMMON_DEV_FEAT);
        let dev_feats = (u64::from(hi) << 32) | u64::from(lo);
        if (dev_feats & VIRTIO_F_VERSION_1) == 0 || (dev_feats & VIRTIO_IOMMU_F_MAP_UNMAP) == 0 {
            return Err("virtio-iommu missing VERSION_1 or MAP_UNMAP");
        }
        let desired = VIRTIO_F_VERSION_1
            | VIRTIO_IOMMU_F_MAP_UNMAP
            | VIRTIO_IOMMU_F_INPUT_RANGE
            | VIRTIO_IOMMU_F_DOMAIN_RANGE
            | VIRTIO_IOMMU_F_BYPASS_CONFIG;
        let negotiated = dev_feats & desired;

        drv.common_write32(COMMON_DRV_FEAT_SEL, 0);
        drv.common_write32(COMMON_DRV_FEAT, negotiated as u32);
        drv.common_write32(COMMON_DRV_FEAT_SEL, 1);
        drv.common_write32(COMMON_DRV_FEAT, (negotiated >> 32) as u32);

        drv.common_write8(
            COMMON_DEVICE_STATUS,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK,
        );
        fence(Ordering::SeqCst);
        if (drv.common_read8(COMMON_DEVICE_STATUS) & STATUS_FEATURES_OK) == 0 {
            return Err("virtio-iommu rejected FEATURES_OK");
        }

        // Disable global bypass if `VIRTIO_IOMMU_F_BYPASS_CONFIG` is negotiated (`bypass = 0`).
        // VirtIO 1.2 §5.13.4: `bypass: u8` lives at offset `0x24` in `struct virtio_iommu_config`.
        if (negotiated & VIRTIO_IOMMU_F_BYPASS_CONFIG) != 0
            && vc.kernel_device_va != 0
            && vc.device_len > (VIRTIO_IOMMU_CFG_BYPASS_OFF as u32)
        {
            unsafe {
                ptr::write_volatile(
                    (vc.kernel_device_va as usize + VIRTIO_IOMMU_CFG_BYPASS_OFF) as *mut u8,
                    0u8,
                );
            }
        }

        // 3. Configure queue 0 (`requestq`, 16 descriptors inside 4 KiB `ring_phys`):
        //    desc  @ +0x000 (16 * 16 = 256 B)
        //    avail @ +0x100 (6 + 16 * 2 = 38 B)
        //    used  @ +0x200 (6 + 16 * 8 = 134 B)
        drv.common_write16(COMMON_QUEUE_SELECT, 0);
        let hw_max = drv.common_read16(COMMON_QUEUE_SIZE);
        if hw_max < REQ_QUEUE_SIZE {
            return Err("virtio-iommu requestq size < 16");
        }
        drv.notify_off = drv.common_read16(COMMON_QUEUE_NOTIFY_OFF);
        drv.common_write16(COMMON_QUEUE_SIZE, REQ_QUEUE_SIZE);
        drv.common_write64(COMMON_QUEUE_DESC_LO, ring_phys);
        drv.common_write64(COMMON_QUEUE_DRIVER_LO, ring_phys + 0x100);
        drv.common_write64(COMMON_QUEUE_DEVICE_LO, ring_phys + 0x200);
        fence(Ordering::SeqCst);
        drv.common_write16(COMMON_QUEUE_ENABLE, 1);

        // 4. DRIVER_OK.
        drv.common_write8(
            COMMON_DEVICE_STATUS,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );
        fence(Ordering::SeqCst);
        Ok(drv)
    }

    #[inline]
    pub const fn bdf(&self) -> PciBdf {
        self.bdf
    }

    /// Submit one synchronous `requestq` command (`req_bytes` -> 4-byte status tail).
    fn execute_cmd(&mut self, req_bytes: &[u8]) -> Result<(), SyscallStatus> {
        if req_bytes.len() > 256 {
            return Err(SyscallStatus::InvalidArgument);
        }
        let cmd_va = phys_to_virt(self.cmd_buf_phys) as usize;
        let tail_off = 512usize;
        unsafe {
            ptr::copy_nonoverlapping(req_bytes.as_ptr(), cmd_va as *mut u8, req_bytes.len());
            ptr::write_bytes((cmd_va + tail_off) as *mut u8, 0xFF, 4);
        }

        let ring_va = phys_to_virt(self.ring_phys) as usize;
        let desc_table = ring_va as *mut VirtqDesc;
        let avail_va = ring_va + 0x100;
        let used_va = ring_va + 0x200;

        unsafe {
            ptr::write_volatile(
                desc_table.add(0),
                VirtqDesc {
                    addr: self.cmd_buf_phys,
                    len: req_bytes.len() as u32,
                    flags: VIRTQ_DESC_F_NEXT,
                    next: 1,
                },
            );
            ptr::write_volatile(
                desc_table.add(1),
                VirtqDesc {
                    addr: self.cmd_buf_phys + (tail_off as u64),
                    len: 4,
                    flags: VIRTQ_DESC_F_WRITE,
                    next: 0,
                },
            );

            let slot = (self.avail_idx % REQ_QUEUE_SIZE) as usize;
            ptr::write_volatile((avail_va + 4 + slot * 2) as *mut u16, 0u16);
            fence(Ordering::SeqCst);
            self.avail_idx = self.avail_idx.wrapping_add(1);
            ptr::write_volatile((avail_va + 2) as *mut u16, self.avail_idx);
            fence(Ordering::SeqCst);

            let doorbell = (self.notify_va as usize)
                + (self.notify_off as usize) * (self.notify_mult as usize);
            ptr::write_volatile(doorbell as *mut u16, 0u16);
        }

        let deadline = idt::read_tsc().saturating_add(arch::us_to_tsc(50_000));
        loop {
            fence(Ordering::Acquire);
            let used_idx = unsafe { ptr::read_volatile((used_va + 2) as *const u16) };
            if used_idx != self.last_used_idx {
                self.last_used_idx = used_idx;
                // VirtIO 1.2 §5.13.6: `struct virtio_iommu_req_tail { u8 status; u8 reserved[3]; }`
                // places `status` at byte offset `+0`!
                let status = unsafe {
                    ptr::read_volatile(
                        (cmd_va + tail_off + VIRTIO_IOMMU_REQ_TAIL_STATUS_OFF) as *const u8,
                    )
                };
                return if status == VIRTIO_IOMMU_S_OK {
                    Ok(())
                } else {
                    Err(SyscallStatus::PermissionDenied)
                };
            }
            if idt::read_tsc() >= deadline {
                return Err(SyscallStatus::InvalidState);
            }
            core::hint::spin_loop();
        }
    }

    pub fn attach(&mut self, domain_id: u16, bdf: PciBdf) -> Result<(), SyscallStatus> {
        let mut req = [0u8; 20];
        req[0] = VIRTIO_IOMMU_T_ATTACH;
        req[4..8].copy_from_slice(&(domain_id as u32).to_le_bytes());
        req[8..12].copy_from_slice(&(bdf.requester_id() as u32).to_le_bytes());
        self.execute_cmd(&req)
    }

    pub fn detach(&mut self, domain_id: u16, bdf: PciBdf) -> Result<(), SyscallStatus> {
        let mut req = [0u8; 20];
        req[0] = VIRTIO_IOMMU_T_DETACH;
        req[4..8].copy_from_slice(&(domain_id as u32).to_le_bytes());
        req[8..12].copy_from_slice(&(bdf.requester_id() as u32).to_le_bytes());
        self.execute_cmd(&req)
    }

    pub fn map_frames(
        &mut self,
        domain_id: u16,
        iova_base: IoVa,
        frames: &[PhysFrameId],
        perm: DmaPerm,
    ) -> Result<(), SyscallStatus> {
        let flags = match perm {
            DmaPerm::DevRead => VIRTIO_IOMMU_MAP_F_READ,
            DmaPerm::DevWrite => VIRTIO_IOMMU_MAP_F_WRITE,
            DmaPerm::Bidirectional => VIRTIO_IOMMU_MAP_F_READ | VIRTIO_IOMMU_MAP_F_WRITE,
        };
        for (i, &fid) in frames.iter().enumerate() {
            let vstart = iova_base.0 + (i as u64) * (FRAME_SIZE as u64);
            let vend = vstart + (FRAME_SIZE as u64) - 1;
            let mut req = [0u8; 36];
            req[0] = VIRTIO_IOMMU_T_MAP;
            req[4..8].copy_from_slice(&(domain_id as u32).to_le_bytes());
            req[8..16].copy_from_slice(&vstart.to_le_bytes());
            req[16..24].copy_from_slice(&vend.to_le_bytes());
            req[24..32].copy_from_slice(&fid.byte_addr().to_le_bytes());
            req[32..36].copy_from_slice(&flags.to_le_bytes());
            if let Err(err) = self.execute_cmd(&req) {
                if i > 0 {
                    let _ = self.unmap_range(domain_id, iova_base, i as u32);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn unmap_range(
        &mut self,
        domain_id: u16,
        iova_base: IoVa,
        page_count: u32,
    ) -> Result<(), SyscallStatus> {
        if page_count == 0 {
            return Ok(());
        }
        let vstart = iova_base.0;
        let vend = vstart + (page_count as u64) * (FRAME_SIZE as u64) - 1;
        let mut req = [0u8; 28];
        req[0] = VIRTIO_IOMMU_T_UNMAP;
        req[4..8].copy_from_slice(&(domain_id as u32).to_le_bytes());
        req[8..16].copy_from_slice(&vstart.to_le_bytes());
        req[16..24].copy_from_slice(&vend.to_le_bytes());
        self.execute_cmd(&req)
    }
}
