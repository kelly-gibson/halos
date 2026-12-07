//! Hardware I/O, PCIe BDF, opaque IOMMU `IoVa`, directional `DmaPerm`, and
//! mediated `IoQueue` wire ABI types (`IOMMU-IO-SPEC-v0_6_0.md §2.1, §3.2, §6.3`).
//!
//! Ring 3 NEVER receives host physical addresses (`PhysAddr` / `PhysFrameId`).

use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

/// Canonical LE wire byte size of [`PciBarMapInfo`].
pub const PCI_BAR_MAP_INFO_WIRE_SIZE: usize = 48;

/// Canonical LE wire byte size of [`DmaGrantInfo`].
pub const DMA_GRANT_INFO_WIRE_SIZE: usize = 32;

/// Canonical LE wire byte size of [`IoQueueSetupReq`].
pub const IO_QUEUE_SETUP_REQ_WIRE_SIZE: usize = 32;

/// Canonical LE wire byte size of [`IoQueueSetupInfo`].
pub const IO_QUEUE_SETUP_INFO_WIRE_SIZE: usize = 32;

/// Canonical LE wire byte size of [`IoQueueChainHeader`].
pub const IO_QUEUE_CHAIN_HEADER_WIRE_SIZE: usize = 16;

/// Canonical LE wire byte size of [`IoQueueBufSeg`].
pub const IO_QUEUE_BUF_SEG_WIRE_SIZE: usize = 12;

/// Canonical LE wire byte size of [`IoQueueCqe`].
pub const IO_QUEUE_CQE_WIRE_SIZE: usize = 16;

/// Canonical PCIe Segment / Bus / Device / Function hardware address
/// (`IOMMU-IO-SPEC §2.1`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct PciBdf {
    /// PCIe Segment Group (`0..=65535`, from ACPI `MCFG` / `DMAR` / `IVRS`).
    pub segment: u16,
    /// PCIe Bus number (`0..=255`).
    pub bus: u8,
    /// Packed `(dev << 3) | (func & 0x07)` (`dev` in `0..32`, `func` in `0..8`).
    pub dev_func: u8,
}

impl PciBdf {
    /// Construct a validated [`PciBdf`], returning `None` if `dev >= 32` or
    /// `func >= 8`.
    #[inline]
    pub const fn new(segment: u16, bus: u8, dev: u8, func: u8) -> Option<Self> {
        if dev >= 32 || func >= 8 {
            return None;
        }
        Some(Self {
            segment,
            bus,
            dev_func: (dev << 3) | func,
        })
    }

    /// PCIe device number (`0..32`).
    #[inline]
    pub const fn dev(self) -> u8 {
        self.dev_func >> 3
    }

    /// PCIe function number (`0..8`).
    #[inline]
    pub const fn func(self) -> u8 {
        self.dev_func & 0x07
    }

    /// Bijective 32-bit packing for syscall registers and IOMMU lookup keys:
    /// `bits 31..16 = segment`, `bits 15..8 = bus`, `bits 7..3 = dev`, `bits 2..0 = func`.
    #[inline]
    pub const fn to_u32(self) -> u32 {
        ((self.segment as u32) << 16) | ((self.bus as u32) << 8) | (self.dev_func as u32)
    }

    /// Unpack from the bijective 32-bit representation.
    #[inline]
    pub const fn from_u32(raw: u32) -> Self {
        Self {
            segment: (raw >> 16) as u16,
            bus: ((raw >> 8) & 0xFF) as u8,
            dev_func: (raw & 0xFF) as u8,
        }
    }

    /// 16-bit Requester ID (`(bus << 8) | dev_func`) within `self.segment`.
    #[inline]
    pub const fn requester_id(self) -> u16 {
        ((self.bus as u16) << 8) | (self.dev_func as u16)
    }
}

/// Opaque 4 KiB-aligned I/O Virtual Address valid ONLY inside a specific
/// device's `IommuDomain` (`IOMMU-IO-SPEC §3.2`).
///
/// Never equal to or derived from host `PhysFrameId` addresses.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct IoVa(pub u64);

/// Directional hardware IOMMU SLPT permission enforced per DMA grant
/// (`IOMMU-IO-SPEC §3.2`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum DmaPerm {
    /// Device reads RAM; device writes fault in IOMMU (`SLPT: R=1, W=0`).
    DevRead = 1,
    /// Device writes RAM; device reads fault in IOMMU (`SLPT: R=0, W=1`).
    DevWrite = 2,
    /// Device reads and writes RAM (`SLPT: R=1, W=1`; e.g., virtqueue rings).
    Bidirectional = 3,
}

impl DmaPerm {
    /// Decode a raw `u8` discriminant into a [`DmaPerm`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::DevRead),
            2 => Some(Self::DevWrite),
            3 => Some(Self::Bidirectional),
            _ => None,
        }
    }
}

/// 48-byte LE PCIe MMIO BAR mapping descriptor returned by `cap_invoke::IO_MAP_MMIO`
/// (`IOMMU-IO-SPEC §6.3`; replaces v0.5.0's `VirtioPciInfo`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct PciBarMapInfo {
    pub mmio_base_va: u64,
    pub bar_size: u64,
    pub region_id: u64,
    pub common_cfg_off: u32,
    pub notify_cfg_off: u32,
    pub notify_off_multiplier: u32,
    pub isr_cfg_off: u32,
    pub device_cfg_off: u32,
    pub vendor_id: u16,
    pub device_id: u16,
}

const _: () = assert!(core::mem::size_of::<PciBarMapInfo>() == PCI_BAR_MAP_INFO_WIRE_SIZE);

/// 32-byte LE IOMMU DMA grant descriptor returned by `cap_invoke::IO_ALLOC_DMA`
/// (`IOMMU-IO-SPEC §6.3`; replaces v0.5.0's `DmaAllocInfo` — ZERO `PhysAddr`!).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DmaGrantInfo {
    pub region_id: u64,
    pub user_va: u64,
    pub iova: IoVa,
    pub byte_len: u32,
    pub perm: DmaPerm,
    pub reserved: [u8; 3],
}

const _: () = assert!(core::mem::size_of::<DmaGrantInfo>() == DMA_GRANT_INFO_WIRE_SIZE);

/// 32-byte naturally aligned LE setup request for `cap_invoke::IO_QUEUE_SETUP`
/// (`IOMMU-IO-SPEC §6.3`, `QA-000`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct IoQueueSetupReq {
    pub requested_features: u64,
    pub pool_pages: u32,
    pub notify_ep_slot: u32,
    pub queue_count: u16,
    pub flags: u16,
    pub queue_sizes: [u16; 4],
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<IoQueueSetupReq>() == IO_QUEUE_SETUP_REQ_WIRE_SIZE);

/// 32-byte LE setup response written by `cap_invoke::IO_QUEUE_SETUP`
/// (`IOMMU-IO-SPEC §6.3`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct IoQueueSetupInfo {
    pub negotiated_features: u64,
    pub pool_user_va: u64,
    pub pool_byte_len: u32,
    pub pool_region_id: u32,
    pub actual_queue_sizes: [u16; 4],
}

const _: () = assert!(core::mem::size_of::<IoQueueSetupInfo>() == IO_QUEUE_SETUP_INFO_WIRE_SIZE);

/// 16-byte LE descriptor chain header for `cap_invoke::IO_QUEUE_SUBMIT`
/// (`IOMMU-IO-SPEC §6.3`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct IoQueueChainHeader {
    pub req_cookie: u64,
    pub seg_count: u16,
    pub flags: u16,
    pub reserved: u32,
}

const _: () =
    assert!(core::mem::size_of::<IoQueueChainHeader>() == IO_QUEUE_CHAIN_HEADER_WIRE_SIZE);

/// 12-byte LE buffer segment following [`IoQueueChainHeader`]
/// (`IOMMU-IO-SPEC §6.3`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct IoQueueBufSeg {
    pub pool_offset: u32,
    pub byte_len: u32,
    /// `1` = `DEV_READ`, `2` = `DEV_WRITE`.
    pub buf_flags: u32,
}

const _: () = assert!(core::mem::size_of::<IoQueueBufSeg>() == IO_QUEUE_BUF_SEG_WIRE_SIZE);

/// 16-byte LE completion queue entry returned by `cap_invoke::IO_QUEUE_COMPLETE`
/// (`IOMMU-IO-SPEC §6.3`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct IoQueueCqe {
    pub req_cookie: u64,
    pub bytes_written: u32,
    pub status: u32,
}

const _: () = assert!(core::mem::size_of::<IoQueueCqe>() == IO_QUEUE_CQE_WIRE_SIZE);

// ── WireCodec implementations ──

impl WireCodec for PciBdf {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u16(self.segment)?;
        w.write_u8(self.bus)?;
        w.write_u8(self.dev_func)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            segment: r.read_u16()?,
            bus: r.read_u8()?,
            dev_func: r.read_u8()?,
        })
    }
}

impl WireCodec for IoVa {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.0)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self(r.read_u64()?))
    }
}

impl WireCodec for DmaPerm {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u8(*self as u8)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw = r.read_u8()?;
        Self::from_u8(raw).ok_or(WireError::InvalidDiscriminant(u32::from(raw)))
    }
}

impl WireCodec for PciBarMapInfo {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.mmio_base_va)?;
        w.write_u64(self.bar_size)?;
        w.write_u64(self.region_id)?;
        w.write_u32(self.common_cfg_off)?;
        w.write_u32(self.notify_cfg_off)?;
        w.write_u32(self.notify_off_multiplier)?;
        w.write_u32(self.isr_cfg_off)?;
        w.write_u32(self.device_cfg_off)?;
        w.write_u16(self.vendor_id)?;
        w.write_u16(self.device_id)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            mmio_base_va: r.read_u64()?,
            bar_size: r.read_u64()?,
            region_id: r.read_u64()?,
            common_cfg_off: r.read_u32()?,
            notify_cfg_off: r.read_u32()?,
            notify_off_multiplier: r.read_u32()?,
            isr_cfg_off: r.read_u32()?,
            device_cfg_off: r.read_u32()?,
            vendor_id: r.read_u16()?,
            device_id: r.read_u16()?,
        })
    }
}

impl WireCodec for DmaGrantInfo {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if self.reserved != [0; 3] {
            return Err(WireError::InvalidFlags(
                u32::from(self.reserved[0])
                    | (u32::from(self.reserved[1]) << 8)
                    | (u32::from(self.reserved[2]) << 16),
            ));
        }
        w.write_u64(self.region_id)?;
        w.write_u64(self.user_va)?;
        self.iova.encode(w)?;
        w.write_u32(self.byte_len)?;
        self.perm.encode(w)?;
        w.write_bytes(&self.reserved)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let region_id = r.read_u64()?;
        let user_va = r.read_u64()?;
        let iova = IoVa::decode(r)?;
        let byte_len = r.read_u32()?;
        let perm = DmaPerm::decode(r)?;
        let reserved = r.read_bytes::<3>()?;
        if reserved != [0; 3] {
            return Err(WireError::InvalidFlags(
                u32::from(reserved[0])
                    | (u32::from(reserved[1]) << 8)
                    | (u32::from(reserved[2]) << 16),
            ));
        }
        Ok(Self {
            region_id,
            user_va,
            iova,
            byte_len,
            perm,
            reserved,
        })
    }
}

impl WireCodec for IoQueueSetupReq {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if self.flags != 0 {
            return Err(WireError::InvalidFlags(u32::from(self.flags)));
        }
        if self.reserved != 0 {
            return Err(WireError::InvalidFlags(self.reserved));
        }
        w.write_u64(self.requested_features)?;
        w.write_u32(self.pool_pages)?;
        w.write_u32(self.notify_ep_slot)?;
        w.write_u16(self.queue_count)?;
        w.write_u16(self.flags)?;
        for q in self.queue_sizes {
            w.write_u16(q)?;
        }
        w.write_u32(self.reserved)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let requested_features = r.read_u64()?;
        let pool_pages = r.read_u32()?;
        let notify_ep_slot = r.read_u32()?;
        let queue_count = r.read_u16()?;
        let flags = r.read_u16()?;
        if flags != 0 {
            return Err(WireError::InvalidFlags(u32::from(flags)));
        }
        let mut queue_sizes = [0u16; 4];
        for q in &mut queue_sizes {
            *q = r.read_u16()?;
        }
        let reserved = r.read_u32()?;
        if reserved != 0 {
            return Err(WireError::InvalidFlags(reserved));
        }
        Ok(Self {
            requested_features,
            pool_pages,
            notify_ep_slot,
            queue_count,
            flags,
            queue_sizes,
            reserved,
        })
    }
}

impl WireCodec for IoQueueSetupInfo {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.negotiated_features)?;
        w.write_u64(self.pool_user_va)?;
        w.write_u32(self.pool_byte_len)?;
        w.write_u32(self.pool_region_id)?;
        for q in self.actual_queue_sizes {
            w.write_u16(q)?;
        }
        Ok(())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let negotiated_features = r.read_u64()?;
        let pool_user_va = r.read_u64()?;
        let pool_byte_len = r.read_u32()?;
        let pool_region_id = r.read_u32()?;
        let mut actual_queue_sizes = [0u16; 4];
        for q in &mut actual_queue_sizes {
            *q = r.read_u16()?;
        }
        Ok(Self {
            negotiated_features,
            pool_user_va,
            pool_byte_len,
            pool_region_id,
            actual_queue_sizes,
        })
    }
}

impl WireCodec for IoQueueChainHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if self.reserved != 0 {
            return Err(WireError::InvalidFlags(self.reserved));
        }
        w.write_u64(self.req_cookie)?;
        w.write_u16(self.seg_count)?;
        w.write_u16(self.flags)?;
        w.write_u32(self.reserved)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let req_cookie = r.read_u64()?;
        let seg_count = r.read_u16()?;
        let flags = r.read_u16()?;
        let reserved = r.read_u32()?;
        if reserved != 0 {
            return Err(WireError::InvalidFlags(reserved));
        }
        Ok(Self {
            req_cookie,
            seg_count,
            flags,
            reserved,
        })
    }
}

impl WireCodec for IoQueueBufSeg {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.pool_offset)?;
        w.write_u32(self.byte_len)?;
        w.write_u32(self.buf_flags)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pool_offset: r.read_u32()?,
            byte_len: r.read_u32()?,
            buf_flags: r.read_u32()?,
        })
    }
}

impl WireCodec for IoQueueCqe {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.req_cookie)?;
        w.write_u32(self.bytes_written)?;
        w.write_u32(self.status)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            req_cookie: r.read_u64()?,
            bytes_written: r.read_u32()?,
            status: r.read_u32()?,
        })
    }
}
