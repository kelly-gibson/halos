//! Hardware I/O, `PCIe` BDF, opaque IOMMU `IoVa`, directional `DmaPerm`, and
//! mediated `IoQueue` wire ABI types (`IOMMU-IO-SPEC-v0_6_0.md §2.1, §3.2, §6.3`).
//!
//! Ring 3 NEVER receives host physical addresses (`PhysAddr` / `PhysFrameId`).

use crate::types::CapSlot;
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

/// Canonical LE wire byte size of [`IrqBindInfo`].
pub const IRQ_BIND_INFO_WIRE_SIZE: usize = 16;

/// Maximum 4 KiB physical frames allocated in one `cap_invoke::IO_ALLOC_DMA` grant (`256 KiB`).
pub const MAX_DMA_PAGES_PER_GRANT: usize = 64;

/// Maximum 4 KiB physical frames backing one `cap_invoke::IO_QUEUE_SETUP` pool (`256 KiB`).
pub const MAX_IO_QUEUE_POOL_PAGES: usize = 64;

/// Base of each `IommuDomain`'s guarded second-level IOVA arena (`>= 4 GiB`,
/// structurally disjoint from legacy x86 32-bit MSI window `0xFEE0_0000..0xFF00_0000`).
pub const IOVA_ARENA_BASE: u64 = 0x0000_0001_0000_0000;

/// Exclusive upper bound of each `IommuDomain`'s guarded second-level IOVA arena.
pub const IOVA_ARENA_END: u64 = 0x0000_007F_FFFF_F000;

/// Maximum valid `PCIe` Memory BAR byte span (`64 MiB`, `IOMMU-IO-SPEC §2.4`).
pub const MAX_PCI_BAR_BYTES: u64 = 64 * 1024 * 1024;

/// Bounded capacity of the Ring-0 `PciDeviceRegistry` (`IOMMU-IO-SPEC §2.3`).
pub const MAX_PCI_FUNCTIONS: usize = 64;

/// Maximum number of `VirtIO` queues managed per `IoQueue` device grant (`IOMMU-IO-SPEC §4.2`).
pub const MAX_IO_QUEUES_PER_DEV: usize = 4;

/// Maximum power-of-two ring descriptor count per `IoQueue` queue (`IOMMU-IO-SPEC §4.2`).
pub const MAX_IO_QUEUE_SIZE: u16 = 256;

/// Maximum buffer segments per [`IoQueueChainWire`] submission (`IOMMU-IO-SPEC §4.2`).
pub const MAX_IO_QUEUE_CHAIN_SEGS: usize = 8;

/// Maximum chains submitted in a single `cap_invoke::IO_QUEUE_SUBMIT` batch (`IOMMU-IO-SPEC §4.2`).
pub const MAX_IO_QUEUE_SUBMIT_CHAINS: usize = 32;

/// Maximum completion entries drained in one `cap_invoke::IO_QUEUE_COMPLETE` call (`IOMMU-IO-SPEC §6.2`).
pub const MAX_IO_QUEUE_CQE_BATCH: usize = 64;

/// Maximum encoded byte length of one [`IoQueueChainWire`] (`16 + 12 * 8 = 112` bytes).
pub const IO_QUEUE_CHAIN_WIRE_MAX_SIZE: usize =
    IO_QUEUE_CHAIN_HEADER_WIRE_SIZE + MAX_IO_QUEUE_CHAIN_SEGS * IO_QUEUE_BUF_SEG_WIRE_SIZE;

/// [`IoQueueBufSeg::buf_flags`]: device reads guest RAM (`SLPT: R=1, W=0`).
pub const IO_BUF_FLAG_DEV_READ: u32 = 1;

/// [`IoQueueBufSeg::buf_flags`]: device writes guest RAM (`SLPT: R=0, W=1`).
pub const IO_BUF_FLAG_DEV_WRITE: u32 = 2;

/// `cap_invoke::IO_QUEUE_SUBMIT` (`R9`) flag: stage descriptors without ringing doorbell.
pub const IO_SUBMIT_FLAG_NO_DOORBELL: u64 = 1;

/// Minimum allocated hardware IRQ IDT vector (`IOMMU-IO-SPEC §5.1`).
pub const IO_IRQ_VECTOR_MIN: u8 = 0x50;

/// Maximum allocated hardware IRQ IDT vector (`IOMMU-IO-SPEC §5.1`).
pub const IO_IRQ_VECTOR_MAX: u8 = 0xDF;

/// Canonical `VirtIO` 1.2 feature bits shared across Ring 0 (`IoQueue` allowlist)
/// and Ring 3 (`halos-virtio`, `IOMMU-IO-SPEC §4.2, §7`).
pub const VIRTIO_RING_F_INDIRECT_DESC: u64 = 1u64 << 28;
pub const VIRTIO_RING_F_EVENT_IDX: u64 = 1u64 << 29;
pub const VIRTIO_F_VERSION_1: u64 = 1u64 << 32;
pub const VIRTIO_F_ACCESS_PLATFORM: u64 = 1u64 << 33;
pub const VIRTIO_F_IN_ORDER: u64 = 1u64 << 35;

/// Canonical `VirtIO` 1.2 `PCIe` Vendor & Modern Device IDs (`IOMMU-IO-SPEC §7`).
pub const VIRTIO_PCI_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_PCI_DEV_NET_MODERN: u16 = 0x1041;
pub const VIRTIO_PCI_DEV_BLK_MODERN: u16 = 0x1042;
pub const VIRTIO_PCI_DEV_CONSOLE_MODERN: u16 = 0x1043;
pub const VIRTIO_PCI_DEV_RNG_MODERN: u16 = 0x1044;
pub const VIRTIO_PCI_DEV_IOMMU_MODERN: u16 = 0x1057;

// ── Ring-3 VirtIO Console, RNG & Net IPC Wire ABI (`IOMMU-IO-SPEC §7`, `QA-029 §3`) ──

/// IPC message tag: client -> Ring-3 `services/virtio-console` request.
pub const CONSOLE_REQ_TAG: u32 = 0x7201;
/// IPC message tag: Ring-3 `services/virtio-console` -> client reply.
pub const CONSOLE_RESP_TAG: u32 = 0x7202;
/// Maximum payload bytes in a single `virtio-console` write request (`IOMMU-IO-SPEC §7.2`).
pub const MAX_CONSOLE_WRITE_BYTES: usize = 61_440;
/// Canonical LE wire byte size of [`ConsoleReqHeader`].
pub const CONSOLE_REQ_HEADER_WIRE_SIZE: usize = 20;
/// Canonical LE wire byte size of [`ConsoleRespHeader`].
pub const CONSOLE_RESP_HEADER_WIRE_SIZE: usize = 20;

/// IPC message tag: client -> Ring-3 `services/virtio-rng` request.
pub const RNG_REQ_TAG: u32 = 0x7301;
/// IPC message tag: Ring-3 `services/virtio-rng` -> client reply.
pub const RNG_RESP_TAG: u32 = 0x7302;
/// Maximum CSPRNG entropy bytes returned in one `virtio-rng` request (`IOMMU-IO-SPEC §7.3`).
pub const MAX_RNG_ENTROPY_BYTES: usize = 256;
/// Canonical LE wire byte size of [`RngReqHeader`].
pub const RNG_REQ_HEADER_WIRE_SIZE: usize = 12;
/// Canonical LE wire byte size of [`RngRespHeader`].
pub const RNG_RESP_HEADER_WIRE_SIZE: usize = 16;

/// IPC message tag: client -> Ring-3 `services/virtio-net` request.
pub const NET_REQ_TAG: u32 = 0x7401;
/// IPC message tag: Ring-3 `services/virtio-net` -> client reply.
pub const NET_RESP_TAG: u32 = 0x7402;
/// Minimum valid Ethernet II frame byte length (14-byte MAC/EtherType header).
pub const MIN_NET_FRAME_BYTES: usize = 14;
/// Maximum Ethernet frame payload bytes (including 802.1Q VLAN tag; `QA-029 §3`).
pub const MAX_NET_FRAME_BYTES: usize = 1522;
/// Canonical LE wire byte size of [`NetReqHeader`].
pub const NET_REQ_HEADER_WIRE_SIZE: usize = 16;
/// Canonical LE wire byte size of [`NetRespHeader`].
pub const NET_RESP_HEADER_WIRE_SIZE: usize = 24;

/// Canonical `PCIe` Segment / Bus / Device / Function hardware address
/// (`IOMMU-IO-SPEC §2.1`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct PciBdf {
    /// `PCIe` Segment Group (`0..=65535`, from ACPI `MCFG` / `DMAR` / `IVRS`).
    pub segment: u16,
    /// `PCIe` Bus number (`0..=255`).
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

    /// `PCIe` device number (`0..32`).
    #[inline]
    pub const fn dev(self) -> u8 {
        self.dev_func >> 3
    }

    /// `PCIe` function number (`0..8`).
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

/// 48-byte LE `PCIe` MMIO BAR mapping descriptor returned by `cap_invoke::IO_MAP_MMIO`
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

/// Normative alias for [`IoQueueBufSeg`] (`QA-027 §1b`).
pub type IoQueueSegWire = IoQueueBufSeg;

const _: () = assert!(core::mem::size_of::<IoQueueBufSeg>() == IO_QUEUE_BUF_SEG_WIRE_SIZE);

impl IoQueueBufSeg {
    /// Validate buffer segment invariants (`IOMMU-IO-SPEC §4.2, §6.3`):
    /// - `byte_len > 0`
    /// - `pool_offset.checked_add(byte_len).is_some()` (zero `u32` wraparound)
    /// - `buf_flags` strictly [`IO_BUF_FLAG_DEV_READ`] or [`IO_BUF_FLAG_DEV_WRITE`]
    #[inline]
    pub const fn validate(&self) -> Result<(), WireError> {
        if self.byte_len == 0 {
            return Err(WireError::InvalidFlags(0));
        }
        if self.pool_offset.checked_add(self.byte_len).is_none() {
            return Err(WireError::InvalidFlags(self.pool_offset));
        }
        if self.buf_flags != IO_BUF_FLAG_DEV_READ && self.buf_flags != IO_BUF_FLAG_DEV_WRITE {
            return Err(WireError::InvalidFlags(self.buf_flags));
        }
        Ok(())
    }
}

/// Bounded variable-length wire record (`16 + 12 * seg_count` bytes LE) for one
/// descriptor chain submitted to `cap_invoke::IO_QUEUE_SUBMIT`
/// (`IOMMU-IO-SPEC §6.3`, `QA-027 §1b`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct IoQueueChainWire {
    pub header: IoQueueChainHeader,
    pub segs: [IoQueueBufSeg; MAX_IO_QUEUE_CHAIN_SEGS],
}

impl IoQueueChainWire {
    /// Construct a validated [`IoQueueChainWire`] from `1..=MAX_IO_QUEUE_CHAIN_SEGS`
    /// segments, returning `None` if `segs` is empty, exceeds capacity, or contains
    /// an invalid segment (zero-length, `u32`-overflowing offset+len, or bad direction).
    pub fn new(req_cookie: u64, segs: &[IoQueueBufSeg]) -> Option<Self> {
        if segs.is_empty() || segs.len() > MAX_IO_QUEUE_CHAIN_SEGS {
            return None;
        }
        let mut buf = [IoQueueBufSeg::default(); MAX_IO_QUEUE_CHAIN_SEGS];
        for (dst, seg) in buf.iter_mut().zip(segs.iter()) {
            if seg.validate().is_err() {
                return None;
            }
            *dst = *seg;
        }
        let seg_count = u16::try_from(segs.len()).ok()?;
        Some(Self {
            header: IoQueueChainHeader {
                req_cookie,
                seg_count,
                flags: 0,
                reserved: 0,
            },
            segs: buf,
        })
    }

    /// Borrow the active segment slice (`1..=MAX_IO_QUEUE_CHAIN_SEGS`), returning
    /// `None` if `header.seg_count` is out of bounds.
    #[inline]
    pub fn active_segs(&self) -> Option<&[IoQueueBufSeg]> {
        let count = usize::from(self.header.seg_count);
        if count == 0 || count > MAX_IO_QUEUE_CHAIN_SEGS {
            return None;
        }
        Some(&self.segs[..count])
    }

    /// Exact encoded byte length (`16 + 12 * seg_count`), or `None` if `seg_count` is invalid.
    #[inline]
    pub const fn wire_len(&self) -> Option<usize> {
        let count = self.header.seg_count as usize;
        if count == 0 || count > MAX_IO_QUEUE_CHAIN_SEGS {
            return None;
        }
        Some(IO_QUEUE_CHAIN_HEADER_WIRE_SIZE + count * IO_QUEUE_BUF_SEG_WIRE_SIZE)
    }
}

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

/// Hardware interrupt trigger mode for `CAP_IRQ` routes (`IOMMU-IO-SPEC §5.1`, `QA-027 §1b`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum IoIrqTriggerMode {
    /// Edge-triggered (`PCIe` MSI-X / MSI; `IO_ACK_IRQ` is an O(1) no-op).
    Edge = 0,
    /// Level-triggered (legacy IOAPIC GSI / PCI `INTx`; masked in ISR, unmasked by `IO_ACK_IRQ`).
    Level = 1,
}

/// Normative alias for [`IoIrqTriggerMode`] (`QA-027 §1b`).
pub type TriggerMode = IoIrqTriggerMode;

impl IoIrqTriggerMode {
    /// Decode a raw `u8` discriminant into an [`IoIrqTriggerMode`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Edge),
            1 => Some(Self::Level),
            _ => None,
        }
    }
}

/// 16-byte typed helper descriptor recording a bound `CAP_IRQ` route
/// (`IOMMU-IO-SPEC §5.1`, `QA-027 §1b`).
///
/// Note: `cap_invoke::IO_BIND_IRQ (0x13)` and `cap_invoke::IO_ACK_IRQ (0x14)`
/// remain strictly register-only per `IOMMU-IO-SPEC §6.2` / Table 5.2b.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct IrqBindInfo {
    pub bdf: PciBdf,
    pub irq_src_idx: u16,
    pub vector: u8,
    pub signal_bit: u8,
    pub trigger: IoIrqTriggerMode,
    pub pad: [u8; 3],
    pub notify_ep_slot: CapSlot,
}

const _: () = assert!(core::mem::size_of::<IrqBindInfo>() == IRQ_BIND_INFO_WIRE_SIZE);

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
        if self.flags != 0 {
            return Err(WireError::InvalidFlags(u32::from(self.flags)));
        }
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
        if flags != 0 {
            return Err(WireError::InvalidFlags(u32::from(flags)));
        }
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
        self.validate()?;
        w.write_u32(self.pool_offset)?;
        w.write_u32(self.byte_len)?;
        w.write_u32(self.buf_flags)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let seg = Self {
            pool_offset: r.read_u32()?,
            byte_len: r.read_u32()?,
            buf_flags: r.read_u32()?,
        };
        seg.validate()?;
        Ok(seg)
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

impl WireCodec for IoQueueChainWire {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        let count = usize::from(self.header.seg_count);
        if count == 0 || count > MAX_IO_QUEUE_CHAIN_SEGS {
            return Err(WireError::CountExceedsMax {
                count: u32::from(self.header.seg_count),
                max: u32::try_from(MAX_IO_QUEUE_CHAIN_SEGS).unwrap_or(u32::MAX),
            });
        }
        self.header.encode(w)?;
        for seg in &self.segs[..count] {
            seg.validate()?;
            seg.encode(w)?;
        }
        Ok(())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let header = IoQueueChainHeader::decode(r)?;
        let count = usize::from(header.seg_count);
        if count == 0 || count > MAX_IO_QUEUE_CHAIN_SEGS {
            return Err(WireError::CountExceedsMax {
                count: u32::from(header.seg_count),
                max: u32::try_from(MAX_IO_QUEUE_CHAIN_SEGS).unwrap_or(u32::MAX),
            });
        }
        let mut segs = [IoQueueBufSeg::default(); MAX_IO_QUEUE_CHAIN_SEGS];
        for seg in &mut segs[..count] {
            let decoded = IoQueueBufSeg::decode(r)?;
            decoded.validate()?;
            *seg = decoded;
        }
        Ok(Self { header, segs })
    }
}

impl WireCodec for IoIrqTriggerMode {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u8(*self as u8)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let raw = r.read_u8()?;
        Self::from_u8(raw).ok_or(WireError::InvalidDiscriminant(u32::from(raw)))
    }
}

impl WireCodec for IrqBindInfo {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        if !(IO_IRQ_VECTOR_MIN..=IO_IRQ_VECTOR_MAX).contains(&self.vector) {
            return Err(WireError::InvalidFlags(u32::from(self.vector)));
        }
        if self.signal_bit >= 64 {
            return Err(WireError::InvalidFlags(u32::from(self.signal_bit)));
        }
        if self.pad != [0; 3] {
            return Err(WireError::InvalidFlags(
                u32::from(self.pad[0])
                    | (u32::from(self.pad[1]) << 8)
                    | (u32::from(self.pad[2]) << 16),
            ));
        }
        if !self.notify_ep_slot.is_valid() {
            return Err(WireError::InvalidFlags(self.notify_ep_slot.0));
        }
        self.bdf.encode(w)?;
        w.write_u16(self.irq_src_idx)?;
        w.write_u8(self.vector)?;
        w.write_u8(self.signal_bit)?;
        self.trigger.encode(w)?;
        w.write_bytes(&self.pad)?;
        self.notify_ep_slot.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let bdf = PciBdf::decode(r)?;
        let irq_src_idx = r.read_u16()?;
        let vector = r.read_u8()?;
        if !(IO_IRQ_VECTOR_MIN..=IO_IRQ_VECTOR_MAX).contains(&vector) {
            return Err(WireError::InvalidFlags(u32::from(vector)));
        }
        let signal_bit = r.read_u8()?;
        if signal_bit >= 64 {
            return Err(WireError::InvalidFlags(u32::from(signal_bit)));
        }
        let trigger = IoIrqTriggerMode::decode(r)?;
        let pad = r.read_bytes::<3>()?;
        if pad != [0; 3] {
            return Err(WireError::InvalidFlags(
                u32::from(pad[0]) | (u32::from(pad[1]) << 8) | (u32::from(pad[2]) << 16),
            ));
        }
        let notify_ep_slot = CapSlot::decode(r)?;
        if !notify_ep_slot.is_valid() {
            return Err(WireError::InvalidFlags(notify_ep_slot.0));
        }
        Ok(Self {
            bdf,
            irq_src_idx,
            vector,
            signal_bit,
            trigger,
            pad,
            notify_ep_slot,
        })
    }
}

// ── Ring-3 VirtIO Console, RNG & Net IPC Wire Headers (`QA-029 §3`) ──

/// Operation discriminant for Ring-3 `services/virtio-console` IPC requests (`QA-029 §3`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ConsoleOp {
    QueryPorts = 1,
    WritePort = 2,
    WriteHtrace = 3,
    ReadPort = 4,
    /// Qualification-only synthetic crash trigger (`QA-034 §3b`).
    #[cfg(feature = "fault-injection")]
    FaultTrigger = 0xFF,
}

impl ConsoleOp {
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::QueryPorts),
            2 => Some(Self::WritePort),
            3 => Some(Self::WriteHtrace),
            4 => Some(Self::ReadPort),
            #[cfg(feature = "fault-injection")]
            0xFF => Some(Self::FaultTrigger),
            _ => None,
        }
    }
}

/// 20-byte LE request header for `services/virtio-console` (`CONSOLE_REQ_TAG = 0x7201`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ConsoleReqHeader {
    pub req_id: u64,
    pub op: ConsoleOp,
    pub port_id: u32,
    pub flags: u32,
}

impl WireCodec for ConsoleReqHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.req_id)?;
        w.write_u32(self.op as u32)?;
        w.write_u32(self.port_id)?;
        w.write_u32(self.flags)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let req_id = r.read_u64()?;
        let raw_op = r.read_u32()?;
        let op = ConsoleOp::from_u32(raw_op).ok_or(WireError::InvalidDiscriminant(raw_op))?;
        let port_id = r.read_u32()?;
        let flags = r.read_u32()?;
        Ok(Self {
            req_id,
            op,
            port_id,
            flags,
        })
    }
}

/// 20-byte LE response header from `services/virtio-console` (`CONSOLE_RESP_TAG = 0x7202`).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct ConsoleRespHeader {
    pub req_id: u64,
    pub status: u32,
    pub port_id: u32,
    pub aux: u32,
}

impl ConsoleRespHeader {
    /// Bit 29 of `QueryPorts` `aux` indicating multiport Port 0 (`halos.powercut`)
    /// was added by the host hypervisor (`QA-033 §2a, §3c`).
    pub const QUERY_AUX_PORT0_ADDED: u32 = 1u32 << 29;

    /// Pack `QueryPorts` summary flags into `aux` (`QA-029 §3`):
    /// `bit 31 = multiport`, `bit 30 = htrace_port_found`, `bits 15..0 = htrace_port_id`.
    #[inline]
    pub const fn pack_query_aux(multiport: bool, htrace_port_id: Option<u32>) -> u32 {
        Self::pack_query_aux_full(multiport, htrace_port_id, false)
    }

    /// Pack `QueryPorts` summary flags including `port0_added` bit 29 (`QA-033 §2a, §3c`).
    #[inline]
    pub const fn pack_query_aux_full(
        multiport: bool,
        htrace_port_id: Option<u32>,
        port0_added: bool,
    ) -> u32 {
        let mp = if multiport { 1u32 << 31 } else { 0 };
        let p0 = if port0_added {
            Self::QUERY_AUX_PORT0_ADDED
        } else {
            0
        };
        match htrace_port_id {
            Some(pid) => mp | p0 | (1u32 << 30) | (pid & 0xFFFF),
            None => mp | p0,
        }
    }

    /// Unpack `(multiport, Option<htrace_port_id>)` from `QueryPorts` `aux`.
    #[inline]
    pub const fn unpack_query_aux(aux: u32) -> (bool, Option<u32>) {
        let multiport = (aux & (1u32 << 31)) != 0;
        let htrace_port = if (aux & (1u32 << 30)) != 0 {
            Some(aux & 0xFFFF)
        } else {
            None
        };
        (multiport, htrace_port)
    }

    /// Return `true` iff multiport Port 0 (`halos.powercut`) was advertised (`QA-033 §3c`).
    #[inline]
    pub const fn query_aux_has_port0(aux: u32) -> bool {
        (aux & Self::QUERY_AUX_PORT0_ADDED) != 0
    }
}

impl WireCodec for ConsoleRespHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.req_id)?;
        w.write_u32(self.status)?;
        w.write_u32(self.port_id)?;
        w.write_u32(self.aux)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            req_id: r.read_u64()?,
            status: r.read_u32()?,
            port_id: r.read_u32()?,
            aux: r.read_u32()?,
        })
    }
}

/// Operation discriminant for Ring-3 `services/virtio-rng` IPC requests (`QA-029 §3`).
#[repr(u16)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RngOp {
    GetEntropy = 1,
}

impl RngOp {
    #[inline]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::GetEntropy),
            _ => None,
        }
    }
}

/// 12-byte LE request header for `services/virtio-rng` (`RNG_REQ_TAG = 0x7301`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RngReqHeader {
    pub req_id: u64,
    pub op: RngOp,
    pub byte_len: u16,
}

impl WireCodec for RngReqHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.req_id)?;
        w.write_u16(self.op as u16)?;
        w.write_u16(self.byte_len)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let req_id = r.read_u64()?;
        let raw_op = r.read_u16()?;
        let op = RngOp::from_u16(raw_op).ok_or(WireError::InvalidDiscriminant(u32::from(raw_op)))?;
        let byte_len = r.read_u16()?;
        Ok(Self {
            req_id,
            op,
            byte_len,
        })
    }
}

/// 16-byte LE response header from `services/virtio-rng` (`RNG_RESP_TAG = 0x7302`),
/// followed immediately by `byte_len` CSPRNG bytes.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct RngRespHeader {
    pub req_id: u64,
    pub status: u32,
    pub byte_len: u32,
}

impl WireCodec for RngRespHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.req_id)?;
        w.write_u32(self.status)?;
        w.write_u32(self.byte_len)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            req_id: r.read_u64()?,
            status: r.read_u32()?,
            byte_len: r.read_u32()?,
        })
    }
}

/// Operation discriminant for Ring-3 `services/virtio-net` IPC requests (`QA-029 §3`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum NetOp {
    QueryInfo = 1,
    TxFrame = 2,
    PollRx = 3,
}

impl NetOp {
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::QueryInfo),
            2 => Some(Self::TxFrame),
            3 => Some(Self::PollRx),
            _ => None,
        }
    }
}

/// 16-byte LE request header for `services/virtio-net` (`NET_REQ_TAG = 0x7401`),
/// followed by an Ethernet frame (`14..=1522` B) for [`NetOp::TxFrame`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct NetReqHeader {
    pub req_id: u64,
    pub op: NetOp,
    pub flags: u32,
}

impl WireCodec for NetReqHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.req_id)?;
        w.write_u32(self.op as u32)?;
        w.write_u32(self.flags)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let req_id = r.read_u64()?;
        let raw_op = r.read_u32()?;
        let op = NetOp::from_u32(raw_op).ok_or(WireError::InvalidDiscriminant(raw_op))?;
        let flags = r.read_u32()?;
        Ok(Self { req_id, op, flags })
    }
}

/// 24-byte LE response header from `services/virtio-net` (`NET_RESP_TAG = 0x7402`),
/// followed by `frame_len` received Ethernet bytes for [`NetOp::PollRx`].
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct NetRespHeader {
    pub req_id: u64,
    pub status: u32,
    pub link_up: u8,
    pub has_mac: u8,
    pub mac: [u8; 6],
    pub frame_len: u32,
}

impl WireCodec for NetRespHeader {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u64(self.req_id)?;
        w.write_u32(self.status)?;
        w.write_u8(self.link_up)?;
        w.write_u8(self.has_mac)?;
        w.write_bytes(&self.mac)?;
        w.write_u32(self.frame_len)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            req_id: r.read_u64()?,
            status: r.read_u32()?,
            link_up: r.read_u8()?,
            has_mac: r.read_u8()?,
            mac: r.read_bytes::<6>()?,
            frame_len: r.read_u32()?,
        })
    }
}
