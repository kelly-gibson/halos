#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

//! Unified HALOS v0.6.0 `VirtIO` 1.2 Split-Virtqueue Transport & Device Driver
//! Suite (`IOMMU-IO-SPEC-v0_6_0.md §4, §7`, `ARCH-QA-LOG QA-027 §3`).
//!
//! 100% `#![no_std]`, `#![forbid(unsafe_code)]`, and zero external crates:
//! - [`split_vq`]: Pure `VirtIO` 1.2 Split Virtqueue (§2.7) descriptor ring,
//!   out-of-order completion tracking, `EVENT_IDX` notification suppression,
//!   and wrapping `u16` arithmetic.
//! - [`transport`]: Unified [`VirtqueueTransport`] abstraction implemented
//!   identically by [`DeviceIoTransport`] (direct IOMMU `PCIe` MMIO + directional
//!   `IoVa` DMA) and [`IoQueueTransport`] (Firecracker kernel-mediated
//!   `IO_QUEUE_SETUP`/`SUBMIT`/`COMPLETE` + `CAP_IRQ`).
//! - [`blk`]: Pipelined (`MAX_BLK_INFLIGHT = 32`) `VirtIO` Block driver (`0x1042`).
//! - [`console`]: `VirtIO` Console driver (`0x1043`, single-port & multiport
//!   `"halos.htrace.v2"` control framing).
//! - [`rng`]: `VirtIO` Entropy (`0x1044`) `DevWrite`-only CSPRNG driver.
//! - [`net`]: `VirtIO` Net (`0x1041`) 12-byte `virtio_net_hdr_v1` driver with
//!   disjoint `DevWrite` RX / `DevRead` TX buffers.

pub mod blk;
pub mod console;
pub mod net;
pub mod rng;
#[cfg(feature = "rt")]
pub mod rt_glue;
pub mod split_vq;
pub mod transport;

pub use blk::{
    BLK_SLOT_DATA_BYTES, BlkCompletion, BlkTransferKind, VIRTIO_BLK_F_BLK_SIZE,
    VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_RO, VIRTIO_BLK_F_SEG_MAX, VIRTIO_BLK_F_SIZE_MAX,
    VIRTIO_BLK_ID_BYTES, VIRTIO_BLK_REQ_HDR_SIZE, VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_OK,
    VIRTIO_BLK_S_UNSUPP, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_GET_ID, VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT, VirtioBlk, VirtioBlkReqHdr,
};
pub use console::{
    ConsolePortState, HTRACE_V2_PORT_NAME, MAX_CONSOLE_PORTS, VIRTIO_CONSOLE_CONSOLE_PORT,
    VIRTIO_CONSOLE_DEVICE_ADD, VIRTIO_CONSOLE_DEVICE_READY, VIRTIO_CONSOLE_DEVICE_REMOVE,
    VIRTIO_CONSOLE_F_EMERG_WRITE, VIRTIO_CONSOLE_F_MULTIPORT, VIRTIO_CONSOLE_F_SIZE,
    VIRTIO_CONSOLE_PORT_NAME, VIRTIO_CONSOLE_PORT_OPEN, VIRTIO_CONSOLE_PORT_READY,
    VIRTIO_CONSOLE_RESIZE, VirtioConsole, VirtioConsoleControl, console_port_queues,
};
pub use net::{
    MAX_NET_FRAME_BYTES, NET_SLOT_STRIDE, VIRTIO_NET_F_MAC, VIRTIO_NET_F_MRG_RXBUF,
    VIRTIO_NET_F_STATUS, VIRTIO_NET_HDR_V1_SIZE, VIRTIO_NET_S_LINK_UP, VirtioNet, VirtioNetHdrV1,
};
pub use rng::VirtioRng;
pub use split_vq::{
    MAX_SPLIT_VQ_SIZE, SplitVirtqueue, SplitVqBuffer, SplitVqCompletion, SplitVqLayout,
    VIRTQ_DESC_SIZE, VRING_AVAIL_F_NO_INTERRUPT, VRING_DESC_F_INDIRECT, VRING_DESC_F_NEXT,
    VRING_DESC_F_WRITE, VRING_USED_F_NO_NOTIFY, vring_need_event,
};
pub use transport::{
    AnyVirtioTransport, BufDir, DeviceIoConfig, DeviceIoTransport, DmaBufferOps, IoQueueConfig,
    IoQueueOps, IoQueueTransport, IrqWaiter, MAX_VIRTIO_PCI_QUEUES, TransportBuf,
    VIRTIO_MSI_NO_VECTOR, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DEVICE_NEEDS_RESET,
    VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FAILED, VIRTIO_STATUS_FEATURES_OK,
    VirtioError, VirtioMmioOps, VirtqueueTransport,
};
