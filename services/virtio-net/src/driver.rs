#![forbid(unsafe_code)]

//! `#![forbid(unsafe_code)]` Ring-3 VirtIO 1.2 Network Driver
//! (`0x1AF4:0x1041`, `IOMMU-IO-SPEC-v0_6_0.md §7.4`, `QA-029 §1–§3`).
//!
//! - Allocates strictly disjoint `DmaPerm::DevWrite` RX (`q0`) and
//!   `DmaPerm::DevRead` TX (`q1`) IOMMU DMA buffers.
//! - Runs unmodified over `DeviceIo` (`CapSlot(3)`) or `IoQueue` (`CapSlot(4)`)
//!   via [`AnyVirtioTransport`].
//! - Multiplexed strictly on `OpSelector::EndpointWait` (`SLOT_NET_REQ | SLOT_IRQ_NOTIFY`):
//!   **ZERO** busy-spins and **ZERO** `syscall_yield`.

use halos_abi::{
    CapSlot, DmaPerm, FRAME_SIZE, HandleKind, IoQueueSetupReq, MAX_NET_FRAME_BYTES,
    MIN_NET_FRAME_BYTES, NET_REQ_HEADER_WIRE_SIZE, NET_REQ_TAG, NET_RESP_HEADER_WIRE_SIZE,
    NET_RESP_TAG, NetOp, NetReqHeader, NetRespHeader, RecvMode, SyscallStatus, TraceLevel,
    TraceRecord, VIRTIO_F_VERSION_1, VIRTIO_RING_F_EVENT_IDX, WireCodec,
};
use halos_rt::{
    ClaimOnceStatic, DeviceIoRole, EndpointRecvRole, EndpointSendRole, IoQueueRole,
    StackfulStartInfo, TypedSlot, syscall_endpoint_wait, syscall_exit,
    syscall_io_alloc_dma_region, syscall_io_bind_irq, syscall_recv, syscall_send, syscall_trace,
    trap_invalid_poll,
};
use halos_virtio::rt_glue::{RtDma, RtIoQueue, RtIrqWaiter, RtMmio, map_virtio_bars};
use halos_virtio::{
    AnyVirtioTransport, DeviceIoConfig, DeviceIoTransport, IoQueueConfig, IoQueueTransport,
    VIRTIO_NET_F_MAC, VIRTIO_NET_F_MRG_RXBUF, VIRTIO_NET_F_STATUS, VirtioNet, VirtqueueTransport,
};

pub(crate) const SLOT_NET_REQ: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
pub(crate) const SLOT_NET_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
pub(crate) const SLOT_DEVICE_IO: TypedSlot<DeviceIoRole> = TypedSlot::new(CapSlot(3));
pub(crate) const SLOT_IO_QUEUE: TypedSlot<IoQueueRole> = TypedSlot::new(CapSlot(4));
pub(crate) const SLOT_IRQ_NOTIFY: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(5));

const TRACE_VNET_READY: u32 = 0x7401;

const IPC_REQ_MAX: usize = NET_REQ_HEADER_WIRE_SIZE + MAX_NET_FRAME_BYTES;
const IPC_RESP_MAX: usize = NET_RESP_HEADER_WIRE_SIZE + MAX_NET_FRAME_BYTES;

static REQ_BUF: ClaimOnceStatic<[u8; IPC_REQ_MAX]> = ClaimOnceStatic::new([0u8; IPC_REQ_MAX]);
static RESP_BUF: ClaimOnceStatic<[u8; IPC_RESP_MAX]> = ClaimOnceStatic::new([0u8; IPC_RESP_MAX]);

type NetDeviceIo = DeviceIoTransport<RtMmio, RtDma, RtDma, RtDma, RtIrqWaiter>;
type NetIoQueue = IoQueueTransport<RtIoQueue, RtIrqWaiter>;
type NetTransport = AnyVirtioTransport<NetDeviceIo, NetIoQueue>;

fn init_transport(start: &StackfulStartInfo) -> (NetTransport, u64) {
    let has_dev_io = start
        .handles()
        .iter()
        .any(|h| h.kind == HandleKind::DeviceIo && CapSlot(h.slot) == SLOT_DEVICE_IO.slot());
    let has_io_queue = start
        .handles()
        .iter()
        .any(|h| h.kind == HandleKind::IoQueue && CapSlot(h.slot) == SLOT_IO_QUEUE.slot());

    match (has_dev_io, has_io_queue) {
        (true, false) => {
            let (bar0, bar1) = map_virtio_bars(SLOT_DEVICE_IO);
            // Bind RX (`q0`) and TX (`q1`) MSI-X vectors BEFORE `DeviceIoTransport::init_multi_bar`.
            let v0 = syscall_io_bind_irq(SLOT_DEVICE_IO.slot(), 0, SLOT_IRQ_NOTIFY.slot(), 0)
                .unwrap_or_else(|_| trap_invalid_poll());
            let v1 = syscall_io_bind_irq(SLOT_DEVICE_IO.slot(), 1, SLOT_IRQ_NOTIFY.slot(), 1)
                .unwrap_or_else(|_| trap_invalid_poll());

            // Strictly disjoint directional DMA buffers (`IOMMU-IO-SPEC §7.4`):
            // - 2 pages Bidirectional for split virtqueue rings
            // - 8 pages DevRead (TX ring: 16 * 2048 B)
            // - 8 pages DevWrite (RX ring: 16 * 2048 B)
            let (_rg, ring_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 2, DmaPerm::Bidirectional)
                    .unwrap_or_else(|_| trap_invalid_poll());
            let (_drg, dev_read_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 8, DmaPerm::DevRead)
                    .unwrap_or_else(|_| trap_invalid_poll());
            let (_dwg, dev_write_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 8, DmaPerm::DevWrite)
                    .unwrap_or_else(|_| trap_invalid_poll());

            let cfg = DeviceIoConfig::standard(
                VIRTIO_NET_F_MAC
                    | VIRTIO_NET_F_STATUS
                    | VIRTIO_NET_F_MRG_RXBUF
                    | VIRTIO_RING_F_EVENT_IDX,
                2,
                32,
            );
            let waiter = RtIrqWaiter {
                io_slot: SLOT_DEVICE_IO.slot(),
                notify_ep: SLOT_IRQ_NOTIFY,
            };
            let transport = DeviceIoTransport::init_multi_bar(
                bar0,
                bar1,
                RtDma(ring_dma),
                RtDma(dev_read_dma),
                RtDma(dev_write_dma),
                waiter,
                cfg,
            )
            .unwrap_or_else(|_| trap_invalid_poll());
            (
                AnyVirtioTransport::DeviceIo(transport),
                (u64::from(v1) << 8) | u64::from(v0),
            )
        }
        (false, true) => {
            let setup_req = IoQueueSetupReq {
                requested_features: VIRTIO_F_VERSION_1
                    | VIRTIO_NET_F_MAC
                    | VIRTIO_NET_F_STATUS
                    | VIRTIO_NET_F_MRG_RXBUF,
                pool_pages: 16,
                notify_ep_slot: SLOT_IRQ_NOTIFY.raw(),
                queue_count: 2,
                flags: 0,
                queue_sizes: [32, 32, 0, 0],
                reserved: 0,
            };
            let ops = RtIoQueue::new(SLOT_IO_QUEUE);
            let waiter = RtIrqWaiter {
                io_slot: SLOT_IO_QUEUE.slot(),
                notify_ep: SLOT_IRQ_NOTIFY,
            };
            let cfg = IoQueueConfig {
                setup_req,
                dev_read_bytes: (8 * FRAME_SIZE) as u32,
            };
            let transport =
                IoQueueTransport::init(ops, waiter, cfg).unwrap_or_else(|_| trap_invalid_poll());
            (AnyVirtioTransport::IoQueue(transport), 0x100)
        }
        _ => trap_invalid_poll(),
    }
}

fn send_header_only(reply_ep: TypedSlot<EndpointSendRole>, resp: &NetRespHeader) {
    let mut hdr_buf = [0u8; NET_RESP_HEADER_WIRE_SIZE];
    if resp.encode_to_slice(&mut hdr_buf).is_ok() {
        let _ = syscall_send(reply_ep.slot(), NET_RESP_TAG, &hdr_buf, None, 0);
    }
}

pub(crate) fn run(start_info: StackfulStartInfo) -> ! {
    let (transport, irq_meta) = init_transport(&start_info);
    let mut net = VirtioNet::new(transport).unwrap_or_else(|_| trap_invalid_poll());

    // Pre-post RX slots (`DevWrite`-only) so incoming frames are received without blocking.
    let prepost = net.rx_slot_capacity().min(8);
    for _ in 0..prepost {
        if net.post_rx().is_err() {
            break;
        }
    }

    let mac = net.mac_addr().unwrap_or([0; 6]);
    let has_mac = net.mac_addr().is_some();
    let mac_u64 = u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0]);
    let link_up = net.link_up().unwrap_or(false);

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_VNET_READY,
        TraceLevel::Info,
        0,
        &[
            mac_u64,
            u64::from(has_mac) | (u64::from(link_up) << 1),
            irq_meta,
            ((net.rx_slot_capacity() as u64) << 16) | (net.tx_slot_capacity() as u64),
        ],
    ));

    let req_buf = REQ_BUF.claim_or_abort().into_mut();
    let resp_buf = RESP_BUF.claim_or_abort().into_mut();
    let irq_bit = SLOT_IRQ_NOTIFY.slot_bit();
    let wait_mask = SLOT_NET_REQ.slot_bit() | irq_bit;

    loop {
        match syscall_recv(SLOT_NET_REQ.slot(), RecvMode::NonBlocking, req_buf) {
            Ok(meta) => {
                let len = meta.len as usize;
                if meta.tag != NET_REQ_TAG || len < NET_REQ_HEADER_WIRE_SIZE {
                    send_header_only(
                        SLOT_NET_REPLY,
                        &NetRespHeader {
                            status: 1,
                            ..Default::default()
                        },
                    );
                    continue;
                }
                let Ok(req) = NetReqHeader::decode_exact(&req_buf[..NET_REQ_HEADER_WIRE_SIZE])
                else {
                    send_header_only(
                        SLOT_NET_REPLY,
                        &NetRespHeader {
                            status: 2,
                            ..Default::default()
                        },
                    );
                    continue;
                };
                let link_now = u8::from(net.link_up().unwrap_or(false));
                let has_mac_u8 = u8::from(has_mac);

                match req.op {
                    NetOp::QueryInfo => {
                        send_header_only(
                            SLOT_NET_REPLY,
                            &NetRespHeader {
                                req_id: req.req_id,
                                status: 0,
                                link_up: link_now,
                                has_mac: has_mac_u8,
                                mac,
                                frame_len: 0,
                            },
                        );
                    }
                    NetOp::TxFrame => {
                        let frame = &req_buf[NET_REQ_HEADER_WIRE_SIZE..len];
                        if frame.len() < MIN_NET_FRAME_BYTES || frame.len() > MAX_NET_FRAME_BYTES {
                            send_header_only(
                                SLOT_NET_REPLY,
                                &NetRespHeader {
                                    req_id: req.req_id,
                                    status: 3,
                                    link_up: link_now,
                                    has_mac: has_mac_u8,
                                    mac,
                                    frame_len: 0,
                                },
                            );
                            continue;
                        }
                        match net.send_frame(req.req_id, frame) {
                            Ok(()) => send_header_only(
                                SLOT_NET_REPLY,
                                &NetRespHeader {
                                    req_id: req.req_id,
                                    status: 0,
                                    link_up: link_now,
                                    has_mac: has_mac_u8,
                                    mac,
                                    frame_len: frame.len() as u32,
                                },
                            ),
                            Err(_) => send_header_only(
                                SLOT_NET_REPLY,
                                &NetRespHeader {
                                    req_id: req.req_id,
                                    status: 4,
                                    link_up: link_now,
                                    has_mac: has_mac_u8,
                                    mac,
                                    frame_len: 0,
                                },
                            ),
                        }
                    }
                    NetOp::PollRx => {
                        let dst = &mut resp_buf[NET_RESP_HEADER_WIRE_SIZE..];
                        match net.poll_rx(dst) {
                            Ok(Some((_hdr, n))) => {
                                let _ = net.post_rx();
                                let resp = NetRespHeader {
                                    req_id: req.req_id,
                                    status: 0,
                                    link_up: link_now,
                                    has_mac: has_mac_u8,
                                    mac,
                                    frame_len: n as u32,
                                };
                                if resp
                                    .encode_to_slice(&mut resp_buf[..NET_RESP_HEADER_WIRE_SIZE])
                                    .is_ok()
                                {
                                    let _ = syscall_send(
                                        SLOT_NET_REPLY.slot(),
                                        NET_RESP_TAG,
                                        &resp_buf[..NET_RESP_HEADER_WIRE_SIZE + n],
                                        None,
                                        0,
                                    );
                                }
                            }
                            Ok(None) => {
                                send_header_only(
                                    SLOT_NET_REPLY,
                                    &NetRespHeader {
                                        req_id: req.req_id,
                                        status: 0,
                                        link_up: link_now,
                                        has_mac: has_mac_u8,
                                        mac,
                                        frame_len: 0,
                                    },
                                );
                            }
                            Err(_) => {
                                let _ = net.post_rx();
                                send_header_only(
                                    SLOT_NET_REPLY,
                                    &NetRespHeader {
                                        req_id: req.req_id,
                                        status: 5,
                                        link_up: link_now,
                                        has_mac: has_mac_u8,
                                        mac,
                                        frame_len: 0,
                                    },
                                );
                            }
                        }
                    }
                }
                continue;
            }
            Err(SyscallStatus::WouldBlock) => {}
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => syscall_exit(0),
            Err(_) => {}
        }

        // Block strictly in `OpSelector::EndpointWait` (ZERO busy-spins, ZERO `syscall_yield`).
        match syscall_endpoint_wait(wait_mask, u64::MAX) {
            Ok(ready) => {
                if (ready & irq_bit) != 0 {
                    let _ = net.transport_mut().ack_irq(0);
                    let _ = net.transport_mut().ack_irq(1);
                }
            }
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => syscall_exit(0),
            Err(_) => {}
        }
    }
}
