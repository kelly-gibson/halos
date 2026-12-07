#![forbid(unsafe_code)]

//! `#![forbid(unsafe_code)]` Ring-3 VirtIO 1.2 Pipelined Block Driver
//! (`IOMMU-IO-SPEC-v0_6_0.md §7.1`, `QA-027 §1a`, `QA-029 §1–§2`).
//!
//! - Runs unmodified over both hardware-IOMMU `DeviceIo` (`CapSlot(3)`) and
//!   Firecracker paravirtual `IoQueue` (`CapSlot(4)`) via [`AnyVirtioTransport`].
//! - Multiplexes all client IPC endpoints and `CAP_IRQ` (`CapSlot(5)`) strictly
//!   via `OpSelector::EndpointWait` — **ZERO** busy-spins and **ZERO** `syscall_yield`.
//! - Supports full out-of-order pipelining up to `MAX_BLK_INFLIGHT = 32`
//!   (`31` on `IoQueue`) over the symmetric 20-byte `BlkReqHeader`/`BlkRespHeader`.

use halos_abi::{
    BLK_BLOCK_SIZE, BLK_REQ_HEADER_WIRE_SIZE, BLK_REQ_TAG, BLK_RESP_HEADER_WIRE_SIZE, BLK_RESP_TAG,
    BlkOp, BlkReqHeader, BlkRespHeader, CapSlot, DmaPerm, FRAME_SIZE, HandleKind, IoQueueSetupReq,
    MAX_BLK_INFLIGHT, RecvMode, SyscallStatus, TraceLevel, TraceRecord, VIRTIO_F_VERSION_1,
    VIRTIO_RING_F_EVENT_IDX, WireCodec,
};
use halos_rt::{
    ClaimOnceStatic, DeviceIoRole, EndpointRecvRole, EndpointSendRole, IoQueueRole,
    StackfulStartInfo, TypedSlot, syscall_endpoint_wait, syscall_exit,
    syscall_io_alloc_dma_region, syscall_io_bind_irq, syscall_recv, syscall_send, syscall_trace,
    trap_invalid_poll,
};
use halos_virtio::rt_glue::{RtDma, RtIoQueue, RtIrqWaiter, RtMmio, map_virtio_bars};
use halos_virtio::{
    AnyVirtioTransport, BlkTransferKind, DeviceIoConfig, DeviceIoTransport, IoQueueConfig,
    IoQueueTransport, VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_S_OK, VirtioBlk,
    VirtqueueTransport,
};

pub(crate) const SLOT_BLK_REQ: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
pub(crate) const SLOT_BLK_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
pub(crate) const SLOT_DEVICE_IO: TypedSlot<DeviceIoRole> = TypedSlot::new(CapSlot(3));
pub(crate) const SLOT_IO_QUEUE: TypedSlot<IoQueueRole> = TypedSlot::new(CapSlot(4));
pub(crate) const SLOT_IRQ_NOTIFY: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(5));
pub(crate) const SLOT_ALT_REQ: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(6));
pub(crate) const SLOT_ALT_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(7));

const TRACE_VBLK_READY: u32 = 0x7001;
const TRACE_VBLK_IO_ERR: u32 = 0x70EE;
#[cfg(feature = "fault-injection")]
const TRACE_VBLK_FAULT_TRIGGER: u32 = 0x70FF;

const IPC_MSG_MAX: usize = BLK_REQ_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE;

static REQ_BUF: ClaimOnceStatic<[u8; IPC_MSG_MAX]> = ClaimOnceStatic::new([0u8; IPC_MSG_MAX]);
static RESP_BUF: ClaimOnceStatic<[u8; IPC_MSG_MAX]> = ClaimOnceStatic::new([0u8; IPC_MSG_MAX]);

/// Lossless buffered reply slot when a client's reply mailbox temporarily returns
/// `SyscallStatus::WouldBlock` (`QA-030 §2`).
struct BufferedReply {
    occupied: bool,
    reply_slot: u32,
    len: u16,
    bytes: [u8; IPC_MSG_MAX],
}

impl BufferedReply {
    const EMPTY: Self = Self {
        occupied: false,
        reply_slot: 0,
        len: 0,
        bytes: [0u8; IPC_MSG_MAX],
    };
}

struct ReplyBackpressureQueue {
    slots: [BufferedReply; MAX_BLK_INFLIGHT],
    count: usize,
}

impl ReplyBackpressureQueue {
    const fn new() -> Self {
        Self {
            slots: [const { BufferedReply::EMPTY }; MAX_BLK_INFLIGHT],
            count: 0,
        }
    }

    fn len(&self) -> usize {
        self.count
    }

    fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn send_or_enqueue(&mut self, reply_ep: TypedSlot<EndpointSendRole>, payload: &[u8]) {
        if self.count == 0 {
            match syscall_send(reply_ep.slot(), BLK_RESP_TAG, payload, None, 0) {
                Ok(_) => return,
                Err(SyscallStatus::WouldBlock) => {}
                Err(_) => return,
            }
        }
        if let Some(slot) = self.slots.iter_mut().find(|s| !s.occupied) {
            let n = payload.len().min(IPC_MSG_MAX);
            slot.occupied = true;
            slot.reply_slot = reply_ep.raw();
            slot.len = n as u16;
            slot.bytes[..n].copy_from_slice(&payload[..n]);
            self.count += 1;
        }
    }

    fn flush(&mut self) {
        if self.count == 0 {
            return;
        }
        for slot in &mut self.slots {
            if !slot.occupied {
                continue;
            }
            let n = (slot.len as usize).min(IPC_MSG_MAX);
            match syscall_send(
                CapSlot(slot.reply_slot),
                BLK_RESP_TAG,
                &slot.bytes[..n],
                None,
                0,
            ) {
                Ok(_) => {
                    slot.occupied = false;
                    self.count -= 1;
                }
                Err(SyscallStatus::WouldBlock) => {}
                Err(_) => {
                    // Peer endpoint closed / stale epoch — discard unreachable reply.
                    slot.occupied = false;
                    self.count -= 1;
                }
            }
        }
    }
}

static REPLY_QUEUE: ClaimOnceStatic<ReplyBackpressureQueue> =
    ClaimOnceStatic::new(ReplyBackpressureQueue::new());

type BlkDeviceIo = DeviceIoTransport<RtMmio, RtDma, RtDma, RtDma, RtIrqWaiter>;
type BlkIoQueue = IoQueueTransport<RtIoQueue, RtIrqWaiter>;
type BlkTransport = AnyVirtioTransport<BlkDeviceIo, BlkIoQueue>;

fn init_transport(start: &StackfulStartInfo) -> (BlkTransport, u64) {
    let has_dev_io = start
        .handles()
        .iter()
        .any(|h| h.kind == HandleKind::DeviceIo && CapSlot(h.slot) == SLOT_DEVICE_IO.slot());
    let has_io_queue = start
        .handles()
        .iter()
        .any(|h| h.kind == HandleKind::IoQueue && CapSlot(h.slot) == SLOT_IO_QUEUE.slot());

    // Fail closed unless strictly one hardware transport capability was granted (`QA-029 §2`).
    match (has_dev_io, has_io_queue) {
        (true, false) => {
            let (bar0, bar1) = map_virtio_bars(SLOT_DEVICE_IO);
            // Bind queue 0 MSI-X/IOAPIC IRQ BEFORE configuring `COMMON_QUEUE_MSIX_VEC`.
            let vec = syscall_io_bind_irq(SLOT_DEVICE_IO.slot(), 0, SLOT_IRQ_NOTIFY.slot(), 0)
                .unwrap_or_else(|_| trap_invalid_poll());

            // Allocate strictly directional hardware-IOMMU DMA regions:
            // - 2 pages Bidirectional for split virtqueue ring (128 descs)
            // - 33 pages DevRead (hdr table + 32 * 4 KiB writes = MAX_BLK_INFLIGHT=32)
            // - 33 pages DevWrite (status table + 32 * 4 KiB reads = MAX_BLK_INFLIGHT=32)
            let (_rg, ring_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 2, DmaPerm::Bidirectional)
                    .unwrap_or_else(|_| trap_invalid_poll());
            let (_drg, dev_read_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 33, DmaPerm::DevRead)
                    .unwrap_or_else(|_| trap_invalid_poll());
            let (_dwg, dev_write_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 33, DmaPerm::DevWrite)
                    .unwrap_or_else(|_| trap_invalid_poll());

            let cfg = DeviceIoConfig::standard(
                VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_RING_F_EVENT_IDX,
                1,
                128,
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
            (AnyVirtioTransport::DeviceIo(transport), u64::from(vec))
        }
        (false, true) => {
            let setup_req = IoQueueSetupReq {
                requested_features: VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_BLK_SIZE,
                pool_pages: 64,
                notify_ep_slot: SLOT_IRQ_NOTIFY.raw(),
                queue_count: 1,
                flags: 0,
                queue_sizes: [128, 0, 0, 0],
                reserved: 0,
            };
            let ops = RtIoQueue::new(SLOT_IO_QUEUE);
            let waiter = RtIrqWaiter {
                io_slot: SLOT_IO_QUEUE.slot(),
                notify_ep: SLOT_IRQ_NOTIFY,
            };
            let cfg = IoQueueConfig {
                setup_req,
                dev_read_bytes: (32 * FRAME_SIZE) as u32,
            };
            let transport =
                IoQueueTransport::init(ops, waiter, cfg).unwrap_or_else(|_| trap_invalid_poll());
            (AnyVirtioTransport::IoQueue(transport), 0x100)
        }
        _ => trap_invalid_poll(),
    }
}

#[derive(Copy, Clone)]
struct PendingClientReq {
    driver_req_id: u64,
    client_req_id: u64,
    reply_slot: TypedSlot<EndpointSendRole>,
}

struct PendingTable {
    entries: [Option<PendingClientReq>; MAX_BLK_INFLIGHT],
    next_driver_id: u64,
}

impl PendingTable {
    const fn new() -> Self {
        Self {
            entries: [None; MAX_BLK_INFLIGHT],
            next_driver_id: 1,
        }
    }

    fn insert(
        &mut self,
        client_req_id: u64,
        reply_slot: TypedSlot<EndpointSendRole>,
    ) -> Option<u64> {
        let slot = self.entries.iter_mut().find(|e| e.is_none())?;
        let id = self.next_driver_id;
        self.next_driver_id = self.next_driver_id.wrapping_add(1).max(1);
        *slot = Some(PendingClientReq {
            driver_req_id: id,
            client_req_id,
            reply_slot,
        });
        Some(id)
    }

    fn remove(&mut self, driver_req_id: u64) -> Option<PendingClientReq> {
        for slot in &mut self.entries {
            if let Some(req) = *slot
                && req.driver_req_id == driver_req_id
            {
                *slot = None;
                return Some(req);
            }
        }
        None
    }
}

fn send_header_only(
    reply_q: &mut ReplyBackpressureQueue,
    reply_ep: TypedSlot<EndpointSendRole>,
    req_id: u64,
    status: u32,
    capacity_blocks: u64,
) {
    let mut hdr_buf = [0u8; BLK_RESP_HEADER_WIRE_SIZE];
    let resp = BlkRespHeader {
        req_id,
        status,
        capacity_blocks,
    };
    if resp.encode_to_slice(&mut hdr_buf).is_ok() {
        reply_q.send_or_enqueue(reply_ep, &hdr_buf);
    }
}

fn drain_hw_completions(
    blk: &mut VirtioBlk<BlkTransport>,
    pending: &mut PendingTable,
    reply_q: &mut ReplyBackpressureQueue,
    resp_buf: &mut [u8; IPC_MSG_MAX],
) {
    reply_q.flush();
    let cap_blocks = blk.capacity_blocks_4k();
    loop {
        let comp = match blk.poll_next_completion(
            &mut resp_buf[BLK_RESP_HEADER_WIRE_SIZE..BLK_RESP_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE],
        ) {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(_) => {
                let _ = syscall_trace(&TraceRecord::new(
                    TRACE_VBLK_IO_ERR,
                    TraceLevel::Error,
                    0,
                    &[0xEE, cap_blocks, 0, 0],
                ));
                trap_invalid_poll()
            }
        };
        let Some(p) = pending.remove(comp.req_id) else {
            continue;
        };
        if comp.status != VIRTIO_BLK_S_OK {
            let _ = syscall_trace(&TraceRecord::new(
                TRACE_VBLK_IO_ERR,
                TraceLevel::Error,
                0,
                &[u64::from(comp.status), p.client_req_id, cap_blocks, 0],
            ));
            send_header_only(reply_q, p.reply_slot, p.client_req_id, 3, cap_blocks);
            continue;
        }
        if comp.op == BlkTransferKind::Read {
            let hdr = BlkRespHeader {
                req_id: p.client_req_id,
                status: 0,
                capacity_blocks: cap_blocks,
            };
            if hdr
                .encode_to_slice(&mut resp_buf[..BLK_RESP_HEADER_WIRE_SIZE])
                .is_ok()
            {
                reply_q.send_or_enqueue(
                    p.reply_slot,
                    &resp_buf[..BLK_RESP_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE],
                );
            }
        } else {
            send_header_only(reply_q, p.reply_slot, p.client_req_id, 0, cap_blocks);
        }
    }
}

fn try_admit_client_request(
    req_ep: TypedSlot<EndpointRecvRole>,
    reply_ep: TypedSlot<EndpointSendRole>,
    blk: &mut VirtioBlk<BlkTransport>,
    pending: &mut PendingTable,
    reply_q: &mut ReplyBackpressureQueue,
    req_buf: &mut [u8; IPC_MSG_MAX],
) -> Result<bool, SyscallStatus> {
    let meta = match syscall_recv(req_ep.slot(), RecvMode::NonBlocking, req_buf) {
        Ok(m) => m,
        Err(SyscallStatus::WouldBlock) => return Ok(false),
        Err(err) => return Err(err),
    };

    let cap_blocks = blk.capacity_blocks_4k();
    let len = meta.len as usize;
    if meta.tag != BLK_REQ_TAG || len < BLK_REQ_HEADER_WIRE_SIZE {
        send_header_only(reply_q, reply_ep, 0, 1, cap_blocks);
        return Ok(true);
    }
    let Ok(req) = BlkReqHeader::decode_exact(&req_buf[..BLK_REQ_HEADER_WIRE_SIZE]) else {
        send_header_only(reply_q, reply_ep, 0, 2, cap_blocks);
        return Ok(true);
    };
    if !matches!(req.op, BlkOp::Write) && len != BLK_REQ_HEADER_WIRE_SIZE {
        send_header_only(reply_q, reply_ep, req.req_id, 4, cap_blocks);
        return Ok(true);
    }

    match req.op {
        BlkOp::Capacity => {
            send_header_only(reply_q, reply_ep, req.req_id, 0, cap_blocks);
        }
        BlkOp::Read => {
            let Some(drv_id) = pending.insert(req.req_id, reply_ep) else {
                send_header_only(reply_q, reply_ep, req.req_id, 7, cap_blocks);
                return Ok(true);
            };
            if blk.submit_read(drv_id, req.block_idx).is_err() {
                let _ = pending.remove(drv_id);
                let _ = syscall_trace(&TraceRecord::new(
                    TRACE_VBLK_IO_ERR,
                    TraceLevel::Error,
                    0,
                    &[1, req.block_idx, cap_blocks, 0],
                ));
                send_header_only(reply_q, reply_ep, req.req_id, 3, cap_blocks);
            }
        }
        BlkOp::Write => {
            if len != BLK_REQ_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE {
                send_header_only(reply_q, reply_ep, req.req_id, 4, cap_blocks);
                return Ok(true);
            }
            let Ok(block): Result<&[u8; BLK_BLOCK_SIZE], _> =
                req_buf[BLK_REQ_HEADER_WIRE_SIZE..BLK_REQ_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE]
                    .try_into()
            else {
                send_header_only(reply_q, reply_ep, req.req_id, 4, cap_blocks);
                return Ok(true);
            };
            let Some(drv_id) = pending.insert(req.req_id, reply_ep) else {
                send_header_only(reply_q, reply_ep, req.req_id, 7, cap_blocks);
                return Ok(true);
            };
            if blk.submit_write(drv_id, req.block_idx, block).is_err() {
                let _ = pending.remove(drv_id);
                let _ = syscall_trace(&TraceRecord::new(
                    TRACE_VBLK_IO_ERR,
                    TraceLevel::Error,
                    0,
                    &[2, req.block_idx, cap_blocks, 0],
                ));
                send_header_only(reply_q, reply_ep, req.req_id, 5, cap_blocks);
            }
        }
        BlkOp::Flush => {
            if !blk.supports_flush() {
                send_header_only(reply_q, reply_ep, req.req_id, 0, cap_blocks);
                return Ok(true);
            }
            let Some(drv_id) = pending.insert(req.req_id, reply_ep) else {
                send_header_only(reply_q, reply_ep, req.req_id, 7, cap_blocks);
                return Ok(true);
            };
            if blk.submit_flush(drv_id).is_err() {
                let _ = pending.remove(drv_id);
                send_header_only(reply_q, reply_ep, req.req_id, 6, cap_blocks);
            }
        }
        #[cfg(feature = "fault-injection")]
        BlkOp::FaultTrigger => {
            halos_abi::mark_fault_injection_active();
            let _ = syscall_trace(&TraceRecord::new(
                TRACE_VBLK_FAULT_TRIGGER,
                TraceLevel::Warn,
                0,
                &[req.block_idx, cap_blocks, req.req_id, 0],
            ));
            // M4/M5 Exit Gate: Deliberate Ring-3 driver `#UD` crash isolated by SupervisorCore.
            trap_invalid_poll()
        }
    }
    Ok(true)
}

pub(crate) fn run(start_info: StackfulStartInfo) -> ! {
    let has_alt_req = start_info
        .handles()
        .iter()
        .any(|h| h.kind == HandleKind::Endpoint && CapSlot(h.slot) == SLOT_ALT_REQ.slot());
    let has_alt_reply = start_info
        .handles()
        .iter()
        .any(|h| h.kind == HandleKind::Endpoint && CapSlot(h.slot) == SLOT_ALT_REPLY.slot());
    let mut alt_active = has_alt_req && has_alt_reply;

    let (transport, irq_meta) = init_transport(&start_info);
    let mut blk = VirtioBlk::new(transport).unwrap_or_else(|_| trap_invalid_poll());

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_VBLK_READY,
        TraceLevel::Info,
        0,
        &[
            blk.capacity_blocks_4k(),
            blk.max_inflight() as u64,
            irq_meta,
            u64::from(alt_active),
        ],
    ));

    let req_buf = REQ_BUF.claim_or_abort().into_mut();
    let resp_buf = RESP_BUF.claim_or_abort().into_mut();
    let reply_q = REPLY_QUEUE.claim_or_abort().into_mut();
    let mut pending = PendingTable::new();
    let irq_bit = SLOT_IRQ_NOTIFY.slot_bit();

    loop {
        // 1. Flush any backpressured replies and drain completed hardware VirtIO descriptors.
        drain_hw_completions(&mut blk, &mut pending, reply_q, resp_buf);

        // 2. Admit as many pipelined requests from primary & optional secondary clients
        //    as the VirtIO pipeline + lossless reply queue allow (`QA-030 §2`).
        let mut admitted_any = false;
        while blk.inflight_count() + reply_q.len() < blk.max_inflight() {
            let mut progress = false;
            match try_admit_client_request(
                SLOT_BLK_REQ,
                SLOT_BLK_REPLY,
                &mut blk,
                &mut pending,
                reply_q,
                req_buf,
            ) {
                Ok(true) => {
                    progress = true;
                    admitted_any = true;
                }
                Ok(false) => {}
                Err(
                    SyscallStatus::NotFound
                    | SyscallStatus::StaleEpoch
                    | SyscallStatus::InvalidCapability,
                ) => syscall_exit(0),
                Err(_) => {}
            }

            if alt_active && blk.inflight_count() + reply_q.len() < blk.max_inflight() {
                match try_admit_client_request(
                    SLOT_ALT_REQ,
                    SLOT_ALT_REPLY,
                    &mut blk,
                    &mut pending,
                    reply_q,
                    req_buf,
                ) {
                    Ok(true) => {
                        progress = true;
                        admitted_any = true;
                    }
                    Ok(false) => {}
                    Err(
                        SyscallStatus::NotFound
                        | SyscallStatus::StaleEpoch
                        | SyscallStatus::InvalidCapability,
                    ) => {
                        alt_active = false;
                    }
                    Err(_) => {}
                }
            }

            if !progress {
                break;
            }
            // Re-drain completions opportunistically if hardware already completed a slot.
            drain_hw_completions(&mut blk, &mut pending, reply_q, resp_buf);
        }

        if admitted_any {
            // Re-check for immediate completions before parking.
            drain_hw_completions(&mut blk, &mut pending, reply_q, resp_buf);
        }

        // 3. Block strictly in `OpSelector::EndpointWait` (ZERO busy-spins, ZERO `syscall_yield`).
        let mut wait_mask = irq_bit;
        if blk.inflight_count() + reply_q.len() < blk.max_inflight() {
            wait_mask |= SLOT_BLK_REQ.slot_bit();
            if alt_active {
                wait_mask |= SLOT_ALT_REQ.slot_bit();
            }
        }
        let timeout = if reply_q.is_empty() {
            u64::MAX
        } else {
            1_000_000
        };
        match syscall_endpoint_wait(wait_mask, timeout) {
            Ok(ready) => {
                if (ready & irq_bit) != 0 {
                    let _ = blk.transport_mut().ack_irq(0);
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
