#![forbid(unsafe_code)]

//! `#![forbid(unsafe_code)]` Ring-3 `VirtIO` 1.2 Multiport Console Driver
//! (`0x1AF4:0x1043`, `IOMMU-IO-SPEC-v0_6_0.md §7.2`, `QA-029 §1–§3`, `QA-033 §2a`).
//!
//! - Runs unmodified over hardware-IOMMU `DeviceIo` (`CapSlot(3)`) or
//!   Firecracker `IoQueue` (`CapSlot(4)`) via [`AnyVirtioTransport`].
//! - Performs QEMU-faithful `VirtIO` 1.2 §5.3.6.2 multiport control discovery
//!   to bind port `"halos.htrace.v2"` (`q4`/`q5`) alongside port 0 (`q0`/`q1`).
//! - Primary client (`CapSlot(1..=2)`, `services/trace-svc`) owns exclusive
//!   `ConsoleOp::WriteHtrace` access; optional secondary client (`CapSlot(6..=7)`,
//!   `apps/qual-runner`) is restricted to `QueryPorts`, `ReadPort`, and
//!   `WritePort` (rejecting `WriteHtrace` fail-closed).
//! - Strictly multiplexed on `OpSelector::EndpointWait`: **ZERO** busy-spins,
//!   **ZERO** `syscall_yield`, and **ZERO** `OpSelector::Trace` re-entry.

use halos_abi::{
    CONSOLE_REQ_HEADER_WIRE_SIZE, CONSOLE_REQ_TAG, CONSOLE_RESP_HEADER_WIRE_SIZE, CONSOLE_RESP_TAG,
    CapSlot, ConsoleOp, ConsoleReqHeader, ConsoleRespHeader, DmaPerm, FRAME_SIZE, HandleKind,
    IoQueueSetupReq, MAX_CONSOLE_WRITE_BYTES, RecvMode, SyscallStatus, VIRTIO_F_VERSION_1,
    VIRTIO_RING_F_EVENT_IDX, WireCodec,
};
use halos_rt::{
    ClaimOnceStatic, DeviceIoRole, EndpointRecvRole, EndpointSendRole, IoQueueRole,
    StackfulStartInfo, TypedSlot, syscall_endpoint_wait, syscall_exit,
    syscall_io_alloc_dma_region, syscall_io_bind_irq, syscall_recv, syscall_send,
    trap_invalid_poll,
};
use halos_virtio::rt_glue::{
    RtDma, RtIoQueue, RtIrqWaiter, RtMmio, map_virtio_bars, probe_virtio_num_queues,
};
use halos_virtio::{
    AnyVirtioTransport, DeviceIoConfig, DeviceIoTransport, IoQueueConfig, IoQueueTransport,
    VIRTIO_CONSOLE_F_MULTIPORT, VirtioConsole, VirtqueueTransport,
};

pub(crate) const SLOT_CON_REQ: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
pub(crate) const SLOT_CON_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
pub(crate) const SLOT_DEVICE_IO: TypedSlot<DeviceIoRole> = TypedSlot::new(CapSlot(3));
pub(crate) const SLOT_IO_QUEUE: TypedSlot<IoQueueRole> = TypedSlot::new(CapSlot(4));
pub(crate) const SLOT_IRQ_NOTIFY: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(5));
pub(crate) const SLOT_ALT_REQ: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(6));
pub(crate) const SLOT_ALT_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(7));

const IPC_REQ_MAX: usize = CONSOLE_REQ_HEADER_WIRE_SIZE + MAX_CONSOLE_WRITE_BYTES;
const IPC_RESP_MAX: usize = CONSOLE_RESP_HEADER_WIRE_SIZE + 4096;

static REQ_BUF: ClaimOnceStatic<[u8; IPC_REQ_MAX]> = ClaimOnceStatic::new([0u8; IPC_REQ_MAX]);
static RESP_BUF: ClaimOnceStatic<[u8; IPC_RESP_MAX]> = ClaimOnceStatic::new([0u8; IPC_RESP_MAX]);

type ConDeviceIo = DeviceIoTransport<RtMmio, RtDma, RtDma, RtDma, RtIrqWaiter>;
type ConIoQueue = IoQueueTransport<RtIoQueue, RtIrqWaiter>;
type ConTransport = AnyVirtioTransport<ConDeviceIo, ConIoQueue>;

fn init_transport(start: &StackfulStartInfo) -> (ConTransport, u16) {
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
            // Dynamically probe `COMMON_NUM_QUEUES` across mapped BARs (`QA-037 §4`):
            // - QEMU multiport (`virtio-serial-pci,max_ports=4`): bind 6 queues (port 0, ctrl, port 1).
            // - Cloud Hypervisor single-port (`--console file=...,iommu=virtio`): bind 2 queues (port 0).
            let hw_queues =
                probe_virtio_num_queues(&bar0, bar1.as_ref()).unwrap_or_else(|_| trap_invalid_poll());
            let qcount: u16 = if hw_queues >= 6 {
                6
            } else if hw_queues >= 2 {
                2
            } else {
                trap_invalid_poll()
            };
            for q in 0..qcount {
                let irq_cookie = u8::try_from(q).unwrap_or(0);
                let _vec = syscall_io_bind_irq(
                    SLOT_DEVICE_IO.slot(),
                    q,
                    SLOT_IRQ_NOTIFY.slot(),
                    irq_cookie,
                )
                .unwrap_or_else(|_| trap_invalid_poll());
            }

            let (_rg, ring_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 4, DmaPerm::Bidirectional)
                    .unwrap_or_else(|_| trap_invalid_poll());
            let (_drg, dev_read_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 16, DmaPerm::DevRead)
                    .unwrap_or_else(|_| trap_invalid_poll());
            let (_dwg, dev_write_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 8, DmaPerm::DevWrite)
                    .unwrap_or_else(|_| trap_invalid_poll());

            let req_features = if qcount >= 6 {
                VIRTIO_CONSOLE_F_MULTIPORT | VIRTIO_RING_F_EVENT_IDX
            } else {
                VIRTIO_RING_F_EVENT_IDX
            };
            let cfg = DeviceIoConfig::standard(req_features, qcount, 32);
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
            (AnyVirtioTransport::DeviceIo(transport), qcount)
        }
        (false, true) => {
            let qcount: u16 = 2;
            let setup_req = IoQueueSetupReq {
                requested_features: VIRTIO_F_VERSION_1,
                pool_pages: 16,
                notify_ep_slot: SLOT_IRQ_NOTIFY.raw(),
                queue_count: qcount,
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
                dev_read_bytes: u32::try_from(8 * FRAME_SIZE).unwrap_or(u32::MAX),
            };
            let transport =
                IoQueueTransport::init(ops, waiter, cfg).unwrap_or_else(|_| trap_invalid_poll());
            (AnyVirtioTransport::IoQueue(transport), qcount)
        }
        _ => trap_invalid_poll(),
    }
}

fn send_header_only(
    reply_ep: TypedSlot<EndpointSendRole>,
    req_id: u64,
    status: u32,
    port_id: u32,
    aux: u32,
) {
    let mut hdr_buf = [0u8; CONSOLE_RESP_HEADER_WIRE_SIZE];
    let resp = ConsoleRespHeader {
        req_id,
        status,
        port_id,
        aux,
    };
    if resp.encode_to_slice(&mut hdr_buf).is_ok() {
        let _sent = syscall_send(reply_ep.slot(), CONSOLE_RESP_TAG, &hdr_buf, None, 0);
    }
}

enum PollOutcome {
    Handled,
    Empty,
    Closed,
}

fn handle_console_read_port(
    console: &mut VirtioConsole<ConTransport>,
    reply_ep: TypedSlot<EndpointSendRole>,
    req: &ConsoleReqHeader,
    resp_buf: &mut [u8; IPC_RESP_MAX],
) {
    let dst = &mut resp_buf[CONSOLE_RESP_HEADER_WIRE_SIZE..];
    match console.poll_port_rx(req.port_id, dst) {
        Ok(Some(n)) => {
            let _posted = console.post_port_rx(req.port_id);
            let hdr = ConsoleRespHeader {
                req_id: req.req_id,
                status: 0,
                port_id: req.port_id,
                aux: u32::try_from(n).unwrap_or(u32::MAX),
            };
            if hdr
                .encode_to_slice(&mut resp_buf[..CONSOLE_RESP_HEADER_WIRE_SIZE])
                .is_ok()
            {
                let _sent = syscall_send(
                    reply_ep.slot(),
                    CONSOLE_RESP_TAG,
                    &resp_buf[..CONSOLE_RESP_HEADER_WIRE_SIZE + n],
                    None,
                    0,
                );
            }
        }
        Ok(None) => send_header_only(reply_ep, req.req_id, 0, req.port_id, 0),
        Err(_) => send_header_only(reply_ep, req.req_id, 6, req.port_id, 0),
    }
}

fn dispatch_console_op(
    console: &mut VirtioConsole<ConTransport>,
    reply_ep: TypedSlot<EndpointSendRole>,
    allow_htrace: bool,
    req: &ConsoleReqHeader,
    payload: &[u8],
    resp_buf: &mut [u8; IPC_RESP_MAX],
) {
    match req.op {
        ConsoleOp::QueryPorts => {
            if console.is_multiport() {
                let _drained = console.drain_control_events();
            }
            let port0_added = console
                .port_state(0)
                .is_some_and(halos_virtio::ConsolePortState::is_added);
            let aux = ConsoleRespHeader::pack_query_aux_full(
                console.is_multiport(),
                console.htrace_port_id(),
                port0_added,
            );
            send_header_only(
                reply_ep,
                req.req_id,
                0,
                console.htrace_port_id().unwrap_or(0),
                aux,
            );
        }
        ConsoleOp::WritePort => {
            if payload.is_empty() || payload.len() > MAX_CONSOLE_WRITE_BYTES {
                send_header_only(reply_ep, req.req_id, 3, req.port_id, 0);
                return;
            }
            if !allow_htrace && console.htrace_port_id() == Some(req.port_id) {
                send_header_only(reply_ep, req.req_id, 7, req.port_id, 0);
                return;
            }
            if console.is_multiport()
                && console.port_state(req.port_id).is_none_or(|p| !p.is_added())
            {
                send_header_only(reply_ep, req.req_id, 4, req.port_id, 0);
                return;
            }
            match console.write_all_port(req.port_id, payload) {
                Ok(()) => send_header_only(
                    reply_ep,
                    req.req_id,
                    0,
                    req.port_id,
                    u32::try_from(payload.len()).unwrap_or(u32::MAX),
                ),
                Err(_) => send_header_only(reply_ep, req.req_id, 4, req.port_id, 0),
            }
        }
        ConsoleOp::WriteHtrace => {
            if !allow_htrace {
                send_header_only(reply_ep, req.req_id, 7, 0, 0);
                return;
            }
            if payload.is_empty() || payload.len() > MAX_CONSOLE_WRITE_BYTES {
                send_header_only(reply_ep, req.req_id, 3, 0, 0);
                return;
            }
            let hport = console.htrace_port_id().unwrap_or(0);
            match console.write_htrace(payload) {
                Ok(()) => send_header_only(
                    reply_ep,
                    req.req_id,
                    0,
                    hport,
                    u32::try_from(payload.len()).unwrap_or(u32::MAX),
                ),
                Err(_) => send_header_only(reply_ep, req.req_id, 5, hport, 0),
            }
        }
        ConsoleOp::ReadPort => handle_console_read_port(console, reply_ep, req, resp_buf),
        #[cfg(feature = "fault-injection")]
        ConsoleOp::FaultTrigger => {
            halos_abi::mark_fault_injection_active();
            trap_invalid_poll()
        }
    }
}

fn poll_console_client(
    console: &mut VirtioConsole<ConTransport>,
    req_ep: TypedSlot<EndpointRecvRole>,
    reply_ep: TypedSlot<EndpointSendRole>,
    allow_htrace: bool,
    req_buf: &mut [u8; IPC_REQ_MAX],
    resp_buf: &mut [u8; IPC_RESP_MAX],
) -> PollOutcome {
    match syscall_recv(req_ep.slot(), RecvMode::NonBlocking, req_buf) {
        Ok(meta) => {
            let len = meta.len as usize;
            if meta.tag != CONSOLE_REQ_TAG || len < CONSOLE_REQ_HEADER_WIRE_SIZE {
                send_header_only(reply_ep, 0, 1, 0, 0);
                return PollOutcome::Handled;
            }
            let Ok(req) = ConsoleReqHeader::decode_exact(&req_buf[..CONSOLE_REQ_HEADER_WIRE_SIZE])
            else {
                send_header_only(reply_ep, 0, 2, 0, 0);
                return PollOutcome::Handled;
            };
            let payload = &req_buf[CONSOLE_REQ_HEADER_WIRE_SIZE..len];
            dispatch_console_op(console, reply_ep, allow_htrace, &req, payload, resp_buf);
            PollOutcome::Handled
        }
        Err(
            SyscallStatus::NotFound | SyscallStatus::StaleEpoch | SyscallStatus::InvalidCapability,
        ) => PollOutcome::Closed,
        Err(_) => PollOutcome::Empty,
    }
}

fn init_console_ports(console: &mut VirtioConsole<ConTransport>, irq_bit: u64) {
    if console.is_multiport() {
        if console.init_multiport().is_err() {
            trap_invalid_poll();
        }
        let _drained = console.drain_control_events();
        for _ in 0..16 {
            if console.htrace_port_id().is_some() {
                break;
            }
            match syscall_endpoint_wait(irq_bit, 10_000_000) {
                Ok(_) => {
                    let _acked = console.transport_mut().ack_irq(2);
                    let _drained_ev = console.drain_control_events();
                }
                Err(_) => break,
            }
        }
        let _drained_end = console.drain_control_events();
    }

    for _ in 0..4 {
        if console.post_rx().is_err() {
            break;
        }
    }
}

pub(crate) fn run(start_info: &StackfulStartInfo) -> ! {
    let mut has_alt_client = start_info.handles().iter().any(|h| {
        h.kind == HandleKind::Endpoint && CapSlot(h.slot) == SLOT_ALT_REQ.slot()
    }) && start_info.handles().iter().any(|h| {
        h.kind == HandleKind::Endpoint && CapSlot(h.slot) == SLOT_ALT_REPLY.slot()
    });

    let (transport, qcount) = init_transport(start_info);
    let mut console = VirtioConsole::new(transport).unwrap_or_else(|_| trap_invalid_poll());

    let irq_bit = SLOT_IRQ_NOTIFY.slot_bit();
    init_console_ports(&mut console, irq_bit);

    let req_buf = REQ_BUF.claim_or_abort().into_mut();
    let resp_buf = RESP_BUF.claim_or_abort().into_mut();

    loop {
        if console.is_multiport() {
            let _drained = console.drain_control_events();
        }

        // Strict priority for primary HTrace stream client (`services/trace-svc`).
        match poll_console_client(
            &mut console,
            SLOT_CON_REQ,
            SLOT_CON_REPLY,
            true,
            req_buf,
            resp_buf,
        ) {
            PollOutcome::Handled => continue,
            PollOutcome::Empty => {}
            PollOutcome::Closed => syscall_exit(0),
        }

        if has_alt_client {
            match poll_console_client(
                &mut console,
                SLOT_ALT_REQ,
                SLOT_ALT_REPLY,
                false,
                req_buf,
                resp_buf,
            ) {
                PollOutcome::Handled => continue,
                PollOutcome::Empty => {}
                PollOutcome::Closed => {
                    has_alt_client = false;
                }
            }
        }

        let mut wait_mask = SLOT_CON_REQ.slot_bit() | irq_bit;
        if has_alt_client {
            wait_mask |= SLOT_ALT_REQ.slot_bit();
        }

        // Block strictly in `OpSelector::EndpointWait` (ZERO busy-spins, ZERO `syscall_yield`).
        match syscall_endpoint_wait(wait_mask, u64::MAX) {
            Ok(ready) => {
                if (ready & irq_bit) != 0 {
                    for q in 0..qcount {
                        let _acked = console.transport_mut().ack_irq(q);
                    }
                }
            }
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => {
                // Re-probe primary vs optional alt client before exiting.
                if matches!(
                    poll_console_client(
                        &mut console,
                        SLOT_CON_REQ,
                        SLOT_CON_REPLY,
                        true,
                        req_buf,
                        resp_buf,
                    ),
                    PollOutcome::Closed
                ) {
                    syscall_exit(0);
                }
                if has_alt_client
                    && matches!(
                        poll_console_client(
                            &mut console,
                            SLOT_ALT_REQ,
                            SLOT_ALT_REPLY,
                            false,
                            req_buf,
                            resp_buf,
                        ),
                        PollOutcome::Closed
                    )
                {
                    has_alt_client = false;
                }
            }
            Err(_) => {}
        }
    }
}
