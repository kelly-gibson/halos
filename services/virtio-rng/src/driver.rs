#![forbid(unsafe_code)]

//! `#![forbid(unsafe_code)]` Ring-3 VirtIO 1.2 Entropy CSPRNG Driver
//! (`0x1AF4:0x1044`, `IOMMU-IO-SPEC-v0_6_0.md §7.3`, `QA-029 §1–§3`).
//!
//! - Uses **`Option::<RtDma>::None` for `dev_read_dma`** under `DeviceIo` —
//!   strictly `DmaPerm::DevWrite`-only DMA grant with zero wasted `DevRead` page!
//! - Runs unmodified over `DeviceIo` (`CapSlot(3)`) or `IoQueue` (`CapSlot(4)`)
//!   via [`AnyVirtioTransport`].
//! - Replenishes a `4 KiB` domain-local BLAKE3 sponge pool via `CAP_IRQ` and
//!   derives per-caller entropy keyed on kernel-stamped `RecvMeta.sender_domain`
//!   (`halos_hash::derive_key` + `halos_hash::keyed_hash`) with zero spin-waits.

use halos_abi::{
    CapSlot, DmaPerm, HandleKind, IoQueueSetupReq, MAX_RNG_ENTROPY_BYTES,
    RNG_REQ_HEADER_WIRE_SIZE, RNG_REQ_TAG, RNG_RESP_HEADER_WIRE_SIZE, RNG_RESP_TAG, RecvMode,
    RngOp, RngReqHeader, RngRespHeader, SyscallStatus, TraceLevel, TraceRecord, VIRTIO_F_VERSION_1,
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
    AnyVirtioTransport, DeviceIoConfig, DeviceIoTransport, IoQueueConfig, IoQueueTransport,
    VirtioError, VirtioRng, VirtqueueTransport,
};

pub(crate) const SLOT_RNG_REQ: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
pub(crate) const SLOT_RNG_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
pub(crate) const SLOT_DEVICE_IO: TypedSlot<DeviceIoRole> = TypedSlot::new(CapSlot(3));
pub(crate) const SLOT_IO_QUEUE: TypedSlot<IoQueueRole> = TypedSlot::new(CapSlot(4));
pub(crate) const SLOT_IRQ_NOTIFY: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(5));

const TRACE_VRNG_READY: u32 = 0x7301;
const SPONGE_POOL_BYTES: usize = 4096;
const ENTROPY_SLICE_BYTES: usize = 32;
const DERIVE_CTX: &str = "HALOS-v0.6.0-VIRTIO-RNG-PER-DOMAIN-V1";

static ENTROPY_POOL: ClaimOnceStatic<[u8; SPONGE_POOL_BYTES]> =
    ClaimOnceStatic::new([0u8; SPONGE_POOL_BYTES]);

/// Strictly `DevWrite`-only `DeviceIoTransport` (`Option<RtDma>::None` for `dev_read_dma`).
type RngDeviceIo = DeviceIoTransport<RtMmio, RtDma, Option<RtDma>, RtDma, RtIrqWaiter>;
type RngIoQueue = IoQueueTransport<RtIoQueue, RtIrqWaiter>;
type RngTransport = AnyVirtioTransport<RngDeviceIo, RngIoQueue>;

fn init_transport(start: &StackfulStartInfo) -> (RngTransport, u64) {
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
            let vec = syscall_io_bind_irq(SLOT_DEVICE_IO.slot(), 0, SLOT_IRQ_NOTIFY.slot(), 0)
                .unwrap_or_else(|_| trap_invalid_poll());

            // 1 page Bidirectional for ring + 1 page DevWrite-only (`Option::None` for dev_read_dma!).
            let (_rg, ring_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 1, DmaPerm::Bidirectional)
                    .unwrap_or_else(|_| trap_invalid_poll());
            let (_dwg, dev_write_dma) =
                syscall_io_alloc_dma_region(SLOT_DEVICE_IO, 1, DmaPerm::DevWrite)
                    .unwrap_or_else(|_| trap_invalid_poll());

            let cfg = DeviceIoConfig::standard(VIRTIO_RING_F_EVENT_IDX, 1, 16);
            let waiter = RtIrqWaiter {
                io_slot: SLOT_DEVICE_IO.slot(),
                notify_ep: SLOT_IRQ_NOTIFY,
            };
            let transport = DeviceIoTransport::init_multi_bar(
                bar0,
                bar1,
                RtDma(ring_dma),
                Option::<RtDma>::None,
                RtDma(dev_write_dma),
                waiter,
                cfg,
            )
            .unwrap_or_else(|_| trap_invalid_poll());
            (AnyVirtioTransport::DeviceIo(transport), u64::from(vec))
        }
        (false, true) => {
            let setup_req = IoQueueSetupReq {
                requested_features: VIRTIO_F_VERSION_1,
                pool_pages: 2,
                notify_ep_slot: SLOT_IRQ_NOTIFY.raw(),
                queue_count: 1,
                flags: 0,
                queue_sizes: [16, 0, 0, 0],
                reserved: 0,
            };
            let ops = RtIoQueue::new(SLOT_IO_QUEUE);
            let waiter = RtIrqWaiter {
                io_slot: SLOT_IO_QUEUE.slot(),
                notify_ep: SLOT_IRQ_NOTIFY,
            };
            let cfg = IoQueueConfig {
                setup_req,
                dev_read_bytes: 0,
            };
            let transport =
                IoQueueTransport::init(ops, waiter, cfg).unwrap_or_else(|_| trap_invalid_poll());
            (AnyVirtioTransport::IoQueue(transport), 0x100)
        }
        _ => trap_invalid_poll(),
    }
}

struct SpongeState<'a> {
    pool: &'a mut [u8; SPONGE_POOL_BYTES],
    cursor: usize,
    reseed_epoch: u64,
    req_seq: u64,
    master_key: [u8; 32],
}

impl SpongeState<'_> {
    fn replenish(&mut self, rng: &mut VirtioRng<RngTransport>) -> Result<(), VirtioError> {
        rng.fill_bytes(self.pool)?;
        self.reseed_epoch = self.reseed_epoch.wrapping_add(1);
        let mut mix = [0u8; 40];
        mix[0..32].copy_from_slice(&self.master_key);
        mix[32..40].copy_from_slice(&self.reseed_epoch.to_le_bytes());
        let pool_hash = halos_hash::hash(self.pool);
        self.master_key = halos_hash::keyed_hash(&pool_hash, &mix);
        self.cursor = 0;
        Ok(())
    }

    /// Derive `out.len()` (`1..=256`) per-domain isolated CSPRNG bytes keyed by
    /// kernel-authenticated `sender_domain` (`IOMMU-IO-SPEC §7.3`).
    fn derive_for_domain(
        &mut self,
        rng: &mut VirtioRng<RngTransport>,
        sender_domain: u64,
        out: &mut [u8],
    ) -> Result<(), VirtioError> {
        if self.cursor + ENTROPY_SLICE_BYTES > self.pool.len() {
            self.replenish(rng)?;
        }
        self.req_seq = self.req_seq.wrapping_add(1);

        let mut km = [0u8; 80];
        km[0..32].copy_from_slice(&self.master_key);
        km[32..64].copy_from_slice(&self.pool[self.cursor..self.cursor + ENTROPY_SLICE_BYTES]);
        km[64..72].copy_from_slice(&sender_domain.to_le_bytes());
        km[72..80].copy_from_slice(&self.req_seq.to_le_bytes());
        self.cursor += ENTROPY_SLICE_BYTES;

        let dom_key = halos_hash::derive_key(DERIVE_CTX, &km);
        // Ratchet master key forward for backtracking resistance.
        self.master_key = halos_hash::keyed_hash(&self.master_key, &dom_key);

        let mut offset = 0usize;
        let mut blk_idx = 0u32;
        while offset < out.len() {
            let mut input = [0u8; 20];
            input[0..8].copy_from_slice(&sender_domain.to_le_bytes());
            input[8..16].copy_from_slice(&self.req_seq.to_le_bytes());
            input[16..20].copy_from_slice(&blk_idx.to_le_bytes());
            let block = halos_hash::keyed_hash(&dom_key, &input);
            let take = (out.len() - offset).min(32);
            out[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
            blk_idx += 1;
        }
        Ok(())
    }
}

fn send_err(reply_ep: TypedSlot<EndpointSendRole>, req_id: u64, status: u32) {
    let mut hdr_buf = [0u8; RNG_RESP_HEADER_WIRE_SIZE];
    let resp = RngRespHeader {
        req_id,
        status,
        byte_len: 0,
    };
    if resp.encode_to_slice(&mut hdr_buf).is_ok() {
        let _ = syscall_send(reply_ep.slot(), RNG_RESP_TAG, &hdr_buf, None, 0);
    }
}

pub(crate) fn run(start_info: StackfulStartInfo) -> ! {
    let (transport, irq_meta) = init_transport(&start_info);
    let mut rng = VirtioRng::new(transport).unwrap_or_else(|_| trap_invalid_poll());

    let pool = ENTROPY_POOL.claim_or_abort().into_mut();
    let mut sponge = SpongeState {
        pool,
        cursor: SPONGE_POOL_BYTES,
        reseed_epoch: 0,
        req_seq: 0,
        master_key: [0u8; 32],
    };
    if sponge.replenish(&mut rng).is_err() {
        trap_invalid_poll();
    }

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_VRNG_READY,
        TraceLevel::Info,
        0,
        &[
            rng.max_chunk() as u64,
            irq_meta,
            sponge.reseed_epoch,
            u64::from_le_bytes([
                sponge.master_key[0],
                sponge.master_key[1],
                sponge.master_key[2],
                sponge.master_key[3],
                sponge.master_key[4],
                sponge.master_key[5],
                sponge.master_key[6],
                sponge.master_key[7],
            ]),
        ],
    ));

    let irq_bit = SLOT_IRQ_NOTIFY.slot_bit();
    let wait_mask = SLOT_RNG_REQ.slot_bit() | irq_bit;
    let mut req_buf = [0u8; 64];
    let mut resp_buf = [0u8; RNG_RESP_HEADER_WIRE_SIZE + MAX_RNG_ENTROPY_BYTES];

    loop {
        match syscall_recv(SLOT_RNG_REQ.slot(), RecvMode::NonBlocking, &mut req_buf) {
            Ok(meta) => {
                let len = meta.len as usize;
                if meta.tag != RNG_REQ_TAG || len != RNG_REQ_HEADER_WIRE_SIZE {
                    send_err(SLOT_RNG_REPLY, 0, 1);
                    continue;
                }
                let Ok(req) = RngReqHeader::decode_exact(&req_buf[..RNG_REQ_HEADER_WIRE_SIZE])
                else {
                    send_err(SLOT_RNG_REPLY, 0, 2);
                    continue;
                };
                match req.op {
                    RngOp::GetEntropy => {
                        let ask = usize::from(req.byte_len);
                        if ask == 0 || ask > MAX_RNG_ENTROPY_BYTES {
                            send_err(SLOT_RNG_REPLY, req.req_id, 3);
                            continue;
                        }
                        if sponge
                            .derive_for_domain(
                                &mut rng,
                                meta.sender_domain.get(),
                                &mut resp_buf
                                    [RNG_RESP_HEADER_WIRE_SIZE..RNG_RESP_HEADER_WIRE_SIZE + ask],
                            )
                            .is_err()
                        {
                            send_err(SLOT_RNG_REPLY, req.req_id, 4);
                            continue;
                        }
                        let hdr = RngRespHeader {
                            req_id: req.req_id,
                            status: 0,
                            byte_len: ask as u32,
                        };
                        if hdr
                            .encode_to_slice(&mut resp_buf[..RNG_RESP_HEADER_WIRE_SIZE])
                            .is_ok()
                        {
                            let _ = syscall_send(
                                SLOT_RNG_REPLY.slot(),
                                RNG_RESP_TAG,
                                &resp_buf[..RNG_RESP_HEADER_WIRE_SIZE + ask],
                                None,
                                0,
                            );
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
                    let _ = rng.transport_mut().ack_irq(0);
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
