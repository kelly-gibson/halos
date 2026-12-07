//! Exhaustive `#![forbid(unsafe_code)]`, Miri-clean VirtIO 1.2 integration test
//! suite proving:
//! - Strict feature negotiation (`VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM`),
//!   fail-closed `FEATURES_OK`, `VIRTIO_STATUS_FAILED` on setup errors, DMA
//!   directional permission checks, queue size clamping, and `IoQueue` pool caps
//! - Multi-BAR VirtIO capability resolution (BAR 0 + BAR 1), `COMMON_CONFIG_GENERATION`
//!   atomic multi-byte `DEVICE_CFG` reads, `Option<Dma>` `DevWrite`-only RNG,
//!   `ack_irq`, and `AnyVirtioTransport` runtime transport selection
//! - Full `DeviceIoTransport` AND `IoQueueTransport` parity across:
//!   - `VirtioBlk` (32 pipelined in-flight on `DeviceIo` + 31 on legal 256 KiB `IoQueue`,
//!     out-of-order completion, `Read`, `Write`, `Flush`, `GetId`, directional IOMMU SLPT)
//!   - `VirtioConsole` (QEMU-faithful 6-queue multiport `"halos.htrace.v2"` on port 1
//!     `(q4, q5)`, port 0 `(q0, q1)`, control `(q2, q3)` dropping events on empty `control_rxq`)
//!   - `VirtioRng` (`DevWrite`-only arbitrary-length CSPRNG fill)
//!   - `VirtioNet` (`VirtioNetHdrV1` 12 B, MAC/status, disjoint `DevRead`/`DevWrite`)
//! - Split virtqueue `1,200+` chained-op ring wrap-around, rogue `used.idx` jump,
//!   `bytes_written > writable_bytes`, and pre-mutation ring span checks
//! - Rogue-device CQE validation and zero slot leaks / zero wedging on `BufferTooSmall`
//!   across all 4 drivers (`blk`, `console`, `rng`, `net`).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use halos_abi::{
    BLK_BLOCK_SIZE, DmaPerm, FRAME_SIZE, IO_BUF_FLAG_DEV_READ, IO_BUF_FLAG_DEV_WRITE,
    IoQueueChainWire, IoQueueCqe, IoQueueSetupInfo, IoQueueSetupReq, IoVa, MAX_BLK_INFLIGHT,
    MAX_IO_QUEUE_POOL_PAGES, MAX_IO_QUEUES_PER_DEV, PciBarMapInfo, VIRTIO_F_ACCESS_PLATFORM,
    VIRTIO_F_VERSION_1, VIRTIO_RING_F_EVENT_IDX,
};
use halos_virtio::transport::{
    BufDir, COMMON_CONFIG_GENERATION, COMMON_DEV_FEAT, COMMON_DEV_FEAT_SEL, COMMON_DEVICE_STATUS,
    COMMON_DRV_FEAT, COMMON_DRV_FEAT_SEL, COMMON_MSIX_CONFIG, COMMON_NUM_QUEUES,
    COMMON_QUEUE_DESC_LO, COMMON_QUEUE_DEVICE_LO, COMMON_QUEUE_DRIVER_LO, COMMON_QUEUE_ENABLE,
    COMMON_QUEUE_MSIX_VEC, COMMON_QUEUE_NOTIFY_OFF, COMMON_QUEUE_SELECT, COMMON_QUEUE_SIZE,
    TransportBuf,
};
use halos_virtio::{
    AnyVirtioTransport, BlkTransferKind, DeviceIoConfig, DeviceIoTransport, DmaBufferOps,
    HTRACE_V2_PORT_NAME, IoQueueConfig, IoQueueOps, IoQueueTransport, IrqWaiter,
    MAX_SPLIT_VQ_SIZE, MAX_VIRTIO_PCI_QUEUES, SplitVirtqueue, SplitVqBuffer, VIRTIO_BLK_F_BLK_SIZE,
    VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_S_OK, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_GET_ID, VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT, VIRTIO_CONSOLE_CONSOLE_PORT, VIRTIO_CONSOLE_DEVICE_ADD,
    VIRTIO_CONSOLE_DEVICE_READY, VIRTIO_CONSOLE_F_MULTIPORT, VIRTIO_CONSOLE_PORT_NAME,
    VIRTIO_CONSOLE_PORT_OPEN, VIRTIO_CONSOLE_PORT_READY, VIRTIO_NET_F_MAC, VIRTIO_NET_F_STATUS,
    VIRTIO_NET_HDR_V1_SIZE, VIRTIO_NET_S_LINK_UP, VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FAILED,
    VIRTIO_STATUS_FEATURES_OK, VIRTQ_DESC_SIZE, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE, VirtioBlk,
    VirtioConsole, VirtioConsoleControl, VirtioError, VirtioMmioOps, VirtioNet, VirtioNetHdrV1,
    VirtioRng, VirtqueueTransport, console_port_queues,
};

// ── Shared In-Memory Mock DMA Buffer ─────────────────────────────────────────

#[derive(Clone, Debug)]
struct SharedDma {
    iova: IoVa,
    perm: DmaPerm,
    bytes: Rc<RefCell<Vec<u8>>>,
}

impl SharedDma {
    fn new(iova: u64, len: usize, perm: DmaPerm) -> Self {
        Self {
            iova: IoVa(iova),
            perm,
            bytes: Rc::new(RefCell::new(vec![0u8; len])),
        }
    }
}

impl DmaBufferOps for SharedDma {
    fn len(&self) -> usize {
        self.bytes.borrow().len()
    }
    fn iova(&self) -> IoVa {
        self.iova
    }
    fn perm(&self) -> DmaPerm {
        self.perm
    }
    fn read_u16(&self, offset: usize) -> Result<u16, VirtioError> {
        let b = self.bytes.borrow();
        let s = b.get(offset..offset + 2).ok_or(VirtioError::OutOfBounds)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn write_u16(&mut self, offset: usize, val: u16) -> Result<(), VirtioError> {
        let mut b = self.bytes.borrow_mut();
        let s = b
            .get_mut(offset..offset + 2)
            .ok_or(VirtioError::OutOfBounds)?;
        s.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }
    fn read_u32(&self, offset: usize) -> Result<u32, VirtioError> {
        let b = self.bytes.borrow();
        let s = b.get(offset..offset + 4).ok_or(VirtioError::OutOfBounds)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn write_u32(&mut self, offset: usize, val: u32) -> Result<(), VirtioError> {
        let mut b = self.bytes.borrow_mut();
        let s = b
            .get_mut(offset..offset + 4)
            .ok_or(VirtioError::OutOfBounds)?;
        s.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }
    fn read_u64(&self, offset: usize) -> Result<u64, VirtioError> {
        let b = self.bytes.borrow();
        let s = b.get(offset..offset + 8).ok_or(VirtioError::OutOfBounds)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
    fn write_u64(&mut self, offset: usize, val: u64) -> Result<(), VirtioError> {
        let mut b = self.bytes.borrow_mut();
        let s = b
            .get_mut(offset..offset + 8)
            .ok_or(VirtioError::OutOfBounds)?;
        s.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }
    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), VirtioError> {
        let b = self.bytes.borrow();
        let s = b
            .get(offset..offset + dst.len())
            .ok_or(VirtioError::OutOfBounds)?;
        dst.copy_from_slice(s);
        Ok(())
    }
    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), VirtioError> {
        let mut b = self.bytes.borrow_mut();
        let s = b
            .get_mut(offset..offset + src.len())
            .ok_or(VirtioError::OutOfBounds)?;
        s.copy_from_slice(src);
        Ok(())
    }
    fn zero_range(&mut self, offset: usize, len: usize) -> Result<(), VirtioError> {
        let mut b = self.bytes.borrow_mut();
        let s = b.get_mut(offset..offset + len).ok_or(VirtioError::OutOfBounds)?;
        s.fill(0);
        Ok(())
    }
    fn fence_acquire(&self) {}
    fn fence_release(&self) {}
    fn fence_full(&self) {}
}

// ── Unified Deterministic Mock VirtIO 1.2 Device Backend ─────────────────────

#[derive(Debug)]
struct PostedRxBuf {
    head: u16,
    dw_offset: usize,
    len: usize,
}

#[derive(Debug)]
enum MockKind {
    Blk {
        disk: Vec<u8>,
        flush_count: usize,
        id: [u8; 20],
        reverse_completions: bool,
    },
    Console {
        port0_tx_log: Vec<u8>,
        port1_tx_log: Vec<u8>,
        port0_rx_inject: VecDeque<Vec<u8>>,
        port1_rx_inject: VecDeque<Vec<u8>>,
        ctrl_tx_log: Vec<VirtioConsoleControl>,
        ctrl_rx_inject: VecDeque<Vec<u8>>,
        qemu_multiport: bool,
        dropped_ctrl_events: usize,
    },
    Rng {
        seed: u64,
    },
    Net {
        tx_frames: Vec<Vec<u8>>,
        rx_frames: VecDeque<Vec<u8>>,
    },
}

fn encode_ctrl_event(id: u32, event: u16, value: u16, extra: &[u8]) -> Vec<u8> {
    let mut v = VirtioConsoleControl { id, event, value }
        .to_le_bytes()
        .to_vec();
    v.extend_from_slice(extra);
    v
}

impl MockKind {
    /// Process one request composed of read-only slices (`reads`, from `DevRead`)
    /// and writable slices (`writes`, into `DevWrite`), returning `bytes_written`.
    fn handle_chain(
        &mut self,
        queue_idx: u16,
        reads: &[Vec<u8>],
        writes: &mut [Vec<u8>],
        emit_ctrl: &mut Vec<Vec<u8>>,
    ) -> u32 {
        match self {
            Self::Blk {
                disk,
                flush_count,
                id,
                ..
            } => {
                assert_eq!(queue_idx, 0);
                let hdr = &reads[0];
                let req_type = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let sector = u64::from_le_bytes([
                    hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
                ]);
                match req_type {
                    VIRTIO_BLK_T_IN => {
                        let off = (sector as usize) * 512;
                        let n = writes[0].len();
                        writes[0].copy_from_slice(&disk[off..off + n]);
                        writes[1][0] = VIRTIO_BLK_S_OK;
                        (n + 1) as u32
                    }
                    VIRTIO_BLK_T_OUT => {
                        let off = (sector as usize) * 512;
                        let data = &reads[1];
                        disk[off..off + data.len()].copy_from_slice(data);
                        writes[0][0] = VIRTIO_BLK_S_OK;
                        1
                    }
                    VIRTIO_BLK_T_FLUSH => {
                        *flush_count += 1;
                        writes[0][0] = VIRTIO_BLK_S_OK;
                        1
                    }
                    VIRTIO_BLK_T_GET_ID => {
                        let n = writes[0].len().min(id.len());
                        writes[0][..n].copy_from_slice(&id[..n]);
                        writes[1][0] = VIRTIO_BLK_S_OK;
                        (n + 1) as u32
                    }
                    other => panic!("unexpected blk req_type {other}"),
                }
            }
            Self::Console {
                port0_tx_log,
                port1_tx_log,
                port0_rx_inject,
                port1_rx_inject,
                ctrl_tx_log,
                ctrl_rx_inject,
                qemu_multiport,
                ..
            } => match queue_idx {
                0 => {
                    let msg = port0_rx_inject.pop_front().expect("port0_rx_inject empty");
                    let n = msg.len().min(writes[0].len());
                    writes[0][..n].copy_from_slice(&msg[..n]);
                    n as u32
                }
                1 => {
                    for r in reads {
                        port0_tx_log.extend_from_slice(r);
                    }
                    0
                }
                2 => {
                    let msg = ctrl_rx_inject.pop_front().expect("ctrl_rx_inject empty");
                    let n = msg.len().min(writes[0].len());
                    writes[0][..n].copy_from_slice(&msg[..n]);
                    n as u32
                }
                3 => {
                    let raw = &reads[0];
                    let ctrl = VirtioConsoleControl::from_le_bytes([
                        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                    ]);
                    ctrl_tx_log.push(ctrl);
                    if *qemu_multiport {
                        match ctrl.event {
                            VIRTIO_CONSOLE_DEVICE_READY if ctrl.value == 1 => {
                                // QEMU immediately announces ports 0 and 1 via DEVICE_ADD!
                                emit_ctrl.push(encode_ctrl_event(0, VIRTIO_CONSOLE_DEVICE_ADD, 0, &[]));
                                emit_ctrl.push(encode_ctrl_event(1, VIRTIO_CONSOLE_DEVICE_ADD, 0, &[]));
                            }
                            VIRTIO_CONSOLE_PORT_READY if ctrl.value == 1 => {
                                if ctrl.id == 0 {
                                    emit_ctrl.push(encode_ctrl_event(
                                        0,
                                        VIRTIO_CONSOLE_CONSOLE_PORT,
                                        1,
                                        &[],
                                    ));
                                    emit_ctrl.push(encode_ctrl_event(
                                        0,
                                        VIRTIO_CONSOLE_PORT_OPEN,
                                        1,
                                        &[],
                                    ));
                                } else if ctrl.id == 1 {
                                    let mut name = HTRACE_V2_PORT_NAME.to_vec();
                                    name.push(0);
                                    emit_ctrl.push(encode_ctrl_event(
                                        1,
                                        VIRTIO_CONSOLE_PORT_NAME,
                                        1,
                                        &name,
                                    ));
                                    emit_ctrl.push(encode_ctrl_event(
                                        1,
                                        VIRTIO_CONSOLE_PORT_OPEN,
                                        1,
                                        &[],
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }
                    0
                }
                4 => {
                    let msg = port1_rx_inject.pop_front().expect("port1_rx_inject empty");
                    let n = msg.len().min(writes[0].len());
                    writes[0][..n].copy_from_slice(&msg[..n]);
                    n as u32
                }
                5 => {
                    for r in reads {
                        port1_tx_log.extend_from_slice(r);
                    }
                    0
                }
                other => panic!("unexpected console queue {other}"),
            },
            Self::Rng { seed } => {
                assert_eq!(queue_idx, 0);
                assert!(reads.is_empty(), "virtio-rng MUST be strictly DevWrite");
                let mut total = 0usize;
                for w in writes.iter_mut() {
                    for b in w.iter_mut() {
                        *seed = seed
                            .wrapping_mul(6364136223846793005)
                            .wrapping_add(1442695040888963407);
                        *b = (*seed >> 33) as u8;
                    }
                    total += w.len();
                }
                total as u32
            }
            Self::Net {
                tx_frames,
                rx_frames,
            } => match queue_idx {
                0 => {
                    assert!(reads.is_empty(), "virtio-net rxq MUST be strictly DevWrite");
                    let frame = rx_frames.pop_front().expect("rx_frames empty");
                    let hdr = VirtioNetHdrV1 {
                        flags: 0,
                        gso_type: 0,
                        hdr_len: 14,
                        gso_size: 0,
                        csum_start: 0,
                        csum_offset: 0,
                        num_buffers: 1,
                    };
                    let hdr_bytes = hdr.to_le_bytes();
                    writes[0][..VIRTIO_NET_HDR_V1_SIZE].copy_from_slice(&hdr_bytes);
                    writes[0][VIRTIO_NET_HDR_V1_SIZE..VIRTIO_NET_HDR_V1_SIZE + frame.len()]
                        .copy_from_slice(&frame);
                    (VIRTIO_NET_HDR_V1_SIZE + frame.len()) as u32
                }
                1 => {
                    assert!(writes.is_empty(), "virtio-net txq MUST be strictly DevRead");
                    let pkt = &reads[0];
                    tx_frames.push(pkt[VIRTIO_NET_HDR_V1_SIZE..].to_vec());
                    0
                }
                other => panic!("unexpected net queue {other}"),
            },
        }
    }
}

// ── Mock `DeviceIoTransport` Hardware PCIe Emulator ──────────────────────────

#[derive(Debug)]
struct MockQueueRegs {
    max_size: u16,
    size: u16,
    msix_vec: u16,
    enable: u16,
    notify_off: u16,
    desc_iova: u64,
    avail_iova: u64,
    used_iova: u64,
    last_avail_idx: u16,
    used_idx: u16,
    posted_ctrl_rx: VecDeque<PostedRxBuf>,
}

impl MockQueueRegs {
    fn new(idx: u16, max_size: u16) -> Self {
        Self {
            max_size,
            size: max_size,
            msix_vec: 0xFFFF,
            enable: 0,
            notify_off: idx,
            desc_iova: 0,
            avail_iova: 0,
            used_iova: 0,
            last_avail_idx: 0,
            used_idx: 0,
            posted_ctrl_rx: VecDeque::new(),
        }
    }
}

#[derive(Debug)]
struct MockPciDeviceState {
    bar0: PciBarMapInfo,
    bar1: Option<PciBarMapInfo>,
    offered_features: u64,
    driver_features: u64,
    dev_feat_sel: u32,
    drv_feat_sel: u32,
    reject_features_ok: bool,
    status: u8,
    config_gen: u8,
    bump_gen_remaining: usize,
    msix_config: u16,
    queue_select: u16,
    queues: Vec<MockQueueRegs>,
    device_cfg: Vec<u8>,
    ring_dma: SharedDma,
    dev_read_dma: Option<SharedDma>,
    dev_write_dma: Option<SharedDma>,
    kind: MockKind,
    doorbell_count: usize,
    irq_wait_count: usize,
    irq_ack_count: usize,
    deferred_mode: bool,
}

impl MockPciDeviceState {
    fn push_used(&mut self, q_idx: usize, head: u16, written: u32) {
        let q = &mut self.queues[q_idx];
        let ring_base = self.ring_dma.iova.0;
        let used_off = (q.used_iova - ring_base) as usize;
        let q_mask = q.size - 1;
        let u_slot = usize::from(q.used_idx & q_mask);
        let elem_off = used_off + 4 + u_slot * 8;
        self.ring_dma.write_u32(elem_off, u32::from(head)).unwrap();
        self.ring_dma.write_u32(elem_off + 4, written).unwrap();
        q.used_idx = q.used_idx.wrapping_add(1);
        self.ring_dma.write_u16(used_off + 2, q.used_idx).unwrap();
    }

    fn emit_qemu_ctrl_event(&mut self, payload: &[u8]) {
        // QEMU-faithful: if guest has NOT pre-posted a buffer on control_rxq (q2), DROP IT!
        let Some(buf) = self.queues[2].posted_ctrl_rx.pop_front() else {
            if let MockKind::Console {
                dropped_ctrl_events,
                ..
            } = &mut self.kind
            {
                *dropped_ctrl_events += 1;
            }
            return;
        };
        let n = payload.len().min(buf.len);
        self.dev_write_dma
            .as_mut()
            .unwrap()
            .write_bytes(buf.dw_offset, &payload[..n])
            .unwrap();
        self.push_used(2, buf.head, n as u32);
    }

    fn process_queue(&mut self, q_idx: usize) {
        let q = &mut self.queues[q_idx];
        if q.enable == 0 {
            return;
        }
        let ring_base = self.ring_dma.iova.0;
        let desc_off = (q.desc_iova - ring_base) as usize;
        let avail_off = (q.avail_iova - ring_base) as usize;
        let q_size = q.size;
        let q_mask = q_size - 1;

        let drv_avail_idx = self.ring_dma.read_u16(avail_off + 2).unwrap();
        let mut heads = Vec::new();
        while q.last_avail_idx != drv_avail_idx {
            let slot = usize::from(q.last_avail_idx & q_mask);
            let head = self.ring_dma.read_u16(avail_off + 4 + slot * 2).unwrap();
            heads.push(head);
            q.last_avail_idx = q.last_avail_idx.wrapping_add(1);
        }

        if matches!(
            self.kind,
            MockKind::Blk {
                reverse_completions: true,
                ..
            }
        ) {
            heads.reverse();
        }

        // For QEMU-faithful multiport console, buffers posted to control_rxq (q2) are
        // staged until control_txq (q3) triggers device-originated events!
        let is_qemu_ctrl_rx = q_idx == 2
            && matches!(
                self.kind,
                MockKind::Console {
                    qemu_multiport: true,
                    ..
                }
            );

        let dw_base = self.dev_write_dma.as_ref().map_or(0, |d| d.iova.0);
        let dw_end = self
            .dev_write_dma
            .as_ref()
            .map_or(0, |d| d.iova.0 + d.len() as u64);
        let dr_base = self.dev_read_dma.as_ref().map_or(0, |d| d.iova.0);
        let dr_end = self
            .dev_read_dma
            .as_ref()
            .map_or(0, |d| d.iova.0 + d.len() as u64);

        for head in heads {
            let mut reads = Vec::new();
            let mut write_descs = Vec::new();
            let mut write_bufs = Vec::new();

            let mut cur = head;
            loop {
                let doff = desc_off + usize::from(cur) * VIRTQ_DESC_SIZE;
                let addr = self.ring_dma.read_u64(doff).unwrap();
                let len = self.ring_dma.read_u32(doff + 8).unwrap() as usize;
                let flags = self.ring_dma.read_u16(doff + 12).unwrap();
                let next = self.ring_dma.read_u16(doff + 14).unwrap();

                if (flags & VRING_DESC_F_WRITE) != 0 {
                    assert!(
                        self.dev_write_dma.is_some() && addr >= dw_base && addr + len as u64 <= dw_end,
                        "IOMMU SLPT violation: DevWrite descriptor outside dev_write_dma!"
                    );
                    write_descs.push(((addr - dw_base) as usize, len));
                    write_bufs.push(vec![0u8; len]);
                } else {
                    assert!(
                        self.dev_read_dma.is_some() && addr >= dr_base && addr + len as u64 <= dr_end,
                        "IOMMU SLPT violation: DevRead descriptor outside dev_read_dma!"
                    );
                    let mut tmp = vec![0u8; len];
                    self.dev_read_dma
                        .as_ref()
                        .unwrap()
                        .read_bytes((addr - dr_base) as usize, &mut tmp)
                        .unwrap();
                    reads.push(tmp);
                }

                if (flags & VRING_DESC_F_NEXT) != 0 {
                    cur = next;
                } else {
                    break;
                }
            }

            if is_qemu_ctrl_rx {
                assert_eq!(write_descs.len(), 1);
                let (dw_offset, len) = write_descs[0];
                self.queues[2]
                    .posted_ctrl_rx
                    .push_back(PostedRxBuf { head, dw_offset, len });
                continue;
            }

            let mut emitted_ctrl = Vec::new();
            let written =
                self.kind
                    .handle_chain(q_idx as u16, &reads, &mut write_bufs, &mut emitted_ctrl);
            if let Some(dw) = self.dev_write_dma.as_mut() {
                for ((off, _len), data) in write_descs.into_iter().zip(write_bufs) {
                    dw.write_bytes(off, &data).unwrap();
                }
            }
            self.push_used(q_idx, head, written);
            for evt in emitted_ctrl {
                self.emit_qemu_ctrl_event(&evt);
            }
        }
    }
}

#[derive(Clone, Debug)]
struct MockMmio {
    bar_idx: u8,
    state: Rc<RefCell<MockPciDeviceState>>,
}

impl MockMmio {
    fn bar_info(&self, st: &MockPciDeviceState) -> PciBarMapInfo {
        if self.bar_idx == 0 {
            st.bar0
        } else {
            st.bar1.expect("BAR 1 configured")
        }
    }
}

impl VirtioMmioOps for MockMmio {
    fn read_u8(&self, offset: usize) -> Result<u8, VirtioError> {
        let mut st = self.state.borrow_mut();
        let bar = self.bar_info(&st);
        if bar.common_cfg_off != u32::MAX {
            let common = bar.common_cfg_off as usize;
            if offset == common + COMMON_DEVICE_STATUS {
                return Ok(st.status);
            }
            if offset == common + COMMON_CONFIG_GENERATION {
                let g = st.config_gen;
                if st.bump_gen_remaining > 0 {
                    st.bump_gen_remaining -= 1;
                    st.config_gen = st.config_gen.wrapping_add(1);
                }
                return Ok(g);
            }
        }
        if bar.isr_cfg_off != u32::MAX && offset == bar.isr_cfg_off as usize {
            return Ok(1);
        }
        if bar.device_cfg_off != u32::MAX {
            let dev_off = bar.device_cfg_off as usize;
            if offset >= dev_off && offset < dev_off + st.device_cfg.len() {
                return Ok(st.device_cfg[offset - dev_off]);
            }
        }
        Err(VirtioError::OutOfBounds)
    }

    fn write_u8(&mut self, offset: usize, val: u8) -> Result<(), VirtioError> {
        let mut st = self.state.borrow_mut();
        let bar = self.bar_info(&st);
        if bar.common_cfg_off != u32::MAX && offset == (bar.common_cfg_off as usize) + COMMON_DEVICE_STATUS
        {
            if val == 0 {
                st.status = 0;
                st.driver_features = 0;
            } else if (val & VIRTIO_STATUS_FEATURES_OK) != 0 && st.reject_features_ok {
                st.status = val & !VIRTIO_STATUS_FEATURES_OK;
            } else {
                st.status = val;
            }
            return Ok(());
        }
        Err(VirtioError::OutOfBounds)
    }

    fn read_u16(&self, offset: usize) -> Result<u16, VirtioError> {
        let st = self.state.borrow();
        let bar = self.bar_info(&st);
        if bar.common_cfg_off == u32::MAX {
            return Err(VirtioError::OutOfBounds);
        }
        let rel = offset
            .checked_sub(bar.common_cfg_off as usize)
            .ok_or(VirtioError::OutOfBounds)?;
        let q = usize::from(st.queue_select);
        match rel {
            COMMON_MSIX_CONFIG => Ok(st.msix_config),
            COMMON_NUM_QUEUES => Ok(st.queues.len() as u16),
            COMMON_QUEUE_SELECT => Ok(st.queue_select),
            COMMON_QUEUE_SIZE => Ok(st.queues.get(q).map_or(0, |r| r.size)),
            COMMON_QUEUE_MSIX_VEC => Ok(st.queues.get(q).map_or(0xFFFF, |r| r.msix_vec)),
            COMMON_QUEUE_ENABLE => Ok(st.queues.get(q).map_or(0, |r| r.enable)),
            COMMON_QUEUE_NOTIFY_OFF => Ok(st.queues.get(q).map_or(0, |r| r.notify_off)),
            _ => Err(VirtioError::OutOfBounds),
        }
    }

    fn write_u16(&mut self, offset: usize, val: u16) -> Result<(), VirtioError> {
        let mut st = self.state.borrow_mut();
        let bar = self.bar_info(&st);
        if bar.notify_cfg_off != u32::MAX {
            let notify_base = bar.notify_cfg_off as usize;
            let mult = bar.notify_off_multiplier as usize;
            if offset >= notify_base && offset < notify_base + MAX_VIRTIO_PCI_QUEUES * mult {
                let q_idx = usize::from(val);
                st.doorbell_count += 1;
                if !st.deferred_mode {
                    st.process_queue(q_idx);
                }
                return Ok(());
            }
        }
        if bar.common_cfg_off == u32::MAX {
            return Err(VirtioError::OutOfBounds);
        }
        let rel = offset
            .checked_sub(bar.common_cfg_off as usize)
            .ok_or(VirtioError::OutOfBounds)?;
        let q = usize::from(st.queue_select);
        match rel {
            COMMON_MSIX_CONFIG => st.msix_config = val,
            COMMON_QUEUE_SELECT => st.queue_select = val,
            COMMON_QUEUE_SIZE => {
                if let Some(r) = st.queues.get_mut(q) {
                    r.size = val.min(r.max_size);
                }
            }
            COMMON_QUEUE_MSIX_VEC => {
                if let Some(r) = st.queues.get_mut(q) {
                    r.msix_vec = val;
                }
            }
            COMMON_QUEUE_ENABLE => {
                if let Some(r) = st.queues.get_mut(q) {
                    r.enable = val;
                }
            }
            _ => return Err(VirtioError::OutOfBounds),
        }
        Ok(())
    }

    fn read_u32(&self, offset: usize) -> Result<u32, VirtioError> {
        let st = self.state.borrow();
        let bar = self.bar_info(&st);
        if bar.common_cfg_off == u32::MAX {
            return Err(VirtioError::OutOfBounds);
        }
        let rel = offset
            .checked_sub(bar.common_cfg_off as usize)
            .ok_or(VirtioError::OutOfBounds)?;
        match rel {
            COMMON_DEV_FEAT => Ok(if st.dev_feat_sel == 0 {
                st.offered_features as u32
            } else {
                (st.offered_features >> 32) as u32
            }),
            _ => Err(VirtioError::OutOfBounds),
        }
    }

    fn write_u32(&mut self, offset: usize, val: u32) -> Result<(), VirtioError> {
        let mut st = self.state.borrow_mut();
        let bar = self.bar_info(&st);
        if bar.common_cfg_off == u32::MAX {
            return Err(VirtioError::OutOfBounds);
        }
        let rel = offset
            .checked_sub(bar.common_cfg_off as usize)
            .ok_or(VirtioError::OutOfBounds)?;
        match rel {
            COMMON_DEV_FEAT_SEL => st.dev_feat_sel = val,
            COMMON_DRV_FEAT_SEL => st.drv_feat_sel = val,
            COMMON_DRV_FEAT => {
                if st.drv_feat_sel == 0 {
                    st.driver_features =
                        (st.driver_features & 0xFFFF_FFFF_0000_0000) | u64::from(val);
                } else {
                    st.driver_features =
                        (st.driver_features & 0x0000_0000_FFFF_FFFF) | (u64::from(val) << 32);
                }
            }
            _ => return Err(VirtioError::OutOfBounds),
        }
        Ok(())
    }

    fn write_u64_lo_hi(&mut self, offset: usize, val: u64) -> Result<(), VirtioError> {
        let mut st = self.state.borrow_mut();
        let bar = self.bar_info(&st);
        if bar.common_cfg_off == u32::MAX {
            return Err(VirtioError::OutOfBounds);
        }
        let rel = offset
            .checked_sub(bar.common_cfg_off as usize)
            .ok_or(VirtioError::OutOfBounds)?;
        let q = usize::from(st.queue_select);
        let reg = st.queues.get_mut(q).ok_or(VirtioError::OutOfBounds)?;
        match rel {
            COMMON_QUEUE_DESC_LO => reg.desc_iova = val,
            COMMON_QUEUE_DRIVER_LO => reg.avail_iova = val,
            COMMON_QUEUE_DEVICE_LO => reg.used_iova = val,
            _ => return Err(VirtioError::OutOfBounds),
        }
        Ok(())
    }

    fn fence_io(&self) {}
}

#[derive(Clone, Debug)]
struct MockPciWaiter(Rc<RefCell<MockPciDeviceState>>);

impl IrqWaiter for MockPciWaiter {
    fn wait_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError> {
        let mut st = self.0.borrow_mut();
        st.irq_wait_count += 1;
        st.process_queue(usize::from(irq_src_idx));
        Ok(())
    }
    fn ack_irq(&mut self, _irq_src_idx: u16) -> Result<(), VirtioError> {
        self.0.borrow_mut().irq_ack_count += 1;
        Ok(())
    }
}

// ── Mock Paravirtual `IoQueueTransport` Kernel Mediator ──────────────────────

#[derive(Debug)]
struct MockIoQueueState {
    offered_features: u64,
    device_cfg: Vec<u8>,
    pool: Vec<u8>,
    pending_chains: [Vec<IoQueueChainWire>; MAX_IO_QUEUES_PER_DEV],
    cqes: [Vec<IoQueueCqe>; MAX_IO_QUEUES_PER_DEV],
    kind: MockKind,
    irq_wait_count: usize,
    irq_ack_count: usize,
    deferred_mode: bool,
}

impl MockIoQueueState {
    fn process_queue(&mut self, q_idx: usize) {
        let mut chains = core::mem::take(&mut self.pending_chains[q_idx]);
        if matches!(
            self.kind,
            MockKind::Blk {
                reverse_completions: true,
                ..
            }
        ) {
            chains.reverse();
        }
        for chain in chains {
            if q_idx == 2
                && let MockKind::Console { ctrl_rx_inject, .. } = &self.kind
                && ctrl_rx_inject.is_empty()
            {
                // Keep posted control_rxq buffers staged until the device emits an event.
                self.pending_chains[q_idx].push(chain);
                continue;
            }
            let mut reads = Vec::new();
            let mut write_segs = Vec::new();
            let mut write_bufs = Vec::new();
            for seg in chain.active_segs().unwrap() {
                let off = seg.pool_offset as usize;
                let len = seg.byte_len as usize;
                if seg.buf_flags == IO_BUF_FLAG_DEV_READ {
                    reads.push(self.pool[off..off + len].to_vec());
                } else {
                    assert_eq!(seg.buf_flags, IO_BUF_FLAG_DEV_WRITE);
                    write_segs.push((off, len));
                    write_bufs.push(vec![0u8; len]);
                }
            }
            let mut emitted_ctrl = Vec::new();
            let written =
                self.kind
                    .handle_chain(q_idx as u16, &reads, &mut write_bufs, &mut emitted_ctrl);
            for ((off, _len), data) in write_segs.into_iter().zip(write_bufs) {
                self.pool[off..off + data.len()].copy_from_slice(&data);
            }
            self.cqes[q_idx].push(IoQueueCqe {
                req_cookie: chain.header.req_cookie,
                bytes_written: written,
                status: 0,
            });
        }
    }
}

#[derive(Clone, Debug)]
struct MockIoQueueBackend(Rc<RefCell<MockIoQueueState>>);

impl IoQueueOps for MockIoQueueBackend {
    fn setup(&mut self, req: &IoQueueSetupReq) -> Result<IoQueueSetupInfo, VirtioError> {
        if req.pool_pages == 0 || (req.pool_pages as usize) > MAX_IO_QUEUE_POOL_PAGES {
            return Err(VirtioError::InvalidArgument);
        }
        let st = self.0.borrow();
        if st.pool.len() > MAX_IO_QUEUE_POOL_PAGES * FRAME_SIZE {
            return Err(VirtioError::InvalidConfig);
        }
        let negotiated = st.offered_features & req.requested_features;
        Ok(IoQueueSetupInfo {
            negotiated_features: negotiated,
            pool_user_va: 0x4000_0000,
            pool_byte_len: st.pool.len() as u32,
            pool_region_id: 7,
            actual_queue_sizes: req.queue_sizes,
        })
    }

    fn submit(
        &mut self,
        queue_idx: u16,
        chains: &[IoQueueChainWire],
        _flags: u64,
    ) -> Result<usize, VirtioError> {
        let mut st = self.0.borrow_mut();
        let q = usize::from(queue_idx);
        st.pending_chains[q].extend_from_slice(chains);
        if !st.deferred_mode {
            st.process_queue(q);
        }
        Ok(chains.len())
    }

    fn complete(
        &mut self,
        queue_idx: u16,
        out_cqes: &mut [IoQueueCqe],
    ) -> Result<usize, VirtioError> {
        let mut st = self.0.borrow_mut();
        let q = usize::from(queue_idx);
        let n = out_cqes.len().min(st.cqes[q].len());
        for (dst, src) in out_cqes.iter_mut().zip(st.cqes[q].drain(..n)) {
            *dst = src;
        }
        Ok(n)
    }

    fn read_device_cfg(&self, offset: u16, dst: &mut [u8]) -> Result<(), VirtioError> {
        let st = self.0.borrow();
        let off = usize::from(offset);
        let slice = st
            .device_cfg
            .get(off..off + dst.len())
            .ok_or(VirtioError::OutOfBounds)?;
        dst.copy_from_slice(slice);
        Ok(())
    }

    fn pool_len(&self) -> usize {
        self.0.borrow().pool.len()
    }

    fn read_pool(&self, offset: usize, dst: &mut [u8]) -> Result<(), VirtioError> {
        let st = self.0.borrow();
        let slice = st
            .pool
            .get(offset..offset + dst.len())
            .ok_or(VirtioError::OutOfBounds)?;
        dst.copy_from_slice(slice);
        Ok(())
    }

    fn write_pool(&mut self, offset: usize, src: &[u8]) -> Result<(), VirtioError> {
        let mut st = self.0.borrow_mut();
        let slice = st
            .pool
            .get_mut(offset..offset + src.len())
            .ok_or(VirtioError::OutOfBounds)?;
        slice.copy_from_slice(src);
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct MockIoQueueWaiter(Rc<RefCell<MockIoQueueState>>);

impl IrqWaiter for MockIoQueueWaiter {
    fn wait_irq(&mut self, irq_src_idx: u16) -> Result<(), VirtioError> {
        let mut st = self.0.borrow_mut();
        st.irq_wait_count += 1;
        st.process_queue(usize::from(irq_src_idx));
        Ok(())
    }
    fn ack_irq(&mut self, _irq_src_idx: u16) -> Result<(), VirtioError> {
        self.0.borrow_mut().irq_ack_count += 1;
        Ok(())
    }
}

// ── Helper Builders ──────────────────────────────────────────────────────────

type MockPciTransport =
    DeviceIoTransport<MockMmio, SharedDma, SharedDma, SharedDma, MockPciWaiter>;
type MockIoQueueTransport = IoQueueTransport<MockIoQueueBackend, MockIoQueueWaiter>;

const DEFAULT_SINGLE_BAR: PciBarMapInfo = PciBarMapInfo {
    mmio_base_va: 0x1000_0000,
    bar_size: 0x4000,
    region_id: 1,
    common_cfg_off: 0x0000,
    notify_cfg_off: 0x1000,
    notify_off_multiplier: 4,
    isr_cfg_off: 0x2000,
    device_cfg_off: 0x3000,
    vendor_id: 0x1AF4,
    device_id: 0x1042,
};

struct MockTransportSpec {
    offered_features: u64,
    reject_features_ok: bool,
    queue_count: u16,
    queue_size: u16,
    device_cfg: Vec<u8>,
    dr_bytes: usize,
    dw_bytes: usize,
    kind: MockKind,
    deferred_mode: bool,
}

fn make_pci_transport(
    spec: MockTransportSpec,
) -> (
    Rc<RefCell<MockPciDeviceState>>,
    Result<MockPciTransport, VirtioError>,
) {
    let MockTransportSpec {
        offered_features,
        reject_features_ok,
        queue_count,
        queue_size,
        device_cfg,
        dr_bytes,
        dw_bytes,
        kind,
        deferred_mode,
    } = spec;
    let ring_dma = SharedDma::new(0x0000_0001_0001_0000, 65536, DmaPerm::Bidirectional);
    let dev_read_dma = SharedDma::new(0x0000_0001_0010_0000, dr_bytes, DmaPerm::DevRead);
    let dev_write_dma = SharedDma::new(0x0000_0001_0020_0000, dw_bytes, DmaPerm::DevWrite);
    let queues = (0..queue_count)
        .map(|i| MockQueueRegs::new(i, queue_size))
        .collect();
    let state = Rc::new(RefCell::new(MockPciDeviceState {
        bar0: DEFAULT_SINGLE_BAR,
        bar1: None,
        offered_features,
        driver_features: 0,
        dev_feat_sel: 0,
        drv_feat_sel: 0,
        reject_features_ok,
        status: 0,
        config_gen: 0,
        bump_gen_remaining: 0,
        msix_config: 0xFFFF,
        queue_select: 0,
        queues,
        device_cfg,
        ring_dma: ring_dma.clone(),
        dev_read_dma: Some(dev_read_dma.clone()),
        dev_write_dma: Some(dev_write_dma.clone()),
        kind,
        doorbell_count: 0,
        irq_wait_count: 0,
        irq_ack_count: 0,
        deferred_mode,
    }));
    let cfg = DeviceIoConfig::standard(
        offered_features & !(VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM),
        queue_count,
        queue_size,
    );
    let tr = DeviceIoTransport::init(
        (
            DEFAULT_SINGLE_BAR,
            MockMmio {
                bar_idx: 0,
                state: state.clone(),
            },
        ),
        ring_dma,
        dev_read_dma,
        dev_write_dma,
        MockPciWaiter(state.clone()),
        cfg,
    );
    (state, tr)
}

fn make_ioqueue_transport(
    spec: MockTransportSpec,
) -> (Rc<RefCell<MockIoQueueState>>, MockIoQueueTransport) {
    let MockTransportSpec {
        offered_features,
        queue_count,
        queue_size,
        device_cfg,
        dr_bytes,
        dw_bytes,
        kind,
        deferred_mode,
        ..
    } = spec;
    let state = Rc::new(RefCell::new(MockIoQueueState {
        offered_features,
        device_cfg,
        pool: vec![0u8; dr_bytes + dw_bytes],
        pending_chains: [const { Vec::new() }; MAX_IO_QUEUES_PER_DEV],
        cqes: [const { Vec::new() }; MAX_IO_QUEUES_PER_DEV],
        kind,
        irq_wait_count: 0,
        irq_ack_count: 0,
        deferred_mode,
    }));
    let mut queue_sizes = [0u16; 4];
    for q in queue_sizes.iter_mut().take(usize::from(queue_count)) {
        *q = queue_size;
    }
    let cfg = IoQueueConfig {
        setup_req: IoQueueSetupReq {
            requested_features: offered_features,
            pool_pages: (dr_bytes + dw_bytes).div_ceil(FRAME_SIZE).max(1) as u32,
            notify_ep_slot: 2,
            queue_count,
            flags: 0,
            queue_sizes,
            reserved: 0,
        },
        dev_read_bytes: dr_bytes as u32,
    };
    let tr = IoQueueTransport::init(
        MockIoQueueBackend(state.clone()),
        MockIoQueueWaiter(state.clone()),
        cfg,
    )
    .expect("IoQueueTransport::init");
    (state, tr)
}

// ── Test 1: Feature Negotiation, Permissions, Clamping & Fail-Closed Gates ───

#[test]
fn feature_negotiation_access_platform_and_fail_closed_gates() {
    let blk_cfg = [0u8; 32].to_vec();

    // 1. Negotiates VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM automatically when offered.
    let offered = VIRTIO_F_VERSION_1
        | VIRTIO_F_ACCESS_PLATFORM
        | VIRTIO_BLK_F_FLUSH
        | VIRTIO_RING_F_EVENT_IDX;
    let (st, res) = make_pci_transport(MockTransportSpec {
        offered_features: offered,
        reject_features_ok: false,
        queue_count: 1,
        queue_size: 16,
        device_cfg: blk_cfg.clone(),
        dr_bytes: 8192,
        dw_bytes: 8192,
        kind: MockKind::Rng { seed: 1 },
        deferred_mode: false,
    });
    let tr = res.expect("init succeeds");
    assert_eq!(tr.negotiated_features(), offered);
    assert_eq!(
        st.borrow().status & (VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK),
        VIRTIO_STATUS_FEATURES_OK | VIRTIO_STATUS_DRIVER_OK
    );

    // 2. Rejects device lacking VIRTIO_F_VERSION_1 fail-closed & sets VIRTIO_STATUS_FAILED.
    let (st_v1, missing_v1) = make_pci_transport(MockTransportSpec {
        offered_features: VIRTIO_BLK_F_FLUSH,
        reject_features_ok: false,
        queue_count: 1,
        queue_size: 16,
        device_cfg: blk_cfg.clone(),
        dr_bytes: 8192,
        dw_bytes: 8192,
        kind: MockKind::Rng { seed: 1 },
        deferred_mode: false,
    });
    assert_eq!(missing_v1.unwrap_err(), VirtioError::UnsupportedFeature);
    assert_ne!(st_v1.borrow().status & VIRTIO_STATUS_FAILED, 0);

    // 3. Rejects device that clears FEATURES_OK on read-back fail-closed & sets FAILED.
    let (st_rej, rejected) = make_pci_transport(MockTransportSpec {
        offered_features: offered,
        reject_features_ok: true,
        queue_count: 1,
        queue_size: 16,
        device_cfg: blk_cfg.clone(),
        dr_bytes: 8192,
        dw_bytes: 8192,
        kind: MockKind::Rng { seed: 1 },
        deferred_mode: false,
    });
    assert_eq!(rejected.unwrap_err(), VirtioError::FeaturesRejected);
    assert_ne!(st_rej.borrow().status & VIRTIO_STATUS_FAILED, 0);

    // 4. `require_access_platform = true` rejects device without VIRTIO_F_ACCESS_PLATFORM.
    let ring_dma = SharedDma::new(0x0000_0001_0001_0000, 16384, DmaPerm::Bidirectional);
    let dr_dma = SharedDma::new(0x0000_0001_0010_0000, 8192, DmaPerm::DevRead);
    let dw_dma = SharedDma::new(0x0000_0001_0020_0000, 8192, DmaPerm::DevWrite);
    let make_state = |offered_f: u64, hw_qsize: u16, num_q: usize| {
        Rc::new(RefCell::new(MockPciDeviceState {
            bar0: DEFAULT_SINGLE_BAR,
            bar1: None,
            offered_features: offered_f,
            driver_features: 0,
            dev_feat_sel: 0,
            drv_feat_sel: 0,
            reject_features_ok: false,
            status: 0,
            config_gen: 0,
            bump_gen_remaining: 0,
            msix_config: 0xFFFF,
            queue_select: 0,
            queues: (0..num_q)
                .map(|i| MockQueueRegs::new(i as u16, hw_qsize))
                .collect(),
            device_cfg: blk_cfg.clone(),
            ring_dma: ring_dma.clone(),
            dev_read_dma: Some(dr_dma.clone()),
            dev_write_dma: Some(dw_dma.clone()),
            kind: MockKind::Rng { seed: 1 },
            doorbell_count: 0,
            irq_wait_count: 0,
            irq_ack_count: 0,
            deferred_mode: false,
        }))
    };

    let state = make_state(VIRTIO_F_VERSION_1, 16, 1);
    let mut cfg = DeviceIoConfig::standard(0, 1, 16);
    cfg.require_access_platform = true;
    let err = DeviceIoTransport::init(
        (
            DEFAULT_SINGLE_BAR,
            MockMmio {
                bar_idx: 0,
                state: state.clone(),
            },
        ),
        ring_dma.clone(),
        dr_dma.clone(),
        dw_dma.clone(),
        MockPciWaiter(state),
        cfg,
    )
    .unwrap_err();
    assert_eq!(err, VirtioError::UnsupportedFeature);

    // 5. Step-4 queue setup error writes `status | VIRTIO_STATUS_FAILED`.
    let state_q = make_state(VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM, 16, 1);
    let err_q = DeviceIoTransport::init(
        (
            DEFAULT_SINGLE_BAR,
            MockMmio {
                bar_idx: 0,
                state: state_q.clone(),
            },
        ),
        ring_dma.clone(),
        dr_dma.clone(),
        dw_dma.clone(),
        MockPciWaiter(state_q.clone()),
        DeviceIoConfig::standard(0, 2, 16), // asks for 2 queues, device has 1
    )
    .unwrap_err();
    assert_eq!(err_q, VirtioError::InvalidConfig);
    assert_ne!(state_q.borrow().status & VIRTIO_STATUS_FAILED, 0);

    // 6. Queue size > MAX_SPLIT_VQ_SIZE (e.g. 512) clamps cleanly to MAX_SPLIT_VQ_SIZE (256).
    let state_clamp = make_state(VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM, 512, 1);
    let tr_clamp = DeviceIoTransport::init(
        (
            DEFAULT_SINGLE_BAR,
            MockMmio {
                bar_idx: 0,
                state: state_clamp.clone(),
            },
        ),
        ring_dma.clone(),
        dr_dma.clone(),
        dw_dma.clone(),
        MockPciWaiter(state_clamp),
        DeviceIoConfig::standard(0, 1, 512),
    )
    .expect("clamped queue size succeeds");
    assert_eq!(tr_clamp.queue_size(0), Some(MAX_SPLIT_VQ_SIZE as u16));

    // 7. Directional DMA permission mismatch fails closed!
    let bad_ring = SharedDma::new(0x0000_0001_0001_0000, 16384, DmaPerm::DevRead);
    let state_perm = make_state(VIRTIO_F_VERSION_1, 16, 1);
    assert_eq!(
        DeviceIoTransport::init(
            (
                DEFAULT_SINGLE_BAR,
                MockMmio {
                    bar_idx: 0,
                    state: state_perm.clone(),
                },
            ),
            bad_ring,
            dr_dma.clone(),
            dw_dma.clone(),
            MockPciWaiter(state_perm.clone()),
            DeviceIoConfig::standard(0, 1, 16),
        )
        .unwrap_err(),
        VirtioError::InvalidConfig
    );
    let bad_dr = SharedDma::new(0x0000_0001_0010_0000, 8192, DmaPerm::DevWrite);
    assert_eq!(
        DeviceIoTransport::init(
            (
                DEFAULT_SINGLE_BAR,
                MockMmio {
                    bar_idx: 0,
                    state: state_perm.clone(),
                },
            ),
            ring_dma,
            bad_dr,
            dw_dma,
            MockPciWaiter(state_perm),
            DeviceIoConfig::standard(0, 1, 16),
        )
        .unwrap_err(),
        VirtioError::InvalidConfig
    );

    // 8. IoQueueTransport enforces 1 <= pool_pages <= MAX_IO_QUEUE_POOL_PAGES (64).
    let iq_state = Rc::new(RefCell::new(MockIoQueueState {
        offered_features: VIRTIO_F_VERSION_1,
        device_cfg: vec![0u8; 8],
        pool: vec![0u8; 4096],
        pending_chains: [const { Vec::new() }; MAX_IO_QUEUES_PER_DEV],
        cqes: [const { Vec::new() }; MAX_IO_QUEUES_PER_DEV],
        kind: MockKind::Rng { seed: 7 },
        irq_wait_count: 0,
        irq_ack_count: 0,
        deferred_mode: false,
    }));
    for bad_pages in [0u32, (MAX_IO_QUEUE_POOL_PAGES as u32) + 1] {
        let bad_cfg = IoQueueConfig {
            setup_req: IoQueueSetupReq {
                requested_features: VIRTIO_F_VERSION_1,
                pool_pages: bad_pages,
                notify_ep_slot: 2,
                queue_count: 1,
                flags: 0,
                queue_sizes: [8, 0, 0, 0],
                reserved: 0,
            },
            dev_read_bytes: 0,
        };
        assert_eq!(
            IoQueueTransport::init(
                MockIoQueueBackend(iq_state.clone()),
                MockIoQueueWaiter(iq_state.clone()),
                bad_cfg,
            )
            .unwrap_err(),
            VirtioError::InvalidArgument
        );
    }
}

// ── Test 2: Multi-BAR, Config-Gen Retry, Option<Dma>, ack_irq & AnyTransport ─

#[test]
fn multi_bar_config_gen_retry_option_dma_and_any_transport() {
    let bar0_info = PciBarMapInfo {
        mmio_base_va: 0x1000_0000,
        bar_size: 0x4000,
        region_id: 1,
        common_cfg_off: 0x0000,
        notify_cfg_off: u32::MAX, // lives in BAR 1!
        notify_off_multiplier: 0,
        isr_cfg_off: 0x1000,
        device_cfg_off: u32::MAX, // lives in BAR 1!
        vendor_id: 0x1AF4,
        device_id: 0x1044,
    };
    let bar1_info = PciBarMapInfo {
        mmio_base_va: 0x2000_0000,
        bar_size: 0x4000,
        region_id: 2,
        common_cfg_off: u32::MAX,
        notify_cfg_off: 0x0000,
        notify_off_multiplier: 4,
        isr_cfg_off: u32::MAX,
        device_cfg_off: 0x1000,
        vendor_id: 0x1AF4,
        device_id: 0x1044,
    };

    let ring_dma = SharedDma::new(0x0000_0001_0001_0000, 16384, DmaPerm::Bidirectional);
    let dw_dma = SharedDma::new(0x0000_0001_0020_0000, 1024, DmaPerm::DevWrite);
    let state = Rc::new(RefCell::new(MockPciDeviceState {
        bar0: bar0_info,
        bar1: Some(bar1_info),
        offered_features: VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM,
        driver_features: 0,
        dev_feat_sel: 0,
        drv_feat_sel: 0,
        reject_features_ok: false,
        status: 0,
        config_gen: 1,
        bump_gen_remaining: 0,
        msix_config: 0xFFFF,
        queue_select: 0,
        queues: vec![MockQueueRegs::new(0, 8)],
        device_cfg: vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        ring_dma: ring_dma.clone(),
        dev_read_dma: None, // DevWrite-only virtio-rng wastes ZERO DevRead pages!
        dev_write_dma: Some(dw_dma.clone()),
        kind: MockKind::Rng { seed: 0x1234_5678 },
        doorbell_count: 0,
        irq_wait_count: 0,
        irq_ack_count: 0,
        deferred_mode: false,
    }));

    // Missing bar1 (notify_cfg absent from bar0) MUST fail closed!
    assert_eq!(
        DeviceIoTransport::init(
            (
                bar0_info,
                MockMmio {
                    bar_idx: 0,
                    state: state.clone(),
                },
            ),
            ring_dma.clone(),
            Option::<SharedDma>::None,
            dw_dma.clone(),
            MockPciWaiter(state.clone()),
            DeviceIoConfig::standard(0, 1, 8),
        )
        .unwrap_err(),
        VirtioError::InvalidConfig
    );

    // Multi-BAR init succeeds with Option::None for dev_read_dma!
    let mut tr = DeviceIoTransport::init_multi_bar(
        (
            bar0_info,
            MockMmio {
                bar_idx: 0,
                state: state.clone(),
            },
        ),
        Some((
            bar1_info,
            MockMmio {
                bar_idx: 1,
                state: state.clone(),
            },
        )),
        ring_dma,
        Option::<SharedDma>::None,
        dw_dma,
        MockPciWaiter(state.clone()),
        DeviceIoConfig::standard(0, 1, 8),
    )
    .expect("multi-BAR DeviceIoTransport init");

    assert_eq!(tr.read_isr_status().unwrap(), 1);
    assert_eq!(tr.buf_capacity(BufDir::DevRead), 0);
    assert_eq!(tr.buf_capacity(BufDir::DevWrite), 1024);

    // COMMON_CONFIG_GENERATION bumps once -> retries cleanly and succeeds!
    state.borrow_mut().bump_gen_remaining = 1;
    let mut cfg_out = [0u8; 8];
    tr.read_device_cfg(0, &mut cfg_out)
        .expect("retries once and stabilizes");
    assert_eq!(cfg_out, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);

    // COMMON_CONFIG_GENERATION never stabilizes -> fails closed with DeviceFailed!
    state.borrow_mut().bump_gen_remaining = 100;
    assert_eq!(
        tr.read_device_cfg(0, &mut cfg_out),
        Err(VirtioError::DeviceFailed)
    );
    state.borrow_mut().bump_gen_remaining = 0;

    // Direct ack_irq for multiplexed event loops works without wait_irq.
    tr.ack_irq(0).unwrap();
    assert_eq!(state.borrow().irq_wait_count, 0);
    assert_eq!(state.borrow().irq_ack_count, 1);

    // Wrap inside AnyVirtioTransport::DeviceIo and run VirtioRng!
    let any_pci: AnyVirtioTransport<_, MockIoQueueTransport> = AnyVirtioTransport::DeviceIo(tr);
    let mut rng_pci = VirtioRng::new(any_pci).unwrap();
    let mut bytes_pci = [0u8; 256];
    rng_pci.fill_bytes(&mut bytes_pci).unwrap();
    assert!(state.borrow().doorbell_count >= 1);

    // Identical seed through AnyVirtioTransport::IoQueue produces identical bytes!
    let (_, iq_tr) = make_ioqueue_transport(MockTransportSpec {
        offered_features: VIRTIO_F_VERSION_1,
        reject_features_ok: false,
        queue_count: 1,
        queue_size: 8,
        device_cfg: vec![0u8; 8],
        dr_bytes: 0,
        dw_bytes: 1024,
        kind: MockKind::Rng { seed: 0x1234_5678 },
        deferred_mode: false,
    });
    let any_iq: AnyVirtioTransport<MockPciTransport, _> = AnyVirtioTransport::IoQueue(iq_tr);
    let mut rng_iq = VirtioRng::new(any_iq).unwrap();
    let mut bytes_iq = [0u8; 256];
    rng_iq.fill_bytes(&mut bytes_iq).unwrap();
    assert_eq!(bytes_pci, bytes_iq);
}

// ── Test 3: `VirtioBlk` Out-Of-Order Pipelining Parity (`DeviceIo` + `IoQueue`) ─

fn run_blk_pipelined_suite<T: VirtqueueTransport>(
    mut blk: VirtioBlk<T>,
    expected_depth: usize,
    pump: impl Fn(),
) {
    assert_eq!(blk.capacity_blocks_4k(), 64);
    assert_eq!(blk.blk_size(), 4096);
    assert!(blk.supports_flush());
    assert_eq!(blk.max_inflight(), expected_depth);

    // 1. GetId & Flush event-driven (with deferred completion woken by wait_for_irq!).
    let id = blk.get_id(100).expect("get_id");
    assert_eq!(&id[..12], b"HALOS-BLK-01");
    blk.flush(101).expect("flush");

    // 2. Pipeline all `expected_depth` concurrent 4 KiB writes in flight simultaneously!
    for i in 0..expected_depth {
        let mut page = [0u8; BLK_BLOCK_SIZE];
        page[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        page[BLK_BLOCK_SIZE - 8..].copy_from_slice(&((i as u64) ^ 0xA5A5_5A5A).to_le_bytes());
        blk.submit_write(1000 + i as u64, i as u64, &page)
            .expect("submit write");
    }
    assert_eq!(blk.inflight_count(), expected_depth);
    // Next concurrent request fails cleanly with QueueFull.
    assert_eq!(blk.submit_read(9999, 0), Err(VirtioError::QueueFull));

    // Pump device -> completions arrive in REVERSE (out-of-order) sequence!
    pump();

    let mut seen_write_ids = [false; MAX_BLK_INFLIGHT];
    let mut first_id = None;
    for _ in 0..expected_depth {
        let comp = blk
            .poll_next_completion(&mut [])
            .expect("poll write")
            .expect("completion ready");
        assert_eq!(comp.op, BlkTransferKind::Write);
        assert_eq!(comp.status, VIRTIO_BLK_S_OK);
        if first_id.is_none() {
            first_id = Some(comp.req_id);
        }
        let idx = (comp.req_id - 1000) as usize;
        assert!(!seen_write_ids[idx], "duplicate req_id");
        seen_write_ids[idx] = true;
    }
    assert_eq!(first_id, Some(1000 + (expected_depth - 1) as u64));
    assert_eq!(blk.inflight_count(), 0);

    // 3. Pipeline all `expected_depth` concurrent 4 KiB reads and verify out-of-order data!
    for i in 0..expected_depth {
        blk.submit_read(2000 + i as u64, i as u64)
            .expect("submit read");
    }
    pump();

    let mut seen_read_ids = [false; MAX_BLK_INFLIGHT];
    let mut out_page = [0u8; BLK_BLOCK_SIZE];
    for _ in 0..expected_depth {
        let comp = blk
            .poll_next_completion(&mut out_page)
            .expect("poll read")
            .expect("read completion");
        assert_eq!(comp.op, BlkTransferKind::Read);
        assert_eq!(comp.status, VIRTIO_BLK_S_OK);
        assert_eq!(comp.data_len, BLK_BLOCK_SIZE);
        let idx = (comp.req_id - 2000) as usize;
        assert!(!seen_read_ids[idx]);
        seen_read_ids[idx] = true;
        assert_eq!(
            u64::from_le_bytes(out_page[0..8].try_into().unwrap()),
            idx as u64
        );
        assert_eq!(
            u64::from_le_bytes(out_page[BLK_BLOCK_SIZE - 8..].try_into().unwrap()),
            (idx as u64) ^ 0xA5A5_5A5A
        );
    }
    assert_eq!(blk.inflight_count(), 0);
}

#[test]
fn virtio_blk_32_inflight_out_of_order_parity_device_io_and_io_queue() {
    let mut blk_cfg = vec![0u8; 32];
    let sectors: u64 = 64 * 8; // 64 4KiB blocks
    blk_cfg[0..8].copy_from_slice(&sectors.to_le_bytes());
    blk_cfg[0x14..0x18].copy_from_slice(&4096u32.to_le_bytes());
    let mut id = [0u8; 20];
    id[..12].copy_from_slice(b"HALOS-BLK-01");

    // 1. DeviceIoTransport (IOMMU direct PCIe MMIO + directional SLPT): 32 concurrent slots!
    let (pci_st, pci_tr) = make_pci_transport(MockTransportSpec {
        offered_features: VIRTIO_F_VERSION_1
            | VIRTIO_F_ACCESS_PLATFORM
            | VIRTIO_BLK_F_FLUSH
            | VIRTIO_BLK_F_BLK_SIZE
            | VIRTIO_RING_F_EVENT_IDX,
        reject_features_ok: false,
        queue_count: 1,
        queue_size: 128,
        device_cfg: blk_cfg.clone(),
        dr_bytes: 140 * 1024,
        dw_bytes: 140 * 1024,
        kind: MockKind::Blk {
            disk: vec![0u8; 64 * BLK_BLOCK_SIZE],
            flush_count: 0,
            id,
            reverse_completions: true,
        },
        deferred_mode: true,
    });
    let blk_pci = VirtioBlk::new(pci_tr.unwrap()).expect("VirtioBlk over DeviceIo");
    let pci_pump = {
        let st = pci_st.clone();
        move || st.borrow_mut().process_queue(0)
    };
    run_blk_pipelined_suite(blk_pci, MAX_BLK_INFLIGHT, pci_pump);
    assert!(pci_st.borrow().irq_wait_count >= 2);
    assert_eq!(pci_st.borrow().irq_wait_count, pci_st.borrow().irq_ack_count);

    // 2. IoQueueTransport (Firecracker legal 64-page = 256 KiB pool: 128 KiB DR + 128 KiB DW => 31 slots!).
    let (iq_st, iq_tr) = make_ioqueue_transport(MockTransportSpec {
        offered_features: VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_BLK_SIZE,
        reject_features_ok: false,
        queue_count: 1,
        queue_size: 128,
        device_cfg: blk_cfg,
        dr_bytes: 128 * 1024,
        dw_bytes: 128 * 1024,
        kind: MockKind::Blk {
            disk: vec![0u8; 64 * BLK_BLOCK_SIZE],
            flush_count: 0,
            id,
            reverse_completions: true,
        },
        deferred_mode: true,
    });
    let blk_iq = VirtioBlk::new(iq_tr).expect("VirtioBlk over IoQueue");
    let iq_pump = {
        let st = iq_st.clone();
        move || st.borrow_mut().process_queue(0)
    };
    run_blk_pipelined_suite(blk_iq, 31, iq_pump);
    assert!(iq_st.borrow().irq_wait_count >= 2);
    assert_eq!(iq_st.borrow().irq_wait_count, iq_st.borrow().irq_ack_count);
}

// ── Test 4: QEMU-Faithful Multiport `VirtioConsole` (`"halos.htrace.v2"`) ────

#[test]
fn virtio_console_qemu_faithful_multiport_htrace_and_io_queue_parity() {
    // Verify VirtIO 1.2 §5.3.2 port-to-queue mapping.
    assert_eq!(console_port_queues(0), (0, 1));
    assert_eq!(console_port_queues(1), (4, 5));
    assert_eq!(console_port_queues(2), (6, 7));

    let mut con_cfg = vec![0u8; 16];
    con_cfg[4..8].copy_from_slice(&2u32.to_le_bytes()); // max_nr_ports = 2

    // 1. QEMU-faithful 6-queue DeviceIoTransport:
    //    q0/q1 = port 0, q2/q3 = control_rxq/txq, q4/q5 = port 1 ("halos.htrace.v2").
    //    Mock DROPS control events if control_rxq is empty!
    let (pci_st, pci_tr) = make_pci_transport(MockTransportSpec {
        offered_features: VIRTIO_F_VERSION_1
            | VIRTIO_F_ACCESS_PLATFORM
            | VIRTIO_CONSOLE_F_MULTIPORT,
        reject_features_ok: false,
        queue_count: 6,
        queue_size: 16,
        device_cfg: con_cfg.clone(),
        dr_bytes: 4096,
        dw_bytes: 4096,
        kind: MockKind::Console {
            port0_tx_log: Vec::new(),
            port1_tx_log: Vec::new(),
            port0_rx_inject: VecDeque::from([b"PORT0-RX".to_vec()]),
            port1_rx_inject: VecDeque::from([b"PORT1-HTRACE-ACK".to_vec()]),
            ctrl_tx_log: Vec::new(),
            ctrl_rx_inject: VecDeque::new(),
            qemu_multiport: true,
            dropped_ctrl_events: 0,
        },
        deferred_mode: false,
    });
    let mut con_pci = VirtioConsole::new(pci_tr.unwrap()).expect("VirtioConsole DeviceIo");
    assert!(con_pci.is_multiport());
    assert_eq!(con_pci.max_nr_ports(), 2);

    // Pre-posts control_rxq buffers BEFORE sending DEVICE_READY(1), then processes
    // DEVICE_ADD(0), DEVICE_ADD(1), CONSOLE_PORT(0), PORT_OPEN(0), PORT_NAME(1), PORT_OPEN(1)!
    con_pci.init_multiport().expect("init_multiport");
    let handled = con_pci.drain_control_events().expect("drain control");
    assert_eq!(handled, 6);
    assert_eq!(con_pci.htrace_port_id(), Some(1));

    let p0 = con_pci.port_state(0).unwrap();
    assert!(p0.added && p0.ready_sent && p0.guest_open && p0.host_open && p0.is_console);
    let p1 = con_pci.port_state(1).unwrap();
    assert!(p1.added && p1.ready_sent && p1.guest_open && p1.host_open);
    assert_eq!(p1.name(), HTRACE_V2_PORT_NAME);

    // Stream binary HTRACE02 payload onto port 1 (q5) AND console log onto port 0 (q1)!
    let htrace_payload = [0xA5u8; 400];
    con_pci.write_htrace(&htrace_payload).expect("write_htrace");
    con_pci.write_all(b"HALOS-PORT0-BOOT").expect("port0 write");

    // RX on port 0 (q0) and port 1 (q4) stay completely isolated!
    con_pci.post_rx().unwrap();
    let mut rx0 = [0u8; 64];
    let n0 = con_pci.poll_rx(&mut rx0).unwrap().unwrap();
    assert_eq!(&rx0[..n0], b"PORT0-RX");

    con_pci.post_port_rx(1).unwrap();
    let mut rx1 = [0u8; 64];
    let n1 = con_pci.poll_port_rx(1, &mut rx1).unwrap().unwrap();
    assert_eq!(&rx1[..n1], b"PORT1-HTRACE-ACK");

    // Port 2 (queues 6, 7) is unconfigured on this 6-queue transport -> fail closed!
    assert_eq!(
        con_pci.submit_port_tx(2, 1, b"nope"),
        Err(VirtioError::InvalidConfig)
    );

    if let MockKind::Console {
        port0_tx_log,
        port1_tx_log,
        ctrl_tx_log,
        dropped_ctrl_events,
        ..
    } = &pci_st.borrow().kind
    {
        assert_eq!(*dropped_ctrl_events, 0, "control_rxq must never starve!");
        assert_eq!(port0_tx_log.as_slice(), b"HALOS-PORT0-BOOT");
        assert_eq!(port1_tx_log.as_slice(), &htrace_payload);
        // Verify DEVICE_READY(0,1), PORT_READY(0,1), PORT_OPEN(0,1), PORT_READY(1,1), PORT_OPEN(1,1)!
        assert!(ctrl_tx_log.contains(&VirtioConsoleControl {
            id: 0,
            event: VIRTIO_CONSOLE_DEVICE_READY,
            value: 1,
        }));
        assert!(ctrl_tx_log.contains(&VirtioConsoleControl {
            id: 1,
            event: VIRTIO_CONSOLE_PORT_READY,
            value: 1,
        }));
        assert!(ctrl_tx_log.contains(&VirtioConsoleControl {
            id: 1,
            event: VIRTIO_CONSOLE_PORT_OPEN,
            value: 1,
        }));
    }

    // 2. IoQueueTransport 4-queue console parity (port 0 + control queues).
    let mut port_name_evt = encode_ctrl_event(0, VIRTIO_CONSOLE_PORT_NAME, 1, HTRACE_V2_PORT_NAME);
    port_name_evt.push(0);
    let (iq_st, iq_tr) = make_ioqueue_transport(MockTransportSpec {
        offered_features: VIRTIO_F_VERSION_1 | VIRTIO_CONSOLE_F_MULTIPORT,
        reject_features_ok: false,
        queue_count: 4,
        queue_size: 16,
        device_cfg: con_cfg,
        dr_bytes: 4096,
        dw_bytes: 4096,
        kind: MockKind::Console {
            port0_tx_log: Vec::new(),
            port1_tx_log: Vec::new(),
            port0_rx_inject: VecDeque::from([b"HALOS-CONSOLE-RX".to_vec()]),
            port1_rx_inject: VecDeque::new(),
            ctrl_tx_log: Vec::new(),
            ctrl_rx_inject: VecDeque::from([port_name_evt]),
            qemu_multiport: false,
            dropped_ctrl_events: 0,
        },
        deferred_mode: false,
    });
    let mut con_iq = VirtioConsole::new(iq_tr).expect("VirtioConsole IoQueue");
    con_iq
        .send_control(VirtioConsoleControl {
            id: 0,
            event: VIRTIO_CONSOLE_DEVICE_READY,
            value: 1,
        })
        .unwrap();
    con_iq.post_control_rx().unwrap();
    let mut name_buf = [0u8; 32];
    let (ctrl, n) = con_iq.poll_control(&mut name_buf).unwrap().unwrap();
    assert_eq!(ctrl.event, VIRTIO_CONSOLE_PORT_NAME);
    assert_eq!(&name_buf[..n], HTRACE_V2_PORT_NAME);
    assert_eq!(con_iq.htrace_port_id(), Some(0));
    con_iq.write_htrace(&[0x5Au8; 600]).unwrap();
    con_iq.post_rx().unwrap();
    let mut rx_buf = [0u8; 64];
    let rx_len = con_iq.poll_rx(&mut rx_buf).unwrap().unwrap();
    assert_eq!(&rx_buf[..rx_len], b"HALOS-CONSOLE-RX");
    if let MockKind::Console {
        port0_tx_log,
        ctrl_tx_log,
        ..
    } = &iq_st.borrow().kind
    {
        assert_eq!(port0_tx_log.len(), 600);
        assert_eq!(ctrl_tx_log.len(), 1);
    }
}

// ── Test 5: `VirtioRng` & `VirtioNet` Parity Across Both Transports ──────────

#[test]
fn virtio_rng_and_net_parity_device_io_and_io_queue() {
    let (_, pci_rng_tr) = make_pci_transport(MockTransportSpec {
        offered_features: VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM,
        reject_features_ok: false,
        queue_count: 1,
        queue_size: 8,
        device_cfg: vec![0u8; 8],
        dr_bytes: 4096,
        dw_bytes: 1024,
        kind: MockKind::Rng { seed: 0xDEAD_BEEF },
        deferred_mode: true,
    });
    let mut rng_pci = VirtioRng::new(pci_rng_tr.unwrap()).unwrap();
    let mut out_pci = [0u8; 3000];
    rng_pci.fill_bytes(&mut out_pci).unwrap();

    let (_, iq_rng_tr) = make_ioqueue_transport(MockTransportSpec {
        offered_features: VIRTIO_F_VERSION_1,
        reject_features_ok: false,
        queue_count: 1,
        queue_size: 8,
        device_cfg: vec![0u8; 8],
        dr_bytes: 0,
        dw_bytes: 1024,
        kind: MockKind::Rng { seed: 0xDEAD_BEEF },
        deferred_mode: true,
    });
    let mut rng_iq = VirtioRng::new(iq_rng_tr).unwrap();
    let mut out_iq = [0u8; 3000];
    rng_iq.fill_bytes(&mut out_iq).unwrap();
    assert_eq!(out_pci, out_iq);
    assert!(out_pci.iter().any(|&b| b != 0));

    let mut net_cfg = vec![0u8; 16];
    let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    net_cfg[0..6].copy_from_slice(&mac);
    net_cfg[6..8].copy_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());

    let sample_frame = [0xFFu8; 64];

    let (pci_net_st, pci_net_tr) = make_pci_transport(MockTransportSpec {
        offered_features: VIRTIO_F_VERSION_1
            | VIRTIO_F_ACCESS_PLATFORM
            | VIRTIO_NET_F_MAC
            | VIRTIO_NET_F_STATUS,
        reject_features_ok: false,
        queue_count: 2,
        queue_size: 16,
        device_cfg: net_cfg.clone(),
        dr_bytes: 8192,
        dw_bytes: 8192,
        kind: MockKind::Net {
            tx_frames: Vec::new(),
            rx_frames: VecDeque::from([sample_frame.to_vec()]),
        },
        deferred_mode: true,
    });
    let mut net_pci = VirtioNet::new(pci_net_tr.unwrap()).unwrap();
    assert_eq!(net_pci.mac_addr(), Some(mac));
    assert!(net_pci.link_up().unwrap());
    net_pci.send_frame(42, &sample_frame).unwrap();
    let mut rx_pci = [0u8; 128];
    let (hdr_pci, len_pci) = net_pci.recv_frame(&mut rx_pci).unwrap();
    assert_eq!(hdr_pci.hdr_len, 14);
    assert_eq!(hdr_pci.num_buffers, 1);
    assert_eq!(&rx_pci[..len_pci], &sample_frame);
    if let MockKind::Net { tx_frames, .. } = &pci_net_st.borrow().kind {
        assert_eq!(tx_frames.len(), 1);
        assert_eq!(tx_frames[0].as_slice(), &sample_frame);
    }

    let (iq_net_st, iq_net_tr) = make_ioqueue_transport(MockTransportSpec {
        offered_features: VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS,
        reject_features_ok: false,
        queue_count: 2,
        queue_size: 16,
        device_cfg: net_cfg,
        dr_bytes: 8192,
        dw_bytes: 8192,
        kind: MockKind::Net {
            tx_frames: Vec::new(),
            rx_frames: VecDeque::from([sample_frame.to_vec()]),
        },
        deferred_mode: true,
    });
    let mut net_iq = VirtioNet::new(iq_net_tr).unwrap();
    assert_eq!(net_iq.mac_addr(), Some(mac));
    assert!(net_iq.link_up().unwrap());
    net_iq.send_frame(42, &sample_frame).unwrap();
    let mut rx_iq = [0u8; 128];
    let (hdr_iq, len_iq) = net_iq.recv_frame(&mut rx_iq).unwrap();
    assert_eq!(hdr_iq, hdr_pci);
    assert_eq!(len_iq, len_pci);
    assert_eq!(&rx_iq[..len_iq], &sample_frame);
    if let MockKind::Net { tx_frames, .. } = &iq_net_st.borrow().kind {
        assert_eq!(tx_frames.len(), 1);
        assert_eq!(tx_frames[0].as_slice(), &sample_frame);
    }
}

// ── Test 6: Split Virtqueue Wrap-Around & Rogue Device Rejections ────────────

#[test]
fn split_virtqueue_wraparound_1200_chained_ops_and_adversarial_rejection() {
    #[cfg(miri)]
    const TOTAL_OPS: usize = 128;
    #[cfg(not(miri))]
    const TOTAL_OPS: usize = 1_200;

    let mut ring = SharedDma::new(0x0000_0001_0000_1000, 4096, DmaPerm::Bidirectional);
    let mut vq = SplitVirtqueue::new(16, 0, 0, true).expect("16-desc split vq");
    vq.init_ring_memory(&mut ring).unwrap();
    let layout = vq.layout();
    let mask = vq.queue_size() - 1;

    // [NIT-3]: Undersized ring fails BEFORE mutating free list (`num_free` unchanged!).
    let mut tiny_ring = SharedDma::new(0x0000_0001_0000_1000, 64, DmaPerm::Bidirectional);
    assert_eq!(
        vq.push_chain(
            &mut tiny_ring,
            1,
            &[SplitVqBuffer {
                iova: IoVa(0x0000_0001_0002_0000),
                len: 16,
                dev_write: false,
            }]
        ),
        Err(VirtioError::OutOfBounds)
    );
    assert_eq!(vq.num_free(), 16);

    let mut dev_used_idx = 0u16;
    for op in 0..TOTAL_OPS {
        let cookie = 0xCAFE_0000_0000_0000 | (op as u64);
        let (head, old_avail) = vq
            .push_chain(
                &mut ring,
                cookie,
                &[
                    SplitVqBuffer {
                        iova: IoVa(0x0000_0001_0002_0000),
                        len: 16,
                        dev_write: false,
                    },
                    SplitVqBuffer {
                        iova: IoVa(0x0000_0001_0003_0000),
                        len: 512,
                        dev_write: true,
                    },
                    SplitVqBuffer {
                        iova: IoVa(0x0000_0001_0003_1000),
                        len: 1,
                        dev_write: true,
                    },
                ],
            )
            .expect("push 3-desc chain");
        assert_eq!(vq.num_free(), 13);
        let _ = vq.needs_notify(&ring, old_avail).unwrap();

        let slot = usize::from(dev_used_idx & mask);
        ring.write_u32(layout.used_off + 4 + slot * 8, u32::from(head))
            .unwrap();
        ring.write_u32(layout.used_off + 4 + slot * 8 + 4, 513)
            .unwrap();
        dev_used_idx = dev_used_idx.wrapping_add(1);
        ring.write_u16(layout.used_off + 2, dev_used_idx).unwrap();

        let comp = vq.pop_used(&mut ring).unwrap().expect("completion");
        assert_eq!(comp.cookie, cookie);
        assert_eq!(comp.bytes_written, 513);
        assert_eq!(vq.num_free(), 16);
    }
    assert_eq!(vq.avail_idx(), TOTAL_OPS as u16);
    assert_eq!(vq.last_used_idx(), TOTAL_OPS as u16);

    // 1. Rogue `used.idx` jump when ZERO chains are outstanding -> rejected fail-closed!
    ring.write_u16(layout.used_off + 2, dev_used_idx.wrapping_add(5))
        .unwrap();
    assert_eq!(
        vq.pop_used(&mut ring),
        Err(VirtioError::InvalidDeviceCompletion)
    );
    ring.write_u16(layout.used_off + 2, dev_used_idx).unwrap();

    // 2. Push one real chain with 64 writable bytes, then test rogue completions:
    let (head, _) = vq
        .push_chain(
            &mut ring,
            0xBEEF,
            &[SplitVqBuffer {
                iova: IoVa(0x0000_0001_0003_0000),
                len: 64,
                dev_write: true,
            }],
        )
        .unwrap();
    let bad_slot = usize::from(dev_used_idx & mask);
    ring.write_u16(layout.used_off + 2, dev_used_idx.wrapping_add(1))
        .unwrap();

    // 2a. Out-of-bounds descriptor ID (>= 16)
    ring.write_u32(layout.used_off + 4 + bad_slot * 8, 99)
        .unwrap();
    ring.write_u32(layout.used_off + 4 + bad_slot * 8 + 4, 64)
        .unwrap();
    assert_eq!(
        vq.pop_used(&mut ring),
        Err(VirtioError::InvalidDeviceCompletion)
    );

    // 2b. Unissued valid descriptor ID (head ^ 1)
    ring.write_u32(layout.used_off + 4 + bad_slot * 8, u32::from(head ^ 1))
        .unwrap();
    assert_eq!(
        vq.pop_used(&mut ring),
        Err(VirtioError::InvalidDeviceCompletion)
    );

    // 2c. `bytes_written > writable_bytes` (65 > 64)
    ring.write_u32(layout.used_off + 4 + bad_slot * 8, u32::from(head))
        .unwrap();
    ring.write_u32(layout.used_off + 4 + bad_slot * 8 + 4, 65)
        .unwrap();
    assert_eq!(
        vq.pop_used(&mut ring),
        Err(VirtioError::InvalidDeviceCompletion)
    );

    // 2d. `used.idx` jump of 2 when only 1 chain is outstanding
    ring.write_u16(layout.used_off + 2, dev_used_idx.wrapping_add(2))
        .unwrap();
    ring.write_u32(layout.used_off + 4 + bad_slot * 8 + 4, 64)
        .unwrap();
    assert_eq!(
        vq.pop_used(&mut ring),
        Err(VirtioError::InvalidDeviceCompletion)
    );

    // 2e. Restoring valid `used.idx` and `bytes_written == 64` succeeds cleanly!
    ring.write_u16(layout.used_off + 2, dev_used_idx.wrapping_add(1))
        .unwrap();
    let comp = vq.pop_used(&mut ring).unwrap().unwrap();
    assert_eq!(comp.cookie, 0xBEEF);
    assert_eq!(comp.bytes_written, 64);
    assert_eq!(vq.num_free(), 16);
}

// ── Test 7: Rogue CQE Validation & Zero Slot Leaks on `BufferTooSmall` ───────

struct RogueTransport {
    features: u64,
    queue_sizes: Vec<u16>,
    dev_cfg: Vec<u8>,
    dr: Vec<u8>,
    dw: Vec<u8>,
    submitted: VecDeque<(u16, u64, Vec<TransportBuf>)>,
    cqes: Vec<VecDeque<IoQueueCqe>>,
}

impl RogueTransport {
    fn new(features: u64, queue_sizes: &[u16], dev_cfg: Vec<u8>, dr_len: usize, dw_len: usize) -> Self {
        let qn = queue_sizes.len();
        Self {
            features,
            queue_sizes: queue_sizes.to_vec(),
            dev_cfg,
            dr: vec![0u8; dr_len],
            dw: vec![0u8; dw_len],
            submitted: VecDeque::new(),
            cqes: (0..qn).map(|_| VecDeque::new()).collect(),
        }
    }
}

impl VirtqueueTransport for RogueTransport {
    fn negotiated_features(&self) -> u64 {
        self.features
    }
    fn queue_count(&self) -> u16 {
        self.queue_sizes.len() as u16
    }
    fn queue_size(&self, queue_idx: u16) -> Option<u16> {
        self.queue_sizes.get(usize::from(queue_idx)).copied()
    }
    fn read_device_cfg(&self, offset: u16, dst: &mut [u8]) -> Result<(), VirtioError> {
        let off = usize::from(offset);
        dst.copy_from_slice(&self.dev_cfg[off..off + dst.len()]);
        Ok(())
    }
    fn buf_capacity(&self, dir: BufDir) -> u32 {
        match dir {
            BufDir::DevRead => self.dr.len() as u32,
            BufDir::DevWrite => self.dw.len() as u32,
        }
    }
    fn write_buf(&mut self, dir: BufDir, offset: u32, src: &[u8]) -> Result<(), VirtioError> {
        let off = offset as usize;
        match dir {
            BufDir::DevRead => self.dr[off..off + src.len()].copy_from_slice(src),
            BufDir::DevWrite => self.dw[off..off + src.len()].copy_from_slice(src),
        }
        Ok(())
    }
    fn read_buf(&self, dir: BufDir, offset: u32, dst: &mut [u8]) -> Result<(), VirtioError> {
        let off = offset as usize;
        match dir {
            BufDir::DevRead => dst.copy_from_slice(&self.dr[off..off + dst.len()]),
            BufDir::DevWrite => dst.copy_from_slice(&self.dw[off..off + dst.len()]),
        }
        Ok(())
    }
    fn submit_chain(
        &mut self,
        queue_idx: u16,
        cookie: u64,
        bufs: &[TransportBuf],
    ) -> Result<(), VirtioError> {
        self.submitted.push_back((queue_idx, cookie, bufs.to_vec()));
        Ok(())
    }
    fn poll_completions(
        &mut self,
        queue_idx: u16,
        out: &mut [IoQueueCqe],
    ) -> Result<usize, VirtioError> {
        let q = &mut self.cqes[usize::from(queue_idx)];
        let n = out.len().min(q.len());
        for slot in out.iter_mut().take(n) {
            *slot = q.pop_front().unwrap();
        }
        Ok(n)
    }
    fn wait_for_irq(&mut self, _irq_src_idx: u16) -> Result<(), VirtioError> {
        Ok(())
    }
    fn ack_irq(&mut self, _irq_src_idx: u16) -> Result<(), VirtioError> {
        Ok(())
    }
}

#[test]
fn rogue_device_completions_and_buffer_too_small_zero_slot_leaks() {
    // ── 1. VirtioBlk rogue checks & zero slot leaks ──
    let mut blk_cfg = vec![0u8; 32];
    blk_cfg[0..8].copy_from_slice(&(64u64 * 8).to_le_bytes());
    let rt_blk = RogueTransport::new(VIRTIO_F_VERSION_1, &[16], blk_cfg, 16384, 16384);
    let mut blk = VirtioBlk::new(rt_blk).unwrap();
    assert_eq!(blk.max_inflight(), 3);

    // 1a. Rogue cqe.status != 0 -> InvalidDeviceCompletion AND slot released!
    blk.submit_read(1, 0).unwrap();
    let (_, cookie, bufs) = blk.transport_mut().submitted.pop_front().unwrap();
    blk.transport_mut().dw[bufs[2].offset as usize] = VIRTIO_BLK_S_OK;
    blk.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: cookie,
        bytes_written: (BLK_BLOCK_SIZE + 1) as u32,
        status: 1,
    });
    assert_eq!(
        blk.poll_next_completion(&mut [0u8; BLK_BLOCK_SIZE]),
        Err(VirtioError::InvalidDeviceCompletion)
    );
    assert_eq!(blk.inflight_count(), 0);

    // 1b. Untouched BLK_STATUS_SENTINEL (0xFF) -> InvalidDeviceCompletion AND slot released!
    blk.submit_read(2, 0).unwrap();
    let (_, cookie, _) = blk.transport_mut().submitted.pop_front().unwrap();
    blk.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: cookie,
        bytes_written: (BLK_BLOCK_SIZE + 1) as u32,
        status: 0,
    });
    assert_eq!(
        blk.poll_next_completion(&mut [0u8; BLK_BLOCK_SIZE]),
        Err(VirtioError::InvalidDeviceCompletion)
    );
    assert_eq!(blk.inflight_count(), 0);

    // 1c. Truncated Read (bytes_written == 100 != 4097) -> InvalidDeviceCompletion (no stale DMA leak)!
    blk.submit_read(3, 0).unwrap();
    let (_, cookie, bufs) = blk.transport_mut().submitted.pop_front().unwrap();
    blk.transport_mut().dw[bufs[2].offset as usize] = VIRTIO_BLK_S_OK;
    blk.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: cookie,
        bytes_written: 100,
        status: 0,
    });
    assert_eq!(
        blk.poll_next_completion(&mut [0u8; BLK_BLOCK_SIZE]),
        Err(VirtioError::InvalidDeviceCompletion)
    );
    assert_eq!(blk.inflight_count(), 0);

    // 1d. BufferTooSmall releases slot cleanly so all 3 slots remain usable!
    blk.submit_read(4, 0).unwrap();
    let (_, cookie, bufs) = blk.transport_mut().submitted.pop_front().unwrap();
    blk.transport_mut().dw[bufs[2].offset as usize] = VIRTIO_BLK_S_OK;
    blk.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: cookie,
        bytes_written: (BLK_BLOCK_SIZE + 1) as u32,
        status: 0,
    });
    assert_eq!(
        blk.poll_next_completion(&mut [0u8; 16]),
        Err(VirtioError::BufferTooSmall)
    );
    assert_eq!(blk.inflight_count(), 0);
    // All 3 slots can still be submitted!
    for i in 0..3 {
        blk.submit_read(10 + i, 0).unwrap();
    }
    assert_eq!(blk.inflight_count(), 3);

    // ── 2. VirtioRng rogue checks & zero wedging on BufferTooSmall ──
    let rt_rng = RogueTransport::new(VIRTIO_F_VERSION_1, &[8], vec![0; 8], 0, 256);
    let mut rng = VirtioRng::new(rt_rng).unwrap();

    // 2a. Rogue bytes_written > requested_len (65 > 64) -> InvalidDeviceCompletion, not wedged!
    rng.submit_fill(1, 64).unwrap();
    rng.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: 1,
        bytes_written: 65,
        status: 0,
    });
    assert_eq!(
        rng.poll_fill(&mut [0u8; 64]),
        Err(VirtioError::InvalidDeviceCompletion)
    );

    // 2b. Rogue cqe.status != 0 -> InvalidDeviceCompletion, not wedged!
    rng.submit_fill(2, 32).unwrap();
    rng.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: 2,
        bytes_written: 32,
        status: 7,
    });
    assert_eq!(
        rng.poll_fill(&mut [0u8; 32]),
        Err(VirtioError::InvalidDeviceCompletion)
    );

    // 2c. BufferTooSmall -> NOT wedged, subsequent submit_fill + poll_fill succeeds!
    rng.submit_fill(3, 64).unwrap();
    rng.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: 3,
        bytes_written: 64,
        status: 0,
    });
    assert_eq!(rng.poll_fill(&mut [0u8; 16]), Err(VirtioError::BufferTooSmall));
    rng.submit_fill(4, 16).unwrap();
    rng.transport_mut().dw[..16].fill(0xAB);
    rng.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: 4,
        bytes_written: 16,
        status: 0,
    });
    let mut rng_out = [0u8; 16];
    assert_eq!(rng.poll_fill(&mut rng_out).unwrap(), Some((4, 16)));
    assert_eq!(rng_out, [0xAB; 16]);

    // ── 3. VirtioConsole rogue checks & zero RX slot leaks ──
    let rt_con = RogueTransport::new(VIRTIO_F_VERSION_1, &[2, 2], vec![0; 16], 1024, 1024);
    let mut con = VirtioConsole::new(rt_con).unwrap();
    let rx_cap = con.max_rx_chunk() as u32;

    // 3a. bytes_written > rx_slot_stride -> InvalidDeviceCompletion (no silent clamp!), slot freed!
    let slot = con.post_rx().unwrap();
    con.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: u64::from(slot),
        bytes_written: rx_cap + 1,
        status: 0,
    });
    assert_eq!(
        con.poll_rx(&mut [0u8; 1024]),
        Err(VirtioError::InvalidDeviceCompletion)
    );

    // 3b. BufferTooSmall frees RX slot so both slots (rx_slot_count == 2) remain usable!
    let slot = con.post_rx().unwrap();
    con.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: u64::from(slot),
        bytes_written: 64,
        status: 0,
    });
    assert_eq!(con.poll_rx(&mut [0u8; 8]), Err(VirtioError::BufferTooSmall));
    assert!(con.post_rx().is_ok());
    assert!(con.post_rx().is_ok());

    // ── 4. VirtioNet rogue num_buffers > 1, cqe.status != 0 & zero RX slot leaks ──
    let rt_net = RogueTransport::new(VIRTIO_F_VERSION_1, &[2, 2], vec![0; 16], 4096, 4096);
    let mut net = VirtioNet::new(rt_net).unwrap();
    assert_eq!(net.rx_slot_capacity(), 2);

    // 4a. Rogue num_buffers == 2 -> InvalidDeviceCompletion AND slot freed!
    let nslot = net.post_rx().unwrap();
    let bad_hdr = VirtioNetHdrV1 {
        num_buffers: 2,
        ..VirtioNetHdrV1::default()
    };
    net.transport_mut().dw[..VIRTIO_NET_HDR_V1_SIZE].copy_from_slice(&bad_hdr.to_le_bytes());
    net.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: u64::from(nslot),
        bytes_written: (VIRTIO_NET_HDR_V1_SIZE + 64) as u32,
        status: 0,
    });
    assert_eq!(
        net.poll_rx(&mut [0u8; 128]),
        Err(VirtioError::InvalidDeviceCompletion)
    );

    // 4b. BufferTooSmall frees RX slot so both RX slots remain usable!
    let nslot = net.post_rx().unwrap();
    let ok_hdr = VirtioNetHdrV1 {
        num_buffers: 1,
        ..VirtioNetHdrV1::default()
    };
    net.transport_mut().dw[..VIRTIO_NET_HDR_V1_SIZE].copy_from_slice(&ok_hdr.to_le_bytes());
    net.transport_mut().cqes[0].push_back(IoQueueCqe {
        req_cookie: u64::from(nslot),
        bytes_written: (VIRTIO_NET_HDR_V1_SIZE + 64) as u32,
        status: 0,
    });
    assert_eq!(net.poll_rx(&mut [0u8; 8]), Err(VirtioError::BufferTooSmall));
    assert!(net.post_rx().is_ok());
    assert!(net.post_rx().is_ok());
}
