//! Unified `#![forbid(unsafe_code)]` `VirtIO` 1.2 Console Driver (`0x1AF4:0x1043`,
//! `VirtIO 1.2 §5.3`, `IOMMU-IO-SPEC-v0_6_0.md §7.2`).
//!
//! Supports both single-port mode (`receiveq0 = q0`, `transmitq0 = q1`) and
//! full QEMU-faithful `VIRTIO_CONSOLE_F_MULTIPORT` control framing
//! (`control_rxq = q2`, `control_txq = q3`, port `n >= 1` queues
//! `(2 * (n + 1), 2 * (n + 1) + 1)`) for binding `"halos.htrace.v2"` binary
//! `HTRACE02` streaming in `v0.6-M6`.

use halos_abi::IoQueueCqe;

use crate::transport::{BufDir, TransportBuf, VirtioError, VirtqueueTransport};

// ── VirtIO 1.2 Console Feature Bits (§5.3.3) ──

pub const VIRTIO_CONSOLE_F_SIZE: u64 = 1 << 0;
pub const VIRTIO_CONSOLE_F_MULTIPORT: u64 = 1 << 1;
pub const VIRTIO_CONSOLE_F_EMERG_WRITE: u64 = 1 << 2;

// ── VirtIO 1.2 Console Multiport Control Events (§5.3.6.2) ──

pub const VIRTIO_CONSOLE_DEVICE_READY: u16 = 0;
pub const VIRTIO_CONSOLE_DEVICE_ADD: u16 = 1;
pub const VIRTIO_CONSOLE_DEVICE_REMOVE: u16 = 2;
pub const VIRTIO_CONSOLE_PORT_READY: u16 = 3;
pub const VIRTIO_CONSOLE_CONSOLE_PORT: u16 = 4;
pub const VIRTIO_CONSOLE_RESIZE: u16 = 5;
pub const VIRTIO_CONSOLE_PORT_OPEN: u16 = 6;
pub const VIRTIO_CONSOLE_PORT_NAME: u16 = 7;

/// Canonical HALOS v0.6.0 `HTRACE02` multiport name (`IOMMU-IO-SPEC §7.2`, `HTRACE-SPEC §6`).
pub const HTRACE_V2_PORT_NAME: &[u8] = b"halos.htrace.v2";

/// Queue indices for port 0 and multiport control (`VirtIO 1.2 §5.3.2`).
pub const CONSOLE_RXQ: u16 = 0;
pub const CONSOLE_TXQ: u16 = 1;
pub const CONSOLE_CTRL_RXQ: u16 = 2;
pub const CONSOLE_CTRL_TXQ: u16 = 3;

/// Maximum tracked multiport console ports (port 0 = `(0,1)`, ctrl = `(2,3)`,
/// port 1 = `(4,5)`, port 2 = `(6,7)` on an 8-queue `PCIe` transport).
pub const MAX_CONSOLE_PORTS: usize = 4;

const CTRL_MSG_SIZE: usize = 8;
const CTRL_MSG_SIZE_U32: u32 = 8;
const CTRL_TX_RESERVED: u32 = 64;
const CTRL_RX_SLOTS: usize = 8;
const CTRL_RX_SLOTS_U32: u32 = 8;
const CTRL_RX_SLOT_SIZE: u32 = 128;
const CTRL_RX_RESERVED: u32 = CTRL_RX_SLOTS_U32 * CTRL_RX_SLOT_SIZE;
const MAX_CONSOLE_SLOTS: usize = 16;
const MAX_PORT_NAME_BYTES: usize = 48;

/// Compute `VirtIO` 1.2 §5.3.2 `(receiveq, transmitq)` queue indices for `port_id`.
///
/// - Port `0`: `(0, 1)` (queues `2` and `3` are `control_rxq` and `control_txq`)
/// - Port `n >= 1`: `(2 * (n + 1), 2 * (n + 1) + 1)` (e.g. port `1` -> `(4, 5)`)
#[inline]
pub const fn console_port_queues(port_id: u32) -> (u16, u16) {
    if port_id == 0 {
        (CONSOLE_RXQ, CONSOLE_TXQ)
    } else if port_id <= 0x3FFF {
        let le = port_id.to_le_bytes();
        let rx = (u16::from_le_bytes([le[0], le[1]]) + 1) * 2;
        (rx, rx + 1)
    } else {
        (u16::MAX, u16::MAX)
    }
}

/// 8-byte little-endian `virtio_console_control` message (`VirtIO 1.2 §5.3.6.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct VirtioConsoleControl {
    pub id: u32,
    pub event: u16,
    pub value: u16,
}

impl VirtioConsoleControl {
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; CTRL_MSG_SIZE] {
        let id = self.id.to_le_bytes();
        let ev = self.event.to_le_bytes();
        let val = self.value.to_le_bytes();
        [id[0], id[1], id[2], id[3], ev[0], ev[1], val[0], val[1]]
    }

    #[inline]
    pub const fn from_le_bytes(b: [u8; CTRL_MSG_SIZE]) -> Self {
        Self {
            id: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            event: u16::from_le_bytes([b[4], b[5]]),
            value: u16::from_le_bytes([b[6], b[7]]),
        }
    }
}

const PORT_FLAG_ADDED: u8 = 1 << 0;
const PORT_FLAG_READY_SENT: u8 = 1 << 1;
const PORT_FLAG_HOST_OPEN: u8 = 1 << 2;
const PORT_FLAG_GUEST_OPEN: u8 = 1 << 3;
const PORT_FLAG_IS_CONSOLE: u8 = 1 << 4;

/// Per-port `VirtIO` 1.2 multiport lifecycle & name state tracked by [`VirtioConsole`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ConsolePortState {
    flags: u8,
    pub name_len: u8,
    pub name: [u8; MAX_PORT_NAME_BYTES],
}

impl ConsolePortState {
    const EMPTY: Self = Self {
        flags: 0,
        name_len: 0,
        name: [0; MAX_PORT_NAME_BYTES],
    };

    /// Whether the device has announced this port via `DEVICE_ADD`.
    #[inline]
    pub const fn is_added(&self) -> bool {
        (self.flags & PORT_FLAG_ADDED) != 0
    }

    /// Whether the driver has replied with `PORT_READY`.
    #[inline]
    pub const fn ready_sent(&self) -> bool {
        (self.flags & PORT_FLAG_READY_SENT) != 0
    }

    /// Whether the host side currently reports the port open.
    #[inline]
    pub const fn host_open(&self) -> bool {
        (self.flags & PORT_FLAG_HOST_OPEN) != 0
    }

    /// Whether the guest driver has opened this port.
    #[inline]
    pub const fn guest_open(&self) -> bool {
        (self.flags & PORT_FLAG_GUEST_OPEN) != 0
    }

    /// Whether this port is marked as a console port.
    #[inline]
    pub const fn is_console(&self) -> bool {
        (self.flags & PORT_FLAG_IS_CONSOLE) != 0
    }

    /// Borrow the discovered port name bytes (without trailing NUL).
    #[inline]
    pub fn name(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len)]
    }
}

/// Transport-agnostic `VirtIO` 1.2 Console driver (`DeviceIo` & `IoQueue`).
#[derive(Debug)]
pub struct VirtioConsole<T: VirtqueueTransport> {
    transport: T,
    multiport: bool,
    max_nr_ports: u32,
    tx_data_base: u32,
    rx_data_base: u32,
    tx_slot_count: usize,
    tx_slot_stride: u32,
    tx_in_use: [bool; MAX_CONSOLE_SLOTS],
    tx_slot_queue: [u16; MAX_CONSOLE_SLOTS],
    tx_cookies: [u64; MAX_CONSOLE_SLOTS],
    rx_slot_count: usize,
    rx_slot_stride: u32,
    rx_in_use: [bool; MAX_CONSOLE_SLOTS],
    rx_slot_queue: [u16; MAX_CONSOLE_SLOTS],
    ctrl_rx_slot_count: usize,
    ctrl_rx_in_use: [bool; CTRL_RX_SLOTS],
    ctrl_tx_seq: u64,
    ports: [ConsolePortState; MAX_CONSOLE_PORTS],
    htrace_port_id: Option<u32>,
}

impl<T: VirtqueueTransport> VirtioConsole<T> {
    /// Initialize a [`VirtioConsole`] driver over an already-initialized
    /// [`VirtqueueTransport`].
    ///
    /// Requires at least 2 queues (`receiveq0`, `transmitq0`), or at least 4
    /// queues (`0..4`, plus `(4,5)` for port 1, etc.) when `VIRTIO_CONSOLE_F_MULTIPORT`
    /// was negotiated.
    pub fn new(transport: T) -> Result<Self, VirtioError> {
        let recv_qsz = transport
            .queue_size(CONSOLE_RXQ)
            .ok_or(VirtioError::InvalidConfig)?;
        let send_qsz = transport
            .queue_size(CONSOLE_TXQ)
            .ok_or(VirtioError::InvalidConfig)?;

        let features = transport.negotiated_features();
        let ctrl_recv_qsz = transport.queue_size(CONSOLE_CTRL_RXQ);
        let ctrl_send_qsz = transport.queue_size(CONSOLE_CTRL_TXQ);
        let multiport = (features & VIRTIO_CONSOLE_F_MULTIPORT) != 0
            && ctrl_recv_qsz.is_some()
            && ctrl_send_qsz.is_some();

        let max_nr_ports = if multiport {
            let mut raw = [0u8; 4];
            transport.read_device_cfg(0x04, &mut raw)?;
            u32::from_le_bytes(raw).max(1)
        } else {
            1
        };

        let tx_data_base = if multiport { CTRL_TX_RESERVED } else { 0 };
        let rx_data_base = if multiport { CTRL_RX_RESERVED } else { 0 };

        let dev_read_cap = transport.buf_capacity(BufDir::DevRead);
        let dev_write_cap = transport.buf_capacity(BufDir::DevWrite);
        if dev_read_cap <= tx_data_base || dev_write_cap <= rx_data_base {
            return Err(VirtioError::BufferTooSmall);
        }

        let send_usable = dev_read_cap - tx_data_base;
        let recv_usable = dev_write_cap - rx_data_base;
        let tx_slot_count = MAX_CONSOLE_SLOTS.min(usize::from(send_qsz));
        let rx_slot_count = MAX_CONSOLE_SLOTS.min(usize::from(recv_qsz));
        let tx_slot_count_u32 = u32::try_from(tx_slot_count).map_err(|_| VirtioError::InvalidConfig)?;
        let rx_slot_count_u32 = u32::try_from(rx_slot_count).map_err(|_| VirtioError::InvalidConfig)?;
        let tx_slot_stride = send_usable / tx_slot_count_u32;
        let rx_slot_stride = recv_usable / rx_slot_count_u32;
        if tx_slot_stride == 0 || rx_slot_stride == 0 {
            return Err(VirtioError::BufferTooSmall);
        }

        let ctrl_rx_slot_count = if multiport {
            CTRL_RX_SLOTS.min(usize::from(ctrl_recv_qsz.unwrap_or(0)))
        } else {
            0
        };

        Ok(Self {
            transport,
            multiport,
            max_nr_ports,
            tx_data_base,
            rx_data_base,
            tx_slot_count,
            tx_slot_stride,
            tx_in_use: [false; MAX_CONSOLE_SLOTS],
            tx_slot_queue: [0; MAX_CONSOLE_SLOTS],
            tx_cookies: [0; MAX_CONSOLE_SLOTS],
            rx_slot_count,
            rx_slot_stride,
            rx_in_use: [false; MAX_CONSOLE_SLOTS],
            rx_slot_queue: [0; MAX_CONSOLE_SLOTS],
            ctrl_rx_slot_count,
            ctrl_rx_in_use: [false; CTRL_RX_SLOTS],
            ctrl_tx_seq: 1,
            ports: [ConsolePortState::EMPTY; MAX_CONSOLE_PORTS],
            // Single-port console (`!multiport`, e.g., Cloud Hypervisor `--console file=...,iommu=virtio`)
            // dedicates port 0 as the HTrace stream sink while keeping `ports[0].is_added() == false`
            // so `QueryPorts` `aux` bit 29 stays 0. Multiport mode (`QEMU`) still requires explicit
            // `"halos.htrace.v2"` `PORT_NAME` discovery (`QA-037 §4`).
            htrace_port_id: if multiport { None } else { Some(0) },
        })
    }

    #[inline]
    pub const fn is_multiport(&self) -> bool {
        self.multiport
    }

    #[inline]
    pub const fn max_nr_ports(&self) -> u32 {
        self.max_nr_ports
    }

    #[inline]
    pub const fn max_tx_chunk(&self) -> usize {
        self.tx_slot_stride as usize
    }

    #[inline]
    pub const fn max_rx_chunk(&self) -> usize {
        self.rx_slot_stride as usize
    }

    #[inline]
    pub const fn htrace_port_id(&self) -> Option<u32> {
        self.htrace_port_id
    }

    /// Inspect tracked multiport state for `port_id`, if within [`MAX_CONSOLE_PORTS`].
    #[inline]
    pub fn port_state(&self, port_id: u32) -> Option<&ConsolePortState> {
        self.ports.get(port_id as usize)
    }

    #[inline]
    pub fn transport(&self) -> &T {
        &self.transport
    }

    #[inline]
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    #[inline]
    fn tx_offset(&self, slot: usize) -> u32 {
        self.tx_data_base + u32::try_from(slot).unwrap_or(0) * self.tx_slot_stride
    }

    #[inline]
    fn rx_offset(&self, slot: usize) -> u32 {
        self.rx_data_base + u32::try_from(slot).unwrap_or(0) * self.rx_slot_stride
    }

    #[inline]
    fn ctrl_rx_offset(slot: usize) -> u32 {
        u32::try_from(slot).unwrap_or(0) * CTRL_RX_SLOT_SIZE
    }

    fn require_port_txq(&self, port_id: u32) -> Result<u16, VirtioError> {
        let (_rxq, txq) = console_port_queues(port_id);
        if self.transport.queue_size(txq).is_none() {
            return Err(VirtioError::InvalidConfig);
        }
        Ok(txq)
    }

    fn require_port_rxq(&self, port_id: u32) -> Result<u16, VirtioError> {
        let (rxq, _txq) = console_port_queues(port_id);
        if self.transport.queue_size(rxq).is_none() {
            return Err(VirtioError::InvalidConfig);
        }
        Ok(rxq)
    }

    // ── Port-Targeted TX/RX Operations ──

    /// Submit one non-blocking TX chunk on `port_id`'s `transmitq` (`DevRead` buffer).
    pub fn submit_port_tx(
        &mut self,
        port_id: u32,
        cookie: u64,
        data: &[u8],
    ) -> Result<u16, VirtioError> {
        let txq = self.require_port_txq(port_id)?;
        if data.is_empty() || data.len() > self.tx_slot_stride as usize {
            return Err(VirtioError::InvalidArgument);
        }
        let slot = (0..self.tx_slot_count)
            .find(|&i| !self.tx_in_use[i])
            .ok_or(VirtioError::QueueFull)?;

        let off = self.tx_offset(slot);
        let data_len = u32::try_from(data.len()).map_err(|_| VirtioError::InvalidArgument)?;
        self.transport.write_buf(BufDir::DevRead, off, data)?;
        self.transport.submit_chain(
            txq,
            slot as u64,
            &[TransportBuf {
                dir: BufDir::DevRead,
                offset: off,
                len: data_len,
            }],
        )?;
        self.tx_in_use[slot] = true;
        self.tx_slot_queue[slot] = txq;
        self.tx_cookies[slot] = cookie;
        u16::try_from(slot).map_err(|_| VirtioError::InvalidConfig)
    }

    /// Reclaim completed TX chunks on `port_id`'s `transmitq` without blocking.
    pub fn poll_port_tx_completions(
        &mut self,
        port_id: u32,
        out_cookies: &mut [u64],
    ) -> Result<usize, VirtioError> {
        let txq = self.require_port_txq(port_id)?;
        let mut cqes = [IoQueueCqe::default(); MAX_CONSOLE_SLOTS];
        let max = out_cookies.len().min(MAX_CONSOLE_SLOTS);
        if max == 0 {
            return Ok(0);
        }
        let n = self.transport.poll_completions(txq, &mut cqes[..max])?;
        let mut first_err = None;
        for (i, cqe) in cqes.iter().enumerate().take(n) {
            let Ok(slot) = usize::try_from(cqe.req_cookie) else {
                first_err.get_or_insert(VirtioError::InvalidDeviceCompletion);
                continue;
            };
            if slot >= self.tx_slot_count || !self.tx_in_use[slot] || self.tx_slot_queue[slot] != txq
            {
                first_err.get_or_insert(VirtioError::InvalidDeviceCompletion);
                continue;
            }
            let user_cookie = self.tx_cookies[slot];
            self.tx_in_use[slot] = false;
            if cqe.status != 0 {
                first_err.get_or_insert(VirtioError::InvalidDeviceCompletion);
                continue;
            }
            out_cookies[i] = user_cookie;
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(n)
    }

    /// Event-driven transmission of an arbitrary byte stream on `port_id` using
    /// `CAP_IRQ` completions (zero spin loops).
    pub fn write_all_port(&mut self, port_id: u32, mut data: &[u8]) -> Result<(), VirtioError> {
        let txq = self.require_port_txq(port_id)?;
        let mut seq = 1u64;
        while !data.is_empty() {
            let take = data.len().min(self.max_tx_chunk());
            let (chunk, rest) = data.split_at(take);
            self.submit_port_tx(port_id, seq, chunk)?;
            loop {
                let mut done = [0u64; 1];
                if self.poll_port_tx_completions(port_id, &mut done)? == 1 {
                    if done[0] != seq {
                        return Err(VirtioError::InvalidDeviceCompletion);
                    }
                    break;
                }
                self.transport.wait_for_irq(txq)?;
            }
            seq = seq.wrapping_add(1);
            data = rest;
        }
        Ok(())
    }

    /// Event-driven write targeting the active `HTRACE02` output port (`htrace_port_id()`:
    /// discovered `"halos.htrace.v2"` port in multiport mode, or dedicated port `0` on a
    /// single-port console such as Cloud Hypervisor `--console file=...,iommu=virtio`; `QA-037 §4`).
    /// Fails closed with [`VirtioError::InvalidConfig`] if unconfigured.
    pub fn write_htrace(&mut self, data: &[u8]) -> Result<(), VirtioError> {
        let port_id = self.htrace_port_id.ok_or(VirtioError::InvalidConfig)?;
        self.write_all_port(port_id, data)
    }

    /// Post an empty `DevWrite` RX buffer onto `port_id`'s `receiveq`.
    pub fn post_port_rx(&mut self, port_id: u32) -> Result<u16, VirtioError> {
        let rxq = self.require_port_rxq(port_id)?;
        let slot = (0..self.rx_slot_count)
            .find(|&i| !self.rx_in_use[i])
            .ok_or(VirtioError::QueueFull)?;
        let off = self.rx_offset(slot);
        self.transport.submit_chain(
            rxq,
            slot as u64,
            &[TransportBuf {
                dir: BufDir::DevWrite,
                offset: off,
                len: self.rx_slot_stride,
            }],
        )?;
        self.rx_in_use[slot] = true;
        self.rx_slot_queue[slot] = rxq;
        u16::try_from(slot).map_err(|_| VirtioError::InvalidConfig)
    }

    /// Poll one completed RX buffer from `port_id`'s `receiveq` into `dst`,
    /// returning the exact byte count written by the device.
    pub fn poll_port_rx(
        &mut self,
        port_id: u32,
        dst: &mut [u8],
    ) -> Result<Option<usize>, VirtioError> {
        let rxq = self.require_port_rxq(port_id)?;
        let mut cqe = [IoQueueCqe::default(); 1];
        if self.transport.poll_completions(rxq, &mut cqe)? == 0 {
            return Ok(None);
        }
        let slot = usize::try_from(cqe[0].req_cookie)
            .map_err(|_| VirtioError::InvalidDeviceCompletion)?;
        if slot >= self.rx_slot_count || !self.rx_in_use[slot] || self.rx_slot_queue[slot] != rxq {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        // Unconditionally release RX slot on pop so post-pop errors (including
        // BufferTooSmall and rogue CQEs) can never leak slots.
        self.rx_in_use[slot] = false;

        if cqe[0].status != 0 {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        let len = cqe[0].bytes_written as usize;
        if len > self.rx_slot_stride as usize {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        if dst.len() < len {
            return Err(VirtioError::BufferTooSmall);
        }
        if len > 0 {
            self.transport
                .read_buf(BufDir::DevWrite, self.rx_offset(slot), &mut dst[..len])?;
        }
        Ok(Some(len))
    }

    // ── Port-0 Convenience Wrappers ──

    /// Submit one non-blocking TX chunk on `transmitq0` (`DevRead` buffer).
    #[inline]
    pub fn submit_tx(&mut self, cookie: u64, data: &[u8]) -> Result<u16, VirtioError> {
        self.submit_port_tx(0, cookie, data)
    }

    /// Reclaim completed TX chunks on `transmitq0` without blocking.
    #[inline]
    pub fn poll_tx_completions(&mut self, out_cookies: &mut [u64]) -> Result<usize, VirtioError> {
        self.poll_port_tx_completions(0, out_cookies)
    }

    /// Event-driven transmission on port 0 (`transmitq0`).
    #[inline]
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), VirtioError> {
        self.write_all_port(0, data)
    }

    /// Post an empty `DevWrite` RX buffer onto `receiveq0`.
    #[inline]
    pub fn post_rx(&mut self) -> Result<u16, VirtioError> {
        self.post_port_rx(0)
    }

    /// Poll one completed RX buffer from `receiveq0` into `dst`.
    #[inline]
    pub fn poll_rx(&mut self, dst: &mut [u8]) -> Result<Option<usize>, VirtioError> {
        self.poll_port_rx(0, dst)
    }

    // ── VirtIO 1.2 §5.3.6.2 Multiport Control State Machine ──

    /// Send an 8-byte multiport [`VirtioConsoleControl`] message on `control_txq`
    /// (`VIRTIO_CONSOLE_F_MULTIPORT` required).
    pub fn send_control(&mut self, msg: VirtioConsoleControl) -> Result<(), VirtioError> {
        if !self.multiport {
            return Err(VirtioError::UnsupportedFeature);
        }
        let cookie = self.ctrl_tx_seq;
        self.ctrl_tx_seq = self.ctrl_tx_seq.wrapping_add(1).max(1);
        self.transport
            .write_buf(BufDir::DevRead, 0, &msg.to_le_bytes())?;
        self.transport.submit_chain(
            CONSOLE_CTRL_TXQ,
            cookie,
            &[TransportBuf {
                dir: BufDir::DevRead,
                offset: 0,
                len: CTRL_MSG_SIZE_U32,
            }],
        )?;
        loop {
            let mut cqe = [IoQueueCqe::default(); 1];
            if self.transport.poll_completions(CONSOLE_CTRL_TXQ, &mut cqe)? == 1 {
                if cqe[0].status != 0 || cqe[0].req_cookie != cookie {
                    return Err(VirtioError::InvalidDeviceCompletion);
                }
                return Ok(());
            }
            self.transport.wait_for_irq(CONSOLE_CTRL_TXQ)?;
        }
    }

    fn post_control_rx_slot(&mut self, slot: usize) -> Result<(), VirtioError> {
        if !self.multiport {
            return Err(VirtioError::UnsupportedFeature);
        }
        if slot >= self.ctrl_rx_slot_count || self.ctrl_rx_in_use[slot] {
            return Err(VirtioError::InvalidArgument);
        }
        self.transport.submit_chain(
            CONSOLE_CTRL_RXQ,
            slot as u64,
            &[TransportBuf {
                dir: BufDir::DevWrite,
                offset: Self::ctrl_rx_offset(slot),
                len: CTRL_RX_SLOT_SIZE,
            }],
        )?;
        self.ctrl_rx_in_use[slot] = true;
        Ok(())
    }

    /// Post one disjoint `DevWrite` multiport control RX buffer (`128` bytes)
    /// onto `control_rxq`.
    pub fn post_control_rx(&mut self) -> Result<u16, VirtioError> {
        if !self.multiport {
            return Err(VirtioError::UnsupportedFeature);
        }
        let slot = (0..self.ctrl_rx_slot_count)
            .find(|&i| !self.ctrl_rx_in_use[i])
            .ok_or(VirtioError::QueueFull)?;
        self.post_control_rx_slot(slot)?;
        u16::try_from(slot).map_err(|_| VirtioError::InvalidConfig)
    }

    /// Pre-post all available disjoint `DevWrite` buffers onto `control_rxq`
    /// (`q2`), returning the number of buffers posted.
    pub fn prepost_control_rx(&mut self) -> Result<usize, VirtioError> {
        if !self.multiport {
            return Err(VirtioError::UnsupportedFeature);
        }
        let mut posted = 0usize;
        for slot in 0..self.ctrl_rx_slot_count {
            if !self.ctrl_rx_in_use[slot] {
                self.post_control_rx_slot(slot)?;
                posted += 1;
            }
        }
        Ok(posted)
    }

    /// Perform QEMU-faithful `VirtIO` 1.2 §5.3.6.2 multiport initialization:
    /// 1. Pre-post all disjoint `control_rxq` (`q2`) buffers BEFORE advertising readiness.
    /// 2. Send `VIRTIO_CONSOLE_DEVICE_READY { id: 0, value: 1 }` on `control_txq` (`q3`).
    pub fn init_multiport(&mut self) -> Result<(), VirtioError> {
        if !self.multiport {
            return Err(VirtioError::UnsupportedFeature);
        }
        let _posted = self.prepost_control_rx()?;
        self.send_control(VirtioConsoleControl {
            id: 0,
            event: VIRTIO_CONSOLE_DEVICE_READY,
            value: 1,
        })
    }

    /// Poll and process one multiport control event from `control_rxq`,
    /// immediately re-posting the consumed control RX buffer and executing the
    /// `VirtIO` 1.2 §5.3.6.2 state machine:
    /// - `DEVICE_ADD(id)`: responds with `PORT_READY(id, 1)` and `PORT_OPEN(id, 1)`.
    /// - `CONSOLE_PORT(id, val)`: records `is_console`.
    /// - `PORT_NAME(id, bytes)`: stores port name and latches `htrace_port_id`
    ///   when matching `"halos.htrace.v2"`.
    /// - `PORT_OPEN(id, val)`: records `host_open`.
    /// - `DEVICE_REMOVE(id)`: clears port state (and `htrace_port_id` if matched).
    pub fn poll_control(
        &mut self,
        name_out: &mut [u8],
    ) -> Result<Option<(VirtioConsoleControl, usize)>, VirtioError> {
        if !self.multiport {
            return Err(VirtioError::UnsupportedFeature);
        }
        let mut cqe = [IoQueueCqe::default(); 1];
        if self.transport.poll_completions(CONSOLE_CTRL_RXQ, &mut cqe)? == 0 {
            return Ok(None);
        }
        let slot = usize::try_from(cqe[0].req_cookie)
            .map_err(|_| VirtioError::InvalidDeviceCompletion)?;
        if slot >= self.ctrl_rx_slot_count || !self.ctrl_rx_in_use[slot] {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        self.ctrl_rx_in_use[slot] = false;

        if cqe[0].status != 0 {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        let total = cqe[0].bytes_written as usize;
        if total < CTRL_MSG_SIZE || total > CTRL_RX_SLOT_SIZE as usize {
            return Err(VirtioError::InvalidDeviceCompletion);
        }

        let mut raw = [0u8; CTRL_RX_SLOT_SIZE as usize];
        self.transport
            .read_buf(BufDir::DevWrite, Self::ctrl_rx_offset(slot), &mut raw[..total])?;

        // Re-post the consumed `control_rxq` slot BEFORE emitting any control TX
        // response so synchronous/QEMU devices never observe an empty control_rxq.
        self.post_control_rx_slot(slot)?;

        let ctrl = VirtioConsoleControl::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let payload = &raw[CTRL_MSG_SIZE..total];
        let trimmed = match payload.iter().position(|&b| b == 0) {
            Some(nul) => &payload[..nul],
            None => payload,
        };

        let port_idx = ctrl.id as usize;
        match ctrl.event {
            VIRTIO_CONSOLE_DEVICE_ADD => {
                if let Some(p) = self.ports.get_mut(port_idx) {
                    *p = ConsolePortState {
                        flags: PORT_FLAG_ADDED,
                        ..ConsolePortState::EMPTY
                    };
                }
                self.send_control(VirtioConsoleControl {
                    id: ctrl.id,
                    event: VIRTIO_CONSOLE_PORT_READY,
                    value: 1,
                })?;
                self.send_control(VirtioConsoleControl {
                    id: ctrl.id,
                    event: VIRTIO_CONSOLE_PORT_OPEN,
                    value: 1,
                })?;
                if let Some(p) = self.ports.get_mut(port_idx) {
                    p.flags |= PORT_FLAG_READY_SENT | PORT_FLAG_GUEST_OPEN;
                }
            }
            VIRTIO_CONSOLE_CONSOLE_PORT => {
                if let Some(p) = self.ports.get_mut(port_idx) {
                    if ctrl.value != 0 {
                        p.flags |= PORT_FLAG_IS_CONSOLE;
                    } else {
                        p.flags &= !PORT_FLAG_IS_CONSOLE;
                    }
                }
            }
            VIRTIO_CONSOLE_PORT_NAME => {
                if let Some(p) = self.ports.get_mut(port_idx) {
                    let n = trimmed.len().min(MAX_PORT_NAME_BYTES);
                    p.name.fill(0);
                    p.name[..n].copy_from_slice(&trimmed[..n]);
                    p.name_len = u8::try_from(n).unwrap_or(0);
                }
                if trimmed == HTRACE_V2_PORT_NAME {
                    self.htrace_port_id = Some(ctrl.id);
                }
            }
            VIRTIO_CONSOLE_PORT_OPEN => {
                if let Some(p) = self.ports.get_mut(port_idx) {
                    if ctrl.value != 0 {
                        p.flags |= PORT_FLAG_HOST_OPEN;
                    } else {
                        p.flags &= !PORT_FLAG_HOST_OPEN;
                    }
                }
            }
            VIRTIO_CONSOLE_DEVICE_REMOVE => {
                if let Some(p) = self.ports.get_mut(port_idx) {
                    *p = ConsolePortState::EMPTY;
                }
                if self.htrace_port_id == Some(ctrl.id) {
                    self.htrace_port_id = None;
                }
            }
            _ => {}
        }

        let copy_len = trimmed.len().min(name_out.len());
        name_out[..copy_len].copy_from_slice(&trimmed[..copy_len]);
        Ok(Some((ctrl, copy_len)))
    }

    /// Drain and process all currently queued multiport control events on `control_rxq`.
    pub fn drain_control_events(&mut self) -> Result<usize, VirtioError> {
        let mut count = 0usize;
        while self.poll_control(&mut [])?.is_some() {
            count += 1;
        }
        Ok(count)
    }
}
