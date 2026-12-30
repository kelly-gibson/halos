//! Unified `#![forbid(unsafe_code)]` `VirtIO` 1.2 Network Driver (`0x1AF4:0x1041`,
//! `VirtIO 1.2 §5.1`, `IOMMU-IO-SPEC-v0_6_0.md §7.4`).
//!
//! Enforces strictly disjoint directional DMA buffers:
//! - `receiveq0` (`q0`): exclusively `BufDir::DevWrite` (`DmaPerm::DevWrite`, `SLPT: R=0, W=1`).
//! - `transmitq0` (`q1`): exclusively `BufDir::DevRead` (`DmaPerm::DevRead`, `SLPT: R=1, W=0`).

use halos_abi::IoQueueCqe;

use crate::transport::{BufDir, TransportBuf, VirtioError, VirtqueueTransport};

// ── VirtIO 1.2 Network Feature Bits & Status (§5.1.3–§5.1.4) ──

pub const VIRTIO_NET_F_MAC: u64 = 1 << 5;
pub const VIRTIO_NET_F_MRG_RXBUF: u64 = 1 << 15;
pub const VIRTIO_NET_F_STATUS: u64 = 1 << 16;

pub const VIRTIO_NET_S_LINK_UP: u16 = 1;

/// Canonical byte size of `VirtIO` 1.2 `virtio_net_hdr_v1` (`§5.1.6`, 12 bytes LE).
pub const VIRTIO_NET_HDR_V1_SIZE: usize = 12;
const VIRTIO_NET_HDR_V1_SIZE_U32: u32 = 12;

/// Maximum Ethernet frame payload bytes (including 802.1Q VLAN tag).
pub const MAX_NET_FRAME_BYTES: usize = 1522;
const MAX_NET_FRAME_BYTES_U32: u32 = 1522;

/// Fixed per-slot stride (`2048` B >= `12 + 1522`) in RX (`DevWrite`) and TX (`DevRead`) rings.
pub const NET_SLOT_STRIDE: u32 = 2048;

pub const NET_RXQ: u16 = 0;
pub const NET_TXQ: u16 = 1;

const MAX_NET_SLOTS: usize = 32;

/// Canonical 12-byte little-endian `VirtIO` 1.2 `virtio_net_hdr_v1` (`§5.1.6`).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct VirtioNetHdrV1 {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub num_buffers: u16,
}

impl VirtioNetHdrV1 {
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; VIRTIO_NET_HDR_V1_SIZE] {
        let hl = self.hdr_len.to_le_bytes();
        let gs = self.gso_size.to_le_bytes();
        let cs = self.csum_start.to_le_bytes();
        let co = self.csum_offset.to_le_bytes();
        let nb = self.num_buffers.to_le_bytes();
        [
            self.flags,
            self.gso_type,
            hl[0],
            hl[1],
            gs[0],
            gs[1],
            cs[0],
            cs[1],
            co[0],
            co[1],
            nb[0],
            nb[1],
        ]
    }

    #[inline]
    pub const fn from_le_bytes(b: [u8; VIRTIO_NET_HDR_V1_SIZE]) -> Self {
        Self {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u16::from_le_bytes([b[2], b[3]]),
            gso_size: u16::from_le_bytes([b[4], b[5]]),
            csum_start: u16::from_le_bytes([b[6], b[7]]),
            csum_offset: u16::from_le_bytes([b[8], b[9]]),
            num_buffers: u16::from_le_bytes([b[10], b[11]]),
        }
    }
}

/// Transport-agnostic `VirtIO` 1.2 Network driver (`DeviceIo` & `IoQueue`).
#[derive(Debug)]
pub struct VirtioNet<T: VirtqueueTransport> {
    transport: T,
    mac: [u8; 6],
    has_mac: bool,
    has_status: bool,
    mrg_rxbuf_negotiated: bool,
    rx_slots: usize,
    tx_slots: usize,
    rx_in_use: [bool; MAX_NET_SLOTS],
    tx_in_use: [bool; MAX_NET_SLOTS],
    tx_cookies: [u64; MAX_NET_SLOTS],
}

impl<T: VirtqueueTransport> VirtioNet<T> {
    /// Initialize a [`VirtioNet`] driver over an already-initialized
    /// [`VirtqueueTransport`] (`q0 = rxq`, `q1 = txq`), reading the 6-byte MAC
    /// address from `DEVICE_CFG[0..6]`.
    pub fn new(transport: T) -> Result<Self, VirtioError> {
        let rx_qsz = transport.queue_size(NET_RXQ).ok_or(VirtioError::InvalidConfig)?;
        let tx_qsz = transport.queue_size(NET_TXQ).ok_or(VirtioError::InvalidConfig)?;

        let features = transport.negotiated_features();
        let has_mac = (features & VIRTIO_NET_F_MAC) != 0;
        let has_status = (features & VIRTIO_NET_F_STATUS) != 0;
        let mrg_rxbuf_negotiated = (features & VIRTIO_NET_F_MRG_RXBUF) != 0;

        let mut mac = [0u8; 6];
        if has_mac {
            transport.read_device_cfg(0x00, &mut mac)?;
        }

        let rx_by_buf = (transport.buf_capacity(BufDir::DevWrite) / NET_SLOT_STRIDE) as usize;
        let tx_by_buf = (transport.buf_capacity(BufDir::DevRead) / NET_SLOT_STRIDE) as usize;
        let rx_slots = MAX_NET_SLOTS.min(usize::from(rx_qsz)).min(rx_by_buf);
        let tx_slots = MAX_NET_SLOTS.min(usize::from(tx_qsz)).min(tx_by_buf);
        if rx_slots == 0 || tx_slots == 0 {
            return Err(VirtioError::BufferTooSmall);
        }

        Ok(Self {
            transport,
            mac,
            has_mac,
            has_status,
            mrg_rxbuf_negotiated,
            rx_slots,
            tx_slots,
            rx_in_use: [false; MAX_NET_SLOTS],
            tx_in_use: [false; MAX_NET_SLOTS],
            tx_cookies: [0; MAX_NET_SLOTS],
        })
    }

    #[inline]
    pub const fn mac_addr(&self) -> Option<[u8; 6]> {
        if self.has_mac { Some(self.mac) } else { None }
    }

    /// Query hardware link-up status from `DEVICE_CFG[6..8]` (returns `true` if
    /// `VIRTIO_NET_F_STATUS` was not negotiated).
    pub fn link_up(&self) -> Result<bool, VirtioError> {
        if !self.has_status {
            return Ok(true);
        }
        let mut raw = [0u8; 2];
        self.transport.read_device_cfg(0x06, &mut raw)?;
        Ok((u16::from_le_bytes(raw) & VIRTIO_NET_S_LINK_UP) != 0)
    }

    #[inline]
    pub const fn rx_slot_capacity(&self) -> usize {
        self.rx_slots
    }

    #[inline]
    pub const fn tx_slot_capacity(&self) -> usize {
        self.tx_slots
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
    fn slot_offset(slot: usize) -> u32 {
        u32::try_from(slot).unwrap_or(0) * NET_SLOT_STRIDE
    }

    /// Post a `DevWrite`-only receive buffer onto `rxq` (`q0`).
    pub fn post_rx(&mut self) -> Result<u16, VirtioError> {
        let slot = (0..self.rx_slots)
            .find(|&i| !self.rx_in_use[i])
            .ok_or(VirtioError::QueueFull)?;
        let off = Self::slot_offset(slot);
        self.transport.submit_chain(
            NET_RXQ,
            slot as u64,
            &[TransportBuf {
                dir: BufDir::DevWrite,
                offset: off,
                len: VIRTIO_NET_HDR_V1_SIZE_U32 + MAX_NET_FRAME_BYTES_U32,
            }],
        )?;
        self.rx_in_use[slot] = true;
        u16::try_from(slot).map_err(|_| VirtioError::InvalidConfig)
    }

    /// Poll one received frame from `rxq` (`q0`), decoding its 12-byte
    /// [`VirtioNetHdrV1`] and copying the Ethernet frame payload into `dst`.
    pub fn poll_rx(
        &mut self,
        dst: &mut [u8],
    ) -> Result<Option<(VirtioNetHdrV1, usize)>, VirtioError> {
        let mut cqe = [IoQueueCqe::default(); 1];
        if self.transport.poll_completions(NET_RXQ, &mut cqe)? == 0 {
            return Ok(None);
        }
        let slot = usize::try_from(cqe[0].req_cookie)
            .map_err(|_| VirtioError::InvalidDeviceCompletion)?;
        if slot >= self.rx_slots || !self.rx_in_use[slot] {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        // Unconditionally release RX slot on pop so BufferTooSmall or rogue CQEs
        // can never permanently leak RX slots.
        self.rx_in_use[slot] = false;

        if cqe[0].status != 0 {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        let total = cqe[0].bytes_written as usize;
        if !(VIRTIO_NET_HDR_V1_SIZE..=VIRTIO_NET_HDR_V1_SIZE + MAX_NET_FRAME_BYTES).contains(&total)
        {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        let off = Self::slot_offset(slot);
        let mut hdr_raw = [0u8; VIRTIO_NET_HDR_V1_SIZE];
        self.transport
            .read_buf(BufDir::DevWrite, off, &mut hdr_raw)?;
        let hdr = VirtioNetHdrV1::from_le_bytes(hdr_raw);
        // Fail closed on multi-buffer frames (multi-buffer reassembly is not enabled).
        if (self.mrg_rxbuf_negotiated && hdr.num_buffers != 1)
            || (!self.mrg_rxbuf_negotiated && hdr.num_buffers > 1)
        {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        let frame_len = total - VIRTIO_NET_HDR_V1_SIZE;
        if dst.len() < frame_len {
            return Err(VirtioError::BufferTooSmall);
        }
        if frame_len > 0 {
            self.transport.read_buf(
                BufDir::DevWrite,
                off + VIRTIO_NET_HDR_V1_SIZE_U32,
                &mut dst[..frame_len],
            )?;
        }
        Ok(Some((hdr, frame_len)))
    }

    /// Submit a non-blocking Ethernet frame on `txq` (`q1`, strictly `DevRead`
    /// buffer: 12-byte `virtio_net_hdr_v1` + bounded frame payload).
    pub fn submit_tx(&mut self, cookie: u64, frame: &[u8]) -> Result<u16, VirtioError> {
        if frame.is_empty() || frame.len() > MAX_NET_FRAME_BYTES {
            return Err(VirtioError::InvalidArgument);
        }
        let slot = (0..self.tx_slots)
            .find(|&i| !self.tx_in_use[i])
            .ok_or(VirtioError::QueueFull)?;
        let off = Self::slot_offset(slot);
        let hdr = VirtioNetHdrV1::default();
        let frame_len_u32 = u32::try_from(frame.len()).map_err(|_| VirtioError::InvalidArgument)?;
        self.transport
            .write_buf(BufDir::DevRead, off, &hdr.to_le_bytes())?;
        self.transport
            .write_buf(BufDir::DevRead, off + VIRTIO_NET_HDR_V1_SIZE_U32, frame)?;
        self.transport.submit_chain(
            NET_TXQ,
            slot as u64,
            &[TransportBuf {
                dir: BufDir::DevRead,
                offset: off,
                len: VIRTIO_NET_HDR_V1_SIZE_U32 + frame_len_u32,
            }],
        )?;
        self.tx_in_use[slot] = true;
        self.tx_cookies[slot] = cookie;
        u16::try_from(slot).map_err(|_| VirtioError::InvalidConfig)
    }

    /// Reclaim completed TX frames without blocking, writing caller cookies into `out_cookies`.
    pub fn poll_tx_completions(&mut self, out_cookies: &mut [u64]) -> Result<usize, VirtioError> {
        let mut cqes = [IoQueueCqe::default(); MAX_NET_SLOTS];
        let max = out_cookies.len().min(MAX_NET_SLOTS);
        if max == 0 {
            return Ok(0);
        }
        let n = self.transport.poll_completions(NET_TXQ, &mut cqes[..max])?;
        let mut first_err = None;
        for (i, cqe) in cqes.iter().enumerate().take(n) {
            let Ok(slot) = usize::try_from(cqe.req_cookie) else {
                first_err.get_or_insert(VirtioError::InvalidDeviceCompletion);
                continue;
            };
            if slot >= self.tx_slots || !self.tx_in_use[slot] {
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

    /// Event-driven synchronous frame transmit using `CAP_IRQ` (zero spin loops).
    pub fn send_frame(&mut self, cookie: u64, frame: &[u8]) -> Result<(), VirtioError> {
        self.submit_tx(cookie, frame)?;
        loop {
            let mut done = [0u64; 1];
            if self.poll_tx_completions(&mut done)? == 1 {
                if done[0] != cookie {
                    return Err(VirtioError::InvalidDeviceCompletion);
                }
                return Ok(());
            }
            self.transport.wait_for_irq(NET_TXQ)?;
        }
    }

    /// Event-driven synchronous frame receive using `CAP_IRQ` (zero spin loops).
    pub fn recv_frame(&mut self, dst: &mut [u8]) -> Result<(VirtioNetHdrV1, usize), VirtioError> {
        self.post_rx()?;
        loop {
            if let Some(res) = self.poll_rx(dst)? {
                return Ok(res);
            }
            self.transport.wait_for_irq(NET_RXQ)?;
        }
    }
}
