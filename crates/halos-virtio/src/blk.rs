//! Unified `#![forbid(unsafe_code)]` `VirtIO` 1.2 Block Driver (`0x1AF4:0x1042`,
//! `VirtIO 1.2 §5.2`, `IOMMU-IO-SPEC-v0_6_0.md §7.1`).
//!
//! Features:
//! - Pipelined up to `MAX_BLK_INFLIGHT = 32` concurrent out-of-order requests.
//! - Strictly directional DMA buffers (`VirtioBlkReqHdr` & `Write` payloads in
//!   `BufDir::DevRead`; `Read`/`GetId` payloads & 1-byte `status` in `BufDir::DevWrite`).
//! - Event-driven completion via [`VirtqueueTransport::wait_for_irq`] — zero spin loops.

use halos_abi::{BLK_BLOCK_SIZE, IoQueueCqe, MAX_BLK_INFLIGHT};

use crate::transport::{BufDir, TransportBuf, VirtioError, VirtqueueTransport};

// ── VirtIO 1.2 Block Feature Bits (§5.2.3) ──

pub const VIRTIO_BLK_F_SIZE_MAX: u64 = 1 << 1;
pub const VIRTIO_BLK_F_SEG_MAX: u64 = 1 << 2;
pub const VIRTIO_BLK_F_RO: u64 = 1 << 5;
pub const VIRTIO_BLK_F_BLK_SIZE: u64 = 1 << 6;
pub const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;

// ── VirtIO 1.2 Block Request Types & Status Bytes (§5.2.6) ──

pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub const VIRTIO_BLK_T_GET_ID: u32 = 8;

pub const VIRTIO_BLK_S_OK: u8 = 0;
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// Canonical byte size of [`VirtioBlkReqHdr`] (`type: u32, reserved: u32, sector: u64`).
pub const VIRTIO_BLK_REQ_HDR_SIZE: usize = 16;

/// Canonical byte size of `VIRTIO_BLK_T_GET_ID` device identifier string (`§5.2.6`).
pub const VIRTIO_BLK_ID_BYTES: usize = 20;

/// Fixed 4 KiB block payload size per slot (`8 × 512`-byte sectors).
pub const BLK_SLOT_DATA_BYTES: usize = BLK_BLOCK_SIZE;
const _: () = assert!(BLK_SLOT_DATA_BYTES.is_power_of_two());

const SECTORS_PER_4K_BLOCK: u64 = (BLK_BLOCK_SIZE / 512) as u64;
const BLK_STATUS_SENTINEL: u8 = 0xFF;

/// `VirtIO` 1.2 §5.2.6 16-byte little-endian block request header.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VirtioBlkReqHdr {
    pub req_type: u32,
    pub reserved: u32,
    pub sector: u64,
}

impl VirtioBlkReqHdr {
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; VIRTIO_BLK_REQ_HDR_SIZE] {
        let t = self.req_type.to_le_bytes();
        let r = self.reserved.to_le_bytes();
        let s = self.sector.to_le_bytes();
        [
            t[0], t[1], t[2], t[3], r[0], r[1], r[2], r[3], s[0], s[1], s[2], s[3], s[4], s[5],
            s[6], s[7],
        ]
    }
}

/// Logical operation kind of an in-flight block slot.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum BlkTransferKind {
    Read,
    Write,
    Flush,
    GetId,
}

/// Completed pipelined block request returned by [`VirtioBlk::poll_next_completion`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct BlkCompletion {
    pub req_id: u64,
    pub op: BlkTransferKind,
    pub status: u8,
    pub data_len: usize,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
struct BlkSlot {
    in_use: bool,
    gen_tag: u32,
    req_id: u64,
    op: BlkTransferKind,
    expected_data_len: usize,
}

impl BlkSlot {
    const EMPTY: Self = Self {
        in_use: false,
        gen_tag: 0,
        req_id: 0,
        op: BlkTransferKind::Read,
        expected_data_len: 0,
    };
}

/// Transport-agnostic `VirtIO` 1.2 pipelined block driver (`DeviceIo` & `IoQueue`).
#[derive(Debug)]
pub struct VirtioBlk<T: VirtqueueTransport> {
    transport: T,
    capacity_sectors: u64,
    blk_size: u32,
    supports_flush: bool,
    read_only: bool,
    max_inflight: usize,
    inflight_count: usize,
    next_gen: u32,
    hdr_table_bytes: u32,
    status_table_bytes: u32,
    slots: [BlkSlot; MAX_BLK_INFLIGHT],
}

impl<T: VirtqueueTransport> VirtioBlk<T> {
    /// Initialize a [`VirtioBlk`] driver over an already-initialized
    /// [`VirtqueueTransport`], reading `capacity` and `blk_size` from `DEVICE_CFG`
    /// and computing the bounded pipelining depth (`1..=MAX_BLK_INFLIGHT`).
    pub fn new(transport: T) -> Result<Self, VirtioError> {
        let qsize = transport.queue_size(0).ok_or(VirtioError::InvalidConfig)?;
        let features = transport.negotiated_features();

        // Read 8-byte capacity (sectors) at DEVICE_CFG + 0x00.
        let mut cap_bytes = [0u8; 8];
        transport.read_device_cfg(0x00, &mut cap_bytes)?;
        let capacity_sectors = u64::from_le_bytes(cap_bytes);

        let blk_size = if (features & VIRTIO_BLK_F_BLK_SIZE) != 0 {
            let mut bs = [0u8; 4];
            transport.read_device_cfg(0x14, &mut bs)?;
            let v = u32::from_le_bytes(bs);
            if v == 0 { 512 } else { v }
        } else {
            512
        };

        // Compute maximum exact pipelined slots from queue descriptor count and
        // directional buffer capacities (each 4 KiB op needs 3 descriptors).
        // Page-align (`BLK_SLOT_DATA_BYTES == 4096`) both the header and status
        // tables so every 4 KiB block payload begins at page offset 0 and fits
        // inside a single physical bounce frame without crossing a 4 KiB
        // boundary (preventing Ring-0 `IoQueue` physical-mode scatter/gather
        // from splitting a 4 KiB block into non-512B-aligned descriptors that
        // Firecracker `virtio-blk` rejects with `InvalidDataLength`).
        let align_mask = BLK_SLOT_DATA_BYTES - 1;
        let max_by_q = MAX_BLK_INFLIGHT.min(usize::from(qsize) / 3);
        let dev_read_cap = transport.buf_capacity(BufDir::DevRead) as usize;
        let dev_write_cap = transport.buf_capacity(BufDir::DevWrite) as usize;

        let mut chosen = None;
        for m in (1..=max_by_q).rev() {
            let hdr_bytes = ((m * VIRTIO_BLK_REQ_HDR_SIZE) + align_mask) & !align_mask;
            let status_bytes = (m + align_mask) & !align_mask;
            if hdr_bytes + m * BLK_SLOT_DATA_BYTES <= dev_read_cap
                && status_bytes + m * BLK_SLOT_DATA_BYTES <= dev_write_cap
                && let (Ok(hb), Ok(sb)) = (u32::try_from(hdr_bytes), u32::try_from(status_bytes))
            {
                chosen = Some((m, hb, sb));
                break;
            }
        }
        let (max_inflight, hdr_table_bytes, status_table_bytes) =
            chosen.ok_or(VirtioError::BufferTooSmall)?;

        Ok(Self {
            transport,
            capacity_sectors,
            blk_size,
            supports_flush: (features & VIRTIO_BLK_F_FLUSH) != 0,
            read_only: (features & VIRTIO_BLK_F_RO) != 0,
            max_inflight,
            inflight_count: 0,
            next_gen: 1,
            hdr_table_bytes,
            status_table_bytes,
            slots: [BlkSlot::EMPTY; MAX_BLK_INFLIGHT],
        })
    }

    #[inline]
    pub const fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    #[inline]
    pub const fn capacity_blocks_4k(&self) -> u64 {
        self.capacity_sectors / SECTORS_PER_4K_BLOCK
    }

    #[inline]
    pub const fn blk_size(&self) -> u32 {
        self.blk_size
    }

    #[inline]
    pub const fn supports_flush(&self) -> bool {
        self.supports_flush
    }

    #[inline]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[inline]
    pub const fn max_inflight(&self) -> usize {
        self.max_inflight
    }

    #[inline]
    pub const fn inflight_count(&self) -> usize {
        self.inflight_count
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
    fn hdr_offset(slot_idx: usize) -> u32 {
        u32::try_from(slot_idx * VIRTIO_BLK_REQ_HDR_SIZE).unwrap_or(u32::MAX)
    }

    #[inline]
    fn write_data_offset(&self, slot_idx: usize) -> u32 {
        self.hdr_table_bytes + u32::try_from(slot_idx * BLK_SLOT_DATA_BYTES).unwrap_or(0)
    }

    #[inline]
    fn status_offset(slot_idx: usize) -> u32 {
        u32::try_from(slot_idx).unwrap_or(u32::MAX)
    }

    #[inline]
    fn read_data_offset(&self, slot_idx: usize) -> u32 {
        self.status_table_bytes + u32::try_from(slot_idx * BLK_SLOT_DATA_BYTES).unwrap_or(0)
    }

    fn alloc_slot(
        &mut self,
        req_id: u64,
        op: BlkTransferKind,
        expected_data_len: usize,
    ) -> Result<(usize, u64), VirtioError> {
        if self.inflight_count >= self.max_inflight {
            return Err(VirtioError::QueueFull);
        }
        for i in 0..self.max_inflight {
            if !self.slots[i].in_use {
                let gen_tag = self.next_gen;
                self.next_gen = self.next_gen.wrapping_add(1).max(1);
                self.slots[i] = BlkSlot {
                    in_use: true,
                    gen_tag,
                    req_id,
                    op,
                    expected_data_len,
                };
                self.inflight_count += 1;
                let cookie = (u64::from(gen_tag) << 16) | (i as u64);
                return Ok((i, cookie));
            }
        }
        Err(VirtioError::QueueFull)
    }

    fn release_slot(&mut self, slot_idx: usize) {
        if self.slots[slot_idx].in_use {
            self.slots[slot_idx].in_use = false;
            self.inflight_count = self.inflight_count.saturating_sub(1);
        }
    }

    /// Submit a non-blocking 4 KiB block read (`VIRTIO_BLK_T_IN`) into the pipeline.
    pub fn submit_read(&mut self, req_id: u64, block_idx: u64) -> Result<(), VirtioError> {
        if block_idx >= self.capacity_blocks_4k() {
            return Err(VirtioError::OutOfBounds);
        }
        let sector = block_idx
            .checked_mul(SECTORS_PER_4K_BLOCK)
            .ok_or(VirtioError::OutOfBounds)?;
        let (slot_idx, cookie) = self.alloc_slot(req_id, BlkTransferKind::Read, BLK_SLOT_DATA_BYTES)?;

        let hdr = VirtioBlkReqHdr {
            req_type: VIRTIO_BLK_T_IN,
            reserved: 0,
            sector,
        };
        let hdr_off = Self::hdr_offset(slot_idx);
        let rdata_off = self.read_data_offset(slot_idx);
        let status_off = Self::status_offset(slot_idx);

        let res = self
            .transport
            .write_buf(BufDir::DevRead, hdr_off, &hdr.to_le_bytes())
            .and_then(|()| {
                self.transport
                    .write_buf(BufDir::DevWrite, status_off, &[BLK_STATUS_SENTINEL])
            })
            .and_then(|()| {
                self.transport.submit_chain(
                    0,
                    cookie,
                    &[
                        TransportBuf {
                            dir: BufDir::DevRead,
                            offset: hdr_off,
                            len: u32::try_from(VIRTIO_BLK_REQ_HDR_SIZE).unwrap_or(16),
                        },
                        TransportBuf {
                            dir: BufDir::DevWrite,
                            offset: rdata_off,
                            len: u32::try_from(BLK_SLOT_DATA_BYTES).unwrap_or(4096),
                        },
                        TransportBuf {
                            dir: BufDir::DevWrite,
                            offset: status_off,
                            len: 1,
                        },
                    ],
                )
            });
        if res.is_err() {
            self.release_slot(slot_idx);
        }
        res
    }

    /// Submit a non-blocking 4 KiB block write (`VIRTIO_BLK_T_OUT`) into the pipeline.
    pub fn submit_write(
        &mut self,
        req_id: u64,
        block_idx: u64,
        data: &[u8; BLK_SLOT_DATA_BYTES],
    ) -> Result<(), VirtioError> {
        if self.read_only {
            return Err(VirtioError::UnsupportedFeature);
        }
        if block_idx >= self.capacity_blocks_4k() {
            return Err(VirtioError::OutOfBounds);
        }
        let sector = block_idx
            .checked_mul(SECTORS_PER_4K_BLOCK)
            .ok_or(VirtioError::OutOfBounds)?;
        let (slot_idx, cookie) = self.alloc_slot(req_id, BlkTransferKind::Write, 0)?;

        let hdr = VirtioBlkReqHdr {
            req_type: VIRTIO_BLK_T_OUT,
            reserved: 0,
            sector,
        };
        let hdr_off = Self::hdr_offset(slot_idx);
        let wdata_off = self.write_data_offset(slot_idx);
        let status_off = Self::status_offset(slot_idx);

        let res = self
            .transport
            .write_buf(BufDir::DevRead, hdr_off, &hdr.to_le_bytes())
            .and_then(|()| self.transport.write_buf(BufDir::DevRead, wdata_off, data))
            .and_then(|()| {
                self.transport
                    .write_buf(BufDir::DevWrite, status_off, &[BLK_STATUS_SENTINEL])
            })
            .and_then(|()| {
                self.transport.submit_chain(
                    0,
                    cookie,
                    &[
                        TransportBuf {
                            dir: BufDir::DevRead,
                            offset: hdr_off,
                            len: u32::try_from(VIRTIO_BLK_REQ_HDR_SIZE).unwrap_or(16),
                        },
                        TransportBuf {
                            dir: BufDir::DevRead,
                            offset: wdata_off,
                            len: u32::try_from(BLK_SLOT_DATA_BYTES).unwrap_or(4096),
                        },
                        TransportBuf {
                            dir: BufDir::DevWrite,
                            offset: status_off,
                            len: 1,
                        },
                    ],
                )
            });
        if res.is_err() {
            self.release_slot(slot_idx);
        }
        res
    }

    /// Submit a non-blocking flush barrier (`VIRTIO_BLK_T_FLUSH`) into the pipeline.
    pub fn submit_flush(&mut self, req_id: u64) -> Result<(), VirtioError> {
        if !self.supports_flush {
            return Err(VirtioError::UnsupportedFeature);
        }
        let (slot_idx, cookie) = self.alloc_slot(req_id, BlkTransferKind::Flush, 0)?;
        let hdr = VirtioBlkReqHdr {
            req_type: VIRTIO_BLK_T_FLUSH,
            reserved: 0,
            sector: 0,
        };
        let hdr_off = Self::hdr_offset(slot_idx);
        let status_off = Self::status_offset(slot_idx);

        let res = self
            .transport
            .write_buf(BufDir::DevRead, hdr_off, &hdr.to_le_bytes())
            .and_then(|()| {
                self.transport
                    .write_buf(BufDir::DevWrite, status_off, &[BLK_STATUS_SENTINEL])
            })
            .and_then(|()| {
                self.transport.submit_chain(
                    0,
                    cookie,
                    &[
                        TransportBuf {
                            dir: BufDir::DevRead,
                            offset: hdr_off,
                            len: u32::try_from(VIRTIO_BLK_REQ_HDR_SIZE).unwrap_or(16),
                        },
                        TransportBuf {
                            dir: BufDir::DevWrite,
                            offset: status_off,
                            len: 1,
                        },
                    ],
                )
            });
        if res.is_err() {
            self.release_slot(slot_idx);
        }
        res
    }

    /// Submit a non-blocking `VIRTIO_BLK_T_GET_ID` (`20`-byte ASCII serial) request.
    pub fn submit_get_id(&mut self, req_id: u64) -> Result<(), VirtioError> {
        let (slot_idx, cookie) = self.alloc_slot(req_id, BlkTransferKind::GetId, VIRTIO_BLK_ID_BYTES)?;
        let hdr = VirtioBlkReqHdr {
            req_type: VIRTIO_BLK_T_GET_ID,
            reserved: 0,
            sector: 0,
        };
        let hdr_off = Self::hdr_offset(slot_idx);
        let rdata_off = self.read_data_offset(slot_idx);
        let status_off = Self::status_offset(slot_idx);

        let res = self
            .transport
            .write_buf(BufDir::DevRead, hdr_off, &hdr.to_le_bytes())
            .and_then(|()| {
                self.transport
                    .write_buf(BufDir::DevWrite, status_off, &[BLK_STATUS_SENTINEL])
            })
            .and_then(|()| {
                self.transport.submit_chain(
                    0,
                    cookie,
                    &[
                        TransportBuf {
                            dir: BufDir::DevRead,
                            offset: hdr_off,
                            len: u32::try_from(VIRTIO_BLK_REQ_HDR_SIZE).unwrap_or(16),
                        },
                        TransportBuf {
                            dir: BufDir::DevWrite,
                            offset: rdata_off,
                            len: u32::try_from(VIRTIO_BLK_ID_BYTES).unwrap_or(20),
                        },
                        TransportBuf {
                            dir: BufDir::DevWrite,
                            offset: status_off,
                            len: 1,
                        },
                    ],
                )
            });
        if res.is_err() {
            self.release_slot(slot_idx);
        }
        res
    }

    /// Poll one completed pipelined request without blocking.
    ///
    /// For `Read` and `GetId` completions, copies the payload into `data_out`
    /// BEFORE releasing the slot for reuse.
    pub fn poll_next_completion(
        &mut self,
        data_out: &mut [u8],
    ) -> Result<Option<BlkCompletion>, VirtioError> {
        let mut cqe = [IoQueueCqe::default(); 1];
        let n = self.transport.poll_completions(0, &mut cqe)?;
        if n == 0 {
            return Ok(None);
        }
        let cookie = cqe[0].req_cookie;
        let slot_idx = usize::from_le_bytes((cookie & 0xFFFF).to_le_bytes());
        let Ok(gen_tag) = u32::try_from(cookie >> 16) else {
            return Err(VirtioError::InvalidDeviceCompletion);
        };
        if slot_idx >= self.max_inflight {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        let slot = self.slots[slot_idx];
        if !slot.in_use || slot.gen_tag != gen_tag {
            return Err(VirtioError::InvalidDeviceCompletion);
        }

        // Unconditionally release the driver slot on any valid popped CQE so
        // post-pop errors (rogue status, truncation, BufferTooSmall) never leak slots.
        self.release_slot(slot_idx);

        if cqe[0].status != 0 || cqe[0].bytes_written < 1 {
            return Err(VirtioError::InvalidDeviceCompletion);
        }

        let mut status_byte = [BLK_STATUS_SENTINEL; 1];
        self.transport
            .read_buf(BufDir::DevWrite, Self::status_offset(slot_idx), &mut status_byte)?;
        let status = status_byte[0];
        if status == BLK_STATUS_SENTINEL {
            return Err(VirtioError::InvalidDeviceCompletion);
        }

        let mut copied = 0usize;
        if status == VIRTIO_BLK_S_OK {
            if (cqe[0].bytes_written as usize) != slot.expected_data_len + 1 {
                return Err(VirtioError::InvalidDeviceCompletion);
            }
            if slot.expected_data_len > 0 {
                if data_out.len() < slot.expected_data_len {
                    return Err(VirtioError::BufferTooSmall);
                }
                self.transport.read_buf(
                    BufDir::DevWrite,
                    self.read_data_offset(slot_idx),
                    &mut data_out[..slot.expected_data_len],
                )?;
                copied = slot.expected_data_len;
            }
        }

        Ok(Some(BlkCompletion {
            req_id: slot.req_id,
            op: slot.op,
            status,
            data_len: copied,
        }))
    }

    /// Event-driven synchronous 4 KiB block read using `CAP_IRQ` (zero spin loops).
    pub fn read_block(
        &mut self,
        req_id: u64,
        block_idx: u64,
        dst: &mut [u8; BLK_SLOT_DATA_BYTES],
    ) -> Result<(), VirtioError> {
        self.submit_read(req_id, block_idx)?;
        self.wait_single(req_id, dst)
    }

    /// Event-driven synchronous 4 KiB block write using `CAP_IRQ` (zero spin loops).
    pub fn write_block(
        &mut self,
        req_id: u64,
        block_idx: u64,
        src: &[u8; BLK_SLOT_DATA_BYTES],
    ) -> Result<(), VirtioError> {
        self.submit_write(req_id, block_idx, src)?;
        self.wait_single(req_id, &mut [])
    }

    /// Event-driven synchronous flush barrier using `CAP_IRQ` (zero spin loops).
    pub fn flush(&mut self, req_id: u64) -> Result<(), VirtioError> {
        self.submit_flush(req_id)?;
        self.wait_single(req_id, &mut [])
    }

    /// Event-driven synchronous `VIRTIO_BLK_T_GET_ID` using `CAP_IRQ` (zero spin loops).
    pub fn get_id(&mut self, req_id: u64) -> Result<[u8; VIRTIO_BLK_ID_BYTES], VirtioError> {
        self.submit_get_id(req_id)?;
        let mut id = [0u8; VIRTIO_BLK_ID_BYTES];
        self.wait_single(req_id, &mut id)?;
        Ok(id)
    }

    fn wait_single(&mut self, expected_req_id: u64, data_out: &mut [u8]) -> Result<(), VirtioError> {
        loop {
            if let Some(comp) = self.poll_next_completion(data_out)? {
                if comp.req_id != expected_req_id {
                    return Err(VirtioError::InvalidDeviceCompletion);
                }
                if comp.status != VIRTIO_BLK_S_OK {
                    return Err(VirtioError::IoError(u32::from(comp.status)));
                }
                return Ok(());
            }
            self.transport.wait_for_irq(0)?;
        }
    }
}
