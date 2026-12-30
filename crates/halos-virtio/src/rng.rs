//! Unified `#![forbid(unsafe_code)]` `VirtIO` 1.2 Entropy Driver (`0x1AF4:0x1044`,
//! `VirtIO 1.2 §5.4`, `IOMMU-IO-SPEC-v0_6_0.md §7.3`).
//!
//! Uses strictly `BufDir::DevWrite` (`DmaPerm::DevWrite`, `SLPT: R=0, W=1`) on
//! `requestq0` to fill arbitrary caller slices from the host CSPRNG via `CAP_IRQ`
//! completions (zero spin loops).

use halos_abi::IoQueueCqe;

use crate::transport::{BufDir, TransportBuf, VirtioError, VirtqueueTransport};

/// Transport-agnostic `VirtIO` 1.2 Entropy driver (`DeviceIo` & `IoQueue`).
#[derive(Debug)]
pub struct VirtioRng<T: VirtqueueTransport> {
    transport: T,
    max_chunk: u32,
    in_flight: Option<(u64, u32)>,
}

impl<T: VirtqueueTransport> VirtioRng<T> {
    /// Initialize a [`VirtioRng`] driver over an already-initialized
    /// [`VirtqueueTransport`] with queue 0 (`requestq`) and non-zero `DevWrite` capacity.
    pub fn new(transport: T) -> Result<Self, VirtioError> {
        let _qsize = transport.queue_size(0).ok_or(VirtioError::InvalidConfig)?;
        let cap = transport.buf_capacity(BufDir::DevWrite);
        if cap == 0 {
            return Err(VirtioError::BufferTooSmall);
        }
        Ok(Self {
            transport,
            max_chunk: cap,
            in_flight: None,
        })
    }

    #[inline]
    pub const fn max_chunk(&self) -> usize {
        self.max_chunk as usize
    }

    #[inline]
    pub fn transport(&self) -> &T {
        &self.transport
    }

    #[inline]
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Submit a non-blocking entropy request for `byte_len` (`1..=max_chunk`) bytes.
    pub fn submit_fill(&mut self, cookie: u64, byte_len: u32) -> Result<(), VirtioError> {
        if self.in_flight.is_some() {
            return Err(VirtioError::QueueFull);
        }
        if byte_len == 0 || byte_len > self.max_chunk {
            return Err(VirtioError::InvalidArgument);
        }
        self.transport.submit_chain(
            0,
            cookie,
            &[TransportBuf {
                dir: BufDir::DevWrite,
                offset: 0,
                len: byte_len,
            }],
        )?;
        self.in_flight = Some((cookie, byte_len));
        Ok(())
    }

    /// Poll a completed entropy fill without blocking, copying bytes into `dst`.
    pub fn poll_fill(&mut self, dst: &mut [u8]) -> Result<Option<(u64, usize)>, VirtioError> {
        let Some((expected_cookie, requested_len)) = self.in_flight else {
            return Ok(None);
        };
        let mut cqe = [IoQueueCqe::default(); 1];
        if self.transport.poll_completions(0, &mut cqe)? == 0 {
            return Ok(None);
        }
        // Unconditionally release in-flight state on pop so BufferTooSmall or
        // rogue CQEs can never wedge VirtioRng.
        self.in_flight = None;

        if cqe[0].status != 0 || cqe[0].req_cookie != expected_cookie {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        let filled = cqe[0].bytes_written as usize;
        if filled == 0 || filled > requested_len as usize {
            return Err(VirtioError::InvalidDeviceCompletion);
        }
        if dst.len() < filled {
            return Err(VirtioError::BufferTooSmall);
        }
        self.transport
            .read_buf(BufDir::DevWrite, 0, &mut dst[..filled])?;
        Ok(Some((expected_cookie, filled)))
    }

    /// Fill an arbitrary-length byte slice `dst` with host CSPRNG entropy using
    /// event-driven `CAP_IRQ` completions (zero spin loops).
    pub fn fill_bytes(&mut self, mut dst: &mut [u8]) -> Result<(), VirtioError> {
        let mut seq = 1u64;
        while !dst.is_empty() {
            let ask = u32::try_from(dst.len().min(self.max_chunk as usize)).unwrap_or(self.max_chunk);
            self.submit_fill(seq, ask)?;
            let got = loop {
                if let Some((_cookie, n)) = self.poll_fill(dst)? {
                    break n;
                }
                self.transport.wait_for_irq(0)?;
            };
            dst = &mut dst[got..];
            seq = seq.wrapping_add(1);
        }
        Ok(())
    }
}
