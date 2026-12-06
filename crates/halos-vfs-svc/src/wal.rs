//! Zero-allocation CRC-32C framed Write-Ahead Log (`WalLog`).
//!
//! Wire format conforms to SENTINEL-SPEC v0.5.0 §5.6.1:
//! - Frame header (12 bytes):
//!   - `magic`: `[u8; 4]` = `b"HWAL"`
//!   - `payload_len`: little-endian `u32` (must be `> 0`)
//!   - `crc32c`: little-endian `u32` Castagnoli CRC-32C over the payload bytes
//! - Payload:
//!   - Canonical `halos_abi::wire` encoding of [`WalRecord`] (`u32` enum
//!     discriminant followed by little-endian fields with no padding).
//! - Decoding uses `checked_add` for all frame bounds and validates CRC-32C
//!   **before** dispatching on the record tag.
//! - Torn-tail recovery performs a zero-allocation two-pass scan, replaying
//!   ONLY complete `BeginTx..CommitTx` transactions and stopping cleanly at
//!   the first corrupt or truncated frame.

use halos_abi::types::RegionId;
use halos_abi::wire::{WireCodec, WireError, WireReader, WireWriter};

use crate::StorageError;
use crate::crypto::crc32c;
use crate::store::{DEFAULT_BLOCK_SIZE, DomainVolume, FileId, SnapshotId};

/// Magic prefix identifying every WAL frame (`"HWAL"`).
pub const WAL_MAGIC: [u8; 4] = *b"HWAL";

/// Byte length of the WAL frame header (`magic` + `payload_len` + `crc32c`).
pub const WAL_FRAME_HEADER_LEN: usize = 12;

/// Errors returned while appending to or decoding from a WAL buffer.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum WalError {
    /// Log buffer does not have enough remaining capacity for the frame or transaction.
    BufferFull,
    /// Transaction identifier would overflow `u64::MAX`.
    TxIdOverflow,
    /// Offset fell outside the supplied log slice.
    OffsetOutOfBounds { offset: usize },
    /// Remaining bytes were fewer than [`WAL_FRAME_HEADER_LEN`].
    TruncatedHeader { offset: usize },
    /// Frame magic bytes did not equal [`WAL_MAGIC`].
    BadMagic { offset: usize },
    /// Declared payload length was zero or overflowed `usize` arithmetic.
    LengthOverflow { offset: usize },
    /// Remaining bytes were fewer than the declared frame length.
    TruncatedPayload { offset: usize },
    /// Castagnoli CRC-32C check failed before tag dispatch.
    CrcMismatch { offset: usize },
    /// Canonical wire decoding of the verified payload failed.
    InvalidPayload { offset: usize, error: WireError },
}

/// High-level storage mutation logged inside a `BeginTx..CommitTx` envelope.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum WalOp<const BLOCK_SIZE: usize = DEFAULT_BLOCK_SIZE> {
    /// Write (insert or CoW-overwrite) a file block.
    WriteFile {
        file_id: FileId,
        data: [u8; BLOCK_SIZE],
    },
    /// Delete a live file.
    DeleteFile { file_id: FileId },
    /// Create a point-in-time CoW snapshot.
    CreateSnapshot { snap_id: SnapshotId },
    /// Restore the live file table from an existing snapshot.
    RestoreSnapshot { snap_id: SnapshotId },
    /// Bulk-expire the domain (wipe all files, snapshots, and extents; bump epoch).
    Expire,
    /// Delete an existing snapshot.
    DeleteSnapshot { snap_id: SnapshotId },
}

impl<const BLOCK_SIZE: usize> WalOp<BLOCK_SIZE> {
    /// Exact encoded frame size (header + canonical payload) of this op.
    #[inline]
    pub const fn encoded_frame_len(&self) -> usize {
        // Common payload prefix: disc(4) + tx_id(8) + region(8) = 20 bytes.
        let payload = match self {
            Self::WriteFile { .. } => 20 + 4 + BLOCK_SIZE,
            Self::DeleteFile { .. } => 20 + 4,
            Self::CreateSnapshot { .. }
            | Self::RestoreSnapshot { .. }
            | Self::DeleteSnapshot { .. } => 20 + 2,
            Self::Expire => 20,
        };
        WAL_FRAME_HEADER_LEN + payload
    }

    fn into_record(self, tx_id: u64, region: RegionId) -> WalRecord<BLOCK_SIZE> {
        match self {
            Self::WriteFile { file_id, data } => WalRecord::WriteFile {
                tx_id,
                region,
                file_id,
                data,
            },
            Self::DeleteFile { file_id } => WalRecord::DeleteFile {
                tx_id,
                region,
                file_id,
            },
            Self::CreateSnapshot { snap_id } => WalRecord::CreateSnapshot {
                tx_id,
                region,
                snap_id,
            },
            Self::RestoreSnapshot { snap_id } => WalRecord::RestoreSnapshot {
                tx_id,
                region,
                snap_id,
            },
            Self::Expire => WalRecord::Expire { tx_id, region },
            Self::DeleteSnapshot { snap_id } => WalRecord::DeleteSnapshot {
                tx_id,
                region,
                snap_id,
            },
        }
    }
}

/// Framed WAL record encoded via SENTINEL §5.6.1 canonical wire rules (`u32` discriminants).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum WalRecord<const BLOCK_SIZE: usize = DEFAULT_BLOCK_SIZE> {
    /// Opens transaction `tx_id` targeting `region` (discriminant `0`).
    BeginTx { tx_id: u64, region: RegionId },
    /// Writes `data` to `file_id` (discriminant `1`).
    WriteFile {
        tx_id: u64,
        region: RegionId,
        file_id: FileId,
        data: [u8; BLOCK_SIZE],
    },
    /// Deletes `file_id` (discriminant `2`).
    DeleteFile {
        tx_id: u64,
        region: RegionId,
        file_id: FileId,
    },
    /// Creates snapshot `snap_id` (discriminant `3`).
    CreateSnapshot {
        tx_id: u64,
        region: RegionId,
        snap_id: SnapshotId,
    },
    /// Restores live state from snapshot `snap_id` (discriminant `4`).
    RestoreSnapshot {
        tx_id: u64,
        region: RegionId,
        snap_id: SnapshotId,
    },
    /// Bulk-expires `region` (discriminant `5`).
    Expire { tx_id: u64, region: RegionId },
    /// Commits transaction `tx_id` targeting `region` (discriminant `6`).
    CommitTx { tx_id: u64, region: RegionId },
    /// Deletes snapshot `snap_id` (discriminant `7`).
    DeleteSnapshot {
        tx_id: u64,
        region: RegionId,
        snap_id: SnapshotId,
    },
}

impl<const BLOCK_SIZE: usize> WalRecord<BLOCK_SIZE> {
    /// Encoded frame length for `BeginTx` or `CommitTx` (`12 + 20 = 32` bytes).
    pub const ENVELOPE_FRAME_LEN: usize = WAL_FRAME_HEADER_LEN + 20;

    /// Returns `(tx_id, region)` associated with this record.
    #[inline]
    pub const fn header(&self) -> (u64, RegionId) {
        match *self {
            Self::BeginTx { tx_id, region }
            | Self::WriteFile { tx_id, region, .. }
            | Self::DeleteFile { tx_id, region, .. }
            | Self::CreateSnapshot { tx_id, region, .. }
            | Self::RestoreSnapshot { tx_id, region, .. }
            | Self::Expire { tx_id, region }
            | Self::CommitTx { tx_id, region }
            | Self::DeleteSnapshot { tx_id, region, .. } => (tx_id, region),
        }
    }

    /// Converts a mutation record into its corresponding [`WalOp`], returning
    /// `None` for `BeginTx` / `CommitTx` control records.
    #[inline]
    pub const fn as_op(&self) -> Option<WalOp<BLOCK_SIZE>> {
        match *self {
            Self::WriteFile { file_id, data, .. } => Some(WalOp::WriteFile { file_id, data }),
            Self::DeleteFile { file_id, .. } => Some(WalOp::DeleteFile { file_id }),
            Self::CreateSnapshot { snap_id, .. } => Some(WalOp::CreateSnapshot { snap_id }),
            Self::RestoreSnapshot { snap_id, .. } => Some(WalOp::RestoreSnapshot { snap_id }),
            Self::Expire { .. } => Some(WalOp::Expire),
            Self::DeleteSnapshot { snap_id, .. } => Some(WalOp::DeleteSnapshot { snap_id }),
            Self::BeginTx { .. } | Self::CommitTx { .. } => None,
        }
    }
}

impl<const BLOCK_SIZE: usize> WireCodec for WalRecord<BLOCK_SIZE> {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match self {
            Self::BeginTx { tx_id, region } => {
                w.write_u32(0)?;
                w.write_u64(*tx_id)?;
                region.encode(w)
            }
            Self::WriteFile {
                tx_id,
                region,
                file_id,
                data,
            } => {
                w.write_u32(1)?;
                w.write_u64(*tx_id)?;
                region.encode(w)?;
                file_id.encode(w)?;
                w.write_bytes(data)
            }
            Self::DeleteFile {
                tx_id,
                region,
                file_id,
            } => {
                w.write_u32(2)?;
                w.write_u64(*tx_id)?;
                region.encode(w)?;
                file_id.encode(w)
            }
            Self::CreateSnapshot {
                tx_id,
                region,
                snap_id,
            } => {
                w.write_u32(3)?;
                w.write_u64(*tx_id)?;
                region.encode(w)?;
                snap_id.encode(w)
            }
            Self::RestoreSnapshot {
                tx_id,
                region,
                snap_id,
            } => {
                w.write_u32(4)?;
                w.write_u64(*tx_id)?;
                region.encode(w)?;
                snap_id.encode(w)
            }
            Self::Expire { tx_id, region } => {
                w.write_u32(5)?;
                w.write_u64(*tx_id)?;
                region.encode(w)
            }
            Self::CommitTx { tx_id, region } => {
                w.write_u32(6)?;
                w.write_u64(*tx_id)?;
                region.encode(w)
            }
            Self::DeleteSnapshot {
                tx_id,
                region,
                snap_id,
            } => {
                w.write_u32(7)?;
                w.write_u64(*tx_id)?;
                region.encode(w)?;
                snap_id.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::BeginTx {
                tx_id: r.read_u64()?,
                region: RegionId::decode(r)?,
            }),
            1 => Ok(Self::WriteFile {
                tx_id: r.read_u64()?,
                region: RegionId::decode(r)?,
                file_id: FileId::decode(r)?,
                data: r.read_bytes::<BLOCK_SIZE>()?,
            }),
            2 => Ok(Self::DeleteFile {
                tx_id: r.read_u64()?,
                region: RegionId::decode(r)?,
                file_id: FileId::decode(r)?,
            }),
            3 => Ok(Self::CreateSnapshot {
                tx_id: r.read_u64()?,
                region: RegionId::decode(r)?,
                snap_id: SnapshotId::decode(r)?,
            }),
            4 => Ok(Self::RestoreSnapshot {
                tx_id: r.read_u64()?,
                region: RegionId::decode(r)?,
                snap_id: SnapshotId::decode(r)?,
            }),
            5 => Ok(Self::Expire {
                tx_id: r.read_u64()?,
                region: RegionId::decode(r)?,
            }),
            6 => Ok(Self::CommitTx {
                tx_id: r.read_u64()?,
                region: RegionId::decode(r)?,
            }),
            7 => Ok(Self::DeleteSnapshot {
                tx_id: r.read_u64()?,
                region: RegionId::decode(r)?,
                snap_id: SnapshotId::decode(r)?,
            }),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

/// Encodes one CRC-32C framed [`WalRecord`] directly into `dst`, returning total bytes written.
pub fn encode_frame<const BLOCK_SIZE: usize>(
    rec: &WalRecord<BLOCK_SIZE>,
    dst: &mut [u8],
) -> Result<usize, WalError> {
    if dst.len() < WAL_FRAME_HEADER_LEN {
        return Err(WalError::BufferFull);
    }

    let payload_len = {
        let mut writer = WireWriter::new(&mut dst[WAL_FRAME_HEADER_LEN..]);
        rec.encode(&mut writer).map_err(|_| WalError::BufferFull)?;
        writer.pos()
    };

    let payload_len_u32 = u32::try_from(payload_len).map_err(|_| WalError::BufferFull)?;
    let frame_len = WAL_FRAME_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(WalError::BufferFull)?;
    let crc = crc32c(&dst[WAL_FRAME_HEADER_LEN..frame_len]);

    dst[0..4].copy_from_slice(&WAL_MAGIC);
    dst[4..8].copy_from_slice(&payload_len_u32.to_le_bytes());
    dst[8..12].copy_from_slice(&crc.to_le_bytes());

    Ok(frame_len)
}

/// Decodes one CRC-32C framed [`WalRecord`] starting at `offset` in `buf`.
///
/// Validates magic, checked frame bounds, and Castagnoli CRC-32C **before**
/// dispatching on the wire enum discriminant.
pub fn decode_frame<const BLOCK_SIZE: usize>(
    buf: &[u8],
    offset: usize,
) -> Result<(WalRecord<BLOCK_SIZE>, usize), WalError> {
    let rem = buf
        .get(offset..)
        .ok_or(WalError::OffsetOutOfBounds { offset })?;
    if rem.len() < WAL_FRAME_HEADER_LEN {
        return Err(WalError::TruncatedHeader { offset });
    }
    if rem[0..4] != WAL_MAGIC {
        return Err(WalError::BadMagic { offset });
    }

    let payload_len = u32::from_le_bytes([rem[4], rem[5], rem[6], rem[7]]) as usize;
    let stored_crc = u32::from_le_bytes([rem[8], rem[9], rem[10], rem[11]]);
    if payload_len == 0 {
        return Err(WalError::LengthOverflow { offset });
    }

    let frame_len = WAL_FRAME_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(WalError::LengthOverflow { offset })?;
    let next_offset = offset
        .checked_add(frame_len)
        .ok_or(WalError::LengthOverflow { offset })?;
    if next_offset > buf.len() {
        return Err(WalError::TruncatedPayload { offset });
    }

    let payload = &buf[offset + WAL_FRAME_HEADER_LEN..next_offset];
    if crc32c(payload) != stored_crc {
        return Err(WalError::CrcMismatch { offset });
    }

    let record = WalRecord::<BLOCK_SIZE>::decode_exact(payload)
        .map_err(|error| WalError::InvalidPayload { offset, error })?;
    Ok((record, next_offset))
}

/// Zero-allocation CRC-32C Write-Ahead Log operating over a caller-supplied `&mut [u8]`.
pub struct WalLog<'a> {
    buf: &'a mut [u8],
    len: usize,
    next_tx_id: u64,
}

impl<'a> WalLog<'a> {
    /// Creates an empty WAL over `buf`, starting transaction IDs at `1`.
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            len: 0,
            next_tx_id: 1,
        }
    }

    /// Re-attaches to an existing WAL buffer with `len` valid bytes and `next_tx_id`.
    pub fn from_existing(buf: &'a mut [u8], len: usize, next_tx_id: u64) -> Result<Self, WalError> {
        if len > buf.len() {
            return Err(WalError::OffsetOutOfBounds { offset: len });
        }
        Ok(Self {
            buf,
            len,
            next_tx_id,
        })
    }

    /// Number of written bytes currently in the WAL.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no frames have been written yet.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total byte capacity of the underlying buffer.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Remaining writable byte capacity.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.len
    }

    /// Next transaction identifier that will be allocated.
    #[inline]
    pub const fn next_tx_id(&self) -> u64 {
        self.next_tx_id
    }

    /// Slice of all valid bytes appended to the log so far.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Computes the exact byte size required to append a committed transaction
    /// (`BeginTx` + `ops` + `CommitTx`), returning `None` on overflow.
    #[must_use]
    pub fn tx_encoded_size<const BLOCK_SIZE: usize>(ops: &[WalOp<BLOCK_SIZE>]) -> Option<usize> {
        let mut total = WalRecord::<BLOCK_SIZE>::ENVELOPE_FRAME_LEN.checked_mul(2)?;
        for op in ops {
            total = total.checked_add(op.encoded_frame_len())?;
        }
        Some(total)
    }

    /// Checks whether a committed transaction with `ops` can be appended without
    /// running out of space or overflowing `tx_id`.
    #[must_use]
    pub fn can_append_tx<const BLOCK_SIZE: usize>(&self, ops: &[WalOp<BLOCK_SIZE>]) -> bool {
        if self.next_tx_id.checked_add(1).is_none() {
            return false;
        }
        match Self::tx_encoded_size(ops) {
            Some(need) => need <= self.remaining(),
            None => false,
        }
    }

    /// Appends one raw framed [`WalRecord`] into the log buffer.
    pub fn append_record<const BLOCK_SIZE: usize>(
        &mut self,
        rec: &WalRecord<BLOCK_SIZE>,
    ) -> Result<usize, WalError> {
        let written = encode_frame(rec, &mut self.buf[self.len..])?;
        self.len += written;
        Ok(written)
    }

    fn append_tx_inner<const BLOCK_SIZE: usize>(
        &mut self,
        region: RegionId,
        ops: &[WalOp<BLOCK_SIZE>],
        commit: bool,
    ) -> Result<u64, WalError> {
        let tx_id = self.next_tx_id;
        let next_id = tx_id.checked_add(1).ok_or(WalError::TxIdOverflow)?;
        let start_len = self.len;

        let res = (|| -> Result<(), WalError> {
            self.append_record(&WalRecord::<BLOCK_SIZE>::BeginTx { tx_id, region })?;
            for &op in ops {
                let rec = op.into_record(tx_id, region);
                self.append_record(&rec)?;
            }
            if commit {
                self.append_record(&WalRecord::<BLOCK_SIZE>::CommitTx { tx_id, region })?;
            }
            Ok(())
        })();

        match res {
            Ok(()) => {
                self.next_tx_id = next_id;
                Ok(tx_id)
            }
            Err(err) => {
                // Zero any partial bytes written before rolling back `self.len`.
                for b in &mut self.buf[start_len..self.len] {
                    *b = 0;
                }
                self.len = start_len;
                Err(err)
            }
        }
    }

    /// Appends a complete committed transaction (`BeginTx .. ops .. CommitTx`).
    ///
    /// Atomic with respect to buffer space: if the transaction does not fit,
    /// zero bytes are committed and `next_tx_id` is unchanged.
    pub fn append_tx<const BLOCK_SIZE: usize>(
        &mut self,
        region: RegionId,
        ops: &[WalOp<BLOCK_SIZE>],
    ) -> Result<u64, WalError> {
        self.append_tx_inner(region, ops, true)
    }

    /// Appends an uncommitted transaction (`BeginTx .. ops`, no `CommitTx`),
    /// useful for simulating power loss prior to commit.
    pub fn append_uncommitted_tx<const BLOCK_SIZE: usize>(
        &mut self,
        region: RegionId,
        ops: &[WalOp<BLOCK_SIZE>],
    ) -> Result<u64, WalError> {
        self.append_tx_inner(region, ops, false)
    }
}

/// Summary produced by torn-tail WAL recovery.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct RecoveryReport {
    /// Number of complete `BeginTx..CommitTx` transactions replayed.
    pub committed_txs: usize,
    /// Total individual operations applied across all committed transactions.
    pub replayed_ops: usize,
    /// Number of open transactions discarded because they lacked a valid `CommitTx`.
    pub discarded_uncommitted: usize,
    /// Byte offset of the last intact, CRC-verified frame prior to EOF or corruption.
    pub valid_bytes: usize,
    /// Trailing corrupt or truncated bytes ignored at the tail of the log.
    pub truncated_tail_bytes: usize,
    /// Highest committed `tx_id` replayed (`0` if none).
    pub last_tx_id: u64,
}

/// Zero-allocation two-pass torn-tail WAL scanner & replayer.
///
/// Scans `bytes` from offset `0`, verifying magic, checked frame bounds, and
/// CRC-32C before any tag dispatch. Only operations enclosed in a matching
/// `BeginTx { tx_id, region } .. CommitTx { tx_id, region }` span are passed
/// to `on_op`. Scanning stops cleanly at the first corrupt or truncated frame.
pub fn replay_committed<const BLOCK_SIZE: usize, F>(
    bytes: &[u8],
    mut on_op: F,
) -> Result<RecoveryReport, StorageError>
where
    F: FnMut(RegionId, WalOp<BLOCK_SIZE>) -> Result<(), StorageError>,
{
    let mut report = RecoveryReport::default();
    let mut offset = 0usize;

    while offset < bytes.len() {
        let (record, next_offset) = match decode_frame::<BLOCK_SIZE>(bytes, offset) {
            Ok(decoded) => decoded,
            Err(_) => {
                report.valid_bytes = offset;
                report.truncated_tail_bytes = bytes.len() - offset;
                return Ok(report);
            }
        };

        match record {
            WalRecord::BeginTx { tx_id, region } => {
                // Pass 1: verify all frames up to a matching CommitTx before replaying.
                let body_start = next_offset;
                let mut scan = body_start;
                let mut committed_end: Option<(usize, usize)> = None;
                let mut restarted_at: Option<usize> = None;

                while scan < bytes.len() {
                    let (inner, inner_next) = match decode_frame::<BLOCK_SIZE>(bytes, scan) {
                        Ok(decoded) => decoded,
                        Err(_) => {
                            // Torn or corrupt frame inside open transaction: discard tx and stop.
                            report.discarded_uncommitted += 1;
                            report.valid_bytes = scan;
                            report.truncated_tail_bytes = bytes.len() - scan;
                            return Ok(report);
                        }
                    };

                    match inner {
                        WalRecord::CommitTx {
                            tx_id: c_id,
                            region: c_reg,
                        } if c_id == tx_id && c_reg == region => {
                            committed_end = Some((scan, inner_next));
                            break;
                        }
                        WalRecord::BeginTx { .. } => {
                            // Previous transaction was never committed; abandon it and
                            // resume scanning from this new BeginTx.
                            report.discarded_uncommitted += 1;
                            restarted_at = Some(scan);
                            break;
                        }
                        _ => {
                            scan = inner_next;
                        }
                    }
                }

                if let Some((body_end, after_commit)) = committed_end {
                    // Pass 2: replay verified operations strictly within [body_start, body_end).
                    let mut replay = body_start;
                    while replay < body_end {
                        let (inner, inner_next) = decode_frame::<BLOCK_SIZE>(bytes, replay)
                            .map_err(|_| StorageError::WalCorrupt)?;
                        let (op_tx, op_reg) = inner.header();
                        if op_tx == tx_id
                            && op_reg == region
                            && let Some(op) = inner.as_op()
                        {
                            on_op(region, op)?;
                            report.replayed_ops += 1;
                        }
                        replay = inner_next;
                    }

                    report.committed_txs += 1;
                    report.last_tx_id = tx_id;
                    offset = after_commit;
                } else if let Some(new_begin) = restarted_at {
                    offset = new_begin;
                } else {
                    // Reached clean EOF before CommitTx: discard uncommitted tail.
                    report.discarded_uncommitted += 1;
                    report.valid_bytes = scan;
                    report.truncated_tail_bytes = 0;
                    return Ok(report);
                }
            }
            // Orphan op or stray CommitTx outside BeginTx: ignore cleanly.
            _ => {
                offset = next_offset;
            }
        }
    }

    report.valid_bytes = offset;
    report.truncated_tail_bytes = 0;
    Ok(report)
}

/// Applies one decoded [`WalOp`] to a [`DomainVolume`].
pub fn apply_op_to_domain<
    const BLOCK_SIZE: usize,
    const MAX_EXTENTS: usize,
    const MAX_FILES: usize,
    const MAX_SNAPSHOTS: usize,
>(
    volume: &mut DomainVolume<BLOCK_SIZE, MAX_EXTENTS, MAX_FILES, MAX_SNAPSHOTS>,
    op: WalOp<BLOCK_SIZE>,
) -> Result<(), StorageError> {
    match op {
        WalOp::WriteFile { file_id, data } => {
            volume.write_file(file_id, &data)?;
            Ok(())
        }
        WalOp::DeleteFile { file_id } => volume.delete_file(file_id),
        WalOp::CreateSnapshot { snap_id } => {
            volume.create_snapshot(snap_id)?;
            Ok(())
        }
        WalOp::RestoreSnapshot { snap_id } => {
            volume.restore_snapshot(snap_id)?;
            Ok(())
        }
        WalOp::Expire => {
            volume.expire()?;
            Ok(())
        }
        WalOp::DeleteSnapshot { snap_id } => volume.delete_snapshot(snap_id),
    }
}

/// Replays all committed WAL transactions targeting `volume.region()` onto `volume`.
pub fn recover_domain<
    const BLOCK_SIZE: usize,
    const MAX_EXTENTS: usize,
    const MAX_FILES: usize,
    const MAX_SNAPSHOTS: usize,
>(
    volume: &mut DomainVolume<BLOCK_SIZE, MAX_EXTENTS, MAX_FILES, MAX_SNAPSHOTS>,
    bytes: &[u8],
) -> Result<RecoveryReport, StorageError> {
    let target_region = volume.region();
    replay_committed(bytes, |region, op| {
        if region == target_region {
            apply_op_to_domain(volume, op)?;
        }
        Ok(())
    })
}
