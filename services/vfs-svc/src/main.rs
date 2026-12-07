//! Unprivileged Ring-3 HALOS **Persistent CoW Merkle VFS Service** (`services/vfs-svc`).
//!
//! Runs strictly in Ring 3 inside its own isolated `CR3` and `DomainId` with
//! ZERO hardware I/O capabilities (`CAP_MMIO`/`CAP_DMA`) — all disk persistence
//! goes exclusively over copy-only Tier-A/Tier-B IPC to the unprivileged Ring-3
//! `services/virtio-blk` driver!
//!
//! # On-Disk Layout (4 KiB blocks on QEMU `disk.img`)
//! - **Block 0 (Superblock, 60 bytes + zero padding):**
//!   - `magic = *b"HALOSVFS"` (8 B)
//!   - `version = 1u32` (4 B)
//!   - `wal_start_block: u32` (4 B: `1` = Slot A blocks `1..=4`, `5` = Slot B blocks `5..=8`)
//!   - `wal_bytes_len: u32` (4 B)
//!   - `wal_blocks: u32` (4 B)
//!   - `expected_merkle_root: [u8; 32]` (32 B)
//!   - `superblock_crc32c: u32` (4 B, Castagnoli CRC-32C over bytes `0..56`)
//! - **Ping-Pong WAL Slots (`1..=4` and `5..=8`, CRC-32C Framed WAL):**
//!   - Every WAL write/compaction targets the **inactive** slot + `BlkOp::Flush`
//!     (`VIRTIO_BLK_T_FLUSH`) BEFORE flipping Block 0 Superblock + `Flush`.

#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

use halos_abi::{
    BLK_BLOCK_SIZE, BLK_REQ_HEADER_WIRE_SIZE, BLK_REQ_TAG, BLK_RESP_HEADER_WIRE_SIZE, BLK_RESP_TAG,
    BlkOp, BlkReqHeader, BlkRespHeader, CapSlot, Epoch, HandleKind, RecvMode, RegionId,
    SLOT_FLAG_OPTIONAL, SyscallStatus, TraceLevel, TraceRecord, VFS_CMD_TAG, VFS_FILE_BLOCK_SIZE,
    VFS_REPLY_TAG, VFS_REPLY_WIRE_SIZE, VfsBootMode, VfsClientCmd, VfsReply, WireCodec,
};
use halos_rt::{
    ClaimOnceStatic, EndpointRecvRole, EndpointSendRole, TYPED_SLOT_HEAP, TypedSlot,
    find_handle_nth, parse_stackful_auxv, syscall_exit, syscall_recv, syscall_send, syscall_trace,
    syscall_yield,
};
use halos_vfs_svc::wal::{WalRecord, decode_frame};
use halos_vfs_svc::{
    DomainVolume, FileId, SnapshotId, WalLog, WalOp, crc32c, recover_domain,
};

/// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`) & typed capability slots:
/// - Slot 0: `HeapGrant` (`ReadWrite`)
/// - Slot 1: `VFS_CMD_EP` (`EndpointRecv`)
/// - Slot 2: `VFS_REPLY_EP` (`EndpointSend`)
/// - Slot 3: Initial `BLK_REQ_EP` (`EndpointSend`)
/// - Slot 4: Initial `BLK_REPLY_EP` (`EndpointRecv`)
/// - Slot 5: Rebound `BLK_REQ_EP` (`EndpointSend`, optional for M4 driver recovery)
/// - Slot 6: Rebound `BLK_REPLY_EP` (`EndpointRecv`, optional for M4 driver recovery)
const SLOT_VFS_CMD: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_VFS_REPLY: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
const SLOT_BLK_REQ_INIT: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(3));
const SLOT_BLK_REPLY_INIT: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(4));
const SLOT_BLK_REQ_REBOUND: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(5));
const SLOT_BLK_REPLY_REBOUND: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(6));

halos_rt::halos_note_stackful!(16);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_VFS_CMD.default_spec(),
    SLOT_VFS_REPLY.default_spec(),
    SLOT_BLK_REQ_INIT.default_spec(),
    SLOT_BLK_REPLY_INIT.default_spec(),
    SLOT_BLK_REQ_REBOUND.spec(0, SLOT_FLAG_OPTIONAL),
    SLOT_BLK_REPLY_REBOUND.spec(0, SLOT_FLAG_OPTIONAL),
]);
halos_rt::halos_entry_stackful!(vfs_svc_main);

const SUPERBLOCK_MAGIC: [u8; 8] = *b"HALOSVFS";
const SUPERBLOCK_VERSION: u32 = 1;
const SUPERBLOCK_LEN: usize = 60;
const WAL_REGION: RegionId = RegionId(1);
const WAL_SLOT_A_START: u32 = 1;
const WAL_SLOT_B_START: u32 = 5;
const MAX_WAL_BLOCKS: usize = 4;
const MAX_WAL_BYTES: usize = MAX_WAL_BLOCKS * BLK_BLOCK_SIZE; // 16 KiB

const TORN_TAIL_GARBAGE: [u8; 24] = *b"HWAL\xff\x00\x00\x00\xde\xad\xbe\xefHALOS_TORN12";

const TRACE_VFS_READY: u32 = 0x7101;
const TRACE_VFS_FORMATTED: u32 = 0x7110;
const TRACE_VFS_RECOVERED: u32 = 0x7120;
const TRACE_VFS_REBOUND_BLK: u32 = 0x7130;
const TRACE_VFS_VERIFIED_RELOAD: u32 = 0x7140;
const TRACE_VFS_CHECKPOINTED: u32 = 0x7150;

const BLK_IPC_BUF_SIZE: usize = BLK_REQ_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE;

// Static `.bss` storage keeping Ring-3 stack usage tiny (claimed once in `vfs_svc_main`).
static VOLUME: ClaimOnceStatic<DomainVolume<64, 64, 16, 4>> =
    ClaimOnceStatic::new(DomainVolume::new(WAL_REGION, Epoch::INITIAL));
static VERIFY_VOLUME: ClaimOnceStatic<DomainVolume<64, 64, 16, 4>> =
    ClaimOnceStatic::new(DomainVolume::new(WAL_REGION, Epoch::INITIAL));
static WAL_BUF: ClaimOnceStatic<[u8; MAX_WAL_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_WAL_BYTES]);
static VERIFY_WAL_BUF: ClaimOnceStatic<[u8; MAX_WAL_BYTES]> =
    ClaimOnceStatic::new([0u8; MAX_WAL_BYTES]);
static BLK_TX_BUF: ClaimOnceStatic<[u8; BLK_IPC_BUF_SIZE]> =
    ClaimOnceStatic::new([0u8; BLK_IPC_BUF_SIZE]);
static BLK_RX_BUF: ClaimOnceStatic<[u8; BLK_IPC_BUF_SIZE]> =
    ClaimOnceStatic::new([0u8; BLK_IPC_BUF_SIZE]);
static BLOCK0_BUF: ClaimOnceStatic<[u8; BLK_BLOCK_SIZE]> =
    ClaimOnceStatic::new([0u8; BLK_BLOCK_SIZE]);

struct VfsBuffers<'a> {
    volume: &'a mut DomainVolume<64, 64, 16, 4>,
    verify_volume: &'a mut DomainVolume<64, 64, 16, 4>,
    wal_buf: &'a mut [u8; MAX_WAL_BYTES],
    verify_wal_buf: &'a mut [u8; MAX_WAL_BYTES],
    block0_buf: &'a mut [u8; BLK_BLOCK_SIZE],
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { asm!("ud2", options(noreturn)) }
}

fn make_tagged_block(prefix: &[u8], fill: u8) -> [u8; VFS_FILE_BLOCK_SIZE] {
    let mut out = [fill; VFS_FILE_BLOCK_SIZE];
    let n = prefix.len().min(VFS_FILE_BLOCK_SIZE);
    out[..n].copy_from_slice(&prefix[..n]);
    out
}

fn expected_file1() -> [u8; VFS_FILE_BLOCK_SIZE] {
    make_tagged_block(b"HALOS-M4-FILE1-PERSISTENT-MERKLE-LEAF-V1", 0x11)
}

fn expected_file2_v1() -> [u8; VFS_FILE_BLOCK_SIZE] {
    make_tagged_block(b"HALOS-M4-FILE2-SNAPSHOT-ORIGIN-V1", 0x21)
}

fn expected_file2_v2() -> [u8; VFS_FILE_BLOCK_SIZE] {
    make_tagged_block(b"HALOS-M4-FILE2-COW-OVERWRITTEN-V2", 0x22)
}

fn expected_file3() -> [u8; VFS_FILE_BLOCK_SIZE] {
    make_tagged_block(b"HALOS-M4-FILE3-EPHEMERAL-DELETED", 0x33)
}

#[derive(Copy, Clone)]
struct Superblock {
    wal_start_block: u32,
    wal_bytes_len: u32,
    wal_blocks: u32,
    expected_merkle_root: [u8; 32],
}

#[inline]
const fn inactive_wal_slot(active: u32) -> u32 {
    if active == WAL_SLOT_A_START {
        WAL_SLOT_B_START
    } else {
        WAL_SLOT_A_START
    }
}

fn encode_superblock(sb: &Superblock, block0: &mut [u8; BLK_BLOCK_SIZE]) {
    block0.fill(0);
    block0[0..8].copy_from_slice(&SUPERBLOCK_MAGIC);
    block0[8..12].copy_from_slice(&SUPERBLOCK_VERSION.to_le_bytes());
    block0[12..16].copy_from_slice(&sb.wal_start_block.to_le_bytes());
    block0[16..20].copy_from_slice(&sb.wal_bytes_len.to_le_bytes());
    block0[20..24].copy_from_slice(&sb.wal_blocks.to_le_bytes());
    block0[24..56].copy_from_slice(&sb.expected_merkle_root);
    let crc = crc32c(&block0[0..56]);
    block0[56..SUPERBLOCK_LEN].copy_from_slice(&crc.to_le_bytes());
}

fn decode_superblock(block0: &[u8; BLK_BLOCK_SIZE]) -> Option<Superblock> {
    if block0[0..8] != SUPERBLOCK_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes([block0[8], block0[9], block0[10], block0[11]]);
    if version != SUPERBLOCK_VERSION {
        return None;
    }
    let stored_crc = u32::from_le_bytes([block0[56], block0[57], block0[58], block0[59]]);
    if crc32c(&block0[0..56]) != stored_crc {
        return None;
    }
    let wal_start_block = u32::from_le_bytes([block0[12], block0[13], block0[14], block0[15]]);
    if wal_start_block != WAL_SLOT_A_START && wal_start_block != WAL_SLOT_B_START {
        return None;
    }
    let wal_bytes_len = u32::from_le_bytes([block0[16], block0[17], block0[18], block0[19]]);
    let wal_blocks = u32::from_le_bytes([block0[20], block0[21], block0[22], block0[23]]);
    if wal_bytes_len == 0 || (wal_bytes_len as usize) > MAX_WAL_BYTES {
        return None;
    }
    let expected_blocks = wal_bytes_len.div_ceil(BLK_BLOCK_SIZE as u32);
    if wal_blocks != expected_blocks || (wal_blocks as usize) > MAX_WAL_BLOCKS {
        return None;
    }
    let mut expected_merkle_root = [0u8; 32];
    expected_merkle_root.copy_from_slice(&block0[24..56]);
    Some(Superblock {
        wal_start_block,
        wal_bytes_len,
        wal_blocks,
        expected_merkle_root,
    })
}

struct BlkClient<'a> {
    req_slot: TypedSlot<EndpointSendRole>,
    reply_slot: TypedSlot<EndpointRecvRole>,
    next_req_id: u64,
    tx_buf: &'a mut [u8; BLK_IPC_BUF_SIZE],
    rx_buf: &'a mut [u8; BLK_IPC_BUF_SIZE],
}

impl BlkClient<'_> {
    #[inline]
    fn alloc_req_id(&mut self) -> u64 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
        id
    }

    fn recv_ack(&self, expected_req_id: u64, err_base: u32) -> Result<BlkRespHeader, u32> {
        let mut resp_buf = [0u8; BLK_RESP_HEADER_WIRE_SIZE];
        let meta = syscall_recv(self.reply_slot.slot(), RecvMode::Blocking, &mut resp_buf)
            .map_err(|_| err_base + 2)?;
        if meta.tag != BLK_RESP_TAG || (meta.len as usize) != BLK_RESP_HEADER_WIRE_SIZE {
            return Err(err_base + 3);
        }
        let resp = BlkRespHeader::decode_exact(&resp_buf).map_err(|_| err_base + 4)?;
        if resp.req_id != expected_req_id || resp.status != 0 {
            return Err(err_base + 5);
        }
        Ok(resp)
    }

    fn call_nodata(&mut self, op: BlkOp, block_idx: u64, err_base: u32) -> Result<BlkRespHeader, u32> {
        let req_id = self.alloc_req_id();
        let mut req_buf = [0u8; BLK_REQ_HEADER_WIRE_SIZE];
        let req = BlkReqHeader {
            req_id,
            op,
            block_idx,
        };
        req.encode_to_slice(&mut req_buf).map_err(|_| err_base)?;
        syscall_send(self.req_slot.slot(), BLK_REQ_TAG, &req_buf, None, 0)
            .map_err(|_| err_base + 1)?;
        self.recv_ack(req_id, err_base)
    }

    fn capacity(&mut self) -> Result<u64, u32> {
        Ok(self.call_nodata(BlkOp::Capacity, 0, 101)?.capacity_blocks)
    }

    fn read_block(&mut self, block_idx: u64, dst: &mut [u8; BLK_BLOCK_SIZE]) -> Result<(), u32> {
        let req_id = self.alloc_req_id();
        let mut req_buf = [0u8; BLK_REQ_HEADER_WIRE_SIZE];
        let req = BlkReqHeader {
            req_id,
            op: BlkOp::Read,
            block_idx,
        };
        req.encode_to_slice(&mut req_buf).map_err(|_| 110u32)?;
        syscall_send(self.req_slot.slot(), BLK_REQ_TAG, &req_buf, None, 0).map_err(|_| 111u32)?;

        let meta = syscall_recv(self.reply_slot.slot(), RecvMode::Blocking, self.rx_buf)
            .map_err(|_| 112u32)?;
        if meta.tag != BLK_RESP_TAG
            || (meta.len as usize) != BLK_RESP_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE
        {
            return Err(113);
        }
        let resp = BlkRespHeader::decode_exact(&self.rx_buf[..BLK_RESP_HEADER_WIRE_SIZE])
            .map_err(|_| 114u32)?;
        if resp.req_id != req_id || resp.status != 0 {
            return Err(115);
        }
        dst.copy_from_slice(
            &self.rx_buf[BLK_RESP_HEADER_WIRE_SIZE..BLK_RESP_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE],
        );
        Ok(())
    }

    fn write_block(&mut self, block_idx: u64, src: &[u8; BLK_BLOCK_SIZE]) -> Result<(), u32> {
        let req_id = self.alloc_req_id();
        let req = BlkReqHeader {
            req_id,
            op: BlkOp::Write,
            block_idx,
        };
        req.encode_to_slice(&mut self.tx_buf[..BLK_REQ_HEADER_WIRE_SIZE])
            .map_err(|_| 120u32)?;
        self.tx_buf[BLK_REQ_HEADER_WIRE_SIZE..BLK_REQ_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE]
            .copy_from_slice(src);
        syscall_send(self.req_slot.slot(), BLK_REQ_TAG, self.tx_buf, None, 0)
            .map_err(|_| 121u32)?;
        let _ = self.recv_ack(req_id, 120)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), u32> {
        let _ = self.call_nodata(BlkOp::Flush, 0, 130)?;
        Ok(())
    }

    #[cfg(feature = "fault-injection")]
    fn send_fault_trigger(&mut self) -> Result<(), u32> {
        let req_id = self.alloc_req_id();
        let mut req_buf = [0u8; BLK_REQ_HEADER_WIRE_SIZE];
        let req = BlkReqHeader {
            req_id,
            op: BlkOp::FaultTrigger,
            block_idx: 0,
        };
        req.encode_to_slice(&mut req_buf).map_err(|_| 140u32)?;
        syscall_send(self.req_slot.slot(), BLK_REQ_TAG, &req_buf, None, 0).map_err(|_| 141u32)?;
        Ok(())
    }
}

fn read_wal_blocks(
    blk: &mut BlkClient<'_>,
    start_block: u32,
    wal_blocks: u32,
    dst: &mut [u8; MAX_WAL_BYTES],
) -> Result<(), u32> {
    dst.fill(0);
    let mut page = [0u8; BLK_BLOCK_SIZE];
    for b in 0..(wal_blocks as usize) {
        blk.read_block((start_block as u64) + (b as u64), &mut page)?;
        let off = b * BLK_BLOCK_SIZE;
        dst[off..off + BLK_BLOCK_SIZE].copy_from_slice(&page);
    }
    Ok(())
}

/// Persist `wal_bytes` into the **inactive** ping-pong WAL slot (`1..=4` or
/// `5..=8`), flush to disk, then flip Block 0 Superblock to point at the newly
/// flushed slot and flush again (`[MF-6]`). Returns the newly active `wal_start_block`.
fn persist_wal_and_superblock(
    blk: &mut BlkClient<'_>,
    block0: &mut [u8; BLK_BLOCK_SIZE],
    active_slot: u32,
    wal_bytes: &[u8],
    merkle_root: [u8; 32],
) -> Result<u32, u32> {
    let wal_len = wal_bytes.len();
    if wal_len == 0 || wal_len > MAX_WAL_BYTES {
        return Err(200);
    }
    let wal_blocks = wal_len.div_ceil(BLK_BLOCK_SIZE);
    let target_slot = inactive_wal_slot(active_slot);

    let mut page = [0u8; BLK_BLOCK_SIZE];
    for b in 0..wal_blocks {
        page.fill(0);
        let start = b * BLK_BLOCK_SIZE;
        let end = (start + BLK_BLOCK_SIZE).min(wal_len);
        page[..end - start].copy_from_slice(&wal_bytes[start..end]);
        blk.write_block((target_slot as u64) + (b as u64), &page)?;
    }
    // Durability barrier #1: inactive WAL slot MUST hit disk before updating Block 0!
    blk.flush()?;

    let sb = Superblock {
        wal_start_block: target_slot,
        wal_bytes_len: wal_len as u32,
        wal_blocks: wal_blocks as u32,
        expected_merkle_root: merkle_root,
    };
    encode_superblock(&sb, block0);
    blk.write_block(0, block0)?;
    // Durability barrier #2: Superblock flip commit flush (`VIRTIO_BLK_T_FLUSH`).
    blk.flush()?;

    Ok(target_slot)
}

fn send_reply(reply_ep: TypedSlot<EndpointSendRole>, reply: &VfsReply) {
    let mut wire = [0u8; VFS_REPLY_WIRE_SIZE];
    if reply.encode_to_slice(&mut wire).is_ok() {
        let _ = syscall_send(reply_ep.slot(), VFS_REPLY_TAG, &wire, None, 0);
    }
}

fn root_u64_pair(root: &[u8; 32]) -> (u64, u64) {
    let lo = u64::from_le_bytes([
        root[0], root[1], root[2], root[3], root[4], root[5], root[6], root[7],
    ]);
    let hi = u64::from_le_bytes([
        root[8], root[9], root[10], root[11], root[12], root[13], root[14], root[15],
    ]);
    (lo, hi)
}

struct VfsState {
    mounted: bool,
    active_wal_slot: u32,
    wal_valid_len: usize,
    next_tx_id: u64,
}

/// Copy only complete committed `BeginTx..CommitTx` spans from `src` into `dst`,
/// stripping any uncommitted transactions or torn tail bytes while preserving
/// every live file AND every CoW snapshot (`[MF-6]`).
fn compact_committed_wal(
    src: &[u8],
    dst: &mut [u8; MAX_WAL_BYTES],
) -> Result<(usize, u64), u32> {
    dst.fill(0);
    let mut out_len = 0usize;
    let mut last_tx_id = 0u64;
    let mut offset = 0usize;

    while offset < src.len() {
        let Ok((record, next_offset)) = decode_frame::<VFS_FILE_BLOCK_SIZE>(src, offset) else {
            break;
        };
        match record {
            WalRecord::BeginTx { tx_id, region } => {
                let tx_start = offset;
                let mut scan = next_offset;
                let mut committed_end = None;
                let mut restarted_at = None;

                while scan < src.len() {
                    let Ok((inner, inner_next)) = decode_frame::<VFS_FILE_BLOCK_SIZE>(src, scan)
                    else {
                        break;
                    };
                    match inner {
                        WalRecord::CommitTx {
                            tx_id: c_id,
                            region: c_reg,
                        } if c_id == tx_id && c_reg == region => {
                            committed_end = Some(inner_next);
                            break;
                        }
                        WalRecord::BeginTx { .. } => {
                            restarted_at = Some(scan);
                            break;
                        }
                        _ => {
                            scan = inner_next;
                        }
                    }
                }

                if let Some(after_commit) = committed_end {
                    let span = &src[tx_start..after_commit];
                    if out_len + span.len() > dst.len() {
                        return Err(503);
                    }
                    dst[out_len..out_len + span.len()].copy_from_slice(span);
                    out_len += span.len();
                    last_tx_id = tx_id;
                    offset = after_commit;
                } else if let Some(new_begin) = restarted_at {
                    offset = new_begin;
                } else {
                    break;
                }
            }
            _ => {
                offset = next_offset;
            }
        }
    }

    if out_len == 0 {
        return Err(504);
    }
    Ok((out_len, last_tx_id))
}

fn restore_volume_from_durable_wal(bufs: &mut VfsBuffers<'_>, state: &VfsState) {
    *bufs.volume = DomainVolume::new(WAL_REGION, Epoch::INITIAL);
    let _ = recover_domain(bufs.volume, &bufs.wal_buf[..state.wal_valid_len]);
}

/// Stage a single-op WAL transaction into `VERIFY_WAL_BUF`, flush to the
/// inactive ping-pong disk slot + Superblock, and swap into `WAL_BUF` ONLY
/// after Block 0 `Flush` succeeds. On failure, restores `VOLUME` from durable
/// `WAL_BUF[..state.wal_valid_len]` so memory never diverges from disk (`[MF-6]`).
fn persist_staged_tx(
    blk: &mut BlkClient<'_>,
    bufs: &mut VfsBuffers<'_>,
    state: &mut VfsState,
    op: WalOp<VFS_FILE_BLOCK_SIZE>,
) -> Result<(usize, [u8; 32]), u32> {
    bufs.verify_wal_buf.fill(0);
    bufs.verify_wal_buf[..state.wal_valid_len]
        .copy_from_slice(&bufs.wal_buf[..state.wal_valid_len]);

    let append_res =
        WalLog::from_existing(bufs.verify_wal_buf, state.wal_valid_len, state.next_tx_id).and_then(
            |mut w| {
                w.append_tx(WAL_REGION, &[op])?;
                Ok((w.len(), w.next_tx_id()))
            },
        );
    let (new_len, new_tx) = match append_res {
        Ok(pair) => pair,
        Err(_) => {
            restore_volume_from_durable_wal(bufs, state);
            return Err(602);
        }
    };

    let root = bufs.volume.merkle_root();
    match persist_wal_and_superblock(
        blk,
        bufs.block0_buf,
        state.active_wal_slot,
        &bufs.verify_wal_buf[..new_len],
        root,
    ) {
        Ok(new_slot) => {
            bufs.wal_buf[..new_len].copy_from_slice(&bufs.verify_wal_buf[..new_len]);
            bufs.wal_buf[new_len..].fill(0);
            state.active_wal_slot = new_slot;
            state.wal_valid_len = new_len;
            state.next_tx_id = new_tx;
            Ok((new_len, root))
        }
        Err(e) => {
            restore_volume_from_durable_wal(bufs, state);
            Err(e)
        }
    }
}

fn handle_init_or_recover(
    blk: &mut BlkClient<'_>,
    bufs: &mut VfsBuffers<'_>,
    state: &mut VfsState,
) -> VfsReply {
    let cap_blocks = match blk.capacity() {
        Ok(c) if c >= 16 => c,
        Ok(_) => return VfsReply { status: 301, ..Default::default() },
        Err(e) => return VfsReply { status: e, ..Default::default() },
    };

    if let Err(e) = blk.read_block(0, bufs.block0_buf) {
        return VfsReply { status: e, ..Default::default() };
    }

    if let Some(sb) = decode_superblock(bufs.block0_buf) {
        // ── Boot 2+: Generic Cold-Reboot WAL Replay + Torn-Tail Recovery ──
        *bufs.volume = DomainVolume::new(WAL_REGION, Epoch::INITIAL);
        if let Err(e) = read_wal_blocks(blk, sb.wal_start_block, sb.wal_blocks, bufs.wal_buf) {
            return VfsReply { status: e, ..Default::default() };
        }

        let report = match recover_domain(bufs.volume, &bufs.wal_buf[..sb.wal_bytes_len as usize]) {
            Ok(r) => r,
            Err(_) => return VfsReply { status: 310, ..Default::default() },
        };
        let recovered_root = bufs.volume.merkle_root();
        if recovered_root != sb.expected_merkle_root {
            return VfsReply { status: 311, ..Default::default() };
        }
        if !bufs.volume.scrub().is_clean() || bufs.volume.verify_invariants().is_err() {
            return VfsReply { status: 312, ..Default::default() };
        }

        state.mounted = true;
        state.active_wal_slot = sb.wal_start_block;
        state.wal_valid_len = report.valid_bytes;
        state.next_tx_id = report.last_tx_id.saturating_add(1);

        let (r0, r1) = root_u64_pair(&recovered_root);
        let _ = syscall_trace(&TraceRecord::new(
            TRACE_VFS_RECOVERED,
            TraceLevel::Info,
            0,
            &[
                report.committed_txs as u64,
                ((report.discarded_uncommitted as u64) << 32) | (report.truncated_tail_bytes as u64),
                r0,
                r1,
            ],
        ));

        return VfsReply {
            status: 0,
            boot_mode: VfsBootMode::Recovered as u32,
            merkle_root: recovered_root,
            aux0: report.committed_txs as u64,
            aux1: ((report.discarded_uncommitted as u64) << 32)
                | (report.truncated_tail_bytes as u64),
            file_data: [0u8; VFS_FILE_BLOCK_SIZE],
        };
    }

    // Fail closed if Block 0 is non-zero yet fails Superblock validation (`[MF-6]`):
    // NEVER wipe a potentially corrupt disk!
    if !bufs.block0_buf.iter().all(|&b| b == 0) {
        return VfsReply { status: 302, ..Default::default() };
    }

    // ── Boot 1: Blank Disk Format, CoW Transactions, Torn-Tail Injection, & Flush ──
    *bufs.volume = DomainVolume::new(WAL_REGION, Epoch::INITIAL);
    bufs.wal_buf.fill(0);

    let f1 = expected_file1();
    let f2_v1 = expected_file2_v1();
    let f2_v2 = expected_file2_v2();
    let f3 = expected_file3();

    let (valid_len, total_len, next_tx) = {
        let mut wal = WalLog::new(bufs.wal_buf);

        // Tx 1: Write File 1 + File 2 (v1).
        if bufs.volume.write_file(FileId(1), &f1).is_err()
            || bufs.volume.write_file(FileId(2), &f2_v1).is_err()
            || wal
                .append_tx(
                    WAL_REGION,
                    &[
                        WalOp::WriteFile {
                            file_id: FileId(1),
                            data: f1,
                        },
                        WalOp::WriteFile {
                            file_id: FileId(2),
                            data: f2_v1,
                        },
                    ],
                )
                .is_err()
        {
            return VfsReply { status: 320, ..Default::default() };
        }

        // Tx 2: CoW Snapshot 1.
        if bufs.volume.create_snapshot(SnapshotId(1)).is_err()
            || wal
                .append_tx::<VFS_FILE_BLOCK_SIZE>(
                    WAL_REGION,
                    &[WalOp::CreateSnapshot {
                        snap_id: SnapshotId(1),
                    }],
                )
                .is_err()
        {
            return VfsReply { status: 321, ..Default::default() };
        }

        // Tx 3: CoW overwrite File 2 -> v2 + write ephemeral File 3.
        if bufs.volume.write_file(FileId(2), &f2_v2).is_err()
            || bufs.volume.write_file(FileId(3), &f3).is_err()
            || wal
                .append_tx(
                    WAL_REGION,
                    &[
                        WalOp::WriteFile {
                            file_id: FileId(2),
                            data: f2_v2,
                        },
                        WalOp::WriteFile {
                            file_id: FileId(3),
                            data: f3,
                        },
                    ],
                )
                .is_err()
        {
            return VfsReply { status: 322, ..Default::default() };
        }

        // Tx 4: Delete File 3.
        if bufs.volume.delete_file(FileId(3)).is_err()
            || wal
                .append_tx::<VFS_FILE_BLOCK_SIZE>(
                    WAL_REGION,
                    &[WalOp::DeleteFile { file_id: FileId(3) }],
                )
                .is_err()
        {
            return VfsReply { status: 323, ..Default::default() };
        }

        let clean_len = wal.len();
        let next_tx_id = wal.next_tx_id();

        // Append simulated uncommitted crash transaction + torn-tail garbage
        // (proving two-pass torn-tail recovery on Boot 2 cold reboot!).
        if wal
            .append_uncommitted_tx(
                WAL_REGION,
                &[WalOp::WriteFile {
                    file_id: FileId(99),
                    data: [0xEE; VFS_FILE_BLOCK_SIZE],
                }],
            )
            .is_err()
        {
            return VfsReply { status: 324, ..Default::default() };
        }
        let after_uncommitted = wal.len();
        (clean_len, after_uncommitted, next_tx_id)
    };

    if total_len + TORN_TAIL_GARBAGE.len() > MAX_WAL_BYTES {
        return VfsReply { status: 325, ..Default::default() };
    }
    bufs.wal_buf[total_len..total_len + TORN_TAIL_GARBAGE.len()]
        .copy_from_slice(&TORN_TAIL_GARBAGE);
    let wal_disk_len = total_len + TORN_TAIL_GARBAGE.len();

    if !bufs.volume.scrub().is_clean() || bufs.volume.verify_invariants().is_err() {
        return VfsReply { status: 326, ..Default::default() };
    }
    let merkle_root = bufs.volume.merkle_root();

    let new_slot = match persist_wal_and_superblock(
        blk,
        bufs.block0_buf,
        0,
        &bufs.wal_buf[..wal_disk_len],
        merkle_root,
    ) {
        Ok(slot) => slot,
        Err(e) => return VfsReply { status: e, ..Default::default() },
    };

    state.mounted = true;
    state.active_wal_slot = new_slot;
    state.wal_valid_len = valid_len;
    state.next_tx_id = next_tx;

    let (r0, r1) = root_u64_pair(&merkle_root);
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_VFS_FORMATTED,
        TraceLevel::Info,
        0,
        &[cap_blocks, wal_disk_len as u64, r0, r1],
    ));

    VfsReply {
        status: 0,
        boot_mode: VfsBootMode::Formatted as u32,
        merkle_root,
        aux0: 4,
        aux1: wal_disk_len as u64,
        file_data: [0u8; VFS_FILE_BLOCK_SIZE],
    }
}

fn handle_verify_disk_reload(blk: &mut BlkClient<'_>, bufs: &mut VfsBuffers<'_>) -> VfsReply {
    if let Err(e) = blk.read_block(0, bufs.block0_buf) {
        return VfsReply { status: e, ..Default::default() };
    }
    let Some(sb) = decode_superblock(bufs.block0_buf) else {
        return VfsReply { status: 401, ..Default::default() };
    };

    if let Err(e) = read_wal_blocks(blk, sb.wal_start_block, sb.wal_blocks, bufs.verify_wal_buf) {
        return VfsReply { status: e, ..Default::default() };
    }

    *bufs.verify_volume = DomainVolume::new(WAL_REGION, Epoch::INITIAL);
    let report = match recover_domain(
        bufs.verify_volume,
        &bufs.verify_wal_buf[..sb.wal_bytes_len as usize],
    ) {
        Ok(r) => r,
        Err(_) => return VfsReply { status: 402, ..Default::default() },
    };

    let reloaded_root = bufs.verify_volume.merkle_root();
    if reloaded_root != sb.expected_merkle_root || reloaded_root != bufs.volume.merkle_root() {
        return VfsReply { status: 403, ..Default::default() };
    }
    if !bufs.verify_volume.scrub().is_clean() || bufs.verify_volume.verify_invariants().is_err() {
        return VfsReply { status: 404, ..Default::default() };
    }

    let (r0, r1) = root_u64_pair(&reloaded_root);
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_VFS_VERIFIED_RELOAD,
        TraceLevel::Info,
        0,
        &[report.committed_txs as u64, report.truncated_tail_bytes as u64, r0, r1],
    ));

    VfsReply {
        status: 0,
        boot_mode: VfsBootMode::None as u32,
        merkle_root: reloaded_root,
        aux0: report.committed_txs as u64,
        aux1: report.truncated_tail_bytes as u64,
        file_data: [0u8; VFS_FILE_BLOCK_SIZE],
    }
}

fn handle_checkpoint(
    blk: &mut BlkClient<'_>,
    bufs: &mut VfsBuffers<'_>,
    state: &mut VfsState,
) -> VfsReply {
    if !state.mounted {
        return VfsReply { status: 500, ..Default::default() };
    }

    // Stage compacted WAL in `VERIFY_WAL_BUF` (NEVER wiping `WAL_BUF` in place!),
    // stripping any uncommitted/torn tail while preserving ALL live files & snapshots.
    let (compact_len, last_tx_id) =
        match compact_committed_wal(&bufs.wal_buf[..state.wal_valid_len], bufs.verify_wal_buf) {
            Ok(pair) => pair,
            Err(e) => return VfsReply { status: e, ..Default::default() },
        };
    let next_tx = last_tx_id.saturating_add(1);

    // Self-verify staged WAL reproduces the exact live Merkle root AND snapshot count.
    *bufs.verify_volume = DomainVolume::new(WAL_REGION, Epoch::INITIAL);
    let Ok(verify_rep) = recover_domain(bufs.verify_volume, &bufs.verify_wal_buf[..compact_len])
    else {
        return VfsReply { status: 505, ..Default::default() };
    };
    let live_root = bufs.volume.merkle_root();
    if bufs.verify_volume.merkle_root() != live_root
        || bufs.verify_volume.snapshot_count() != bufs.volume.snapshot_count()
        || verify_rep.discarded_uncommitted != 0
        || verify_rep.truncated_tail_bytes != 0
    {
        return VfsReply { status: 506, ..Default::default() };
    }

    // Ping-pong flush to inactive slot + Block 0 Superblock flip + Flush!
    let new_slot = match persist_wal_and_superblock(
        blk,
        bufs.block0_buf,
        state.active_wal_slot,
        &bufs.verify_wal_buf[..compact_len],
        live_root,
    ) {
        Ok(slot) => slot,
        Err(e) => return VfsReply { status: e, ..Default::default() },
    };

    // Swap staged compacted WAL into `WAL_BUF` ONLY AFTER Block 0 `Flush` succeeds.
    bufs.wal_buf[..compact_len].copy_from_slice(&bufs.verify_wal_buf[..compact_len]);
    bufs.wal_buf[compact_len..].fill(0);
    state.active_wal_slot = new_slot;
    state.wal_valid_len = compact_len;
    state.next_tx_id = next_tx;

    let (r0, r1) = root_u64_pair(&live_root);
    let _ = syscall_trace(&TraceRecord::new(
        TRACE_VFS_CHECKPOINTED,
        TraceLevel::Info,
        0,
        &[compact_len as u64, next_tx, r0, r1],
    ));

    VfsReply {
        status: 0,
        boot_mode: VfsBootMode::None as u32,
        merkle_root: live_root,
        aux0: compact_len as u64,
        aux1: next_tx,
        file_data: [0u8; VFS_FILE_BLOCK_SIZE],
    }
}

extern "C" fn vfs_svc_main(initial_sp: *const u64) -> ! {
    let Some(start_info) = (unsafe { parse_stackful_auxv(initial_sp) }) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };

    let Some(cmd_ep_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 0) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    let Some(reply_ep_raw) = find_handle_nth(start_info.handles(), HandleKind::Endpoint, 1) else {
        unsafe { asm!("ud2", options(noreturn)) }
    };
    if cmd_ep_raw != SLOT_VFS_CMD.slot() || reply_ep_raw != SLOT_VFS_REPLY.slot() {
        unsafe { asm!("ud2", options(noreturn)) }
    }
    let cmd_ep = SLOT_VFS_CMD;
    let reply_ep = SLOT_VFS_REPLY;

    let mut blk = BlkClient {
        req_slot: SLOT_BLK_REQ_INIT,
        reply_slot: SLOT_BLK_REPLY_INIT,
        next_req_id: 1,
        tx_buf: BLK_TX_BUF.claim_or_abort().into_mut(),
        rx_buf: BLK_RX_BUF.claim_or_abort().into_mut(),
    };
    let mut bufs = VfsBuffers {
        volume: VOLUME.claim_or_abort().into_mut(),
        verify_volume: VERIFY_VOLUME.claim_or_abort().into_mut(),
        wal_buf: WAL_BUF.claim_or_abort().into_mut(),
        verify_wal_buf: VERIFY_WAL_BUF.claim_or_abort().into_mut(),
        block0_buf: BLOCK0_BUF.claim_or_abort().into_mut(),
    };
    let mut state = VfsState {
        mounted: false,
        active_wal_slot: 0,
        wal_valid_len: 0,
        next_tx_id: 1,
    };

    let _ = syscall_trace(&TraceRecord::new(
        TRACE_VFS_READY,
        TraceLevel::Info,
        0,
        &[
            cmd_ep.raw() as u64,
            reply_ep.raw() as u64,
            blk.req_slot.raw() as u64,
            blk.reply_slot.raw() as u64,
        ],
    ));

    let mut cmd_buf = [0u8; 256];
    loop {
        let meta = match syscall_recv(cmd_ep.slot(), RecvMode::Blocking, &mut cmd_buf) {
            Ok(m) => m,
            Err(
                SyscallStatus::NotFound
                | SyscallStatus::StaleEpoch
                | SyscallStatus::InvalidCapability,
            ) => syscall_exit(0),
            Err(_) => {
                let _ = syscall_yield();
                continue;
            }
        };
        let tag = meta.tag;
        let len = meta.len as usize;
        if tag != VFS_CMD_TAG {
            continue;
        }
        let Ok(cmd) = VfsClientCmd::decode_exact(&cmd_buf[..len]) else {
            send_reply(reply_ep, &VfsReply { status: 1, ..Default::default() });
            continue;
        };

        let reply = match cmd {
            VfsClientCmd::InitOrRecover => handle_init_or_recover(&mut blk, &mut bufs, &mut state),
            VfsClientCmd::WriteFile { file_id, data } => {
                if !state.mounted || bufs.volume.write_file(FileId(file_id), &data).is_err() {
                    VfsReply { status: 601, ..Default::default() }
                } else {
                    match persist_staged_tx(
                        &mut blk,
                        &mut bufs,
                        &mut state,
                        WalOp::WriteFile {
                            file_id: FileId(file_id),
                            data,
                        },
                    ) {
                        Ok((new_len, root)) => VfsReply {
                            status: 0,
                            merkle_root: root,
                            aux0: new_len as u64,
                            ..Default::default()
                        },
                        Err(e) => VfsReply { status: e, ..Default::default() },
                    }
                }
            }
            VfsClientCmd::ReadFile { file_id } => match bufs.volume.read_file(FileId(file_id)) {
                Ok(bytes) => VfsReply {
                    status: 0,
                    merkle_root: bufs.volume.merkle_root(),
                    aux0: file_id as u64,
                    file_data: bytes,
                    ..Default::default()
                },
                Err(_) => VfsReply { status: 603, ..Default::default() },
            },
            VfsClientCmd::CreateSnapshot { snap_id } => {
                if !state.mounted || bufs.volume.create_snapshot(SnapshotId(snap_id)).is_err() {
                    VfsReply { status: 604, ..Default::default() }
                } else {
                    match persist_staged_tx(
                        &mut blk,
                        &mut bufs,
                        &mut state,
                        WalOp::CreateSnapshot {
                            snap_id: SnapshotId(snap_id),
                        },
                    ) {
                        Ok((new_len, root)) => VfsReply {
                            status: 0,
                            merkle_root: root,
                            aux0: snap_id as u64,
                            aux1: new_len as u64,
                            ..Default::default()
                        },
                        Err(e) => VfsReply { status: e, ..Default::default() },
                    }
                }
            }
            VfsClientCmd::ScrubAndAudit => {
                let scrub = bufs.volume.scrub();
                let inv_ok = bufs.volume.verify_invariants().is_ok();
                if scrub.is_clean() && inv_ok {
                    VfsReply {
                        status: 0,
                        merkle_root: bufs.volume.merkle_root(),
                        aux0: scrub.checked_extents as u64,
                        aux1: bufs.volume.file_count() as u64,
                        ..Default::default()
                    }
                } else {
                    VfsReply { status: 605, ..Default::default() }
                }
            }
            VfsClientCmd::Checkpoint => handle_checkpoint(&mut blk, &mut bufs, &mut state),
            #[cfg(feature = "fault-injection")]
            VfsClientCmd::TriggerBlkFault => {
                halos_abi::mark_fault_injection_active();
                match blk.send_fault_trigger() {
                    Ok(()) => VfsReply {
                        status: 0,
                        merkle_root: bufs.volume.merkle_root(),
                        ..Default::default()
                    },
                    Err(e) => VfsReply { status: e, ..Default::default() },
                }
            }
            VfsClientCmd::RebindBlockDriver {
                blk_req_slot,
                blk_reply_slot,
            } => {
                // First prove old Epoch(1) endpoint cap is strictly rejected with StaleEpoch!
                let mut probe = [0u8; BLK_REQ_HEADER_WIRE_SIZE];
                let _ = (BlkReqHeader {
                    req_id: 0,
                    op: BlkOp::Capacity,
                    block_idx: 0,
                })
                .encode_to_slice(&mut probe);
                let stale_status =
                    match syscall_send(blk.req_slot.slot(), BLK_REQ_TAG, &probe, None, 0) {
                        Err(SyscallStatus::StaleEpoch) => SyscallStatus::StaleEpoch as u64,
                        Ok(_) => 0xFFFF,
                        Err(other) => other as u64,
                    };
                if stale_status != SyscallStatus::StaleEpoch as u64 {
                    VfsReply {
                        status: 610,
                        aux1: stale_status,
                        ..Default::default()
                    }
                } else if blk_req_slot != SLOT_BLK_REQ_REBOUND.slot()
                    || blk_reply_slot != SLOT_BLK_REPLY_REBOUND.slot()
                {
                    VfsReply {
                        status: 611,
                        ..Default::default()
                    }
                } else {
                    blk.req_slot = SLOT_BLK_REQ_REBOUND;
                    blk.reply_slot = SLOT_BLK_REPLY_REBOUND;
                    match blk.capacity() {
                        Ok(cap) => {
                            let _ = syscall_trace(&TraceRecord::new(
                                TRACE_VFS_REBOUND_BLK,
                                TraceLevel::Info,
                                0,
                                &[
                                    blk_req_slot.0 as u64,
                                    blk_reply_slot.0 as u64,
                                    stale_status,
                                    cap,
                                ],
                            ));
                            VfsReply {
                                status: 0,
                                merkle_root: bufs.volume.merkle_root(),
                                aux0: cap,
                                aux1: stale_status,
                                ..Default::default()
                            }
                        }
                        Err(e) => VfsReply { status: e, ..Default::default() },
                    }
                }
            }
            VfsClientCmd::VerifyDiskReload => handle_verify_disk_reload(&mut blk, &mut bufs),
        };

        send_reply(reply_ep, &reply);
    }
}
