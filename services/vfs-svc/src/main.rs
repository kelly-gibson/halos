//! Unprivileged Ring-3 HALOS **Production 4 KiB CoW Merkle VFS Service**
//! (`services/vfs-svc`, `VFS-SPEC-v0_6_0.md`, `ARCH-QA-LOG QA-031, QA-033 §1`).
//!
//! - Runs strictly in Ring 3 inside its own isolated `CR3` and `DomainId` with
//!   ZERO hardware I/O capabilities (`CAP_MMIO`/`CAP_DMA`) — all disk I/O flows
//!   exclusively over copy-only IPC to `services/virtio-blk`.
//! - Hosts `.bss`-resident [`VfsService<3072, 64, 64>`] (`VfsEngine` +
//!   `MountGrantTable`) via [`ClaimOnceStatic`] (zero large stack frames).
//! - Dual-endpoint capability authentication:
//!   - `CapSlot(1)` `admin_ep`: restricted to `CORE_DOMAIN` via Ring-0-stamped
//!     40-byte `RecvMeta.sender_domain`, drained with strict priority over clients.
//!   - `CapSlot(2)` `client_ep` & optional `CapSlot(7)` `alt_client_ep`:
//!     authenticated on EVERY request via `RecvMeta (sender_pid, sender_domain,
//!     sender_epoch)` + `MountGrantTable` + Ring-0 `VFS_VERIFY_CLIENT_MOUNT (0x25)`.
//! - Transparent mid-transaction `virtio-blk` crash & `epoch + 1` recovery over
//!   immutable `CapSlot(3)`/`CapSlot(4)` (`QA-033 §1b`, Case A + Case B).
//! - Strictly event-driven on `OpSelector::EndpointWait (0x006)`: **ZERO**
//!   `syscall_yield` spins, **ZERO** `RebindBlockDriver`, **ZERO** legacy 64 B VFS.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use halos_abi::{
    BLK_BLOCK_SIZE, BLK_REQ_HEADER_WIRE_SIZE, BLK_REQ_TAG, BLK_RESP_HEADER_WIRE_SIZE, BLK_RESP_TAG,
    BlkOp, BlkReqHeader, BlkRespHeader, CapSlot, DomainId, Epoch, HandleKind, MountRights,
    ProcessId, RecvMode, SLOT_FLAG_OPTIONAL, StorageError, SyscallStatus, VFS_ADMIN_REPLY_TAG,
    VFS_ADMIN_TAG, VFS_CMD_TAG, VFS_MAX_INLINE_DATA, VFS_REPLY_TAG, VfsAdminCmd, VfsAdminReply,
    VfsResponse, VfsResponseHeader, VolumeId, WireCodec, decode_vfs_request, encode_vfs_response,
};
use halos_rt::{
    ClaimOnceStatic, EndpointRecvRole, EndpointSendRole, StackfulStartInfo, TYPED_SLOT_HEAP,
    TypedSlot, syscall_endpoint_wait, syscall_exit, syscall_recv, syscall_send,
    syscall_vfs_verify_client_mount, trap_invalid_poll,
};
use halos_vfs_svc::{BlockDevice, MountCapVerifier, VfsService};

/// Declarative `.note.halos` v2 `CSpaceLayout` (`0x4841_0003`, `QA-033 §1a`):
/// - Slot 0: `HeapGrant` (`ReadWrite`, mandatory)
/// - Slot 1: `admin_ep` (`EndpointRecv`, mandatory, `entry_endpoint`, `CORE_DOMAIN`, `0x7103`)
/// - Slot 2: `client_ep` (`EndpointRecv`, mandatory, primary client, `0x7101`)
/// - Slot 3: `blk_req_ep` (`EndpointSend`, mandatory, immutable across `virtio-blk` restarts)
/// - Slot 4: `blk_reply_ep` (`EndpointRecv`, mandatory, immutable across `virtio-blk` restarts)
/// - Slot 5: `admin_reply_ep` (`EndpointSend`, mandatory, `CORE_DOMAIN`, `0x7104`)
/// - Slot 6: `client_reply_ep` (`EndpointSend`, mandatory, primary client, `0x7102`)
/// - Slot 7: `alt_client_ep` (`EndpointRecv`, optional secondary cross-domain client)
/// - Slot 8: `alt_client_reply_ep` (`EndpointSend`, optional secondary cross-domain client)
const SLOT_ADMIN_EP: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
const SLOT_CLIENT_EP: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(2));
const SLOT_BLK_REQ: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(3));
const SLOT_BLK_REPLY: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(4));
const SLOT_ADMIN_REPLY_EP: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(5));
const SLOT_CLIENT_REPLY_EP: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(6));
const SLOT_ALT_CLIENT_EP: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(7));
const SLOT_ALT_CLIENT_REPLY_EP: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(8));

halos_rt::halos_note_stackful!(32);
halos_rt::halos_note_cspace_schema!([
    TYPED_SLOT_HEAP.default_spec(),
    SLOT_ADMIN_EP.default_spec(),
    SLOT_CLIENT_EP.default_spec(),
    SLOT_BLK_REQ.default_spec(),
    SLOT_BLK_REPLY.default_spec(),
    SLOT_ADMIN_REPLY_EP.default_spec(),
    SLOT_CLIENT_REPLY_EP.default_spec(),
    SLOT_ALT_CLIENT_EP.spec(0, SLOT_FLAG_OPTIONAL),
    SLOT_ALT_CLIENT_REPLY_EP.spec(0, SLOT_FLAG_OPTIONAL),
]);
halos_rt::halos_entry_stackful_safe!(vfs_svc_main);

/// Partitioned VFS block ceiling (`blocks 0..3072` = `12 MiB` of the `16 MiB` disk;
/// blocks `3584..3684` remain disjoint for M5 raw `virtio-blk` qualification; `QA-033 §1c`).
const VFS_MAX_BLOCKS: usize = 3072;
const VFS_MAX_FILES_PER_VOL: usize = 64;
const VFS_MAX_GRANTS: usize = 64;

const VOLUME_UUID: [u8; 16] = *b"HALOS-VFS-V06001";
const CORE_DOMAIN: DomainId = match DomainId::new(1) {
    Some(d) => d,
    None => unreachable!(),
};

const IPC_REQ_BUF_SIZE: usize = 65_536;
const IPC_RESP_BUF_SIZE: usize = 65_536;
const ADMIN_WIRE_BUF_SIZE: usize = 128;
const BLK_IPC_BUF_SIZE: usize = BLK_REQ_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE;

const PROBE_REQ_ID: u64 = u64::MAX;
const CASE_A_PARK_NS: u64 = 2_000_000;
const CASE_A_MAX_SLICES: usize = 256;
const BLK_WAIT_SLICE_NS: u64 = 5_000_000;
const BLK_MAX_WAIT_SLICES: usize = 400;
const BLK_PROBE_REARM_SLICES: usize = 20;
const BLK_MAX_RECOVERY_ATTEMPTS: usize = 16;

// `.bss`-resident storage claimed once at startup (zero large stack frames).
static VFS_SERVICE: ClaimOnceStatic<VfsService<VFS_MAX_BLOCKS, VFS_MAX_FILES_PER_VOL, VFS_MAX_GRANTS>> =
    ClaimOnceStatic::new(VfsService::new());
static REQ_BUF: ClaimOnceStatic<[u8; IPC_REQ_BUF_SIZE]> =
    ClaimOnceStatic::new([0u8; IPC_REQ_BUF_SIZE]);
static RESP_BUF: ClaimOnceStatic<[u8; IPC_RESP_BUF_SIZE]> =
    ClaimOnceStatic::new([0u8; IPC_RESP_BUF_SIZE]);
static PAYLOAD_BUF: ClaimOnceStatic<[u8; VFS_MAX_INLINE_DATA]> =
    ClaimOnceStatic::new([0u8; VFS_MAX_INLINE_DATA]);
static BLK_TX_BUF: ClaimOnceStatic<[u8; BLK_IPC_BUF_SIZE]> =
    ClaimOnceStatic::new([0u8; BLK_IPC_BUF_SIZE]);
static BLK_RX_BUF: ClaimOnceStatic<[u8; BLK_IPC_BUF_SIZE]> =
    ClaimOnceStatic::new([0u8; BLK_IPC_BUF_SIZE]);

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    trap_invalid_poll()
}

/// Ring-0 `KernelCap::VfsMount` verifier (`cap_invoke::VFS_VERIFY_CLIENT_MOUNT = 0x25`)
/// parameterized by the receiving client endpoint slot (`CapSlot(2)` or `CapSlot(7)`).
struct Ring0MountVerifier {
    client_ep_slot: CapSlot,
}

impl MountCapVerifier for Ring0MountVerifier {
    fn verify_client_mount(
        &mut self,
        sender_pid: ProcessId,
        sender_epoch: Epoch,
        cap_slot: CapSlot,
        volume_id: VolumeId,
        required_rights: MountRights,
    ) -> Result<Epoch, StorageError> {
        match syscall_vfs_verify_client_mount(
            self.client_ep_slot,
            sender_pid,
            sender_epoch,
            cap_slot,
            volume_id,
            required_rights,
        ) {
            Ok(vol_epoch) => Ok(vol_epoch),
            Err(SyscallStatus::PermissionDenied) => Err(StorageError::InsufficientRights),
            Err(SyscallStatus::StaleEpoch) => Err(StorageError::StaleEpoch),
            Err(SyscallStatus::InvalidArgument) => Err(StorageError::InvalidSlot),
            Err(_) => Err(StorageError::InvalidCapability),
        }
    }
}

#[inline]
const fn is_stale_ep_error(st: SyscallStatus) -> bool {
    matches!(
        st,
        SyscallStatus::NotFound | SyscallStatus::StaleEpoch | SyscallStatus::InvalidCapability
    )
}

/// Synchronous IPC [`BlockDevice`] adapter over immutable `CapSlot(3)`/`CapSlot(4)`
/// implementing race-free Case A + Case B transparent mid-transaction retry across
/// `services/virtio-blk` crashes and `epoch + 1` in-place rebinds (`QA-033 §1b`).
struct BlkIpcDevice<'a> {
    req_slot: TypedSlot<EndpointSendRole>,
    reply_slot: TypedSlot<EndpointRecvRole>,
    park_ep_slot: TypedSlot<EndpointRecvRole>,
    capacity_blocks: u64,
    known_blk_epoch: Option<Epoch>,
    next_req_id: u64,
    tx_buf: &'a mut [u8; BLK_IPC_BUF_SIZE],
    rx_buf: &'a mut [u8; BLK_IPC_BUF_SIZE],
}

impl<'a> BlkIpcDevice<'a> {
    fn new(
        req_slot: TypedSlot<EndpointSendRole>,
        reply_slot: TypedSlot<EndpointRecvRole>,
        park_ep_slot: TypedSlot<EndpointRecvRole>,
        tx_buf: &'a mut [u8; BLK_IPC_BUF_SIZE],
        rx_buf: &'a mut [u8; BLK_IPC_BUF_SIZE],
    ) -> Self {
        Self {
            req_slot,
            reply_slot,
            park_ep_slot,
            capacity_blocks: 0,
            known_blk_epoch: None,
            next_req_id: 1,
            tx_buf,
            rx_buf,
        }
    }

    #[inline]
    fn alloc_req_id(&mut self) -> u64 {
        let id = self.next_req_id;
        let next = id.wrapping_add(1);
        self.next_req_id = if next == 0 || next == PROBE_REQ_ID {
            1
        } else {
            next
        };
        id
    }

    /// Case A backoff park (`QA-033 §1b`): waits on `SLOT_ADMIN_EP` for 2 ms
    /// (NEVER watching stale `SLOT_BLK_REPLY`, ZERO `syscall_yield`).
    #[inline]
    fn park_for_rebind(&self) {
        let _ = syscall_endpoint_wait(self.park_ep_slot.slot_bit(), CASE_A_PARK_NS);
    }

    fn init_capacity(&mut self) -> Result<u64, StorageError> {
        let cap = self.execute_op(BlkOp::Capacity, 0, None, None)?;
        self.capacity_blocks = cap;
        Ok(cap)
    }

    fn execute_op(
        &mut self,
        op: BlkOp,
        block_idx: u64,
        write_src: Option<&[u8; BLK_BLOCK_SIZE]>,
        mut read_dst: Option<&mut [u8; BLK_BLOCK_SIZE]>,
    ) -> Result<u64, StorageError> {
        for _attempt in 0..BLK_MAX_RECOVERY_ATTEMPTS {
            let req_id = self.alloc_req_id();
            let req = BlkReqHeader {
                req_id,
                op,
                block_idx,
            };
            req.encode_to_slice(&mut self.tx_buf[..BLK_REQ_HEADER_WIRE_SIZE])
                .map_err(|_| StorageError::BlockIoError)?;
            let tx_len = if let Some(src) = write_src {
                self.tx_buf[BLK_REQ_HEADER_WIRE_SIZE..BLK_IPC_BUF_SIZE].copy_from_slice(src);
                BLK_IPC_BUF_SIZE
            } else {
                BLK_REQ_HEADER_WIRE_SIZE
            };

            // 1. Transmit request, handling Case A stale-endpoint rebind park cleanly.
            let mut sent = false;
            let mut case_a_slices = 0usize;
            while case_a_slices < CASE_A_MAX_SLICES {
                match syscall_send(
                    self.req_slot.slot(),
                    BLK_REQ_TAG,
                    &self.tx_buf[..tx_len],
                    None,
                    0,
                ) {
                    Ok(_) => {
                        sent = true;
                        break;
                    }
                    Err(st) if is_stale_ep_error(st) => {
                        case_a_slices += 1;
                        self.park_for_rebind();
                    }
                    Err(SyscallStatus::WouldBlock) => {
                        case_a_slices += 1;
                        let _ = syscall_endpoint_wait(self.reply_slot.slot_bit(), 1_000_000);
                    }
                    Err(_) => return Err(StorageError::BlockIoError),
                }
            }
            if !sent {
                return Err(StorageError::BlockIoError);
            }

            // 2. Await matching reply via bounded 5 ms `EndpointWait` + Case A/Case B detection.
            let mut retransmit = false;
            let mut probe_in_flight = false;
            let mut probe_wait_slices = 0usize;

            for _slice in 0..BLK_MAX_WAIT_SLICES {
                // Drain any immediately queued reply messages before waiting.
                loop {
                    match syscall_recv(self.reply_slot.slot(), RecvMode::NonBlocking, self.rx_buf) {
                        Ok(meta) => {
                            let rlen = meta.len as usize;
                            if meta.tag != BLK_RESP_TAG || rlen < BLK_RESP_HEADER_WIRE_SIZE {
                                continue;
                            }
                            let Ok(resp) = BlkRespHeader::decode_exact(
                                &self.rx_buf[..BLK_RESP_HEADER_WIRE_SIZE],
                            ) else {
                                continue;
                            };

                            if resp.req_id == PROBE_REQ_ID {
                                probe_in_flight = false;
                                probe_wait_slices = 0;
                                let prev = self.known_blk_epoch;
                                self.known_blk_epoch = Some(meta.sender_epoch);
                                if prev.is_some_and(|e| e != meta.sender_epoch) {
                                    // Case B confirmed: `virtio-blk` restarted & rebound in-place
                                    // before we polled! Immediately re-transmit idempotent op.
                                    retransmit = true;
                                    break;
                                }
                                continue;
                            }

                            if resp.req_id == req_id {
                                self.known_blk_epoch = Some(meta.sender_epoch);
                                if resp.status != 0 {
                                    return Err(StorageError::BlockIoError);
                                }
                                if let Some(dst) = read_dst.as_mut() {
                                    if rlen != BLK_RESP_HEADER_WIRE_SIZE + BLK_BLOCK_SIZE {
                                        return Err(StorageError::BlockIoError);
                                    }
                                    dst.copy_from_slice(
                                        &self.rx_buf[BLK_RESP_HEADER_WIRE_SIZE..BLK_IPC_BUF_SIZE],
                                    );
                                }
                                return Ok(resp.capacity_blocks);
                            }

                            // Stale reply from an earlier aborted attempt: still check epoch jump.
                            if self.known_blk_epoch.is_some_and(|e| e != meta.sender_epoch) {
                                self.known_blk_epoch = Some(meta.sender_epoch);
                                retransmit = true;
                                break;
                            }
                        }
                        Err(SyscallStatus::WouldBlock) => break,
                        Err(st) if is_stale_ep_error(st) => {
                            // Case A: `virtio-blk` crashed before rebind completed.
                            self.park_for_rebind();
                            retransmit = true;
                            break;
                        }
                        Err(_) => return Err(StorageError::BlockIoError),
                    }
                }
                if retransmit {
                    break;
                }

                match syscall_endpoint_wait(self.reply_slot.slot_bit(), BLK_WAIT_SLICE_NS) {
                    Ok(_) => continue,
                    Err(st) if is_stale_ep_error(st) => {
                        // Case A wakeup while waiting.
                        self.park_for_rebind();
                        retransmit = true;
                        break;
                    }
                    Err(SyscallStatus::WouldBlock) => {
                        // 5 ms elapsed with no reply: run Case B zero-side-effect Capacity probe
                        // once we have an established `known_blk_epoch`. During cold-start
                        // `init_capacity()` (`known_blk_epoch.is_none()`), allow re-transmitting
                        // idempotent `BlkOp::Capacity` after `BLK_PROBE_REARM_SLICES` slices.
                        if self.known_blk_epoch.is_none() {
                            if op == BlkOp::Capacity {
                                probe_wait_slices += 1;
                                if probe_wait_slices >= BLK_PROBE_REARM_SLICES {
                                    retransmit = true;
                                    break;
                                }
                            }
                            continue;
                        }
                        if probe_in_flight {
                            probe_wait_slices += 1;
                            if probe_wait_slices < BLK_PROBE_REARM_SLICES {
                                continue;
                            }
                            probe_in_flight = false;
                            probe_wait_slices = 0;
                        }

                        let probe = BlkReqHeader {
                            req_id: PROBE_REQ_ID,
                            op: BlkOp::Capacity,
                            block_idx: 0,
                        };
                        let mut probe_wire = [0u8; BLK_REQ_HEADER_WIRE_SIZE];
                        if probe.encode_to_slice(&mut probe_wire).is_ok() {
                            match syscall_send(
                                self.req_slot.slot(),
                                BLK_REQ_TAG,
                                &probe_wire,
                                None,
                                0,
                            ) {
                                Ok(_) => {
                                    probe_in_flight = true;
                                    probe_wait_slices = 0;
                                }
                                Err(st) if is_stale_ep_error(st) => {
                                    self.park_for_rebind();
                                    retransmit = true;
                                    break;
                                }
                                Err(_) => {}
                            }
                        }
                    }
                    Err(_) => return Err(StorageError::BlockIoError),
                }
            }

            if !retransmit {
                return Err(StorageError::BlockIoError);
            }
        }
        Err(StorageError::BlockIoError)
    }
}

impl BlockDevice for BlkIpcDevice<'_> {
    #[inline]
    fn capacity_blocks(&self) -> u64 {
        self.capacity_blocks
    }

    fn read_block(
        &mut self,
        block_idx: u64,
        dst: &mut [u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        let _ = self.execute_op(BlkOp::Read, block_idx, None, Some(dst))?;
        Ok(())
    }

    fn write_block(
        &mut self,
        block_idx: u64,
        src: &[u8; BLK_BLOCK_SIZE],
    ) -> Result<(), StorageError> {
        let _ = self.execute_op(BlkOp::Write, block_idx, Some(src), None)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        let _ = self.execute_op(BlkOp::Flush, 0, None, None)?;
        Ok(())
    }
}

fn send_admin_reply(reply: &VfsAdminReply) {
    let mut wire = [0u8; ADMIN_WIRE_BUF_SIZE];
    if let Ok(len) = reply.encode_to_slice(&mut wire) {
        let _ = syscall_send(
            SLOT_ADMIN_REPLY_EP.slot(),
            VFS_ADMIN_REPLY_TAG,
            &wire[..len],
            None,
            0,
        );
    }
}

fn send_client_reply(
    reply_slot: TypedSlot<EndpointSendRole>,
    header: VfsResponseHeader,
    payload: &[u8],
    resp_buf: &mut [u8; IPC_RESP_BUF_SIZE],
) {
    let env = VfsResponse {
        header,
        data: payload,
    };
    if let Ok(len) = encode_vfs_response(&env, resp_buf) {
        let _ = syscall_send(reply_slot.slot(), VFS_REPLY_TAG, &resp_buf[..len], None, 0);
    }
}

fn drain_admin_queue(
    svc: &mut VfsService<VFS_MAX_BLOCKS, VFS_MAX_FILES_PER_VOL, VFS_MAX_GRANTS>,
    blk: &mut BlkIpcDevice<'_>,
) -> bool {
    let mut admin_buf = [0u8; ADMIN_WIRE_BUF_SIZE];
    let mut handled_any = false;
    loop {
        match syscall_recv(SLOT_ADMIN_EP.slot(), RecvMode::NonBlocking, &mut admin_buf) {
            Ok(meta) => {
                handled_any = true;
                let len = meta.len as usize;
                let reply = if meta.sender_domain != CORE_DOMAIN {
                    VfsAdminReply::Err(StorageError::InvalidCapability)
                } else if meta.tag != VFS_ADMIN_TAG || len > admin_buf.len() {
                    VfsAdminReply::Err(StorageError::InvalidArgument)
                } else {
                    match VfsAdminCmd::decode_exact(&admin_buf[..len]) {
                        Ok(cmd) => svc.dispatch_admin(blk, meta, CORE_DOMAIN, cmd),
                        Err(_) => VfsAdminReply::Err(StorageError::InvalidArgument),
                    }
                };
                send_admin_reply(&reply);
            }
            Err(SyscallStatus::WouldBlock) => return handled_any,
            Err(st) if is_stale_ep_error(st) => syscall_exit(0),
            Err(_) => return handled_any,
        }
    }
}

enum ClientPollResult {
    Handled,
    Empty,
    EndpointClosed,
}

fn poll_one_client(
    svc: &mut VfsService<VFS_MAX_BLOCKS, VFS_MAX_FILES_PER_VOL, VFS_MAX_GRANTS>,
    blk: &mut BlkIpcDevice<'_>,
    req_slot: TypedSlot<EndpointRecvRole>,
    reply_slot: TypedSlot<EndpointSendRole>,
    req_buf: &mut [u8; IPC_REQ_BUF_SIZE],
    resp_buf: &mut [u8; IPC_RESP_BUF_SIZE],
    payload_buf: &mut [u8; VFS_MAX_INLINE_DATA],
) -> ClientPollResult {
    match syscall_recv(req_slot.slot(), RecvMode::NonBlocking, req_buf) {
        Ok(meta) => {
            let len = meta.len as usize;
            if meta.tag != VFS_CMD_TAG || len > req_buf.len() {
                send_client_reply(
                    reply_slot,
                    VfsResponseHeader::Err(StorageError::InvalidArgument),
                    &[],
                    resp_buf,
                );
                return ClientPollResult::Handled;
            }
            let Ok(req) = decode_vfs_request(&req_buf[..len]) else {
                send_client_reply(
                    reply_slot,
                    VfsResponseHeader::Err(StorageError::InvalidArgument),
                    &[],
                    resp_buf,
                );
                return ClientPollResult::Handled;
            };
            let mut verifier = Ring0MountVerifier {
                client_ep_slot: req_slot.slot(),
            };
            let (hdr, plen) = svc.dispatch_client(blk, &mut verifier, meta, req, payload_buf);
            send_client_reply(reply_slot, hdr, &payload_buf[..plen], resp_buf);
            ClientPollResult::Handled
        }
        Err(SyscallStatus::WouldBlock) => ClientPollResult::Empty,
        Err(st) if is_stale_ep_error(st) => ClientPollResult::EndpointClosed,
        Err(_) => ClientPollResult::Empty,
    }
}

fn vfs_svc_main(start_info: StackfulStartInfo) -> ! {
    let mut has_alt_client = start_info.handles().iter().any(|h| {
        h.kind == HandleKind::Endpoint && CapSlot(h.slot) == SLOT_ALT_CLIENT_EP.slot()
    }) && start_info.handles().iter().any(|h| {
        h.kind == HandleKind::Endpoint && CapSlot(h.slot) == SLOT_ALT_CLIENT_REPLY_EP.slot()
    });

    let svc = VFS_SERVICE.claim_or_abort().into_mut();
    let req_buf = REQ_BUF.claim_or_abort().into_mut();
    let resp_buf = RESP_BUF.claim_or_abort().into_mut();
    let payload_buf = PAYLOAD_BUF.claim_or_abort().into_mut();
    let blk_tx = BLK_TX_BUF.claim_or_abort().into_mut();
    let blk_rx = BLK_RX_BUF.claim_or_abort().into_mut();

    let mut blk = BlkIpcDevice::new(SLOT_BLK_REQ, SLOT_BLK_REPLY, SLOT_ADMIN_EP, blk_tx, blk_rx);

    // Discover disk capacity and mount or format blank volume (fail-closed on any corrupt disk).
    if blk.init_capacity().is_err() {
        trap_invalid_poll();
    }
    if svc.mount_or_format(&mut blk, true, VOLUME_UUID).is_err() {
        trap_invalid_poll();
    }

    let mut primary_client_alive = true;

    loop {
        // Strict priority: always drain `admin_ep` (`CapSlot(1)`) before any client traffic.
        if drain_admin_queue(svc, &mut blk) {
            continue;
        }

        if primary_client_alive {
            match poll_one_client(
                svc,
                &mut blk,
                SLOT_CLIENT_EP,
                SLOT_CLIENT_REPLY_EP,
                req_buf,
                resp_buf,
                payload_buf,
            ) {
                ClientPollResult::Handled => continue,
                ClientPollResult::Empty => {}
                ClientPollResult::EndpointClosed => {
                    primary_client_alive = false;
                }
            }
        }

        if has_alt_client {
            match poll_one_client(
                svc,
                &mut blk,
                SLOT_ALT_CLIENT_EP,
                SLOT_ALT_CLIENT_REPLY_EP,
                req_buf,
                resp_buf,
                payload_buf,
            ) {
                ClientPollResult::Handled => continue,
                ClientPollResult::Empty => {}
                ClientPollResult::EndpointClosed => {
                    has_alt_client = false;
                }
            }
        }

        let mut wait_mask = SLOT_ADMIN_EP.slot_bit();
        if primary_client_alive {
            wait_mask |= SLOT_CLIENT_EP.slot_bit();
        }
        if has_alt_client {
            wait_mask |= SLOT_ALT_CLIENT_EP.slot_bit();
        }

        match syscall_endpoint_wait(wait_mask, u64::MAX) {
            Ok(_) => {}
            Err(st) if is_stale_ep_error(st) => {
                // Re-probe non-blocking at top of loop to identify whether an optional
                // client slot closed vs. `admin_ep` itself.
                if drain_admin_queue(svc, &mut blk) {
                    continue;
                }
            }
            Err(_) => {}
        }
    }
}
