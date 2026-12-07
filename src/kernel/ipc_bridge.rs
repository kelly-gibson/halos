//! Tier-B copy-only bulk IPC (`BulkTransferPool`) and authoritative pure
//! slot-capability live kernel syscall bridge (`LiveKernelSession`).
//!
//! # Key HALOS v0.6.0 Invariants
//! - **Zero MACs / Zero `CapSecret` / Zero `MINT_*_CAP`:** Every syscall
//!   authenticates solely via `CSpace[slot]` + live `DomainTable::is_live`.
//! - **Real Ring-0 `CapReclaimer`:** Every `CSpace` revocation, `RebindCapabilities`
//!   overwrite, `LeaseUntilReply` auto-revocation, and process/domain teardown
//!   synchronously invokes `Ring0Reclaimer` (`IoResourceTracker::reclaim_by_bdf`,
//!   `htrace::destroy_session`).
//! - **Linear Physical Frame Ownership:** Tier-B bulk slots (`FrameState::IpcBulk`)
//!   and stackless transient poll stacks (`FrameState::UserRam`) hold linear
//!   `OwnedPhysFrame` tokens, guaranteeing `leaked_frames == 0`.
//! - **`PML4[255]` Reserved Empty:** `STACKLESS_POLL_GUARD_VA` sits below
//!   `USER_SPACE_VA_LIMIT = 0x0000_7F80_0000_0000` so `PML4[255]` stays 100%
//!   empty for M3's per-core `CorePollStack`.

use halos_abi::privileged::{
    CreateProcessCmd, ManageDomainCmd, ManageDomainOp, ManifestBuf, ProgramAbi,
    RebindCapabilitiesCmd, RehydrationSliceRef,
};
use halos_abi::syscall::{
    PROCESS_SNAPSHOT_WIRE_SIZE, ProcessSnapshotRecord, RECV_META_WIRE_SIZE, RecvFlags, cap_invoke,
};
use halos_abi::{
    CAP_TRANSFER_WIRE_SIZE, CapClass, CapSlot, CapTransfer, DmaPerm, DomainId, EndpointId,
    EpRights, Epoch, FRAME_SIZE, IoClass, MAX_SLOT_MUTATIONS, OpSelector, ProcessId, Protection,
    RecvMode, ResourceBudget, SlotMutation, SyscallStatus, TraceClass, USER_SPACE_VA_LIMIT,
    VirtAddr, WireCodec, WireError, WireReader, WireWriter,
};
use halos_cap::{AuthorityScope, KernelCap};
use halos_ipc::{
    CreateProcessShellSpec, EvictedWaiters, IpcMessage, MAX_MSG_BYTES, MAX_PROCESSES, Priority,
    ProcessSnapshot, RecvOutcome, SendRequest,
};
use halos_kmem::{FrameAllocator, FrameState, OwnedPhysFrame};
use halos_mem::{ConstructRequest, DEFAULT_SYNTH_VA_BASE, PageMapper, USER_VA_MIN};
use halos_trace::{PROBE_EVENT_WIRE_SIZE, ProbeEvent, ProbeProvider, probe_id};

use crate::arch::idt;
use crate::arch::paging::{X86PageMapper, direct_map_limit, phys_to_virt};
use crate::arch::pci;
use crate::arch::syscall::{self, SyscallFrame};
use crate::arch::uaccess::{self, UaccessError, ValidatedCallerRange};
use crate::boot::modules::{BootModuleRegistry, boot_modules};
use crate::kernel::core_recovery::{
    CoreRecoveryContext, CoreRecoveryError, MeasuredCoreImage, RecoveredCore, recover_sentinel_core,
};
use crate::kernel::htrace::{self, TraceDrainRequest};
use crate::kernel::io_caps::IoResourceTracker;
use crate::kernel::pcb::{ResolvedGrantTable, Ring0Reclaimer};
use crate::kernel::{KernelCoordinator, KernelError};
use crate::serial::IrqSpinLock;

/// Maximum Tier-A user payload bytes carried inline inside `IpcMessage`
/// (`MAX_MSG_BYTES - 1` reserving 1 byte for the collision-free envelope tag).
pub const MAX_INLINE_USER_BYTES: usize = MAX_MSG_BYTES - 1;

/// Maximum Tier-B copy-only bulk IPC payload in bytes (64 KiB = 16 × 4 KiB frames).
pub const MAX_BULK_BYTES: usize = 65_536;

/// Maximum 4 KiB physical frames backing one Tier-B bulk transfer slot.
pub const MAX_BULK_FRAMES: usize = MAX_BULK_BYTES / FRAME_SIZE;

/// Disjoint canonical user VA of the unmapped 4 KiB hardware guard page
/// bounding every stackless process's transient Ring-3 poll stack
/// (strictly `< USER_SPACE_VA_LIMIT = 0x0000_7F80_0000_0000`, keeping `PML4[255]` empty).
pub const STACKLESS_POLL_GUARD_VA: u64 = 0x0000_7F7F_F000_0000;

/// Number of mapped 4 KiB RW+NX pages in a stackless transient poll stack (16 KiB).
pub const STACKLESS_POLL_STACK_PAGES: usize = 4;

/// Inclusive base VA of the mapped stackless transient poll stack (directly above guard).
pub const STACKLESS_POLL_STACK_BASE_VA: u64 = STACKLESS_POLL_GUARD_VA + FRAME_SIZE as u64;

/// Exclusive top VA (initial 16-byte-aligned `RSP`) of the stackless transient poll stack.
pub const STACKLESS_POLL_STACK_TOP_VA: u64 =
    STACKLESS_POLL_STACK_BASE_VA + (STACKLESS_POLL_STACK_PAGES * FRAME_SIZE) as u64;

const _: () = assert!(
    STACKLESS_POLL_STACK_TOP_VA <= USER_SPACE_VA_LIMIT as u64,
    "stackless transient poll stack must remain below USER_SPACE_VA_LIMIT (PML4[255] empty)"
);

/// Fixed number of concurrent in-flight Tier-B bulk transfer descriptors.
pub const MAX_BULK_SLOTS: usize = 16;

const ENVELOPE_INLINE: u8 = 0;
const ENVELOPE_BULK: u8 = 1;
const BULK_ENVELOPE_LEN: usize = 11; // [kind(1), slot_idx(2), generation(4), len(4)]

/// Static kernel scratch buffer for privileged command wire payloads (zero stack bloat).
const WIRE_SCRATCH_BYTES: usize = 16_384;
static SYSCALL_WIRE_SCRATCH: IrqSpinLock<[u8; WIRE_SCRATCH_BYTES]> =
    IrqSpinLock::new([0u8; WIRE_SCRATCH_BYTES]);

/// Placeholder non-zero PID for static scratch `ManifestBuf` initialization.
const SCRATCH_PID: ProcessId = match ProcessId::new(1) {
    Some(p) => p,
    None => unreachable!(),
};

/// Static scratch `ManifestBuf` for zero-stack-copy `ConstructAddressSpace` decoding.
static SYSCALL_MANIFEST_SCRATCH: IrqSpinLock<ManifestBuf> = IrqSpinLock::new(ManifestBuf::new(
    SCRATCH_PID,
    Epoch::INITIAL,
    ProgramAbi::SystemVAmd64,
    0,
));

/// Static snapshot array for `QueryProcessTable` syscall serialization.
static SYSCALL_SNAP_SCRATCH: IrqSpinLock<[Option<ProcessSnapshotRecord>; MAX_PROCESSES]> =
    IrqSpinLock::new([None; MAX_PROCESSES]);

/// Static wire-encoded snapshot output buffer (`64 * 40 = 2560` bytes).
static SYSCALL_SNAP_WIRE: IrqSpinLock<[u8; MAX_PROCESSES * PROCESS_SNAPSHOT_WIRE_SIZE]> =
    IrqSpinLock::new([0u8; MAX_PROCESSES * PROCESS_SNAPSHOT_WIRE_SIZE]);

/// Static kernel scratch buffer for stackless `Frame` capture & rehydration (16 KiB).
const FRAME_SCRATCH_BYTES: usize = 16_384;
static SYSCALL_FRAME_SCRATCH: IrqSpinLock<[u8; FRAME_SCRATCH_BYTES]> =
    IrqSpinLock::new([0u8; FRAME_SCRATCH_BYTES]);

/// Error returned by [`BulkTransferPool`] operations.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BulkError {
    /// Requested payload length outside `(MAX_INLINE_USER_BYTES, MAX_BULK_BYTES]`.
    InvalidLength,
    /// All `MAX_BULK_SLOTS` descriptors are currently occupied.
    PoolFull,
    /// Physical `FrameAllocator` exhausted while staging bulk payload frames.
    OutOfMemory,
    /// Safe Ring-0 ↔ Ring-3 user-memory copy failed (out-of-range or `#PF`).
    Uaccess(UaccessError),
    /// Referenced bulk slot index or generation did not match an active slot.
    InvalidSlot,
    /// Receiver buffer capacity was smaller than the bulk payload byte length.
    BufferTooSmall,
}

impl BulkError {
    #[inline]
    pub const fn to_syscall_status(self) -> SyscallStatus {
        match self {
            Self::InvalidLength | Self::InvalidSlot | Self::Uaccess(_) => {
                SyscallStatus::InvalidArgument
            }
            Self::PoolFull | Self::BufferTooSmall => SyscallStatus::CapacityExceeded,
            Self::OutOfMemory => SyscallStatus::OutOfMemory,
        }
    }
}

/// Metadata identifying one Tier-B bulk IPC send request.
#[derive(Copy, Clone, Debug)]
pub struct BulkSendMeta {
    pub endpoint_id: EndpointId,
    pub sender_pid: ProcessId,
    pub sender_epoch: Epoch,
    pub tag: u32,
    pub core: usize,
}

#[derive(Debug)]
struct BulkSlot {
    generation: u32,
    endpoint_id: EndpointId,
    sender_pid: ProcessId,
    sender_epoch: Epoch,
    tag: u32,
    len: u32,
    frame_count: u8,
    frames: [Option<OwnedPhysFrame>; MAX_BULK_FRAMES],
}

/// Zero-`.bss`-bloat, copy-only Tier-B bulk IPC frame pool (`512..=65_536` bytes)
/// backed by linear [`OwnedPhysFrame`] tokens (`FrameState::IpcBulk`).
pub struct BulkTransferPool {
    slots: [Option<BulkSlot>; MAX_BULK_SLOTS],
    next_gen: u32,
    active_count: usize,
}

impl Default for BulkTransferPool {
    fn default() -> Self {
        Self::new()
    }
}

impl BulkTransferPool {
    /// Construct an empty [`BulkTransferPool`] (zero physical frames allocated).
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_BULK_SLOTS],
            next_gen: 1,
            active_count: 0,
        }
    }

    /// Number of currently occupied bulk transfer slots.
    #[inline]
    pub const fn active_count(&self) -> usize {
        self.active_count
    }

    /// Total physical frames currently held across all occupied bulk slots.
    pub fn held_frame_count(&self) -> usize {
        self.slots
            .iter()
            .flatten()
            .map(|s| s.frame_count as usize)
            .sum()
    }

    /// Allocate frames on demand and copy `user_range.len()` bytes from the active
    /// Ring-3 address space via validated [`uaccess::copy_from_user`].
    ///
    /// Frees 100% of allocated frames immediately on OOM or `uaccess` `#PF`.
    pub fn alloc_and_copy_from_user(
        &mut self,
        frame_alloc: &FrameAllocator,
        meta: BulkSendMeta,
        user_range: ValidatedCallerRange,
    ) -> Result<(u16, u32), BulkError> {
        let len = user_range.len();
        if len <= MAX_INLINE_USER_BYTES || len > MAX_BULK_BYTES {
            return Err(BulkError::InvalidLength);
        }
        let slot_idx = self
            .slots
            .iter()
            .position(|s| s.is_none())
            .ok_or(BulkError::PoolFull)?;

        let needed_frames = len.div_ceil(FRAME_SIZE);
        let mut frames: [Option<OwnedPhysFrame>; MAX_BULK_FRAMES] = [const { None }; MAX_BULK_FRAMES];
        let dm_limit = direct_map_limit();

        for i in 0..needed_frames {
            let Some(frame) = frame_alloc.alloc_frame_from(meta.core, FrameState::IpcBulk) else {
                for slot in frames.iter_mut().take(i) {
                    if let Some(f) = slot.take() {
                        frame_alloc.free_frame(f, FrameState::IpcBulk);
                    }
                }
                return Err(BulkError::OutOfMemory);
            };
            let phys = frame.phys_addr();
            if phys
                .checked_add(FRAME_SIZE as u64)
                .is_none_or(|e| e > dm_limit)
            {
                frame_alloc.free_frame(frame, FrameState::IpcBulk);
                for slot in frames.iter_mut().take(i) {
                    if let Some(f) = slot.take() {
                        frame_alloc.free_frame(f, FrameState::IpcBulk);
                    }
                }
                return Err(BulkError::OutOfMemory);
            }
            frames[i] = Some(frame);
        }

        // Copy user bytes into allocated physical frames via PHYS_MAP_BASE.
        let mut copied = 0usize;
        for i in 0..needed_frames {
            let chunk_len = (len - copied).min(FRAME_SIZE);
            let phys = frames[i].as_ref().expect("allocated bulk frame").phys_addr();
            let dst = unsafe { frame_slice_mut(phys) };
            let sub = match user_range.subrange(copied, chunk_len) {
                Ok(r) => r,
                Err(err) => {
                    for slot in frames.iter_mut().take(needed_frames) {
                        if let Some(f) = slot.take() {
                            frame_alloc.free_frame(f, FrameState::IpcBulk);
                        }
                    }
                    return Err(BulkError::Uaccess(err));
                }
            };
            if let Err(err) = uaccess::copy_from_user(sub, &mut dst[..chunk_len]) {
                for slot in frames.iter_mut().take(needed_frames) {
                    if let Some(f) = slot.take() {
                        frame_alloc.free_frame(f, FrameState::IpcBulk);
                    }
                }
                return Err(BulkError::Uaccess(err));
            }
            if chunk_len < FRAME_SIZE {
                dst[chunk_len..].fill(0);
            }
            copied += chunk_len;
        }

        let generation = self.alloc_gen();
        self.slots[slot_idx] = Some(BulkSlot {
            generation,
            endpoint_id: meta.endpoint_id,
            sender_pid: meta.sender_pid,
            sender_epoch: meta.sender_epoch,
            tag: meta.tag,
            len: len as u32,
            frame_count: needed_frames as u8,
            frames,
        });
        self.active_count += 1;
        Ok((slot_idx as u16, generation))
    }

    /// Copy the bulk payload at `(slot_idx, generation)` into the active Ring-3
    /// address space via validated [`uaccess::copy_to_user`], verifying sender
    /// identity/tag match against the delivered `IpcMessage`, and **unconditionally**
    /// releasing all backing physical frames even if `user_range` is too small or `#PF` fires.
    pub fn copy_to_user_and_free(
        &mut self,
        frame_alloc: &FrameAllocator,
        slot_idx: u16,
        generation: u32,
        expected: (ProcessId, Epoch, u32),
        user_range: Option<ValidatedCallerRange>,
    ) -> Result<usize, BulkError> {
        let idx = slot_idx as usize;
        if idx >= MAX_BULK_SLOTS {
            return Err(BulkError::InvalidSlot);
        }
        let matches_gen = matches!(&self.slots[idx], Some(s) if s.generation == generation);
        if !matches_gen {
            return Err(BulkError::InvalidSlot);
        }
        let mut slot = self.slots[idx].take().expect("bulk slot present");
        self.active_count = self.active_count.saturating_sub(1);

        let (exp_pid, exp_epoch, exp_tag) = expected;
        let result = if slot.sender_pid != exp_pid
            || slot.sender_epoch != exp_epoch
            || slot.tag != exp_tag
        {
            Err(BulkError::InvalidSlot)
        } else {
            let msg_len = slot.len as usize;
            let Some(range) = user_range else {
                for f_opt in slot.frames.iter_mut().take(slot.frame_count as usize) {
                    if let Some(f) = f_opt.take() {
                        frame_alloc.free_frame(f, FrameState::IpcBulk);
                    }
                }
                return Err(BulkError::BufferTooSmall);
            };
            if range.len() < msg_len {
                Err(BulkError::BufferTooSmall)
            } else {
                let mut copied = 0usize;
                let mut copy_res = Ok(msg_len);
                for f_opt in slot.frames.iter().take(slot.frame_count as usize) {
                    let phys = f_opt.as_ref().expect("bulk frame present").phys_addr();
                    let chunk_len = (msg_len - copied).min(FRAME_SIZE);
                    let src = unsafe { frame_slice(phys) };
                    let sub = match range.subrange(copied, chunk_len) {
                        Ok(r) => r,
                        Err(err) => {
                            copy_res = Err(BulkError::Uaccess(err));
                            break;
                        }
                    };
                    if let Err(err) = uaccess::copy_to_user(sub, &src[..chunk_len]) {
                        copy_res = Err(BulkError::Uaccess(err));
                        break;
                    }
                    copied += chunk_len;
                }
                copy_res
            }
        };

        for f_opt in slot.frames.iter_mut().take(slot.frame_count as usize) {
            if let Some(f) = f_opt.take() {
                frame_alloc.free_frame(f, FrameState::IpcBulk);
            }
        }
        result
    }

    /// Free one active bulk slot by `(slot_idx, generation)` (e.g., on send rollback).
    pub fn free_slot(
        &mut self,
        frame_alloc: &FrameAllocator,
        slot_idx: u16,
        generation: u32,
    ) -> bool {
        let idx = slot_idx as usize;
        if idx >= MAX_BULK_SLOTS {
            return false;
        }
        if !matches!(&self.slots[idx], Some(s) if s.generation == generation) {
            return false;
        }
        self.free_slot_idx(frame_alloc, idx);
        true
    }

    /// Reclaim all unread bulk transfer slots associated with a closed `endpoint_id`.
    pub fn reclaim_for_endpoint(
        &mut self,
        frame_alloc: &FrameAllocator,
        endpoint_id: EndpointId,
    ) -> usize {
        let mut reclaimed = 0usize;
        for idx in 0..MAX_BULK_SLOTS {
            if matches!(&self.slots[idx], Some(s) if s.endpoint_id == endpoint_id) {
                self.free_slot_idx(frame_alloc, idx);
                reclaimed += 1;
            }
        }
        reclaimed
    }

    /// Reclaim every active bulk transfer slot in this pool.
    pub fn reclaim_all(&mut self, frame_alloc: &FrameAllocator) -> usize {
        let mut reclaimed = 0usize;
        for idx in 0..MAX_BULK_SLOTS {
            if self.slots[idx].is_some() {
                self.free_slot_idx(frame_alloc, idx);
                reclaimed += 1;
            }
        }
        reclaimed
    }

    fn free_slot_idx(&mut self, frame_alloc: &FrameAllocator, idx: usize) {
        let Some(mut slot) = self.slots[idx].take() else {
            return;
        };
        for f_opt in slot.frames.iter_mut().take(slot.frame_count as usize) {
            if let Some(f) = f_opt.take() {
                frame_alloc.free_frame(f, FrameState::IpcBulk);
            }
        }
        self.active_count = self.active_count.saturating_sub(1);
    }

    #[inline]
    fn alloc_gen(&mut self) -> u32 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        if self.next_gen == 0 {
            self.next_gen = 1;
        }
        g
    }
}

#[inline]
unsafe fn frame_slice(phys: u64) -> &'static [u8; FRAME_SIZE] {
    let ptr = phys_to_virt(phys) as usize as *const [u8; FRAME_SIZE];
    unsafe { &*ptr }
}

#[inline]
unsafe fn frame_slice_mut(phys: u64) -> &'static mut [u8; FRAME_SIZE] {
    let ptr = phys_to_virt(phys) as usize as *mut [u8; FRAME_SIZE];
    unsafe { &mut *ptr }
}

#[inline]
fn encode_bulk_envelope(slot_idx: u16, generation: u32, len: u32) -> [u8; BULK_ENVELOPE_LEN] {
    let mut env = [0u8; BULK_ENVELOPE_LEN];
    env[0] = ENVELOPE_BULK;
    env[1..3].copy_from_slice(&slot_idx.to_le_bytes());
    env[3..7].copy_from_slice(&generation.to_le_bytes());
    env[7..11].copy_from_slice(&len.to_le_bytes());
    env
}

#[inline]
fn decode_bulk_envelope(payload: &[u8]) -> Option<(u16, u32, u32)> {
    if payload.len() != BULK_ENVELOPE_LEN || payload[0] != ENVELOPE_BULK {
        return None;
    }
    let slot_idx = u16::from_le_bytes([payload[1], payload[2]]);
    let generation = u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]);
    let len = u32::from_le_bytes([payload[7], payload[8], payload[9], payload[10]]);
    Some((slot_idx, generation, len))
}

/// Encode a single [`ProcessSnapshot`] into its canonical 40-byte LE wire record.
#[inline]
pub fn encode_process_snapshot_record(snap: &ProcessSnapshot, dst: &mut [u8]) {
    debug_assert!(dst.len() >= PROCESS_SNAPSHOT_WIRE_SIZE);
    if let Some(rec) = snap.to_abi_record() {
        let mut w = WireWriter::new(dst);
        let _ = rec.encode(&mut w);
    }
}

/// Pending user receive buffer recorded when a caller parks in `EndpointRecv(Blocking)`.
#[derive(Copy, Clone, Debug)]
struct PendingRecv {
    pid: ProcessId,
    epoch: Epoch,
    cap_slot: CapSlot,
    user_buf_ptr: u64,
    user_buf_cap: usize,
    meta_out_ptr: u64,
}

/// Linear physical frames backing one stackless process's guard-bounded transient poll stack.
#[derive(Debug)]
struct StacklessPollStack {
    pid: ProcessId,
    epoch: Epoch,
    frames: [Option<OwnedPhysFrame>; STACKLESS_POLL_STACK_PAGES],
}

/// Object-safe dispatch hook invoked by `arch::syscall::halos_syscall_dispatch`
/// when a [`LiveKernelSession`] is attached.
pub trait SyscallSessionOps {
    fn dispatch_syscall(&mut self, frame: &mut SyscallFrame) -> bool;
}

/// Authoritative pure slot-capability live kernel syscall session bridging
/// hardware `SYSCALL` traps into [`KernelCoordinator`], [`BulkTransferPool`],
/// [`IoResourceTracker`], and [`BootModuleRegistry`].
pub struct LiveKernelSession<'a, const MAX_PROCS: usize> {
    coord: &'a mut KernelCoordinator<MAX_PROCS>,
    mapper: &'a mut X86PageMapper,
    frame_alloc: &'a FrameAllocator,
    modules: Option<&'a BootModuleRegistry>,
    bulk: &'a mut BulkTransferPool,
    current_pid: Option<ProcessId>,
    current_epoch: Epoch,
    reschedule_needed: bool,
    trace_logging: bool,
    completion_trace_pid: Option<ProcessId>,
    completion_trace_ids: [Option<u32>; 6],
    completion_observed: bool,
    parked_recvs: [Option<PendingRecv>; MAX_PROCESSES],
    stackless_poll_stacks: [Option<StacklessPollStack>; MAX_PROCS],
}

impl<'a, const MAX_PROCS: usize> LiveKernelSession<'a, MAX_PROCS> {
    /// Create a new live syscall bridge bound to `coord`, `mapper`, `frame_alloc`,
    /// optional `modules` (defaults to global [`boot_modules`] if `None`), and `bulk`.
    pub fn new(
        coord: &'a mut KernelCoordinator<MAX_PROCS>,
        mapper: &'a mut X86PageMapper,
        frame_alloc: &'a FrameAllocator,
        modules: Option<&'a BootModuleRegistry>,
        bulk: &'a mut BulkTransferPool,
    ) -> Self {
        let modules = match modules {
            Some(m) => Some(m),
            None => boot_modules(),
        };
        Self {
            coord,
            mapper,
            frame_alloc,
            modules,
            bulk,
            current_pid: None,
            current_epoch: Epoch::INITIAL,
            reschedule_needed: false,
            trace_logging: false,
            completion_trace_pid: None,
            completion_trace_ids: [None; 6],
            completion_observed: false,
            parked_recvs: [None; MAX_PROCESSES],
            stackless_poll_stacks: [const { None }; MAX_PROCS],
        }
    }

    #[inline]
    pub fn set_trace_logging(&mut self, enabled: bool) {
        self.trace_logging = enabled;
    }

    #[inline]
    pub fn coord(&self) -> &KernelCoordinator<MAX_PROCS> {
        self.coord
    }

    #[inline]
    pub fn coord_mut(&mut self) -> &mut KernelCoordinator<MAX_PROCS> {
        self.coord
    }

    #[inline]
    pub fn mapper(&self) -> &X86PageMapper {
        self.mapper
    }

    #[inline]
    pub fn mapper_mut(&mut self) -> &mut X86PageMapper {
        self.mapper
    }

    #[inline]
    pub fn bulk(&self) -> &BulkTransferPool {
        self.bulk
    }

    #[inline]
    pub fn bulk_mut(&mut self) -> &mut BulkTransferPool {
        self.bulk
    }

    #[inline]
    pub fn io_tracker(&self) -> &IoResourceTracker {
        self.coord.io_tracker()
    }

    /// Revoke MMIO BAR access (resetting VirtIO + clearing Bus Master) and
    /// reclaim 100% of DMA physical frames owned by `(pid, epoch)`. Idempotent.
    pub fn cleanup_process_io(&mut self, pid: ProcessId, epoch: Epoch) {
        let (rt, mem, io) = self.coord.split_mut();
        io.cleanup_process(
            pid,
            epoch,
            mem,
            rt.domains_mut(),
            (self.mapper, self.frame_alloc),
        );
    }

    /// Report a hardware fault using a full [`Ring0Reclaimer`] so every linear
    /// grant (`DeviceIo`, `Trace`, `LeaseUntilReply`) is synchronously reclaimed.
    pub fn report_fault_reclaim(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        fault_kind: halos_abi::FaultKind,
        ip: u64,
        timestamp: u64,
    ) -> Result<halos_abi::FaultNotification, KernelError> {
        self.reclaim_delivered_bulk(pid, epoch);
        self.coord.report_fault(
            pid,
            epoch,
            fault_kind,
            ip,
            timestamp,
            (self.mapper, self.frame_alloc),
        )
    }

    #[inline]
    pub fn watch_completion_trace(&mut self, event_id: Option<u32>) {
        self.completion_trace_ids = [event_id, None, None, None, None, None];
        self.completion_observed = false;
    }

    #[inline]
    pub fn watch_completion_traces(&mut self, event_ids: &[u32]) {
        self.completion_trace_pid = None;
        self.completion_trace_ids = [
            event_ids.first().copied(),
            event_ids.get(1).copied(),
            event_ids.get(2).copied(),
            event_ids.get(3).copied(),
            event_ids.get(4).copied(),
            event_ids.get(5).copied(),
        ];
        self.completion_observed = false;
    }

    #[inline]
    pub fn watch_completion_traces_for(&mut self, owner_pid: ProcessId, event_ids: &[u32]) {
        self.watch_completion_traces(event_ids);
        self.completion_trace_pid = Some(owner_pid);
    }

    #[inline]
    pub const fn completion_observed(&self) -> bool {
        self.completion_observed
    }

    /// Reclaim any undelivered Tier-B bulk transfer frames attached to `(pid, epoch)`'s
    /// pending `delivered_msg`.
    pub fn reclaim_delivered_bulk(&mut self, pid: ProcessId, epoch: Epoch) {
        if let Ok(Some(msg)) = self.coord.runtime_mut().take_delivered_message(pid, epoch)
            && let Some((slot_idx, generation, _len)) = decode_bulk_envelope(msg.payload())
        {
            let _ = self.bulk.free_slot(self.frame_alloc, slot_idx, generation);
        }
    }

    /// Allocate, zero, and map a disjoint guard-bounded transient poll stack
    /// (`[GUARD @ STACKLESS_POLL_GUARD_VA][4 x 4 KiB RW+NX]`) for stackless
    /// process `(pid, epoch)`.
    pub fn ensure_stackless_poll_stack(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<u64, &'static str> {
        if self
            .stackless_poll_stacks
            .iter()
            .any(|s| matches!(s, Some(st) if st.pid == pid && st.epoch == epoch))
        {
            return Ok(STACKLESS_POLL_STACK_TOP_VA);
        }

        let free_slot = self
            .stackless_poll_stacks
            .iter()
            .position(|s| s.is_none())
            .ok_or("stackless poll stack table full")?;

        let mem = self
            .coord
            .memory_mut()
            .get_mut(pid, epoch)
            .ok_or("missing ProcessMemory for stackless poll stack")?;

        for page_idx in 0..=STACKLESS_POLL_STACK_PAGES {
            let va = VirtAddr((STACKLESS_POLL_GUARD_VA + (page_idx * FRAME_SIZE) as u64) as usize);
            if self.mapper.lookup(&mem.space.root, va).is_some() {
                return Err("stackless poll stack VA collision");
            }
        }

        let mut frames: [Option<OwnedPhysFrame>; STACKLESS_POLL_STACK_PAGES] =
            [const { None }; STACKLESS_POLL_STACK_PAGES];
        for i in 0..STACKLESS_POLL_STACK_PAGES {
            let Some(frame) = self.frame_alloc.alloc_frame_from(0, FrameState::UserRam) else {
                for (j, slot) in frames.iter_mut().enumerate().take(i) {
                    let va =
                        VirtAddr((STACKLESS_POLL_STACK_BASE_VA + (j * FRAME_SIZE) as u64) as usize);
                    let _ = self.mapper.unmap_page(&mut mem.space.root, va);
                    if let Some(f) = slot.take() {
                        self.frame_alloc.free_frame(f, FrameState::UserRam);
                    }
                }
                return Err("out of frames for stackless poll stack");
            };
            let va = VirtAddr((STACKLESS_POLL_STACK_BASE_VA + (i * FRAME_SIZE) as u64) as usize);
            if self.mapper.zero_frame(frame.id()).is_err()
                || self
                    .mapper
                    .map_page(&mut mem.space.root, va, frame.id(), Protection::ReadWrite)
                    .is_err()
            {
                self.frame_alloc.free_frame(frame, FrameState::UserRam);
                for (j, slot) in frames.iter_mut().enumerate().take(i) {
                    let prev_va =
                        VirtAddr((STACKLESS_POLL_STACK_BASE_VA + (j * FRAME_SIZE) as u64) as usize);
                    let _ = self.mapper.unmap_page(&mut mem.space.root, prev_va);
                    if let Some(f) = slot.take() {
                        self.frame_alloc.free_frame(f, FrameState::UserRam);
                    }
                }
                return Err("failed to map stackless poll stack page");
            }
            frames[i] = Some(frame);
        }

        self.stackless_poll_stacks[free_slot] = Some(StacklessPollStack { pid, epoch, frames });
        Ok(STACKLESS_POLL_STACK_TOP_VA)
    }

    /// Unmap and free all linear physical frames belonging to `(pid, epoch)`'s
    /// transient stackless poll stack. Idempotent.
    pub fn release_stackless_poll_stack(&mut self, pid: ProcessId, epoch: Epoch) {
        let mut removed = None;
        for slot in &mut self.stackless_poll_stacks {
            if matches!(slot, Some(st) if st.pid == pid && st.epoch == epoch) {
                removed = slot.take();
                break;
            }
        }
        let Some(mut stack) = removed else {
            return;
        };
        if let Some(mem) = self.coord.memory_mut().get_mut(pid, epoch) {
            for i in 0..STACKLESS_POLL_STACK_PAGES {
                let va = VirtAddr((STACKLESS_POLL_STACK_BASE_VA + (i * FRAME_SIZE) as u64) as usize);
                let _ = self.mapper.unmap_page(&mut mem.space.root, va);
            }
        }
        for f_opt in &mut stack.frames {
            if let Some(frame) = f_opt.take() {
                self.frame_alloc.free_frame(frame, FrameState::UserRam);
            }
        }
    }

    /// Invoke `recover_sentinel_core` using this session's coordinator, mapper, and allocator.
    pub fn recover_core(
        &mut self,
        measured: &MeasuredCoreImage<'_>,
        faulted_pid: ProcessId,
        faulted_epoch: Epoch,
        priority: Priority,
        manifest_scratch: &mut ManifestBuf,
    ) -> Result<RecoveredCore, CoreRecoveryError> {
        self.cleanup_process_io(faulted_pid, faulted_epoch);
        self.reclaim_delivered_bulk(faulted_pid, faulted_epoch);
        let _ = self.take_pending_recv(faulted_pid, faulted_epoch);
        self.release_stackless_poll_stack(faulted_pid, faulted_epoch);
        let mut ctx = CoreRecoveryContext {
            mapper: self.mapper,
            frame_alloc: self.frame_alloc,
            manifest_scratch,
        };
        let res = recover_sentinel_core(
            self.coord,
            measured,
            faulted_pid,
            faulted_epoch,
            priority,
            &mut ctx,
        );
        if let Ok(ref recovered) = res {
            let _ = self
                .bulk
                .reclaim_for_endpoint(self.frame_alloc, measured.core_entry_ep);
            if htrace::is_provider_enabled(ProbeProvider::FAULT) {
                htrace::emit_probe(ProbeEvent::new(
                    ProbeProvider::FAULT,
                    probe_id::FAULT_CORE_RECOVERY,
                    faulted_pid,
                    measured.core_domain,
                    [faulted_epoch.get(), recovered.new_epoch.get(), 1, 0],
                ));
            }
        } else if htrace::is_provider_enabled(ProbeProvider::FAULT) {
            htrace::emit_probe(ProbeEvent::new(
                ProbeProvider::FAULT,
                probe_id::FAULT_CORE_RECOVERY,
                faulted_pid,
                measured.core_domain,
                [faulted_epoch.get(), 0, 0, 0],
            ));
        }
        res
    }

    /// Tear down `(pid, epoch)`, revoking any MMIO/DMA resources and reclaiming
    /// undelivered bulk frames, stale parked recv record, and stackless poll stack first.
    pub fn destroy_process_and_clear(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
    ) -> Result<Epoch, KernelError> {
        self.reclaim_delivered_bulk(pid, epoch);
        let _ = self.take_pending_recv(pid, epoch);
        self.release_stackless_poll_stack(pid, epoch);
        self.coord
            .destroy_process(pid, epoch, self.mapper, self.frame_alloc)
    }

    /// Update the currently executing Ring-3 caller identity `(pid, epoch)`.
    #[inline]
    pub fn set_current(&mut self, pid: ProcessId, epoch: Epoch) {
        self.current_pid = Some(pid);
        self.current_epoch = epoch;
        self.reschedule_needed = false;
    }

    /// Current Ring-3 caller `(pid, epoch)`.
    #[inline]
    pub const fn current_caller(&self) -> Option<(ProcessId, Epoch)> {
        match self.current_pid {
            Some(pid) => Some((pid, self.current_epoch)),
            None => None,
        }
    }

    #[inline]
    pub fn take_reschedule_needed(&mut self) -> bool {
        let flag = self.reschedule_needed;
        self.reschedule_needed = false;
        flag
    }

    /// Close an endpoint and immediately reclaim any unread Tier-B bulk frames.
    pub fn close_endpoint_reclaim(&mut self, id: EndpointId) -> Result<EvictedWaiters, KernelError> {
        let evicted = self
            .coord
            .close_endpoint(id, self.mapper, self.frame_alloc)?;
        let _ = self.bulk.reclaim_for_endpoint(self.frame_alloc, id);
        Ok(evicted)
    }

    /// Tear down all endpoints owned by `domain` and reclaim all unread Tier-B
    /// bulk frames across those endpoints.
    pub fn teardown_domain_reclaim(&mut self, domain: DomainId) -> EvictedWaiters {
        let Some(dom_handle) = self.coord.domains().lookup_by_id(domain) else {
            return EvictedWaiters::default();
        };
        let mut reclaim_eps: [Option<EndpointId>; MAX_BULK_SLOTS] = [None; MAX_BULK_SLOTS];
        let mut ep_count = 0usize;
        for slot in self.bulk.slots.iter().flatten() {
            let ep_id = slot.endpoint_id;
            if let Some(ep_rec) = self.coord.runtime().endpoints().get(ep_id)
                && ep_rec.open
                && ep_rec.domain_handle == dom_handle
                && ep_count < MAX_BULK_SLOTS
            {
                reclaim_eps[ep_count] = Some(ep_id);
                ep_count += 1;
            }
        }
        let evicted = {
            let (rt, mem, io) = self.coord.split_mut();
            let mut reclaimer = Ring0Reclaimer::full(io, mem, self.mapper, self.frame_alloc);
            let ev = rt.teardown_domain_endpoints(dom_handle, &mut reclaimer);
            reclaimer.flush_domain_credits(rt.domains_mut());
            ev
        };
        for ep_id in reclaim_eps[..ep_count].iter().flatten() {
            let _ = self.bulk.reclaim_for_endpoint(self.frame_alloc, *ep_id);
        }
        evicted
    }

    /// Complete a previously parked `EndpointRecv(Blocking)` for a woken process
    /// by copying its directly-delivered Tier-A/Tier-B message and canonical
    /// 40-byte `RecvMeta` into its saved user buffers inside `user_cr3`.
    ///
    /// # Safety
    /// `user_cr3` must be a valid PML4 physical address for `(pid, epoch)`.
    pub unsafe fn complete_woken_recv(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        user_cr3: u64,
    ) -> Option<(u64, SyscallStatus)> {
        let pending = self.take_pending_recv(pid, epoch)?;
        let delivered = self
            .coord
            .runtime_mut()
            .take_delivered_message(pid, epoch)
            .ok()
            .flatten();
        let Some(msg) = delivered else {
            if htrace::is_provider_enabled(ProbeProvider::IPC) {
                let domain = self.process_domain(pid, epoch);
                htrace::emit_probe(ProbeEvent::new_optional(
                    ProbeProvider::IPC,
                    probe_id::IPC_RECV,
                    Some(pid),
                    domain,
                    [
                        pending.cap_slot.0 as u64,
                        0,
                        0,
                        SyscallStatus::NotFound as u64,
                    ],
                ));
            }
            return Some((0, SyscallStatus::NotFound));
        };

        // Re-validate saved user receive buffers against live `ProcessMemory.regions`
        // to mint fresh `ValidatedCallerRange` witnesses (prevents TOCTOU MMIO mapping!).
        let validated = self.coord.memory().get(pid, epoch).and_then(|mem| {
            let meta_range =
                ValidatedCallerRange::validate(mem, pending.meta_out_ptr, RECV_META_WIRE_SIZE)
                    .ok()?;
            let buf_range = if pending.user_buf_cap > 0 {
                Some(
                    ValidatedCallerRange::validate(mem, pending.user_buf_ptr, pending.user_buf_cap)
                        .ok()?,
                )
            } else {
                None
            };
            Some((buf_range, meta_range))
        });

        let res = if let Some((buf_range, meta_range)) = validated {
            let prev_cr3 = crate::arch::paging::active_cr3_phys();
            let switched = user_cr3 != prev_cr3;
            if switched {
                unsafe { crate::arch::paging::write_cr3_phys(user_cr3) };
            }
            let r = self.deliver_message_to_active_user(&msg, buf_range, meta_range);
            if switched {
                unsafe { crate::arch::paging::write_cr3_phys(prev_cr3) };
            }
            r
        } else {
            // Reclaim any attached bulk frames even on invalid range.
            if let Some((slot_idx, generation, _)) = decode_bulk_envelope(msg.payload()) {
                let _ = self.bulk.free_slot(self.frame_alloc, slot_idx, generation);
            }
            (0, SyscallStatus::InvalidArgument)
        };
        if htrace::is_provider_enabled(ProbeProvider::IPC) {
            let bytes_copied = if res.1 == SyscallStatus::Ok { res.0 } else { 0 };
            let domain = self.process_domain(pid, epoch);
            htrace::emit_probe(ProbeEvent::new_optional(
                ProbeProvider::IPC,
                probe_id::IPC_RECV,
                Some(pid),
                domain,
                [
                    pending.cap_slot.0 as u64,
                    bytes_copied,
                    msg.tag() as u64,
                    res.1 as u64,
                ],
            ));
        }
        Some(res)
    }

    fn record_pending_recv(&mut self, pending: PendingRecv) {
        for slot in &mut self.parked_recvs {
            if matches!(slot, Some(p) if p.pid == pending.pid) {
                *slot = Some(pending);
                return;
            }
        }
        for slot in &mut self.parked_recvs {
            if slot.is_none() {
                *slot = Some(pending);
                return;
            }
        }
    }

    fn take_pending_recv(&mut self, pid: ProcessId, epoch: Epoch) -> Option<PendingRecv> {
        for slot in &mut self.parked_recvs {
            if let Some(p) = slot
                && p.pid == pid
                && p.epoch == epoch
            {
                return slot.take();
            }
        }
        None
    }

    #[inline]
    fn process_domain(&self, pid: ProcessId, epoch: Epoch) -> Option<DomainId> {
        self.coord
            .runtime()
            .processes()
            .get_live(pid, epoch)
            .ok()
            .map(|p| p.domain)
    }

    #[inline]
    fn caller_pid(&self) -> Result<ProcessId, SyscallStatus> {
        self.current_pid.ok_or(SyscallStatus::InvalidState)
    }

    #[inline]
    fn caller_domain(&self) -> Option<DomainId> {
        self.current_pid
            .and_then(|pid| self.process_domain(pid, self.current_epoch))
    }

    #[inline]
    fn emit_cap_deny(&self, slot_raw: u64, status: SyscallStatus, op: u64) {
        if htrace::is_provider_enabled(ProbeProvider::CAP) {
            htrace::emit_probe(ProbeEvent::new_optional(
                ProbeProvider::CAP,
                probe_id::CAP_DENY,
                self.current_pid,
                self.caller_domain(),
                [slot_raw, status as u64, op, 0],
            ));
        }
    }

    fn validate_caller_user_range(
        &self,
        user_va: u64,
        len: usize,
    ) -> Result<ValidatedCallerRange, SyscallStatus> {
        let pid = self.caller_pid()?;
        let mem = self
            .coord
            .memory()
            .get(pid, self.current_epoch)
            .ok_or(SyscallStatus::InvalidState)?;
        ValidatedCallerRange::validate(mem, user_va, len).map_err(|_| SyscallStatus::InvalidArgument)
    }

    /// Validate that caller's `CSpace[slot]` holds a live `KernelCap::Authority`
    /// with at least `required` `CapClass` rights (zero MACs; O(1) `DomainTable::is_live`).
    fn validate_caller_authority(
        &self,
        slot_raw: u64,
        required: CapClass,
        op: u64,
    ) -> Result<(AuthorityScope, CapClass, halos_cap::DomainHandle), SyscallStatus> {
        let pid = self.caller_pid()?;
        let Ok(slot_u32) = u32::try_from(slot_raw) else {
            self.emit_cap_deny(slot_raw, SyscallStatus::InvalidCapability, op);
            return Err(SyscallStatus::InvalidCapability);
        };
        let proc = self
            .coord
            .runtime()
            .processes()
            .get_live(pid, self.current_epoch)
            .map_err(|e| {
                let s = e.to_syscall_status();
                self.emit_cap_deny(slot_raw, s, op);
                s
            })?;
        let entry = proc
            .cspace
            .get_live(self.coord.domains(), CapSlot(slot_u32))
            .map_err(|e| {
                let s = e.to_syscall_status();
                self.emit_cap_deny(slot_raw, s, op);
                s
            })?;
        match &entry.cap {
            KernelCap::Authority { scope, rights } => {
                if !required.is_subset_of(*rights) {
                    self.emit_cap_deny(slot_raw, SyscallStatus::PermissionDenied, op);
                    return Err(SyscallStatus::PermissionDenied);
                }
                Ok((*scope, *rights, entry.grant_domain))
            }
            _ => {
                self.emit_cap_deny(slot_raw, SyscallStatus::InvalidCapability, op);
                Err(SyscallStatus::InvalidCapability)
            }
        }
    }

    /// Validate caller's `CSpace[slot]` holds a live `KernelCap::ImageRead`.
    fn validate_caller_image_read(
        &self,
        slot_raw: u64,
        op: u64,
    ) -> Result<halos_cap::BootImageHandle, SyscallStatus> {
        let pid = self.caller_pid()?;
        let Ok(slot_u32) = u32::try_from(slot_raw) else {
            self.emit_cap_deny(slot_raw, SyscallStatus::InvalidCapability, op);
            return Err(SyscallStatus::InvalidCapability);
        };
        let proc = self
            .coord
            .runtime()
            .processes()
            .get_live(pid, self.current_epoch)
            .map_err(|e| e.to_syscall_status())?;
        let entry = proc
            .cspace
            .get_live(self.coord.domains(), CapSlot(slot_u32))
            .map_err(|e| {
                let s = e.to_syscall_status();
                self.emit_cap_deny(slot_raw, s, op);
                s
            })?;
        match &entry.cap {
            KernelCap::ImageRead { image, .. } => Ok(*image),
            _ => {
                self.emit_cap_deny(slot_raw, SyscallStatus::InvalidCapability, op);
                Err(SyscallStatus::InvalidCapability)
            }
        }
    }

    /// Validate caller's `CSpace[slot]` holds a live `KernelCap::DeviceIo` with
    /// at least `required` [`IoClass`] rights.
    fn validate_caller_device_io(
        &self,
        slot_raw: u64,
        required: IoClass,
        op: u64,
    ) -> Result<(halos_abi::PciBdf, IoClass), SyscallStatus> {
        let pid = self.caller_pid()?;
        let Ok(slot_u32) = u32::try_from(slot_raw) else {
            self.emit_cap_deny(slot_raw, SyscallStatus::InvalidCapability, op);
            return Err(SyscallStatus::InvalidCapability);
        };
        let proc = self
            .coord
            .runtime()
            .processes()
            .get_live(pid, self.current_epoch)
            .map_err(|e| e.to_syscall_status())?;
        let entry = proc
            .cspace
            .get_live(self.coord.domains(), CapSlot(slot_u32))
            .map_err(|e| {
                let s = e.to_syscall_status();
                self.emit_cap_deny(slot_raw, s, op);
                s
            })?;
        match &entry.cap {
            KernelCap::DeviceIo { grant, rights } => {
                if !required.is_subset_of(*rights) {
                    self.emit_cap_deny(slot_raw, SyscallStatus::PermissionDenied, op);
                    return Err(SyscallStatus::PermissionDenied);
                }
                Ok((grant.bdf(), *rights))
            }
            _ => {
                self.emit_cap_deny(slot_raw, SyscallStatus::InvalidCapability, op);
                Err(SyscallStatus::InvalidCapability)
            }
        }
    }

    /// Validate caller's `CSpace[slot]` holds a live `KernelCap::Trace` with
    /// at least `required` [`TraceClass`] rights.
    fn validate_caller_trace(
        &self,
        slot_raw: u64,
        required: TraceClass,
        op: u64,
    ) -> Result<(halos_cap::TraceSessionHandle, halos_abi::TraceScope, TraceClass), SyscallStatus>
    {
        let pid = self.caller_pid()?;
        let Ok(slot_u32) = u32::try_from(slot_raw) else {
            self.emit_cap_deny(slot_raw, SyscallStatus::InvalidCapability, op);
            return Err(SyscallStatus::InvalidCapability);
        };
        let proc = self
            .coord
            .runtime()
            .processes()
            .get_live(pid, self.current_epoch)
            .map_err(|e| e.to_syscall_status())?;
        let entry = proc
            .cspace
            .get_live(self.coord.domains(), CapSlot(slot_u32))
            .map_err(|e| {
                let s = e.to_syscall_status();
                self.emit_cap_deny(slot_raw, s, op);
                s
            })?;
        match &entry.cap {
            KernelCap::Trace { session, rights } => {
                if !required.is_subset_of(*rights) {
                    self.emit_cap_deny(slot_raw, SyscallStatus::PermissionDenied, op);
                    return Err(SyscallStatus::PermissionDenied);
                }
                Ok((session.handle(), session.scope(), *rights))
            }
            _ => {
                self.emit_cap_deny(slot_raw, SyscallStatus::InvalidCapability, op);
                Err(SyscallStatus::InvalidCapability)
            }
        }
    }

    fn deliver_message_to_active_user(
        &mut self,
        msg: &IpcMessage,
        user_buf_range: Option<ValidatedCallerRange>,
        meta_range: ValidatedCallerRange,
    ) -> (u64, SyscallStatus) {
        let raw = msg.payload();
        let Some(&kind) = raw.first() else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let mut meta = msg.meta;
        let copied_len = match kind {
            ENVELOPE_INLINE => {
                let data = &raw[1..];
                let user_buf_cap = user_buf_range.map_or(0, ValidatedCallerRange::len);
                if data.len() > user_buf_cap {
                    return (0, SyscallStatus::CapacityExceeded);
                }
                if !data.is_empty() {
                    let Some(range) = user_buf_range else {
                        return (0, SyscallStatus::CapacityExceeded);
                    };
                    if uaccess::copy_to_user(range, data).is_err() {
                        return (0, SyscallStatus::InvalidArgument);
                    }
                }
                meta.len = data.len() as u32;
                meta.flags = meta.flags.union(RecvFlags::TIER_A_INLINE);
                data.len()
            }
            ENVELOPE_BULK => {
                let Some((slot_idx, generation, _len)) = decode_bulk_envelope(raw) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                match self.bulk.copy_to_user_and_free(
                    self.frame_alloc,
                    slot_idx,
                    generation,
                    (msg.meta.sender_pid, msg.meta.sender_epoch, msg.meta.tag),
                    user_buf_range,
                ) {
                    Ok(copied) => {
                        meta.len = copied as u32;
                        meta.flags = meta.flags.union(RecvFlags::TIER_B_BULK);
                        copied
                    }
                    Err(err) => return (0, err.to_syscall_status()),
                }
            }
            _ => return (0, SyscallStatus::InvalidArgument),
        };

        let mut meta_wire = [0u8; RECV_META_WIRE_SIZE];
        if meta.encode_to_slice(&mut meta_wire).is_err()
            || uaccess::copy_to_user(meta_range, &meta_wire).is_err()
        {
            return (0, SyscallStatus::InvalidArgument);
        }
        (copied_len as u64, SyscallStatus::Ok)
    }

    /// `OpSelector::EndpointSend` (`RDI=ep_slot, RSI=msg_ptr, RDX=msg_len, R10=tag, R8=cap_xfer_ptr_or_0, R9=flags`).
    fn handle_endpoint_send(&mut self, frame: &SyscallFrame) -> (u64, SyscallStatus) {
        let Ok(caller_pid) = self.caller_pid() else {
            return (0, SyscallStatus::InvalidState);
        };
        let Ok(slot_u32) = u32::try_from(frame.arg0) else {
            return (0, SyscallStatus::InvalidCapability);
        };
        let user_ptr = frame.arg1;
        let Ok(user_len) = usize::try_from(frame.arg2) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let Ok(tag_u32) = u32::try_from(frame.arg3) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let cap_xfer_ptr = frame.arg4;
        let flags = frame.arg5;
        if flags != 0 || user_len > MAX_BULK_BYTES {
            return (0, SyscallStatus::InvalidArgument);
        }
        let payload_range = if user_len > 0 {
            match self.validate_caller_user_range(user_ptr, user_len) {
                Ok(r) => Some(r),
                Err(st) => return (0, st),
            }
        } else {
            None
        };

        let cap_transfer = if cap_xfer_ptr != 0 {
            let xfer_range = match self.validate_caller_user_range(cap_xfer_ptr, CAP_TRANSFER_WIRE_SIZE) {
                Ok(r) => r,
                Err(st) => return (0, st),
            };
            let mut xfer_wire = [0u8; CAP_TRANSFER_WIRE_SIZE];
            if uaccess::copy_from_user(xfer_range, &mut xfer_wire).is_err() {
                return (0, SyscallStatus::InvalidArgument);
            }
            match CapTransfer::decode_exact(&xfer_wire) {
                Ok(xfer) => Some(xfer),
                Err(_) => return (0, SyscallStatus::InvalidArgument),
            }
        } else {
            None
        };

        let slot = CapSlot(slot_u32);
        if user_len <= MAX_INLINE_USER_BYTES {
            let mut inline_buf = [0u8; MAX_MSG_BYTES];
            inline_buf[0] = ENVELOPE_INLINE;
            if let Some(range) = payload_range
                && uaccess::copy_from_user(range, &mut inline_buf[1..1 + user_len]).is_err()
            {
                return (0, SyscallStatus::InvalidArgument);
            }
            let send_res = {
                let (rt, mem, io) = self.coord.split_mut();
                let mut reclaimer = Ring0Reclaimer::full(io, mem, self.mapper, self.frame_alloc);
                let res = rt.send_message(
                    caller_pid,
                    self.current_epoch,
                    SendRequest {
                        slot,
                        tag: tag_u32,
                        payload: &inline_buf[..1 + user_len],
                        cap_transfer,
                    },
                    &mut reclaimer,
                );
                reclaimer.flush_domain_credits(rt.domains_mut());
                res
            };
            match send_res {
                Ok(_) => {
                    if htrace::is_provider_enabled(ProbeProvider::IPC) {
                        htrace::emit_probe(ProbeEvent::new_optional(
                            ProbeProvider::IPC,
                            probe_id::IPC_SEND,
                            Some(caller_pid),
                            self.caller_domain(),
                            [slot_u32 as u64, user_len as u64, tag_u32 as u64, 0],
                        ));
                    }
                    (user_len as u64, SyscallStatus::Ok)
                }
                Err(err) => {
                    let st = err.to_syscall_status();
                    if htrace::is_provider_enabled(ProbeProvider::IPC) {
                        htrace::emit_probe(ProbeEvent::new_optional(
                            ProbeProvider::IPC,
                            probe_id::IPC_SEND,
                            Some(caller_pid),
                            self.caller_domain(),
                            [slot_u32 as u64, user_len as u64, tag_u32 as u64, st as u64],
                        ));
                    }
                    (0, st)
                }
            }
        } else {
            let Some(bulk_range) = payload_range else {
                return (0, SyscallStatus::InvalidArgument);
            };
            // Pre-validate caller's live `Endpoint(Send)` handle BEFORE allocating bulk frames.
            let ep_id = {
                let proc = match self
                    .coord
                    .runtime()
                    .processes()
                    .get_live(caller_pid, self.current_epoch)
                {
                    Ok(p) => p,
                    Err(e) => return (0, e.to_syscall_status()),
                };
                match self.coord.runtime().endpoints().validate_endpoint_cap(
                    self.coord.domains(),
                    &proc.cspace,
                    proc.domain_handle,
                    slot,
                    EpRights::Send,
                ) {
                    Ok((_, _, ep_id, _)) => ep_id,
                    Err(e) => return (0, e.to_syscall_status()),
                }
            };
            let meta = BulkSendMeta {
                endpoint_id: ep_id,
                sender_pid: caller_pid,
                sender_epoch: self.current_epoch,
                tag: tag_u32,
                core: 0,
            };
            let (bulk_slot, bulk_gen) = match self.bulk.alloc_and_copy_from_user(
                self.frame_alloc,
                meta,
                bulk_range,
            ) {
                Ok(pair) => pair,
                Err(err) => return (0, err.to_syscall_status()),
            };
            let envelope = encode_bulk_envelope(bulk_slot, bulk_gen, user_len as u32);
            let send_res = {
                let (rt, mem, io) = self.coord.split_mut();
                let mut reclaimer = Ring0Reclaimer::full(io, mem, self.mapper, self.frame_alloc);
                let res = rt.send_message(
                    caller_pid,
                    self.current_epoch,
                    SendRequest {
                        slot,
                        tag: tag_u32,
                        payload: &envelope,
                        cap_transfer,
                    },
                    &mut reclaimer,
                );
                reclaimer.flush_domain_credits(rt.domains_mut());
                res
            };
            match send_res {
                Ok(_) => {
                    if htrace::is_provider_enabled(ProbeProvider::IPC) {
                        htrace::emit_probe(ProbeEvent::new_optional(
                            ProbeProvider::IPC,
                            probe_id::IPC_SEND,
                            Some(caller_pid),
                            self.caller_domain(),
                            [slot_u32 as u64, user_len as u64, tag_u32 as u64, 0],
                        ));
                    }
                    (user_len as u64, SyscallStatus::Ok)
                }
                Err(err) => {
                    let _ = self.bulk.free_slot(self.frame_alloc, bulk_slot, bulk_gen);
                    let st = err.to_syscall_status();
                    if htrace::is_provider_enabled(ProbeProvider::IPC) {
                        htrace::emit_probe(ProbeEvent::new_optional(
                            ProbeProvider::IPC,
                            probe_id::IPC_SEND,
                            Some(caller_pid),
                            self.caller_domain(),
                            [slot_u32 as u64, user_len as u64, tag_u32 as u64, st as u64],
                        ));
                    }
                    (0, st)
                }
            }
        }
    }

    /// `OpSelector::EndpointRecv` (`RDI=ep_slot, RSI=buf_ptr, RDX=buf_cap, R10=mode, R8=meta_out_ptr, R9=0`).
    fn handle_endpoint_recv(&mut self, frame: &SyscallFrame) -> (u64, SyscallStatus) {
        let Ok(caller_pid) = self.caller_pid() else {
            return (0, SyscallStatus::InvalidState);
        };
        let Ok(slot_u32) = u32::try_from(frame.arg0) else {
            return (0, SyscallStatus::InvalidCapability);
        };
        let user_buf_ptr = frame.arg1;
        let Ok(user_buf_cap) = usize::try_from(frame.arg2) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let Some(mode) = RecvMode::from_u64(frame.arg3) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let meta_out_ptr = frame.arg4;
        if frame.arg5 != 0 {
            return (0, SyscallStatus::InvalidArgument);
        }
        let meta_range = match self.validate_caller_user_range(meta_out_ptr, RECV_META_WIRE_SIZE) {
            Ok(r) => r,
            Err(st) => return (0, st),
        };
        let buf_range = if user_buf_cap > 0 {
            match self.validate_caller_user_range(user_buf_ptr, user_buf_cap) {
                Ok(r) => Some(r),
                Err(st) => return (0, st),
            }
        } else {
            None
        };

        let recv_res = {
            let (rt, mem, io) = self.coord.split_mut();
            let mut reclaimer = Ring0Reclaimer::full(io, mem, self.mapper, self.frame_alloc);
            let res = rt.park_on_recv(
                caller_pid,
                self.current_epoch,
                CapSlot(slot_u32),
                mode,
                &mut reclaimer,
            );
            reclaimer.flush_domain_credits(rt.domains_mut());
            res
        };
        match recv_res {
            Ok(RecvOutcome::Message(msg)) => {
                let res = self.deliver_message_to_active_user(&msg, buf_range, meta_range);
                if htrace::is_provider_enabled(ProbeProvider::IPC) {
                    let bytes_copied = if res.1 == SyscallStatus::Ok { res.0 } else { 0 };
                    htrace::emit_probe(ProbeEvent::new_optional(
                        ProbeProvider::IPC,
                        probe_id::IPC_RECV,
                        Some(caller_pid),
                        self.caller_domain(),
                        [
                            slot_u32 as u64,
                            bytes_copied,
                            msg.tag() as u64,
                            res.1 as u64,
                        ],
                    ));
                }
                res
            }
            Ok(RecvOutcome::WouldBlock) => {
                if htrace::is_provider_enabled(ProbeProvider::IPC) {
                    htrace::emit_probe(ProbeEvent::new_optional(
                        ProbeProvider::IPC,
                        probe_id::IPC_RECV,
                        Some(caller_pid),
                        self.caller_domain(),
                        [slot_u32 as u64, 0, 0, SyscallStatus::WouldBlock as u64],
                    ));
                }
                (0, SyscallStatus::WouldBlock)
            }
            Ok(RecvOutcome::Parked) => {
                self.record_pending_recv(PendingRecv {
                    pid: caller_pid,
                    epoch: self.current_epoch,
                    cap_slot: CapSlot(slot_u32),
                    user_buf_ptr,
                    user_buf_cap,
                    meta_out_ptr,
                });
                self.reschedule_needed = true;
                if htrace::is_provider_enabled(ProbeProvider::IPC) {
                    htrace::emit_probe(ProbeEvent::new_optional(
                        ProbeProvider::IPC,
                        probe_id::IPC_PARK,
                        Some(caller_pid),
                        self.caller_domain(),
                        [slot_u32 as u64, user_buf_cap as u64, 0, 0],
                    ));
                }
                (0, SyscallStatus::WouldBlock)
            }
            Err(err) => {
                let st = err.to_syscall_status();
                if htrace::is_provider_enabled(ProbeProvider::IPC) {
                    htrace::emit_probe(ProbeEvent::new_optional(
                        ProbeProvider::IPC,
                        probe_id::IPC_RECV,
                        Some(caller_pid),
                        self.caller_domain(),
                        [slot_u32 as u64, 0, 0, st as u64],
                    ));
                }
                (0, st)
            }
        }
    }

    fn handle_cap_invoke(&mut self, frame: &SyscallFrame) -> (u64, SyscallStatus) {
        let Ok(caller_pid) = self.caller_pid() else {
            return (0, SyscallStatus::InvalidState);
        };
        let slot_raw = frame.arg0;
        let sub_sel = frame.arg1;
        match sub_sel {
            cap_invoke::IMAGE_READ_LEN => {
                let image = match self.validate_caller_image_read(slot_raw, sub_sel) {
                    Ok(h) => h,
                    Err(status) => return (0, status),
                };
                let Some(reg) = self.modules else {
                    return (0, SyscallStatus::NotFound);
                };
                match reg.get_by_handle(image) {
                    Some(rec) => (rec.bytes.len() as u64, SyscallStatus::Ok),
                    None => (0, SyscallStatus::NotFound),
                }
            }
            cap_invoke::IMAGE_READ_SLICE => {
                let image = match self.validate_caller_image_read(slot_raw, sub_sel) {
                    Ok(h) => h,
                    Err(status) => return (0, status),
                };
                let offset = frame.arg2;
                let user_dst_ptr = frame.arg3;
                let Ok(req_len) = usize::try_from(frame.arg4) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Some(reg) = self.modules else {
                    return (0, SyscallStatus::NotFound);
                };
                let Some(slice) = reg.read_slice_by_handle(image, offset, req_len) else {
                    return (0, SyscallStatus::NotFound);
                };
                if !slice.is_empty() {
                    let dst_range = match self.validate_caller_user_range(user_dst_ptr, slice.len()) {
                        Ok(r) => r,
                        Err(st) => return (0, st),
                    };
                    if uaccess::copy_to_user(dst_range, slice).is_err() {
                        return (0, SyscallStatus::InvalidArgument);
                    }
                }
                (slice.len() as u64, SyscallStatus::Ok)
            }
            cap_invoke::POP_KERNEL_EVENT => {
                if let Err(status) =
                    self.validate_caller_authority(slot_raw, CapClass::OBSERVE, sub_sel)
                {
                    return (0, status);
                }
                let user_dst_ptr = frame.arg2;
                let Ok(user_cap) = usize::try_from(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Some(&evt) = self.coord.peek_kernel_event() else {
                    return (0, SyscallStatus::WouldBlock);
                };
                let mut buf = [0u8; 64];
                let mut writer = WireWriter::new(&mut buf);
                if evt.encode(&mut writer).is_err() {
                    return (0, SyscallStatus::CapacityExceeded);
                }
                let encoded = writer.written();
                if encoded.len() > user_cap {
                    return (0, SyscallStatus::CapacityExceeded);
                }
                let dst_range = match self.validate_caller_user_range(user_dst_ptr, encoded.len()) {
                    Ok(r) => r,
                    Err(st) => return (0, st),
                };
                if uaccess::copy_to_user(dst_range, encoded).is_err() {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let _ = self.coord.pop_kernel_event();
                (encoded.len() as u64, SyscallStatus::Ok)
            }
            cap_invoke::CREATE_ENDPOINT => {
                if let Err(status) =
                    self.validate_caller_authority(slot_raw, CapClass::IPC_ROUTE, sub_sel)
                {
                    return (0, status);
                }
                let Some(ep_id) = EndpointId::new(frame.arg2) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Some(domain_id) = DomainId::new(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Some(domain_handle) = self.coord.domains().lookup_by_id(domain_id) else {
                    return (0, SyscallStatus::NotFound);
                };
                let peer_handle = if frame.arg4 == 0 {
                    None
                } else {
                    let Some(peer_id) = DomainId::new(frame.arg4) else {
                        return (0, SyscallStatus::InvalidArgument);
                    };
                    let Some(ph) = self.coord.domains().lookup_by_id(peer_id) else {
                        return (0, SyscallStatus::NotFound);
                    };
                    Some(ph)
                };
                let ep_epoch = match self.coord.runtime().endpoints().get(ep_id) {
                    None => Epoch::INITIAL,
                    Some(existing) if !existing.open => match existing.epoch.checked_next() {
                        Some(next) => next,
                        None => return (0, SyscallStatus::CapacityExceeded),
                    },
                    Some(_) => return (0, SyscallStatus::AlreadyExists),
                };
                let res = match peer_handle {
                    None => self.coord.create_endpoint(ep_id, domain_handle, ep_epoch),
                    Some(ph) => self
                        .coord
                        .create_bridged_endpoint(ep_id, domain_handle, ph, ep_epoch),
                };
                match res {
                    Ok(_) => (ep_epoch.get(), SyscallStatus::Ok),
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(_)) => (0, SyscallStatus::InvalidArgument),
                }
            }
            cap_invoke::CLOSE_ENDPOINT => {
                if let Err(status) =
                    self.validate_caller_authority(slot_raw, CapClass::IPC_ROUTE, sub_sel)
                {
                    return (0, status);
                }
                let Some(ep_id) = EndpointId::new(frame.arg2) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                match self.close_endpoint_reclaim(ep_id) {
                    Ok(evicted) => (evicted.len() as u64, SyscallStatus::Ok),
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(_)) => (0, SyscallStatus::InvalidArgument),
                }
            }
            cap_invoke::FIND_BOOT_MODULE => {
                if let Err(status) =
                    self.validate_caller_authority(slot_raw, CapClass::OBSERVE, sub_sel)
                {
                    return (0, status);
                }
                let name_ptr = frame.arg2;
                let Ok(name_len) = usize::try_from(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                if name_len == 0 || name_len > halos_abi::BUNDLE_NAME_SIZE {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let name_range = match self.validate_caller_user_range(name_ptr, name_len) {
                    Ok(r) => r,
                    Err(st) => return (0, st),
                };
                let mut name_buf = [0u8; halos_abi::BUNDLE_NAME_SIZE];
                if uaccess::copy_from_user(name_range, &mut name_buf[..name_len]).is_err() {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let Ok(name_str) = core::str::from_utf8(&name_buf[..name_len]) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Some(reg) = self.modules else {
                    return (0, SyscallStatus::NotFound);
                };
                match reg.find_by_name(name_str) {
                    Some(rec) => (rec.module_id.get() as u64, SyscallStatus::Ok),
                    None => (0, SyscallStatus::NotFound),
                }
            }
            cap_invoke::FIND_PCI_DEVICE => {
                // QA-008: Permanent `FIND_PCI_DEVICE = 0x07` (`SupervisorCore` + `OBSERVE`).
                if let Err(status) =
                    self.validate_caller_authority(slot_raw, CapClass::OBSERVE, sub_sel)
                {
                    return (0, status);
                }
                let Ok(vendor_id) = u16::try_from(frame.arg2) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Ok(device_id) = u16::try_from(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Ok(instance_ordinal) = u8::try_from(frame.arg4) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Ok(class_code_mask) = u32::try_from(frame.arg5) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                if vendor_id == 0 || instance_ordinal != 0 {
                    return (0, SyscallStatus::NotFound);
                }
                let Some(dev) = pci::virtio_blk_device() else {
                    return (0, SyscallStatus::NotFound);
                };
                if dev.vendor_id != vendor_id {
                    return (0, SyscallStatus::NotFound);
                }
                if device_id != 0 && dev.device_id != device_id {
                    return (0, SyscallStatus::NotFound);
                }
                // VirtIO-blk PCI class is Mass Storage (0x01_00_00); accept 0 (any) or matching base class.
                if class_code_mask != 0 && (class_code_mask >> 16) != 0x01 {
                    return (0, SyscallStatus::NotFound);
                }
                (dev.bdf().to_u32() as u64, SyscallStatus::Ok)
            }
            cap_invoke::IO_MAP_MMIO => {
                // QA-008: RDX = bar_idx, R10 = info_out_ptr, R8 = info_out_cap -> returns mmio_base_va.
                let (bdf, _) = match self.validate_caller_device_io(slot_raw, IoClass::MMIO, sub_sel)
                {
                    Ok(pair) => pair,
                    Err(status) => return (0, status),
                };
                let bar_idx = frame.arg2;
                let user_info_ptr = frame.arg3;
                let Ok(user_info_cap) = usize::try_from(frame.arg4) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let (rt, mem, io) = self.coord.split_mut();
                match io.map_mmio(
                    (caller_pid, self.current_epoch, bdf),
                    bar_idx,
                    (user_info_ptr, user_info_cap),
                    mem,
                    rt.domains_mut(),
                    self.mapper,
                ) {
                    Ok(va) => (va, SyscallStatus::Ok),
                    Err(status) => (0, status),
                }
            }
            cap_invoke::IO_ALLOC_DMA => {
                // QA-008: RDX = num_pages, R10 = perm (DmaPerm 1..=3), R8 = out_ptr, R9 = out_cap -> returns iova.0.
                let (bdf, _) = match self.validate_caller_device_io(slot_raw, IoClass::DMA, sub_sel)
                {
                    Ok(pair) => pair,
                    Err(status) => return (0, status),
                };
                let num_pages = frame.arg2;
                let Ok(perm_u8) = u8::try_from(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Some(perm) = DmaPerm::from_u8(perm_u8) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let user_out_ptr = frame.arg4;
                let Ok(user_out_cap) = usize::try_from(frame.arg5) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let (rt, mem, io) = self.coord.split_mut();
                match io.alloc_dma_page(
                    (caller_pid, self.current_epoch, bdf),
                    (num_pages, perm),
                    (user_out_ptr, user_out_cap),
                    mem,
                    rt.domains_mut(),
                    (self.mapper, self.frame_alloc),
                ) {
                    Ok(iova_raw) => (iova_raw, SyscallStatus::Ok),
                    Err(status) => (0, status),
                }
            }
            cap_invoke::IO_FREE_DMA => {
                let (bdf, _) = match self.validate_caller_device_io(slot_raw, IoClass::DMA, sub_sel)
                {
                    Ok(pair) => pair,
                    Err(status) => return (0, status),
                };
                let (rt, mem, io) = self.coord.split_mut();
                match io.free_dma_region(
                    (caller_pid, self.current_epoch, bdf),
                    frame.arg2,
                    mem,
                    rt.domains_mut(),
                    (self.mapper, self.frame_alloc),
                ) {
                    Ok(()) => (0, SyscallStatus::Ok),
                    Err(status) => (0, status),
                }
            }
            cap_invoke::IO_RESET_DEVICE => {
                let (bdf, _) = match self.validate_caller_device_io(slot_raw, IoClass::MMIO, sub_sel)
                {
                    Ok(pair) => pair,
                    Err(status) => return (0, status),
                };
                match self.coord.io_tracker().reset_device(bdf) {
                    Ok(()) => (0, SyscallStatus::Ok),
                    Err(status) => (0, status),
                }
            }
            cap_invoke::TRACE_SESSION_CONFIGURE => {
                // QA-009: 40-byte TraceSessionStatus written BEFORE mutating active provider mask.
                let (session_handle, scope, _) = match self.validate_caller_trace(
                    slot_raw,
                    TraceClass::CONFIGURE,
                    sub_sel,
                ) {
                    Ok(t) => t,
                    Err(status) => return (0, status),
                };
                if scope != halos_abi::TraceScope::System {
                    self.emit_cap_deny(slot_raw, SyscallStatus::PermissionDenied, sub_sel);
                    return (0, SyscallStatus::PermissionDenied);
                }
                let new_mask_raw = frame.arg2;
                let out_status_ptr = frame.arg3;
                let Ok(out_status_cap) = usize::try_from(frame.arg4) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let out_status_range = if out_status_ptr != 0 {
                    if out_status_cap < cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE {
                        return (0, SyscallStatus::CapacityExceeded);
                    }
                    match self.validate_caller_user_range(
                        out_status_ptr,
                        cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE,
                    ) {
                        Ok(r) => Some(r),
                        Err(st) => return (0, st),
                    }
                } else {
                    None
                };
                let target_mask = if new_mask_raw == cap_invoke::TRACE_CONFIGURE_QUERY {
                    None
                } else {
                    let Ok(mask_u32) = u32::try_from(new_mask_raw) else {
                        return (0, SyscallStatus::InvalidArgument);
                    };
                    let Some(new_mask) = ProbeProvider::from_bits(mask_u32) else {
                        return (0, SyscallStatus::InvalidArgument);
                    };
                    Some(new_mask)
                };
                let st = match htrace::preview_session_status(session_handle, target_mask) {
                    Ok(s) => s,
                    Err(status) => return (0, status),
                };
                if let Some(status_range) = out_status_range {
                    let mut buf = [0u8; cap_invoke::TRACE_SESSION_STATUS_WIRE_SIZE];
                    let _ = st.encode_bytes(&mut buf);
                    if uaccess::copy_to_user(status_range, &buf).is_err() {
                        return (0, SyscallStatus::InvalidArgument);
                    }
                }
                if let Some(new_mask) = target_mask
                    && let Err(status) = htrace::commit_session_mask(session_handle, new_mask)
                {
                    return (0, status);
                }
                (st.session_provider_mask as u64, SyscallStatus::Ok)
            }
            cap_invoke::TRACE_SESSION_DRAIN => {
                let (session_handle, scope, _) = match self.validate_caller_trace(
                    slot_raw,
                    TraceClass::READ_RING,
                    sub_sel,
                ) {
                    Ok(t) => t,
                    Err(status) => return (0, status),
                };
                let dst_ptr = frame.arg2;
                let Ok(dst_cap_bytes) = usize::try_from(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Ok(max_events) = usize::try_from(frame.arg4) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let out_missed_ptr = frame.arg5;
                let cap_events = dst_cap_bytes / PROBE_EVENT_WIRE_SIZE;
                if cap_events == 0 {
                    return (0, SyscallStatus::CapacityExceeded);
                }
                let requested_limit = if max_events == 0 {
                    cap_events
                } else {
                    max_events.min(cap_events)
                };
                let Some(max_copy_bytes) = requested_limit.checked_mul(PROBE_EVENT_WIRE_SIZE)
                else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let dst_range = match self.validate_caller_user_range(dst_ptr, max_copy_bytes) {
                    Ok(r) => r,
                    Err(st) => return (0, st),
                };
                let out_missed_range = if out_missed_ptr != 0 {
                    match self.validate_caller_user_range(out_missed_ptr, 8) {
                        Ok(r) => Some(r),
                        Err(st) => return (0, st),
                    }
                } else {
                    None
                };
                match htrace::drain_to_user(TraceDrainRequest {
                    session: session_handle,
                    scope,
                    dst_range,
                    max_events,
                    out_missed_range,
                }) {
                    Ok((written, missed)) => {
                        let missed_clamped = missed.min(u32::MAX as u64) as u32;
                        (
                            cap_invoke::pack_trace_drain_rax(written, missed_clamped),
                            SyscallStatus::Ok,
                        )
                    }
                    Err(status) => (0, status),
                }
            }
            cap_invoke::SYSTEM_SHUTDOWN => {
                let Ok(slot_u32) = u32::try_from(slot_raw) else {
                    return (0, SyscallStatus::InvalidCapability);
                };
                let ok = self
                    .coord
                    .runtime()
                    .processes()
                    .get_live(caller_pid, self.current_epoch)
                    .ok()
                    .and_then(|p| p.cspace.get_live(self.coord.domains(), CapSlot(slot_u32)).ok())
                    .is_some_and(|e| matches!(e.cap, KernelCap::SystemShutdown { .. }));
                if !ok {
                    self.emit_cap_deny(slot_raw, SyscallStatus::PermissionDenied, sub_sel);
                    return (0, SyscallStatus::PermissionDenied);
                }
                self.completion_observed = true;
                self.reschedule_needed = true;
                (0, SyscallStatus::Ok)
            }
            _ => (0, SyscallStatus::InvalidArgument),
        }
    }

    fn handle_query_process_table(&mut self, frame: &SyscallFrame) -> (u64, SyscallStatus) {
        if let Err(status) = self.validate_caller_authority(
            frame.arg0,
            CapClass::OBSERVE,
            OpSelector::QueryProcessTable as u64,
        ) {
            return (0, status);
        }
        let user_dst_ptr = frame.arg1;
        let Ok(user_cap) = usize::try_from(frame.arg2) else {
            return (0, SyscallStatus::InvalidArgument);
        };

        let mut snaps = SYSCALL_SNAP_SCRATCH.lock();
        let count = self.coord.runtime().snapshot_abi_records(&mut *snaps);
        let needed_bytes = count * PROCESS_SNAPSHOT_WIRE_SIZE;
        if needed_bytes > user_cap {
            return (0, SyscallStatus::CapacityExceeded);
        }
        let dst_range = if needed_bytes > 0 {
            match self.validate_caller_user_range(user_dst_ptr, needed_bytes) {
                Ok(r) => Some(r),
                Err(st) => return (0, st),
            }
        } else {
            None
        };

        let mut wire = SYSCALL_SNAP_WIRE.lock();
        for i in 0..count {
            let off = i * PROCESS_SNAPSHOT_WIRE_SIZE;
            if let Some(rec) = snaps[i] {
                let mut w = WireWriter::new(&mut wire[off..off + PROCESS_SNAPSHOT_WIRE_SIZE]);
                let _ = rec.encode(&mut w);
            }
        }
        if let Some(range) = dst_range
            && uaccess::copy_to_user(range, &wire[..needed_bytes]).is_err()
        {
            return (0, SyscallStatus::InvalidArgument);
        }
        (count as u64, SyscallStatus::Ok)
    }

    fn handle_capture_frame(&mut self, frame: &SyscallFrame) -> (u64, SyscallStatus) {
        let required = CapClass::OBSERVE.union(CapClass::PROC_LIFECYCLE);
        if let Err(status) = self.validate_caller_authority(
            frame.arg0,
            required,
            OpSelector::CaptureFrame as u64,
        ) {
            return (0, status);
        }
        let Some(target_pid) = ProcessId::new(frame.arg1) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let Some(target_epoch) = Epoch::new(frame.arg2) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let user_dst_ptr = frame.arg3;
        let Ok(user_dst_cap) = usize::try_from(frame.arg4) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        if user_dst_cap == 0 {
            return (0, SyscallStatus::InvalidArgument);
        }
        let cap_len = user_dst_cap.min(FRAME_SCRATCH_BYTES);
        let dst_range = match self.validate_caller_user_range(user_dst_ptr, cap_len) {
            Ok(r) => r,
            Err(st) => return (0, st),
        };
        let mut scratch = SYSCALL_FRAME_SCRATCH.lock();
        let captured_len = match self.coord.capture_process_frame(
            target_pid,
            target_epoch,
            self.mapper,
            &mut scratch[..cap_len],
        ) {
            Ok(n) => n,
            Err(KernelError::Ipc(e)) => return (0, e.to_syscall_status()),
            Err(KernelError::Mem(e)) => return (0, e.to_syscall_status()),
        };
        if uaccess::copy_to_user(dst_range, &scratch[..captured_len]).is_err() {
            return (0, SyscallStatus::InvalidArgument);
        }
        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
            let domain = self.process_domain(target_pid, target_epoch);
            htrace::emit_probe(ProbeEvent::new_optional(
                ProbeProvider::LIFECYCLE,
                probe_id::LIFECYCLE_CAPTURE,
                Some(target_pid),
                domain,
                [target_epoch.get(), captured_len as u64, 0, 0],
            ));
        }
        (captured_len as u64, SyscallStatus::Ok)
    }

    /// Direct-register lifecycle primitives (`ActivateProcess`, `SuspendProcess`, `DestroyProcess`).
    fn handle_direct_lifecycle(
        &mut self,
        selector: OpSelector,
        frame: &SyscallFrame,
    ) -> (u64, SyscallStatus) {
        let Ok(caller_pid) = self.caller_pid() else {
            return (0, SyscallStatus::InvalidState);
        };
        if let Err(status) = self.validate_caller_authority(
            frame.arg0,
            CapClass::PROC_LIFECYCLE,
            selector as u64,
        ) {
            return (0, status);
        }
        let Some(target_pid) = ProcessId::new(frame.arg1) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let Some(target_epoch) = Epoch::new(frame.arg2) else {
            return (0, SyscallStatus::InvalidArgument);
        };

        match selector {
            OpSelector::ActivateProcess => {
                let Some(entry_ep) = EndpointId::new(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                match self
                    .coord
                    .runtime_mut()
                    .activate_process(target_pid, target_epoch, entry_ep)
                {
                    Ok(()) => {
                        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                            let dom = self.process_domain(target_pid, target_epoch);
                            htrace::emit_probe(ProbeEvent::new_optional(
                                ProbeProvider::LIFECYCLE,
                                probe_id::LIFECYCLE_ACTIVATE,
                                Some(target_pid),
                                dom,
                                [target_epoch.get(), entry_ep.get(), 0, 0],
                            ));
                        }
                        (target_pid.get(), SyscallStatus::Ok)
                    }
                    Err(e) => (0, e.to_syscall_status()),
                }
            }
            OpSelector::SuspendProcess => {
                match self
                    .coord
                    .runtime_mut()
                    .suspend_process(target_pid, target_epoch)
                {
                    Ok(()) => {
                        self.reclaim_delivered_bulk(target_pid, target_epoch);
                        let _ = self.take_pending_recv(target_pid, target_epoch);
                        if (target_pid, target_epoch) == (caller_pid, self.current_epoch) {
                            self.reschedule_needed = true;
                        }
                        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                            let dom = self.process_domain(target_pid, target_epoch);
                            htrace::emit_probe(ProbeEvent::new_optional(
                                ProbeProvider::LIFECYCLE,
                                probe_id::LIFECYCLE_SUSPEND,
                                Some(target_pid),
                                dom,
                                [target_epoch.get(), 0, 0, 0],
                            ));
                        }
                        (target_pid.get(), SyscallStatus::Ok)
                    }
                    Err(err) => (0, err.to_syscall_status()),
                }
            }
            OpSelector::DestroyProcess => {
                if target_pid == caller_pid {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let destroy_domain = self.process_domain(target_pid, target_epoch);
                let free_before = self.frame_alloc.free_frame_count();
                match self.destroy_process_and_clear(target_pid, target_epoch) {
                    Ok(next_epoch) => {
                        let free_after = self.frame_alloc.free_frame_count();
                        let reclaimed = free_after.saturating_sub(free_before) as u64;
                        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                            htrace::emit_probe(ProbeEvent::new_optional(
                                ProbeProvider::LIFECYCLE,
                                probe_id::LIFECYCLE_DESTROY,
                                Some(target_pid),
                                destroy_domain,
                                [target_epoch.get(), next_epoch.get(), reclaimed, 0],
                            ));
                        }
                        (reclaimed, SyscallStatus::Ok)
                    }
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(e)) => (0, e.to_syscall_status()),
                }
            }
            _ => (0, SyscallStatus::InvalidSelector),
        }
    }

    /// Wire-command privileged primitives (`CreateProcess`, `ConstructAddressSpace`,
    /// `RebindCapabilities`, `ManageDomain`).
    fn handle_privileged_wire_command(
        &mut self,
        selector: OpSelector,
        frame: &SyscallFrame,
    ) -> (u64, SyscallStatus) {
        let Ok(caller_pid) = self.caller_pid() else {
            return (0, SyscallStatus::InvalidState);
        };
        let required_class = match selector {
            OpSelector::ConstructAddressSpace => CapClass::CONSTRUCT,
            OpSelector::ManageDomain => CapClass::SANDBOX,
            _ => CapClass::PROC_LIFECYCLE,
        };
        let (_scope, caller_rights, caller_grant_domain) =
            match self.validate_caller_authority(frame.arg0, required_class, selector as u64) {
                Ok(v) => v,
                Err(status) => return (0, status),
            };
        let user_ptr = frame.arg1;
        let Ok(user_len) = usize::try_from(frame.arg2) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        if user_len == 0 || user_len > WIRE_SCRATCH_BYTES {
            return (0, SyscallStatus::CapacityExceeded);
        }
        let cmd_range = match self.validate_caller_user_range(user_ptr, user_len) {
            Ok(r) => r,
            Err(st) => return (0, st),
        };

        let mut scratch = SYSCALL_WIRE_SCRATCH.lock();
        if uaccess::copy_from_user(cmd_range, &mut scratch[..user_len]).is_err() {
            return (0, SyscallStatus::InvalidArgument);
        }
        let payload = &scratch[..user_len];

        match selector {
            OpSelector::CreateProcess => {
                self.handle_create_process_wire(caller_pid, caller_rights, caller_grant_domain, payload)
            }
            OpSelector::ConstructAddressSpace => self.handle_construct_address_space_wire(
                caller_pid,
                caller_rights,
                caller_grant_domain,
                payload,
            ),
            OpSelector::RebindCapabilities => self.handle_rebind_capabilities_wire(
                caller_pid,
                caller_rights,
                caller_grant_domain,
                payload,
            ),
            OpSelector::ManageDomain => self.handle_manage_domain_wire(payload),
            _ => (0, SyscallStatus::InvalidSelector),
        }
    }

    #[inline(never)]
    fn handle_create_process_wire(
        &mut self,
        caller_pid: ProcessId,
        caller_rights: CapClass,
        caller_grant_domain: halos_cap::DomainHandle,
        payload: &[u8],
    ) -> (u64, SyscallStatus) {
        let Ok(cmd) = CreateProcessCmd::decode_exact(payload) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let Some(prio) = Priority::new(cmd.priority) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let Some(domain_handle) = self.coord.domains().lookup_by_id(cmd.domain) else {
            return (0, SyscallStatus::NotFound);
        };
        let resolved = match ResolvedGrantTable::prepare(
            self.coord.runtime(),
            self.modules,
            caller_grant_domain,
            domain_handle,
            Some(caller_rights),
            cmd.initial_mutations(),
        ) {
            Ok(t) => t,
            Err(e) => return (0, e.to_syscall_status()),
        };
        let create_res = self.coord.create_process_shell(
            CreateProcessShellSpec {
                pid: cmd.pid,
                epoch: cmd.epoch,
                domain: domain_handle,
                caller: Some((caller_pid, self.current_epoch)),
                initial_mutations: cmd.initial_mutations(),
            },
            |spec, rec| resolved.resolve(spec, rec),
            self.mapper,
            self.frame_alloc,
        );
        match create_res {
            Ok(()) => {
                if prio != Priority::DEFAULT {
                    let _ = self.coord.set_priority(cmd.pid, cmd.epoch, prio);
                }
                if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                    htrace::emit_probe(ProbeEvent::new(
                        ProbeProvider::LIFECYCLE,
                        probe_id::LIFECYCLE_CREATE,
                        cmd.pid,
                        cmd.domain,
                        [cmd.epoch.get(), caller_pid.get(), cmd.priority as u64, 0],
                    ));
                }
                (cmd.pid.get(), SyscallStatus::Ok)
            }
            Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
            Err(KernelError::Mem(e)) => (0, e.to_syscall_status()),
        }
    }

    #[inline(never)]
    fn handle_construct_address_space_wire(
        &mut self,
        caller_pid: ProcessId,
        caller_rights: CapClass,
        caller_grant_domain: halos_cap::DomainHandle,
        payload: &[u8],
    ) -> (u64, SyscallStatus) {
        let mut reader = WireReader::new(payload);
        let mut manifest = SYSCALL_MANIFEST_SCRATCH.lock();
        let Ok(decoded) = decode_construct_cmd_into(&mut reader, &mut manifest) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        if reader.remaining() != 0 {
            return (0, SyscallStatus::InvalidArgument);
        }

        // Resolve image bytes strictly via caller's live `ImageRead` capability slot
        // (unconditional: `CapSlot(0)` `HEAP` fails closed with `InvalidCapability`; `MF-5`).
        let img_handle = match self.validate_caller_image_read(
            decoded.source_image_slot.0 as u64,
            OpSelector::ConstructAddressSpace as u64,
        ) {
            Ok(h) => h,
            Err(status) => return (0, status),
        };
        let Some(reg) = self.modules else {
            return (0, SyscallStatus::NotFound);
        };
        let Some(rec) = reg.get_by_handle(img_handle) else {
            return (0, SyscallStatus::NotFound);
        };
        let image_bytes: &[u8] = rec.bytes;

        let synth_va_base = if decoded.synth_va_base == 0 {
            DEFAULT_SYNTH_VA_BASE
        } else {
            if decoded.synth_va_base < USER_VA_MIN as u64
                || decoded.synth_va_base >= STACKLESS_POLL_GUARD_VA
                || !(decoded.synth_va_base as usize).is_multiple_of(FRAME_SIZE)
            {
                return (0, SyscallStatus::InvalidArgument);
            }
            decoded.synth_va_base as usize
        };

        let mut frame_scratch = SYSCALL_FRAME_SCRATCH.lock();
        let initial_frame: Option<&[u8]> = if let Some(slice_ref) = decoded.rehydrate_frame {
            let flen = slice_ref.len as usize;
            if slice_ref.ptr == 0 || flen == 0 {
                return (0, SyscallStatus::InvalidArgument);
            }
            if flen > FRAME_SCRATCH_BYTES {
                return (0, SyscallStatus::CapacityExceeded);
            }
            let frame_range = match self.validate_caller_user_range(slice_ref.ptr, flen) {
                Ok(r) => r,
                Err(st) => return (0, st),
            };
            if uaccess::copy_from_user(frame_range, &mut frame_scratch[..flen]).is_err() {
                return (0, SyscallStatus::InvalidArgument);
            }
            Some(&frame_scratch[..flen])
        } else {
            None
        };

        let target_domain = match self
            .coord
            .runtime()
            .processes()
            .get_live(decoded.pid, decoded.epoch)
        {
            Ok(p) => p.domain_handle,
            Err(e) => return (0, e.to_syscall_status()),
        };

        let install_muts = &decoded.install_mutations[..decoded.mutation_count];
        let resolved = match ResolvedGrantTable::prepare(
            self.coord.runtime(),
            self.modules,
            caller_grant_domain,
            target_domain,
            Some(caller_rights),
            install_muts,
        ) {
            Ok(t) => t,
            Err(e) => return (0, e.to_syscall_status()),
        };

        let rehydrated_from_epoch = if initial_frame.is_some() {
            Epoch::new(decoded.epoch.get().saturating_sub(1))
        } else {
            None
        };

        let req = ConstructRequest {
            pid: decoded.pid,
            epoch: decoded.epoch,
            target_domain,
            grant_domain: caller_grant_domain,
            manifest: &manifest,
            budget: decoded.budget,
            image_bytes,
            install_mutations: install_muts,
            allow_systemv_amd64: false,
            synth_va_base,
            synth_va_limit: STACKLESS_POLL_GUARD_VA as usize,
            core: 0,
            rehydrated_from_epoch,
        };

        match self.coord.construct_process_with_rehydration(
            &req,
            (initial_frame, Some((caller_pid, self.current_epoch))),
            (self.mapper, self.frame_alloc),
            |spec, rec| resolved.resolve(spec, rec),
        ) {
            Ok(_) => {
                if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                    let dom = self.process_domain(decoded.pid, decoded.epoch);
                    htrace::emit_probe(ProbeEvent::new_optional(
                        ProbeProvider::LIFECYCLE,
                        probe_id::LIFECYCLE_CONSTRUCT,
                        Some(decoded.pid),
                        dom,
                        [
                            decoded.epoch.get(),
                            decoded.source_image_slot.0 as u64,
                            0,
                            0,
                        ],
                    ));
                }
                (decoded.pid.get(), SyscallStatus::Ok)
            }
            Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
            Err(KernelError::Mem(e)) => (0, e.to_syscall_status()),
        }
    }

    #[inline(never)]
    fn handle_rebind_capabilities_wire(
        &mut self,
        caller_pid: ProcessId,
        caller_rights: CapClass,
        caller_grant_domain: halos_cap::DomainHandle,
        payload: &[u8],
    ) -> (u64, SyscallStatus) {
        let Ok(cmd) = RebindCapabilitiesCmd::decode_exact(payload) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let target_domain = match self
            .coord
            .runtime()
            .processes()
            .get_live(cmd.pid, cmd.epoch)
        {
            Ok(p) => p.domain_handle,
            Err(e) => return (0, e.to_syscall_status()),
        };
        let resolved = match ResolvedGrantTable::prepare(
            self.coord.runtime(),
            self.modules,
            caller_grant_domain,
            target_domain,
            Some(caller_rights),
            cmd.mutations(),
        ) {
            Ok(t) => t,
            Err(e) => return (0, e.to_syscall_status()),
        };
        let rebind_res = {
            let (rt, mem, io) = self.coord.split_mut();
            let mut reclaimer = Ring0Reclaimer::full(io, mem, self.mapper, self.frame_alloc);
            let caller = if (cmd.pid, cmd.epoch) == (caller_pid, self.current_epoch) {
                None
            } else {
                Some((caller_pid, self.current_epoch))
            };
            let res = rt.rebind_capabilities(
                cmd.pid,
                cmd.epoch,
                caller,
                cmd.mutations(),
                |spec, rec| resolved.resolve(spec, rec),
                &mut reclaimer,
            );
            reclaimer.flush_domain_credits(rt.domains_mut());
            res
        };
        match rebind_res {
            Ok(n) => {
                if htrace::is_provider_enabled(ProbeProvider::CAP) {
                    let dom = self.process_domain(cmd.pid, cmd.epoch);
                    htrace::emit_probe(ProbeEvent::new_optional(
                        ProbeProvider::CAP,
                        probe_id::CAP_REBIND,
                        Some(cmd.pid),
                        dom,
                        [cmd.pid.get(), cmd.epoch.get(), n as u64, 0],
                    ));
                }
                (n as u64, SyscallStatus::Ok)
            }
            Err(err) => (0, err.to_syscall_status()),
        }
    }

    #[inline(never)]
    fn handle_manage_domain_wire(&mut self, payload: &[u8]) -> (u64, SyscallStatus) {
        let Ok(cmd) = ManageDomainCmd::decode_exact(payload) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        match cmd.op {
            ManageDomainOp::Register { domain, policy } => {
                match self.coord.create_root_domain(domain, policy) {
                    Ok(h) => (h.epoch().get(), SyscallStatus::Ok),
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(e)) => (0, e.to_syscall_status()),
                }
            }
            ManageDomainOp::Derive {
                domain,
                parent,
                parent_epoch,
                policy,
            } => {
                let Some(parent_h) = self.coord.domains().lookup_by_id(parent) else {
                    return (0, SyscallStatus::NotFound);
                };
                if parent_h.epoch() != parent_epoch {
                    return (0, SyscallStatus::StaleEpoch);
                }
                match self.coord.create_child_domain(parent_h, domain, policy) {
                    Ok(h) => (h.epoch().get(), SyscallStatus::Ok),
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(e)) => (0, e.to_syscall_status()),
                }
            }
            ManageDomainOp::Revoke {
                domain,
                expected_epoch,
            } => {
                let Some(dom_h) = self.coord.domains().lookup_by_id(domain) else {
                    return (0, SyscallStatus::NotFound);
                };
                if dom_h.epoch() != expected_epoch {
                    return (0, SyscallStatus::StaleEpoch);
                }
                // Reject revoking caller's own active domain from inside a syscall.
                if self.caller_domain() == Some(domain) {
                    return (0, SyscallStatus::InvalidArgument);
                }
                // Reclaim bulk frames on endpoints belonging to this domain first.
                let _ = self.teardown_domain_reclaim(domain);
                match self
                    .coord
                    .revoke_domain_subtree(dom_h, self.mapper, self.frame_alloc)
                {
                    Ok(count) => (count as u64, SyscallStatus::Ok),
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(e)) => (0, e.to_syscall_status()),
                }
            }
        }
    }
}

struct DecodedConstructCmd {
    pid: ProcessId,
    epoch: Epoch,
    source_image_slot: CapSlot,
    synth_va_base: u64,
    budget: ResourceBudget,
    install_mutations: [SlotMutation; MAX_SLOT_MUTATIONS],
    mutation_count: usize,
    rehydrate_frame: Option<RehydrationSliceRef>,
}

/// Zero-stack-copy decoder for `ConstructAddressSpaceCmd` wire payloads.
fn decode_construct_cmd_into(
    r: &mut WireReader<'_>,
    manifest_out: &mut ManifestBuf,
) -> Result<DecodedConstructCmd, WireError> {
    let pid = ProcessId::decode(r)?;
    let epoch = Epoch::decode(r)?;
    let source_image_slot = CapSlot::decode(r)?;
    let synth_va_base = r.read_u64()?;
    manifest_out.decode_into(r)?;
    let budget = ResourceBudget::decode(r)?;
    let mut install_mutations = [SlotMutation::EMPTY; MAX_SLOT_MUTATIONS];
    let mutation_count = r.read_bounded_array(&mut install_mutations)? as usize;
    let rehydrate_frame = r.read_option()?;
    Ok(DecodedConstructCmd {
        pid,
        epoch,
        source_image_slot,
        synth_va_base,
        budget,
        install_mutations,
        mutation_count,
        rehydrate_frame,
    })
}

impl<const MAX_PROCS: usize> SyscallSessionOps for LiveKernelSession<'_, MAX_PROCS> {
    fn dispatch_syscall(&mut self, frame: &mut SyscallFrame) -> bool {
        let Some(selector) = OpSelector::from_u64(frame.selector) else {
            frame.ret_val = 0;
            frame.ret_status = SyscallStatus::InvalidSelector as u64;
            return false;
        };

        let is_trace_meta_op = selector == OpSelector::CapInvoke
            && matches!(
                frame.arg1,
                cap_invoke::TRACE_SESSION_DRAIN | cap_invoke::TRACE_SESSION_CONFIGURE
            );
        let trace_syscall =
            !is_trace_meta_op && htrace::is_provider_enabled(ProbeProvider::SYSCALL);
        let start_tsc = if trace_syscall { idt::read_tsc() } else { 0 };

        let (ret_val, status) = match selector {
            OpSelector::EndpointSend => self.handle_endpoint_send(frame),
            OpSelector::EndpointRecv => self.handle_endpoint_recv(frame),
            OpSelector::CapInvoke => self.handle_cap_invoke(frame),
            OpSelector::Trace => {
                let trace_res = usize::try_from(frame.arg1)
                    .map_err(|_| SyscallStatus::InvalidArgument)
                    .and_then(|wire_len| {
                        if wire_len == 0 || wire_len > 64 {
                            return Err(SyscallStatus::InvalidArgument);
                        }
                        self.validate_caller_user_range(frame.arg0, wire_len)
                    })
                    .and_then(syscall::emit_trace_from_frame);
                match trace_res {
                    Ok(rec) => {
                        let event_id = rec.event_id;
                        if htrace::is_provider_enabled(ProbeProvider::USDT) {
                            let mut evt = ProbeEvent::new_optional(
                                ProbeProvider::USDT,
                                probe_id::USDT_USER,
                                self.current_pid,
                                self.caller_domain(),
                                [event_id as u64, rec.args[0], rec.args[1], rec.args[2]],
                            );
                            evt.flags = rec.level as u16;
                            htrace::emit_probe(evt);
                        }
                        if self.trace_logging
                            && let Some(pid) = self.current_pid
                        {
                            crate::serial_println!(
                                "  [R3-TRACE] pid={} ep={} event={:#x} args=[{:#x}, {:#x}, {:#x}, {:#x}]",
                                pid.get(),
                                self.current_epoch.get(),
                                event_id,
                                rec.args[0],
                                rec.args[1],
                                rec.args[2],
                                rec.args[3],
                            );
                        }
                        if let Some(pid) = self.current_pid
                            && self
                                .completion_trace_pid
                                .is_none_or(|owner| owner == pid)
                            && self.completion_trace_ids.contains(&Some(event_id))
                        {
                            self.completion_observed = true;
                            let _ = self.coord.yield_running(pid, self.current_epoch);
                            self.reschedule_needed = true;
                        }
                        (event_id as u64, SyscallStatus::Ok)
                    }
                    Err(st) => (0, st),
                }
            }
            OpSelector::Yield => {
                let n = syscall::record_yield();
                if let Some(pid) = self.current_pid {
                    if htrace::is_provider_enabled(ProbeProvider::SCHED) {
                        htrace::emit_probe(ProbeEvent::new_optional(
                            ProbeProvider::SCHED,
                            probe_id::SCHED_YIELD,
                            Some(pid),
                            self.caller_domain(),
                            [self.current_epoch.get(), 0, 0, 0],
                        ));
                    }
                    let _ = self.coord.yield_running(pid, self.current_epoch);
                    self.reschedule_needed = true;
                }
                (n, SyscallStatus::Ok)
            }
            OpSelector::PollPark => match self.caller_pid() {
                Ok(pid) => match self.coord.runtime_mut().poll_park(pid, self.current_epoch) {
                    Ok(()) => {
                        self.reschedule_needed = true;
                        (0, SyscallStatus::Ok)
                    }
                    Err(e) => (0, e.to_syscall_status()),
                },
                Err(st) => (0, st),
            },
            OpSelector::EndpointWait => (0, SyscallStatus::NotFound),
            OpSelector::ProcessExit => match self.caller_pid() {
                Ok(pid) => {
                    let exit_code = frame.arg0 as i32;
                    self.cleanup_process_io(pid, self.current_epoch);
                    self.reclaim_delivered_bulk(pid, self.current_epoch);
                    let exit_res = {
                        let (rt, mem, io) = self.coord.split_mut();
                        let mut reclaimer =
                            Ring0Reclaimer::full(io, mem, self.mapper, self.frame_alloc);
                        let res =
                            rt.exit_process(pid, self.current_epoch, exit_code, &mut reclaimer);
                        reclaimer.flush_domain_credits(rt.domains_mut());
                        res
                    };
                    match exit_res {
                        Ok(_) => {
                            self.reschedule_needed = true;
                            (0, SyscallStatus::Ok)
                        }
                        Err(e) => (0, e.to_syscall_status()),
                    }
                }
                Err(st) => (0, st),
            },
            OpSelector::QueryProcessTable => self.handle_query_process_table(frame),
            OpSelector::CaptureFrame => self.handle_capture_frame(frame),
            OpSelector::ActivateProcess
            | OpSelector::SuspendProcess
            | OpSelector::DestroyProcess => self.handle_direct_lifecycle(selector, frame),
            OpSelector::CreateProcess
            | OpSelector::ConstructAddressSpace
            | OpSelector::RebindCapabilities
            | OpSelector::ManageDomain => self.handle_privileged_wire_command(selector, frame),
            OpSelector::CommitTopologyRegion => match self.validate_caller_authority(
                frame.arg0,
                CapClass::SANDBOX,
                selector as u64,
            ) {
                Ok(_) => (0, SyscallStatus::NotFound),
                Err(st) => (0, st),
            },
        };

        if trace_syscall {
            let end_tsc = idt::read_tsc();
            let elapsed = end_tsc.wrapping_sub(start_tsc);
            let mut evt = ProbeEvent::new_optional(
                ProbeProvider::SYSCALL,
                probe_id::SYSCALL_EXIT,
                self.current_pid,
                self.caller_domain(),
                [frame.selector, status as u64, elapsed, ret_val],
            );
            evt.timestamp_tsc = end_tsc;
            htrace::emit_probe(evt);
        }

        frame.ret_val = ret_val;
        frame.ret_status = status as u64;
        self.take_reschedule_needed()
    }
}
