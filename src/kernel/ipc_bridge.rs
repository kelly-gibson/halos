//! Tier-B copy-only bulk IPC (`BulkTransferPool`) and authoritative
//! `CSpace`-gated live kernel syscall bridge (`LiveKernelSession`).
//!
//! # Two-Tier Copy-Only IPC Architecture (Zero Shared Memory)
//! - **Tier-A inline (`0..=511` bytes)**: Prefixed with `ENVELOPE_INLINE (0)`
//!   inside `halos_ipc::IpcMessage`'s 512-byte inline buffer and routed
//!   directly through `EndpointTable`.
//! - **Tier-B bulk (`512..=65_536` bytes)**: Allocates `1..=16` physical 4 KiB
//!   frames on demand from `FrameAllocator`, copies sender bytes via
//!   `uaccess::copy_from_user` through `PHYS_MAP_BASE`, and enqueues a compact
//!   11-byte `ENVELOPE_BULK (1)` descriptor (`slot_idx, generation, len`) into
//!   `EndpointTable` so mixed Tier-A / Tier-B traffic preserves exact FIFO
//!   ordering, domain/capability/epoch enforcement, and waiter wakeup semantics.
//! - Every physical frame in a bulk slot is freed unconditionally on receive
//!   (including on `uaccess` `#PF` or undersized receiver buffer), on send
//!   failure (`MailboxFull`, `StaleEpoch`, `CrossDomainDenied`, `#PF`), and on
//!   endpoint close / domain teardown — guaranteeing **0 leaked frames**.

use halos_abi::privileged::{
    ActivateProcess, CreateProcess, DestroyProcess, MAX_INSTALL_CAPS, MAX_INSTALL_ENDPOINTS,
    ManifestBuf, ProgramAbi, RebindCapabilities, SuspendProcess,
};
use halos_abi::syscall::{PROCESS_SNAPSHOT_WIRE_SIZE, ProcessSnapshotRecord, cap_invoke};
use halos_abi::{
    CapSlot, Capability, DomainId, EndpointId, Epoch, FRAME_SIZE, MAX_CSPACE_SLOTS, OpSelector,
    PhysFrame, ProcessId, Protection, RecvMode, ResourceBudget, SyscallStatus, VirtAddr, WireCodec,
    WireError, WireReader, WireWriter,
};
use halos_cap::{
    CSpaceEntry, CSpaceKind, CapClass, DeviceIoGrant, IoClass, TraceClass, TraceGrant, TraceScope,
};
use halos_ipc::{
    EvictedWaiters, IpcMessage, MAX_MSG_BYTES, MAX_PROCESSES, Priority, ProcessSnapshot,
    ProcessState, RecvOutcome,
};
use halos_mem::{
    ConstructRequest, DEFAULT_SYNTH_VA_BASE, PageMapper, StagedFrame, USER_VA_MIN,
};
use halos_rt::FrameAllocator;
use halos_trace::{ProbeEvent, ProbeProvider, probe_id};

use crate::arch::idt;
use crate::arch::paging::{DIRECT_MAP_LIMIT, X86PageMapper, phys_to_virt};
use crate::arch::syscall::{self, SyscallFrame};
use crate::arch::uaccess::{self, UaccessError};
use crate::boot::modules::{BootModuleRegistry, boot_modules};
use crate::kernel::core_recovery::{
    CoreRecoveryContext, CoreRecoveryError, MeasuredCoreImage, RecoveredCore, recover_sentinel_core,
};
use crate::kernel::htrace::{self, TraceDrainRequest};
use crate::kernel::io_caps::{IoResourceTracker, USER_IO_DMA_BASE, VIRTIO_BLK_DEVICE_ID};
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
/// bounding every stackless process's transient Ring-3 poll stack.
pub const STACKLESS_POLL_GUARD_VA: u64 = 0x0000_7FFF_F000_0000;

/// Number of mapped 4 KiB RW+NX pages in a stackless transient poll stack (16 KiB).
pub const STACKLESS_POLL_STACK_PAGES: usize = 4;

/// Inclusive base VA of the mapped stackless transient poll stack (directly above guard).
pub const STACKLESS_POLL_STACK_BASE_VA: u64 = STACKLESS_POLL_GUARD_VA + FRAME_SIZE as u64;

/// Exclusive top VA (initial 16-byte-aligned `RSP`) of the stackless transient poll stack.
pub const STACKLESS_POLL_STACK_TOP_VA: u64 =
    STACKLESS_POLL_STACK_BASE_VA + (STACKLESS_POLL_STACK_PAGES * FRAME_SIZE) as u64;

/// Fixed number of concurrent in-flight Tier-B bulk transfer descriptors.
pub const MAX_BULK_SLOTS: usize = 16;

const ENVELOPE_INLINE: u8 = 0;
const ENVELOPE_BULK: u8 = 1;
const BULK_ENVELOPE_LEN: usize = 11; // [kind(1), slot_idx(2), generation(4), len(4)]

/// Static kernel scratch buffer for privileged command wire payloads (zero stack bloat).
const WIRE_SCRATCH_BYTES: usize = 16_384;
static SYSCALL_WIRE_SCRATCH: IrqSpinLock<[u8; WIRE_SCRATCH_BYTES]> =
    IrqSpinLock::new([0u8; WIRE_SCRATCH_BYTES]);

/// Static scratch `ManifestBuf` for zero-stack-copy `ConstructAddressSpace` decoding.
static SYSCALL_MANIFEST_SCRATCH: IrqSpinLock<ManifestBuf> = IrqSpinLock::new(ManifestBuf::new(
    ProcessId(0),
    Epoch::INITIAL,
    ProgramAbi::SystemVAmd64,
    0,
));

/// Static staging array for `ConstructAddressSpace` syscall execution (256 frames = 1 MiB).
static SYSCALL_STAGING_SCRATCH: IrqSpinLock<[StagedFrame; 256]> =
    IrqSpinLock::new([StagedFrame::EMPTY; 256]);

/// Static snapshot array for `QueryProcessTable` syscall serialization.
const EMPTY_SNAP: ProcessSnapshot = ProcessSnapshot {
    pid: ProcessId(0),
    epoch: Epoch::INITIAL,
    domain: DomainId(0),
    state: ProcessState::Destroyed,
    priority: Priority::DEFAULT,
    entry_endpoint: None,
};
static SYSCALL_SNAP_SCRATCH: IrqSpinLock<[ProcessSnapshot; MAX_PROCESSES]> =
    IrqSpinLock::new([EMPTY_SNAP; MAX_PROCESSES]);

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

#[derive(Copy, Clone, Debug)]
struct BulkSlot {
    in_use: bool,
    generation: u32,
    endpoint_id: EndpointId,
    sender_pid: ProcessId,
    sender_epoch: Epoch,
    tag: u32,
    len: u32,
    frame_count: u8,
    frames: [PhysFrame; MAX_BULK_FRAMES],
}

impl BulkSlot {
    const EMPTY: Self = Self {
        in_use: false,
        generation: 0,
        endpoint_id: EndpointId(0),
        sender_pid: ProcessId(0),
        sender_epoch: Epoch::INITIAL,
        tag: 0,
        len: 0,
        frame_count: 0,
        frames: [PhysFrame(0); MAX_BULK_FRAMES],
    };
}

/// Zero-`.bss`-bloat, copy-only Tier-B bulk IPC frame pool (`512..=65_536` bytes).
pub struct BulkTransferPool {
    slots: [BulkSlot; MAX_BULK_SLOTS],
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
            slots: [BulkSlot::EMPTY; MAX_BULK_SLOTS],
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
        let mut total = 0usize;
        for slot in &self.slots {
            if slot.in_use {
                total += slot.frame_count as usize;
            }
        }
        total
    }

    /// Allocate frames on demand and copy `len` bytes from the active Ring-3 address
    /// space at `user_va` via `uaccess::copy_from_user`.
    ///
    /// Frees 100% of allocated frames immediately on OOM or `uaccess` `#PF`.
    pub fn alloc_and_copy_from_user(
        &mut self,
        frame_alloc: &FrameAllocator,
        meta: BulkSendMeta,
        user_va: u64,
        len: usize,
    ) -> Result<(u16, u32), BulkError> {
        if len <= MAX_INLINE_USER_BYTES || len > MAX_BULK_BYTES {
            return Err(BulkError::InvalidLength);
        }
        // Reject out-of-range or overflowing user buffers BEFORE allocating any frames.
        uaccess::validate_user_range(user_va, len).map_err(BulkError::Uaccess)?;
        let slot_idx = self
            .slots
            .iter()
            .position(|s| !s.in_use)
            .ok_or(BulkError::PoolFull)?;

        let needed_frames = len.div_ceil(FRAME_SIZE);
        let mut frames = [PhysFrame(0); MAX_BULK_FRAMES];

        for (allocated, slot_frame) in frames.iter_mut().take(needed_frames).enumerate() {
            let Some(frame) = frame_alloc.alloc_frame_from(meta.core) else {
                for &f in &frames[..allocated] {
                    frame_alloc.free_frame(f);
                }
                return Err(BulkError::OutOfMemory);
            };
            let phys = frame.byte_addr();
            if phys.checked_add(FRAME_SIZE as u64).is_none_or(|e| e > DIRECT_MAP_LIMIT) {
                frame_alloc.free_frame(frame);
                for &f in &frames[..allocated] {
                    frame_alloc.free_frame(f);
                }
                return Err(BulkError::OutOfMemory);
            }
            *slot_frame = frame;
        }

        // Copy user bytes into allocated physical frames via PHYS_MAP_BASE.
        let mut copied = 0usize;
        for &frame in &frames[..needed_frames] {
            let chunk_len = (len - copied).min(FRAME_SIZE);
            let dst = unsafe { frame_slice_mut(frame) };
            if let Err(err) = uaccess::copy_from_user(user_va + copied as u64, &mut dst[..chunk_len])
            {
                for &f in &frames[..needed_frames] {
                    frame_alloc.free_frame(f);
                }
                return Err(BulkError::Uaccess(err));
            }
            if chunk_len < FRAME_SIZE {
                dst[chunk_len..].fill(0);
            }
            copied += chunk_len;
        }

        let generation = self.alloc_gen();
        self.slots[slot_idx] = BulkSlot {
            in_use: true,
            generation,
            endpoint_id: meta.endpoint_id,
            sender_pid: meta.sender_pid,
            sender_epoch: meta.sender_epoch,
            tag: meta.tag,
            len: len as u32,
            frame_count: needed_frames as u8,
            frames,
        };
        self.active_count += 1;
        Ok((slot_idx as u16, generation))
    }

    /// Copy the bulk payload at `(slot_idx, generation)` into the active Ring-3
    /// address space at `user_va` via `uaccess::copy_to_user`, verifying sender
    /// identity/tag match against the delivered `IpcMessage`, and **unconditionally**
    /// releasing all backing physical frames even if `user_cap` is too small or `#PF` fires.
    pub fn copy_to_user_and_free(
        &mut self,
        frame_alloc: &FrameAllocator,
        slot_idx: u16,
        generation: u32,
        expected: (ProcessId, Epoch, u32),
        user_va: u64,
        user_cap: usize,
    ) -> Result<usize, BulkError> {
        let idx = slot_idx as usize;
        if idx >= MAX_BULK_SLOTS {
            return Err(BulkError::InvalidSlot);
        }
        let slot = self.slots[idx];
        if !slot.in_use || slot.generation != generation {
            return Err(BulkError::InvalidSlot);
        }
        let (exp_pid, exp_epoch, exp_tag) = expected;
        if slot.sender_pid != exp_pid || slot.sender_epoch != exp_epoch || slot.tag != exp_tag {
            self.free_slot_idx(frame_alloc, idx);
            return Err(BulkError::InvalidSlot);
        }

        let msg_len = slot.len as usize;
        let result = if user_cap < msg_len {
            Err(BulkError::BufferTooSmall)
        } else {
            let mut copied = 0usize;
            let mut copy_res = Ok(msg_len);
            for &frame in &slot.frames[..slot.frame_count as usize] {
                let chunk_len = (msg_len - copied).min(FRAME_SIZE);
                let src = unsafe { frame_slice(frame) };
                if let Err(err) =
                    uaccess::copy_to_user(user_va + copied as u64, &src[..chunk_len])
                {
                    copy_res = Err(BulkError::Uaccess(err));
                    break;
                }
                copied += chunk_len;
            }
            copy_res
        };

        self.free_slot_idx(frame_alloc, idx);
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
        if !self.slots[idx].in_use || self.slots[idx].generation != generation {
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
            if self.slots[idx].in_use && self.slots[idx].endpoint_id == endpoint_id {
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
            if self.slots[idx].in_use {
                self.free_slot_idx(frame_alloc, idx);
                reclaimed += 1;
            }
        }
        reclaimed
    }

    fn free_slot_idx(&mut self, frame_alloc: &FrameAllocator, idx: usize) {
        let slot = self.slots[idx];
        if !slot.in_use {
            return;
        }
        for &frame in &slot.frames[..slot.frame_count as usize] {
            frame_alloc.free_frame(frame);
        }
        self.slots[idx] = BulkSlot::EMPTY;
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
unsafe fn frame_slice(frame: PhysFrame) -> &'static [u8; FRAME_SIZE] {
    let ptr = phys_to_virt(frame.byte_addr()) as usize as *const [u8; FRAME_SIZE];
    unsafe { &*ptr }
}

#[inline]
unsafe fn frame_slice_mut(frame: PhysFrame) -> &'static mut [u8; FRAME_SIZE] {
    let ptr = phys_to_virt(frame.byte_addr()) as usize as *mut [u8; FRAME_SIZE];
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

#[inline]
const fn pack_recv_rax(tag: u32, bytes_copied: usize) -> u64 {
    ((tag as u64) << 32) | ((bytes_copied as u64) & 0xFFFF_FFFF)
}

#[inline]
const fn encode_process_state(state: ProcessState) -> u32 {
    match state {
        ProcessState::ShellReserved => 0,
        ProcessState::Constructed => 1,
        ProcessState::Runnable => 2,
        ProcessState::Running => 3,
        ProcessState::ParkedOnEndpoint(_) => 4,
        ProcessState::Suspended => 5,
        ProcessState::Faulted => 6,
        ProcessState::Destroyed => 7,
    }
}

/// Encode a single [`ProcessSnapshot`] into its canonical 40-byte LE wire record.
#[inline]
pub fn encode_process_snapshot_record(snap: &ProcessSnapshot, dst: &mut [u8]) {
    debug_assert!(dst.len() >= PROCESS_SNAPSHOT_WIRE_SIZE);
    let rec = ProcessSnapshotRecord {
        pid: snap.pid,
        epoch: snap.epoch,
        domain: snap.domain,
        state: encode_process_state(snap.state),
        priority: snap.priority.as_u8() as u32,
        entry_endpoint: snap.entry_endpoint.map_or(0, |e| e.0),
    };
    let mut w = WireWriter::new(dst);
    let _ = rec.encode(&mut w);
}

/// Pending user receive buffer recorded when a caller parks in `EndpointRecv(Blocking)`.
#[derive(Copy, Clone, Debug)]
struct PendingRecv {
    pid: ProcessId,
    epoch: Epoch,
    cap_slot: CapSlot,
    user_buf_ptr: u64,
    user_buf_cap: usize,
}

/// Physical frames backing one stackless process's guard-bounded transient poll stack.
#[derive(Copy, Clone, Debug)]
struct StacklessPollStack {
    pid: ProcessId,
    epoch: Epoch,
    frames: [PhysFrame; STACKLESS_POLL_STACK_PAGES],
}

/// Object-safe dispatch hook invoked by `arch::syscall::halos_syscall_dispatch`
/// when a [`LiveKernelSession`] is attached.
///
/// Returns `true` if the syscall requested a cooperative reschedule (e.g.,
/// `Yield`, parked blocking `EndpointRecv`, or watched completion trace).
pub trait SyscallSessionOps {
    fn dispatch_syscall(&mut self, frame: &mut SyscallFrame) -> bool;
}

/// Authoritative `CSpace`-gated live kernel syscall session bridging hardware
/// `SYSCALL` traps into [`KernelCoordinator`], [`BulkTransferPool`], and
/// [`BootModuleRegistry`].
pub struct LiveKernelSession<'a, const MAX_PROCS: usize> {
    coord: &'a mut KernelCoordinator<MAX_PROCS>,
    mapper: &'a mut X86PageMapper,
    frame_alloc: &'a FrameAllocator,
    modules: Option<&'a BootModuleRegistry>,
    bulk: &'a mut BulkTransferPool,
    current_pid: ProcessId,
    current_epoch: Epoch,
    reschedule_needed: bool,
    trace_logging: bool,
    completion_trace_pid: Option<ProcessId>,
    completion_trace_ids: [Option<u32>; 6],
    completion_observed: bool,
    parked_recvs: [Option<PendingRecv>; MAX_PROCESSES],
    stackless_poll_stacks: [Option<StacklessPollStack>; MAX_PROCS],
    io_tracker: IoResourceTracker,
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
            current_pid: ProcessId(0),
            current_epoch: Epoch::INITIAL,
            reschedule_needed: false,
            trace_logging: false,
            completion_trace_pid: None,
            completion_trace_ids: [None; 6],
            completion_observed: false,
            parked_recvs: [None; MAX_PROCESSES],
            stackless_poll_stacks: [None; MAX_PROCS],
            io_tracker: IoResourceTracker::new(),
        }
    }

    /// Enable or disable live serial echo for Ring-3 `OpSelector::Trace` records.
    #[inline]
    pub fn set_trace_logging(&mut self, enabled: bool) {
        self.trace_logging = enabled;
    }

    /// Borrow the underlying [`KernelCoordinator`].
    #[inline]
    pub fn coord(&self) -> &KernelCoordinator<MAX_PROCS> {
        self.coord
    }

    /// Mutably borrow the underlying [`KernelCoordinator`].
    #[inline]
    pub fn coord_mut(&mut self) -> &mut KernelCoordinator<MAX_PROCS> {
        self.coord
    }

    /// Borrow the underlying [`X86PageMapper`].
    #[inline]
    pub fn mapper(&self) -> &X86PageMapper {
        self.mapper
    }

    /// Mutably borrow the underlying [`X86PageMapper`].
    #[inline]
    pub fn mapper_mut(&mut self) -> &mut X86PageMapper {
        self.mapper
    }

    /// Borrow the underlying [`BulkTransferPool`].
    #[inline]
    pub fn bulk(&self) -> &BulkTransferPool {
        self.bulk
    }

    /// Mutably borrow the underlying [`BulkTransferPool`].
    #[inline]
    pub fn bulk_mut(&mut self) -> &mut BulkTransferPool {
        self.bulk
    }

    /// Borrow the per-session hardware I/O resource tracker (`CAP_MMIO` / `CAP_DMA`).
    #[inline]
    pub fn io_tracker(&self) -> &IoResourceTracker {
        &self.io_tracker
    }

    /// Revoke MMIO BAR access (resetting VirtIO + clearing Bus Master) and
    /// reclaim 100% of DMA physical frames owned by `(pid, epoch)`. Idempotent.
    pub fn cleanup_process_io(&mut self, pid: ProcessId, epoch: Epoch) {
        self.io_tracker.cleanup_process(
            pid,
            epoch,
            self.coord.memory_mut(),
            self.mapper,
            self.frame_alloc,
        );
    }

    /// Configure an optional `OpSelector::Trace` event ID that triggers a clean
    /// cooperative exit back to the Ring-0 supervisor loop when observed.
    #[inline]
    pub fn watch_completion_trace(&mut self, event_id: Option<u32>) {
        self.completion_trace_ids = [event_id, None, None, None, None, None];
        self.completion_observed = false;
    }

    /// Configure up to six `OpSelector::Trace` event IDs (e.g., M2 `0x10FF`,
    /// M3 `0x50FF`, M4 `0x60FF`, M5 `0x70FF`, M7 `0x80FF`) that trigger a clean
    /// cooperative exit when observed.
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

    /// Configure up to six `OpSelector::Trace` event IDs scoped strictly to
    /// `owner_pid` (preventing unprivileged workers or drivers from spoofing
    /// Sentinel-Core completion trace IDs).
    #[inline]
    pub fn watch_completion_traces_for(&mut self, owner_pid: ProcessId, event_ids: &[u32]) {
        self.watch_completion_traces(event_ids);
        self.completion_trace_pid = Some(owner_pid);
    }

    /// Returns `true` if the watched completion trace event ID has been observed.
    #[inline]
    pub const fn completion_observed(&self) -> bool {
        self.completion_observed
    }

    /// Reclaim any undelivered Tier-B bulk transfer frames attached to `(pid, epoch)`'s
    /// pending `delivered_msg` before fault isolation, suspension, teardown, or recovery.
    pub fn reclaim_delivered_bulk(&mut self, pid: ProcessId, epoch: Epoch) {
        if let Ok(Some(msg)) = self.coord.runtime_mut().take_delivered_message(pid, epoch)
            && let Some((slot_idx, generation, _len)) = decode_bulk_envelope(msg.payload())
        {
            let _ = self.bulk.free_slot(self.frame_alloc, slot_idx, generation);
        }
    }

    /// Allocate, zero, and map a disjoint guard-bounded transient poll stack
    /// (`[GUARD @ STACKLESS_POLL_GUARD_VA][4 x 4 KiB RW+NX]`) for stackless
    /// process `(pid, epoch)` without aliasing its `StartRecord` / `ProcessArena`.
    ///
    /// Returns the 16-byte-aligned top-of-stack `RSP`.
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

        // Guard page and all stack pages must be completely unmapped (disjoint from arena/ELF).
        for page_idx in 0..=STACKLESS_POLL_STACK_PAGES {
            let va = VirtAddr((STACKLESS_POLL_GUARD_VA + (page_idx * FRAME_SIZE) as u64) as usize);
            if self.mapper.lookup(&mem.space.root, va).is_some() {
                return Err("stackless poll stack VA collision");
            }
        }

        let mut frames = [PhysFrame(0); STACKLESS_POLL_STACK_PAGES];
        for (i, slot_frame) in frames.iter_mut().enumerate() {
            let Some(frame) = self.frame_alloc.alloc_frame_from(0) else {
                for (j, &f) in frames.iter().enumerate().take(i) {
                    let va =
                        VirtAddr((STACKLESS_POLL_STACK_BASE_VA + (j * FRAME_SIZE) as u64) as usize);
                    let _ = self.mapper.unmap_page(&mut mem.space.root, va);
                    self.frame_alloc.free_frame(f);
                }
                return Err("out of frames for stackless poll stack");
            };
            let va = VirtAddr((STACKLESS_POLL_STACK_BASE_VA + (i * FRAME_SIZE) as u64) as usize);
            if self.mapper.zero_frame(frame).is_err()
                || self
                    .mapper
                    .map_page(&mut mem.space.root, va, frame, Protection::ReadWrite)
                    .is_err()
            {
                self.frame_alloc.free_frame(frame);
                for (j, &f) in frames.iter().enumerate().take(i) {
                    let prev_va =
                        VirtAddr((STACKLESS_POLL_STACK_BASE_VA + (j * FRAME_SIZE) as u64) as usize);
                    let _ = self.mapper.unmap_page(&mut mem.space.root, prev_va);
                    self.frame_alloc.free_frame(f);
                }
                return Err("failed to map stackless poll stack page");
            }
            *slot_frame = frame;
        }

        self.stackless_poll_stacks[free_slot] = Some(StacklessPollStack { pid, epoch, frames });
        Ok(STACKLESS_POLL_STACK_TOP_VA)
    }

    /// Unmap (if the page table is still live) and free all physical frames
    /// belonging to `(pid, epoch)`'s transient stackless poll stack. Idempotent.
    pub fn release_stackless_poll_stack(&mut self, pid: ProcessId, epoch: Epoch) {
        let mut removed = None;
        for slot in &mut self.stackless_poll_stacks {
            if matches!(slot, Some(st) if st.pid == pid && st.epoch == epoch) {
                removed = slot.take();
                break;
            }
        }
        let Some(stack) = removed else {
            return;
        };
        if let Some(mem) = self.coord.memory_mut().get_mut(pid, epoch) {
            for i in 0..STACKLESS_POLL_STACK_PAGES {
                let va = VirtAddr((STACKLESS_POLL_STACK_BASE_VA + (i * FRAME_SIZE) as u64) as usize);
                let _ = self.mapper.unmap_page(&mut mem.space.root, va);
            }
        }
        for frame in stack.frames {
            self.frame_alloc.free_frame(frame);
        }
    }

    /// Invoke `recover_sentinel_core` using this session's coordinator, mapper, and allocator.
    pub fn recover_core(
        &mut self,
        measured: &MeasuredCoreImage<'_>,
        faulted_pid: ProcessId,
        faulted_epoch: Epoch,
        priority: Priority,
        staging: &mut [StagedFrame],
        manifest_scratch: &mut ManifestBuf,
    ) -> Result<RecoveredCore, CoreRecoveryError> {
        self.cleanup_process_io(faulted_pid, faulted_epoch);
        self.reclaim_delivered_bulk(faulted_pid, faulted_epoch);
        let _ = self.take_pending_recv(faulted_pid, faulted_epoch);
        self.release_stackless_poll_stack(faulted_pid, faulted_epoch);
        let mut ctx = CoreRecoveryContext {
            mapper: self.mapper,
            frame_alloc: self.frame_alloc,
            staging,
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
                    [faulted_epoch.0, recovered.new_epoch.0, 1, 0],
                ));
            }
        } else if htrace::is_provider_enabled(ProbeProvider::FAULT) {
            htrace::emit_probe(ProbeEvent::new(
                ProbeProvider::FAULT,
                probe_id::FAULT_CORE_RECOVERY,
                faulted_pid,
                measured.core_domain,
                [faulted_epoch.0, 0, 0, 0],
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
        self.cleanup_process_io(pid, epoch);
        self.reclaim_delivered_bulk(pid, epoch);
        let _ = self.take_pending_recv(pid, epoch);
        self.release_stackless_poll_stack(pid, epoch);
        self.coord
            .destroy_process(pid, epoch, self.mapper, self.frame_alloc)
    }

    /// Update the currently executing Ring-3 caller identity `(pid, epoch)`.
    #[inline]
    pub fn set_current(&mut self, pid: ProcessId, epoch: Epoch) {
        self.current_pid = pid;
        self.current_epoch = epoch;
        self.reschedule_needed = false;
    }

    /// Current Ring-3 caller `(pid, epoch)`.
    #[inline]
    pub const fn current_caller(&self) -> (ProcessId, Epoch) {
        (self.current_pid, self.current_epoch)
    }

    /// Consume and clear the cooperative reschedule flag set by `Yield` or blocking `EndpointRecv`.
    #[inline]
    pub fn take_reschedule_needed(&mut self) -> bool {
        let flag = self.reschedule_needed;
        self.reschedule_needed = false;
        flag
    }

    /// Close an endpoint and immediately reclaim any unread Tier-B bulk frames
    /// queued on that endpoint (zero leaked frames).
    pub fn close_endpoint_reclaim(&mut self, id: EndpointId) -> Result<EvictedWaiters, KernelError> {
        let evicted = self.coord.close_endpoint(id)?;
        let _ = self.bulk.reclaim_for_endpoint(self.frame_alloc, id);
        Ok(evicted)
    }

    /// Tear down all endpoints owned by `domain` and reclaim all unread Tier-B
    /// bulk frames across those endpoints.
    pub fn teardown_domain_reclaim(&mut self, domain: DomainId) -> EvictedWaiters {
        let mut reclaim_eps = [EndpointId(0); MAX_BULK_SLOTS];
        let mut ep_count = 0usize;
        for idx in 0..MAX_BULK_SLOTS {
            if self.bulk.slots[idx].in_use {
                let ep_id = self.bulk.slots[idx].endpoint_id;
                if let Some(ep_rec) = self.coord.runtime().endpoints().get(ep_id)
                    && ep_rec.open
                    && ep_rec.domain == domain
                {
                    reclaim_eps[ep_count] = ep_id;
                    ep_count += 1;
                }
            }
        }
        let evicted = self.coord.runtime_mut().teardown_domain_endpoints(domain);
        for &ep_id in &reclaim_eps[..ep_count] {
            let _ = self.bulk.reclaim_for_endpoint(self.frame_alloc, ep_id);
        }
        evicted
    }

    /// Complete a previously parked `EndpointRecv(Blocking)` for a woken process
    /// by copying its directly-delivered Tier-A or Tier-B message into its saved
    /// user receive buffer inside `user_cr3`.
    ///
    /// Returns `Some((rax_val, status))` if the process had a pending parked recv.
    ///
    /// # Safety
    /// `user_cr3` must be a valid PML4 physical address for `(pid, epoch)` sharing
    /// the higher-half kernel mappings.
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
                htrace::emit_probe(ProbeEvent::new(
                    ProbeProvider::IPC,
                    probe_id::IPC_RECV,
                    pid,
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

        let prev_cr3 = crate::arch::paging::active_cr3_phys();
        let switched = user_cr3 != prev_cr3;
        if switched {
            unsafe { crate::arch::paging::write_cr3_phys(user_cr3) };
        }
        let res = self.deliver_message_to_active_user(
            &msg,
            pending.user_buf_ptr,
            pending.user_buf_cap,
        );
        if switched {
            unsafe { crate::arch::paging::write_cr3_phys(prev_cr3) };
        }
        if htrace::is_provider_enabled(ProbeProvider::IPC) {
            let bytes_copied = if res.1 == SyscallStatus::Ok {
                res.0 & 0xFFFF_FFFF
            } else {
                0
            };
            let domain = self.process_domain(pid, epoch);
            htrace::emit_probe(ProbeEvent::new(
                ProbeProvider::IPC,
                probe_id::IPC_RECV,
                pid,
                domain,
                [
                    pending.cap_slot.0 as u64,
                    bytes_copied,
                    msg.tag as u64,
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

    /// Look up the failure domain of `(pid, epoch)`, falling back to `DomainId(0)`.
    #[inline]
    fn process_domain(&self, pid: ProcessId, epoch: Epoch) -> DomainId {
        self.coord
            .runtime()
            .processes()
            .get_live(pid, epoch)
            .map_or(DomainId(0), |p| p.domain)
    }

    /// Failure domain of the currently executing Ring-3 caller.
    #[inline]
    fn caller_domain(&self) -> DomainId {
        self.process_domain(self.current_pid, self.current_epoch)
    }

    #[inline]
    fn emit_cap_deny(&self, slot_raw: u64, status: SyscallStatus, op: u64) {
        if htrace::is_provider_enabled(ProbeProvider::CAP) {
            htrace::emit_probe(ProbeEvent::new(
                ProbeProvider::CAP,
                probe_id::CAP_DENY,
                self.current_pid,
                self.caller_domain(),
                [slot_raw, status as u64, op, 0],
            ));
        }
    }

    /// Validate that caller's `CSpace[slot]` holds an authenticated authority
    /// capability matching `(expected_subject, expected_epoch, required)`.
    fn validate_caller_authority(
        &self,
        slot_raw: u64,
        expected_subject: u64,
        expected_epoch: Epoch,
        required: CapClass,
    ) -> Result<halos_cap::AuthorityGrant, SyscallStatus> {
        let Ok(slot_u32) = u32::try_from(slot_raw) else {
            self.emit_cap_deny(slot_raw, SyscallStatus::InvalidCapability, 0);
            return Err(SyscallStatus::InvalidCapability);
        };
        let cspace = self
            .coord
            .runtime()
            .cspace(self.current_pid, self.current_epoch)
            .map_err(|e| {
                let s = e.to_syscall_status();
                self.emit_cap_deny(slot_raw, s, 0);
                s
            })?;
        cspace
            .validate_slot_authority(
                self.coord.runtime().authority(),
                CapSlot(slot_u32),
                expected_subject,
                expected_epoch,
                required,
            )
            .map_err(|e| {
                let s = e.to_syscall_status();
                self.emit_cap_deny(slot_raw, s, 0);
                s
            })
    }

    /// Decode an authority capability from caller's `CSpace[slot]`, enforce
    /// both the 32-bit wire epoch and full 64-bit kernel `CSpaceEntry` epoch
    /// against `expected_epoch`, and verify at least `required` rights.
    fn decode_caller_authority(
        &self,
        slot_raw: u64,
        required: CapClass,
        expected_epoch: Epoch,
    ) -> Result<halos_cap::AuthorityGrant, SyscallStatus> {
        let Ok(slot_u32) = u32::try_from(slot_raw) else {
            return Err(SyscallStatus::InvalidCapability);
        };
        let cspace = self
            .coord
            .runtime()
            .cspace(self.current_pid, self.current_epoch)
            .map_err(|e| e.to_syscall_status())?;
        let entry = cspace
            .get(CapSlot(slot_u32))
            .map_err(|e| e.to_syscall_status())?;
        if entry.kind != CSpaceKind::Authority {
            return Err(SyscallStatus::InvalidCapability);
        }
        let grant = self
            .coord
            .runtime()
            .authority()
            .decode_authority(entry.cap)
            .map_err(|e| e.to_syscall_status())?;
        if grant.epoch.low32() != expected_epoch.low32() {
            return Err(SyscallStatus::StaleEpoch);
        }
        entry
            .check_full_epoch(expected_epoch)
            .map_err(|e| e.to_syscall_status())?;
        if !required.is_subset_of(grant.class) {
            return Err(SyscallStatus::PermissionDenied);
        }
        Ok(grant)
    }

    /// Validate a hardware `DeviceIo` capability from caller's `CSpace[slot]`,
    /// checking `CSpaceKind::DeviceIo`, BLAKE3 IO-domain MAC, caller's live epoch,
    /// and required [`IoClass`] rights.
    fn validate_caller_device_io(
        &self,
        slot_raw: u64,
        required: IoClass,
    ) -> Result<DeviceIoGrant, SyscallStatus> {
        let Ok(slot_u32) = u32::try_from(slot_raw) else {
            return Err(SyscallStatus::InvalidCapability);
        };
        let cspace = self
            .coord
            .runtime()
            .cspace(self.current_pid, self.current_epoch)
            .map_err(|e| e.to_syscall_status())?;
        let entry = cspace
            .get(CapSlot(slot_u32))
            .map_err(|e| e.to_syscall_status())?;
        if entry.kind != CSpaceKind::DeviceIo {
            return Err(SyscallStatus::InvalidCapability);
        }
        let grant = self
            .coord
            .runtime()
            .authority()
            .decode_device_io(entry.cap)
            .map_err(|e| e.to_syscall_status())?;
        if grant.epoch.low32() != self.current_epoch.low32() {
            return Err(SyscallStatus::StaleEpoch);
        }
        entry
            .check_full_epoch(self.current_epoch)
            .map_err(|e| e.to_syscall_status())?;
        if !required.is_subset_of(grant.rights) {
            self.emit_cap_deny(slot_raw, SyscallStatus::PermissionDenied, 0);
            return Err(SyscallStatus::PermissionDenied);
        }
        Ok(grant)
    }

    /// Validate an HTrace capability from caller's `CSpace[slot]`, checking
    /// `CSpaceKind::Trace`, BLAKE3 trace-domain MAC, caller's live 64-bit epoch,
    /// and required [`TraceClass`] rights.
    fn validate_caller_trace(
        &self,
        slot_raw: u64,
        required: TraceClass,
        sub_sel: u64,
    ) -> Result<(CapSlot, TraceGrant), SyscallStatus> {
        let Ok(slot_u32) = u32::try_from(slot_raw) else {
            self.emit_cap_deny(slot_raw, SyscallStatus::InvalidCapability, sub_sel);
            return Err(SyscallStatus::InvalidCapability);
        };
        let slot = CapSlot(slot_u32);
        let cspace = self
            .coord
            .runtime()
            .cspace(self.current_pid, self.current_epoch)
            .map_err(|e| {
                let s = e.to_syscall_status();
                self.emit_cap_deny(slot_raw, s, sub_sel);
                s
            })?;
        let grant = cspace
            .decode_slot_trace(
                self.coord.runtime().authority(),
                slot,
                self.current_epoch,
                required,
            )
            .map_err(|e| {
                let s = e.to_syscall_status();
                self.emit_cap_deny(slot_raw, s, sub_sel);
                s
            })?;
        Ok((slot, grant))
    }

    fn deliver_message_to_active_user(
        &mut self,
        msg: &IpcMessage,
        user_buf_ptr: u64,
        user_buf_cap: usize,
    ) -> (u64, SyscallStatus) {
        let raw = msg.payload();
        let Some(&kind) = raw.first() else {
            return (0, SyscallStatus::InvalidArgument);
        };
        match kind {
            ENVELOPE_INLINE => {
                let data = &raw[1..];
                if data.len() > user_buf_cap {
                    return (0, SyscallStatus::CapacityExceeded);
                }
                if uaccess::copy_to_user(user_buf_ptr, data).is_err() {
                    return (0, SyscallStatus::InvalidArgument);
                }
                (pack_recv_rax(msg.tag, data.len()), SyscallStatus::Ok)
            }
            ENVELOPE_BULK => {
                let Some((slot_idx, generation, _len)) = decode_bulk_envelope(raw) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                match self.bulk.copy_to_user_and_free(
                    self.frame_alloc,
                    slot_idx,
                    generation,
                    (msg.sender_pid, msg.sender_epoch, msg.tag),
                    user_buf_ptr,
                    user_buf_cap,
                ) {
                    Ok(copied) => (pack_recv_rax(msg.tag, copied), SyscallStatus::Ok),
                    Err(err) => (0, err.to_syscall_status()),
                }
            }
            _ => (0, SyscallStatus::InvalidArgument),
        }
    }

    fn handle_endpoint_send(&mut self, frame: &SyscallFrame) -> (u64, SyscallStatus) {
        let Ok(slot_u32) = u32::try_from(frame.arg0) else {
            return (0, SyscallStatus::InvalidCapability);
        };
        let Ok(tag_u32) = u32::try_from(frame.arg1) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let user_ptr = frame.arg2;
        let Ok(user_len) = usize::try_from(frame.arg3) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        if user_len > MAX_BULK_BYTES {
            return (0, SyscallStatus::InvalidArgument);
        }

        let slot = CapSlot(slot_u32);
        if user_len <= MAX_INLINE_USER_BYTES {
            let mut inline_buf = [0u8; MAX_MSG_BYTES];
            inline_buf[0] = ENVELOPE_INLINE;
            if user_len > 0
                && uaccess::copy_from_user(user_ptr, &mut inline_buf[1..1 + user_len]).is_err()
            {
                return (0, SyscallStatus::InvalidArgument);
            }
            match self.coord.runtime_mut().send_message(
                self.current_pid,
                self.current_epoch,
                slot,
                tag_u32,
                &inline_buf[..1 + user_len],
            ) {
                Ok(_) => {
                    if htrace::is_provider_enabled(ProbeProvider::IPC) {
                        htrace::emit_probe(ProbeEvent::new(
                            ProbeProvider::IPC,
                            probe_id::IPC_SEND,
                            self.current_pid,
                            self.caller_domain(),
                            [slot_u32 as u64, user_len as u64, tag_u32 as u64, 0],
                        ));
                    }
                    (user_len as u64, SyscallStatus::Ok)
                }
                Err(err) => {
                    let st = err.to_syscall_status();
                    if htrace::is_provider_enabled(ProbeProvider::IPC) {
                        htrace::emit_probe(ProbeEvent::new(
                            ProbeProvider::IPC,
                            probe_id::IPC_SEND,
                            self.current_pid,
                            self.caller_domain(),
                            [slot_u32 as u64, user_len as u64, tag_u32 as u64, st as u64],
                        ));
                    }
                    (0, st)
                }
            }
        } else {
            // Pre-validate caller's ENDPOINT_SEND capability + full 64-bit live
            // endpoint epoch BEFORE allocating any physical bulk frames.
            let ep_epoch = {
                let cspace = match self
                    .coord
                    .runtime()
                    .cspace(self.current_pid, self.current_epoch)
                {
                    Ok(c) => c,
                    Err(e) => return (0, e.to_syscall_status()),
                };
                let entry = match cspace.get(slot) {
                    Ok(e) => e,
                    Err(e) => return (0, e.to_syscall_status()),
                };
                if entry.kind != CSpaceKind::Authority {
                    return (0, SyscallStatus::InvalidCapability);
                }
                let raw_grant = match self.coord.runtime().authority().decode_authority(entry.cap) {
                    Ok(g) => g,
                    Err(e) => return (0, e.to_syscall_status()),
                };
                match self
                    .coord
                    .runtime()
                    .endpoints()
                    .get(EndpointId(raw_grant.subject))
                {
                    Some(ep) => ep.epoch,
                    None => return (0, SyscallStatus::NotFound),
                }
            };
            let grant = match self.decode_caller_authority(
                frame.arg0,
                CapClass::ENDPOINT_SEND,
                ep_epoch,
            ) {
                Ok(g) => g,
                Err(status) => return (0, status),
            };
            let ep_id = EndpointId(grant.subject);
            let meta = BulkSendMeta {
                endpoint_id: ep_id,
                sender_pid: self.current_pid,
                sender_epoch: self.current_epoch,
                tag: tag_u32,
                core: 0,
            };
            let (bulk_slot, bulk_gen) = match self.bulk.alloc_and_copy_from_user(
                self.frame_alloc,
                meta,
                user_ptr,
                user_len,
            ) {
                Ok(pair) => pair,
                Err(err) => return (0, err.to_syscall_status()),
            };
            let envelope = encode_bulk_envelope(bulk_slot, bulk_gen, user_len as u32);
            match self.coord.runtime_mut().send_message(
                self.current_pid,
                self.current_epoch,
                slot,
                tag_u32,
                &envelope,
            ) {
                Ok(_) => {
                    if htrace::is_provider_enabled(ProbeProvider::IPC) {
                        htrace::emit_probe(ProbeEvent::new(
                            ProbeProvider::IPC,
                            probe_id::IPC_SEND,
                            self.current_pid,
                            self.caller_domain(),
                            [slot_u32 as u64, user_len as u64, tag_u32 as u64, 0],
                        ));
                    }
                    (user_len as u64, SyscallStatus::Ok)
                }
                Err(err) => {
                    // Roll back allocated bulk frames unconditionally -> 0 leaks.
                    let _ = self.bulk.free_slot(self.frame_alloc, bulk_slot, bulk_gen);
                    let st = err.to_syscall_status();
                    if htrace::is_provider_enabled(ProbeProvider::IPC) {
                        htrace::emit_probe(ProbeEvent::new(
                            ProbeProvider::IPC,
                            probe_id::IPC_SEND,
                            self.current_pid,
                            self.caller_domain(),
                            [slot_u32 as u64, user_len as u64, tag_u32 as u64, st as u64],
                        ));
                    }
                    (0, st)
                }
            }
        }
    }

    fn handle_endpoint_recv(&mut self, frame: &SyscallFrame) -> (u64, SyscallStatus) {
        let Ok(slot_u32) = u32::try_from(frame.arg0) else {
            return (0, SyscallStatus::InvalidCapability);
        };
        let Some(mode) = RecvMode::from_u64(frame.arg1) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        let user_buf_ptr = frame.arg2;
        let Ok(user_buf_cap) = usize::try_from(frame.arg3) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        if user_buf_cap > 0 && uaccess::validate_user_range(user_buf_ptr, user_buf_cap).is_err() {
            return (0, SyscallStatus::InvalidArgument);
        }

        match self.coord.runtime_mut().park_on_recv(
            self.current_pid,
            self.current_epoch,
            CapSlot(slot_u32),
            mode,
        ) {
            Ok(RecvOutcome::Message(msg)) => {
                let res = self.deliver_message_to_active_user(&msg, user_buf_ptr, user_buf_cap);
                if htrace::is_provider_enabled(ProbeProvider::IPC) {
                    let bytes_copied = if res.1 == SyscallStatus::Ok {
                        res.0 & 0xFFFF_FFFF
                    } else {
                        0
                    };
                    htrace::emit_probe(ProbeEvent::new(
                        ProbeProvider::IPC,
                        probe_id::IPC_RECV,
                        self.current_pid,
                        self.caller_domain(),
                        [slot_u32 as u64, bytes_copied, msg.tag as u64, res.1 as u64],
                    ));
                }
                res
            }
            Ok(RecvOutcome::WouldBlock) => {
                if htrace::is_provider_enabled(ProbeProvider::IPC) {
                    htrace::emit_probe(ProbeEvent::new(
                        ProbeProvider::IPC,
                        probe_id::IPC_RECV,
                        self.current_pid,
                        self.caller_domain(),
                        [slot_u32 as u64, 0, 0, SyscallStatus::WouldBlock as u64],
                    ));
                }
                (0, SyscallStatus::WouldBlock)
            }
            Ok(RecvOutcome::Parked) => {
                self.record_pending_recv(PendingRecv {
                    pid: self.current_pid,
                    epoch: self.current_epoch,
                    cap_slot: CapSlot(slot_u32),
                    user_buf_ptr,
                    user_buf_cap,
                });
                self.reschedule_needed = true;
                if htrace::is_provider_enabled(ProbeProvider::IPC) {
                    htrace::emit_probe(ProbeEvent::new(
                        ProbeProvider::IPC,
                        probe_id::IPC_PARK,
                        self.current_pid,
                        self.caller_domain(),
                        [slot_u32 as u64, user_buf_cap as u64, 0, 0],
                    ));
                }
                (0, SyscallStatus::WouldBlock)
            }
            Err(err) => {
                let st = err.to_syscall_status();
                if htrace::is_provider_enabled(ProbeProvider::IPC) {
                    htrace::emit_probe(ProbeEvent::new(
                        ProbeProvider::IPC,
                        probe_id::IPC_RECV,
                        self.current_pid,
                        self.caller_domain(),
                        [slot_u32 as u64, 0, 0, st as u64],
                    ));
                }
                (0, st)
            }
        }
    }

    fn handle_cap_invoke(&mut self, frame: &SyscallFrame) -> (u64, SyscallStatus) {
        let slot_raw = frame.arg0;
        let sub_sel = frame.arg1;
        match sub_sel {
            cap_invoke::IMAGE_READ_LEN => {
                let grant = match self.decode_caller_authority(
                    slot_raw,
                    CapClass::IMAGE_READ,
                    self.current_epoch,
                ) {
                    Ok(g) => g,
                    Err(status) => return (0, status),
                };
                let Some(reg) = self.modules else {
                    return (0, SyscallStatus::NotFound);
                };
                match reg.get(grant.subject) {
                    Some(rec) => (rec.bytes.len() as u64, SyscallStatus::Ok),
                    None => (0, SyscallStatus::NotFound),
                }
            }
            cap_invoke::IMAGE_READ_SLICE => {
                let grant = match self.decode_caller_authority(
                    slot_raw,
                    CapClass::IMAGE_READ,
                    self.current_epoch,
                ) {
                    Ok(g) => g,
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
                let Some(slice) = reg.read_slice(grant.subject, offset, req_len) else {
                    return (0, SyscallStatus::NotFound);
                };
                if uaccess::copy_to_user(user_dst_ptr, slice).is_err() {
                    return (0, SyscallStatus::InvalidArgument);
                }
                (slice.len() as u64, SyscallStatus::Ok)
            }
            cap_invoke::POP_KERNEL_EVENT => {
                if let Err(status) = self.validate_caller_authority(
                    slot_raw,
                    self.current_pid.0,
                    self.current_epoch,
                    CapClass::OBSERVE,
                ) {
                    return (0, status);
                }
                let user_dst_ptr = frame.arg2;
                let Ok(user_cap) = usize::try_from(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                // Non-destructive peek: copy to user BEFORE popping so undersized buffers
                // or `#PF` faults never silently drop exact-once KernelEvents.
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
                if uaccess::copy_to_user(user_dst_ptr, encoded).is_err() {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let _ = self.coord.pop_kernel_event();
                (encoded.len() as u64, SyscallStatus::Ok)
            }
            cap_invoke::CREATE_ENDPOINT => {
                if let Err(status) = self.validate_caller_authority(
                    slot_raw,
                    self.current_pid.0,
                    self.current_epoch,
                    CapClass::SENTINEL_CORE,
                ) {
                    return (0, status);
                }
                let ep_id = EndpointId(frame.arg2);
                let domain_id = DomainId(frame.arg3);
                let peer_raw = frame.arg4;
                let ep_epoch = match self.coord.runtime().endpoints().get(ep_id) {
                    None => Epoch(1),
                    Some(existing) if !existing.open => match existing.epoch.checked_next() {
                        Some(next) => next,
                        None => return (0, SyscallStatus::CapacityExceeded),
                    },
                    Some(_) => return (0, SyscallStatus::AlreadyExists),
                };
                let res = if peer_raw == 0 {
                    self.coord.create_endpoint(ep_id, domain_id, ep_epoch)
                } else {
                    self.coord
                        .create_bridged_endpoint(ep_id, domain_id, DomainId(peer_raw), ep_epoch)
                };
                match res {
                    Ok(()) => (ep_epoch.0, SyscallStatus::Ok),
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(_)) => (0, SyscallStatus::InvalidArgument),
                }
            }
            cap_invoke::MINT_IMAGE_CAP => {
                if let Err(status) = self.validate_caller_authority(
                    slot_raw,
                    self.current_pid.0,
                    self.current_epoch,
                    CapClass::SENTINEL_CORE,
                ) {
                    return (0, status);
                }
                let target_pid = ProcessId(frame.arg2);
                let target_epoch = Epoch(frame.arg3);
                let module_id = frame.arg4;
                let Some(reg) = self.modules else {
                    return (0, SyscallStatus::NotFound);
                };
                if reg.get(module_id).is_none() {
                    return (0, SyscallStatus::NotFound);
                }
                let (authority, cspace) = match self
                    .coord
                    .runtime_mut()
                    .authority_and_cspace_mut(target_pid, target_epoch)
                {
                    Ok(pair) => pair,
                    Err(err) => return (0, err.to_syscall_status()),
                };
                let cap = authority.mint_authority(module_id, target_epoch, CapClass::IMAGE_READ);
                match cspace.insert(CSpaceEntry::authority_with_epoch(cap, target_epoch)) {
                    Ok(slot) => {
                        if htrace::is_provider_enabled(ProbeProvider::CAP) {
                            htrace::emit_probe(ProbeEvent::new(
                                ProbeProvider::CAP,
                                probe_id::CAP_MINT,
                                self.current_pid,
                                self.caller_domain(),
                                [
                                    cap_invoke::MINT_IMAGE_CAP,
                                    target_pid.0,
                                    target_epoch.0,
                                    slot.0 as u64,
                                ],
                            ));
                        }
                        (slot.0 as u64, SyscallStatus::Ok)
                    }
                    Err(err) => (0, err.to_syscall_status()),
                }
            }
            cap_invoke::MINT_ENDPOINT_CAP => {
                if let Err(status) = self.validate_caller_authority(
                    slot_raw,
                    self.current_pid.0,
                    self.current_epoch,
                    CapClass::SENTINEL_CORE,
                ) {
                    return (0, status);
                }
                let target_pid = ProcessId(frame.arg2);
                let ep_id = EndpointId(frame.arg3);
                let class = match frame.arg4 {
                    1 => CapClass::ENDPOINT_SEND,
                    2 => CapClass::ENDPOINT_RECV,
                    3 => CapClass::ENDPOINT_SEND.union(CapClass::ENDPOINT_RECV),
                    _ => return (0, SyscallStatus::InvalidArgument),
                };
                let target_epoch = Epoch(frame.arg5);
                let ep_epoch = match self.coord.runtime().endpoints().get(ep_id) {
                    Some(ep) if ep.open => ep.epoch,
                    Some(_) => return (0, SyscallStatus::InvalidArgument),
                    None => return (0, SyscallStatus::NotFound),
                };
                let target_proc = match self
                    .coord
                    .runtime()
                    .processes()
                    .get_live(target_pid, target_epoch)
                {
                    Ok(p) => p,
                    Err(err) => return (0, err.to_syscall_status()),
                };
                if matches!(
                    target_proc.state,
                    ProcessState::Faulted | ProcessState::Destroyed
                ) {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let (authority, cspace) = match self
                    .coord
                    .runtime_mut()
                    .authority_and_cspace_mut(target_pid, target_epoch)
                {
                    Ok(pair) => pair,
                    Err(err) => return (0, err.to_syscall_status()),
                };
                let cap = authority.mint_authority(ep_id.0, ep_epoch, class);
                match cspace.insert(CSpaceEntry::authority_with_epoch(cap, ep_epoch)) {
                    Ok(slot) => {
                        if htrace::is_provider_enabled(ProbeProvider::CAP) {
                            htrace::emit_probe(ProbeEvent::new(
                                ProbeProvider::CAP,
                                probe_id::CAP_MINT,
                                self.current_pid,
                                self.caller_domain(),
                                [
                                    cap_invoke::MINT_ENDPOINT_CAP,
                                    target_pid.0,
                                    target_epoch.0,
                                    slot.0 as u64,
                                ],
                            ));
                        }
                        (slot.0 as u64, SyscallStatus::Ok)
                    }
                    Err(err) => (0, err.to_syscall_status()),
                }
            }
            cap_invoke::CLOSE_ENDPOINT => {
                if let Err(status) = self.validate_caller_authority(
                    slot_raw,
                    self.current_pid.0,
                    self.current_epoch,
                    CapClass::SENTINEL_CORE,
                ) {
                    return (0, status);
                }
                let ep_id = EndpointId(frame.arg2);
                match self.close_endpoint_reclaim(ep_id) {
                    Ok(evicted) => (evicted.len() as u64, SyscallStatus::Ok),
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(_)) => (0, SyscallStatus::InvalidArgument),
                }
            }
            cap_invoke::FIND_BOOT_MODULE => {
                if let Err(status) = self.validate_caller_authority(
                    slot_raw,
                    self.current_pid.0,
                    self.current_epoch,
                    CapClass::OBSERVE,
                ) {
                    return (0, status);
                }
                let name_ptr = frame.arg2;
                let Ok(name_len) = usize::try_from(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                if name_len == 0 || name_len > halos_abi::BUNDLE_NAME_SIZE {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let mut name_buf = [0u8; halos_abi::BUNDLE_NAME_SIZE];
                if uaccess::copy_from_user(name_ptr, &mut name_buf[..name_len]).is_err() {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let Ok(name_str) = core::str::from_utf8(&name_buf[..name_len]) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Some(reg) = self.modules else {
                    return (0, SyscallStatus::NotFound);
                };
                match reg.find_by_name(name_str) {
                    Some(rec) => (rec.module_id, SyscallStatus::Ok),
                    None => (0, SyscallStatus::NotFound),
                }
            }
            cap_invoke::MINT_DEVICE_IO_CAP => {
                if let Err(status) = self.validate_caller_authority(
                    slot_raw,
                    self.current_pid.0,
                    self.current_epoch,
                    CapClass::SENTINEL_CORE,
                ) {
                    return (0, status);
                }
                let target_pid = ProcessId(frame.arg2);
                let target_epoch = Epoch(frame.arg3);
                let device_id = frame.arg4;
                let Ok(rights_u8) = u8::try_from(frame.arg5) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Some(rights) = IoClass::from_bits(rights_u8) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                if rights.is_empty() {
                    return (0, SyscallStatus::InvalidArgument);
                }
                if device_id != VIRTIO_BLK_DEVICE_ID
                    || crate::arch::pci::virtio_blk_device().is_none()
                {
                    return (0, SyscallStatus::NotFound);
                }
                let target_proc = match self
                    .coord
                    .runtime()
                    .processes()
                    .get_live(target_pid, target_epoch)
                {
                    Ok(p) => p,
                    Err(err) => return (0, err.to_syscall_status()),
                };
                if matches!(
                    target_proc.state,
                    ProcessState::Faulted | ProcessState::Destroyed
                ) {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let (authority, cspace) = match self
                    .coord
                    .runtime_mut()
                    .authority_and_cspace_mut(target_pid, target_epoch)
                {
                    Ok(pair) => pair,
                    Err(err) => return (0, err.to_syscall_status()),
                };
                let cap = authority.mint_device_io(device_id, target_epoch, rights);
                match cspace.insert(CSpaceEntry::device_io_with_epoch(cap, target_epoch)) {
                    Ok(slot) => {
                        if htrace::is_provider_enabled(ProbeProvider::CAP) {
                            htrace::emit_probe(ProbeEvent::new(
                                ProbeProvider::CAP,
                                probe_id::CAP_MINT,
                                self.current_pid,
                                self.caller_domain(),
                                [
                                    cap_invoke::MINT_DEVICE_IO_CAP,
                                    target_pid.0,
                                    target_epoch.0,
                                    slot.0 as u64,
                                ],
                            ));
                        }
                        (slot.0 as u64, SyscallStatus::Ok)
                    }
                    Err(err) => (0, err.to_syscall_status()),
                }
            }
            cap_invoke::IO_MAP_MMIO => {
                let grant = match self.validate_caller_device_io(slot_raw, IoClass::MMIO) {
                    Ok(g) => g,
                    Err(status) => return (0, status),
                };
                let user_info_ptr = frame.arg2;
                let Ok(user_info_cap) = usize::try_from(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                match self.io_tracker.map_mmio(
                    (self.current_pid, self.current_epoch, grant.device_id),
                    (user_info_ptr, user_info_cap),
                    self.coord.memory_mut(),
                    self.mapper,
                ) {
                    Ok(va) => (va, SyscallStatus::Ok),
                    Err(status) => (0, status),
                }
            }
            cap_invoke::IO_ALLOC_DMA => {
                let grant = match self.validate_caller_device_io(slot_raw, IoClass::DMA) {
                    Ok(g) => g,
                    Err(status) => return (0, status),
                };
                let user_out_ptr = frame.arg2;
                let Ok(user_out_cap) = usize::try_from(frame.arg3) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let num_pages = frame.arg4;
                if num_pages != 1 {
                    return (0, SyscallStatus::InvalidArgument);
                }
                match self.io_tracker.alloc_dma_page(
                    (self.current_pid, self.current_epoch, grant.device_id),
                    (user_out_ptr, user_out_cap),
                    self.coord.memory_mut(),
                    self.mapper,
                    self.frame_alloc,
                ) {
                    Ok(va) => (va, SyscallStatus::Ok),
                    Err(status) => (0, status),
                }
            }
            cap_invoke::MINT_TRACE_CAP => {
                if let Err(status) = self.validate_caller_authority(
                    slot_raw,
                    self.current_pid.0,
                    self.current_epoch,
                    CapClass::SENTINEL_CORE,
                ) {
                    return (0, status);
                }
                let target_pid = ProcessId(frame.arg2);
                let target_epoch = Epoch(frame.arg3);
                let Some(scope) = TraceScope::from_subject(frame.arg4) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Ok(rights_u8) = u8::try_from(frame.arg5) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let Some(rights) = TraceClass::from_bits(rights_u8) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                if rights.is_empty() {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let target_proc = match self
                    .coord
                    .runtime()
                    .processes()
                    .get_live(target_pid, target_epoch)
                {
                    Ok(p) => p,
                    Err(err) => return (0, err.to_syscall_status()),
                };
                if matches!(
                    target_proc.state,
                    ProcessState::Faulted | ProcessState::Destroyed
                ) {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let (authority, cspace) = match self
                    .coord
                    .runtime_mut()
                    .authority_and_cspace_mut(target_pid, target_epoch)
                {
                    Ok(pair) => pair,
                    Err(err) => return (0, err.to_syscall_status()),
                };
                let cap = authority.mint_trace(scope, target_epoch, rights);
                match cspace.insert(CSpaceEntry::trace_with_epoch(cap, target_epoch)) {
                    Ok(slot) => {
                        if let Err(st) =
                            htrace::register_consumer_cursor(target_pid, target_epoch, slot)
                        {
                            let _ = cspace.remove(slot);
                            return (0, st);
                        }
                        if htrace::is_provider_enabled(ProbeProvider::CAP) {
                            htrace::emit_probe(ProbeEvent::new(
                                ProbeProvider::CAP,
                                probe_id::CAP_MINT,
                                self.current_pid,
                                self.caller_domain(),
                                [
                                    cap_invoke::MINT_TRACE_CAP,
                                    target_pid.0,
                                    target_epoch.0,
                                    slot.0 as u64,
                                ],
                            ));
                        }
                        (slot.0 as u64, SyscallStatus::Ok)
                    }
                    Err(err) => (0, err.to_syscall_status()),
                }
            }
            cap_invoke::TRACE_CONFIGURE => {
                let (_, grant) = match self.validate_caller_trace(
                    slot_raw,
                    TraceClass::CONFIGURE,
                    cap_invoke::TRACE_CONFIGURE,
                ) {
                    Ok(pair) => pair,
                    Err(status) => return (0, status),
                };
                if grant.scope != TraceScope::System {
                    self.emit_cap_deny(
                        slot_raw,
                        SyscallStatus::PermissionDenied,
                        cap_invoke::TRACE_CONFIGURE,
                    );
                    return (0, SyscallStatus::PermissionDenied);
                }
                let new_mask_raw = frame.arg2;
                let out_status_ptr = frame.arg3;
                let Ok(out_status_cap) = usize::try_from(frame.arg4) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                if out_status_ptr != 0 {
                    if out_status_cap < cap_invoke::TRACE_STATUS_WIRE_SIZE {
                        return (0, SyscallStatus::CapacityExceeded);
                    }
                    if uaccess::validate_user_range(
                        out_status_ptr,
                        cap_invoke::TRACE_STATUS_WIRE_SIZE,
                    )
                    .is_err()
                    {
                        return (0, SyscallStatus::InvalidArgument);
                    }
                }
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
                let mut st = htrace::status();
                if let Some(new_mask) = target_mask {
                    st.active_mask = new_mask.bits();
                }
                if out_status_ptr != 0 {
                    let mut buf = [0u8; cap_invoke::TRACE_STATUS_WIRE_SIZE];
                    let _ = st.encode_bytes(&mut buf);
                    if uaccess::copy_to_user(out_status_ptr, &buf).is_err() {
                        return (0, SyscallStatus::InvalidArgument);
                    }
                }
                if let Some(new_mask) = target_mask {
                    let _ = htrace::set_enabled_mask(new_mask);
                }
                (st.active_mask as u64, SyscallStatus::Ok)
            }
            cap_invoke::TRACE_DRAIN => {
                let (cap_slot, grant) = match self.validate_caller_trace(
                    slot_raw,
                    TraceClass::READ_RING,
                    cap_invoke::TRACE_DRAIN,
                ) {
                    Ok(pair) => pair,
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
                match htrace::drain_to_user(TraceDrainRequest {
                    pid: self.current_pid,
                    epoch: self.current_epoch,
                    cap_slot,
                    scope: grant.scope,
                    dst_ptr,
                    dst_cap_bytes,
                    max_events,
                    out_missed_ptr,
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
            _ => (0, SyscallStatus::InvalidArgument),
        }
    }

    fn handle_query_process_table(&mut self, frame: &SyscallFrame) -> (u64, SyscallStatus) {
        if let Err(status) = self.validate_caller_authority(
            frame.arg0,
            self.current_pid.0,
            self.current_epoch,
            CapClass::OBSERVE,
        ) {
            return (0, status);
        }
        let user_dst_ptr = frame.arg1;
        let Ok(user_cap) = usize::try_from(frame.arg2) else {
            return (0, SyscallStatus::InvalidArgument);
        };

        let mut snaps = SYSCALL_SNAP_SCRATCH.lock();
        let count = self.coord.query_process_table(&mut *snaps);
        let needed_bytes = count * PROCESS_SNAPSHOT_WIRE_SIZE;
        if needed_bytes > user_cap {
            return (0, SyscallStatus::CapacityExceeded);
        }

        let mut wire = SYSCALL_SNAP_WIRE.lock();
        for i in 0..count {
            let off = i * PROCESS_SNAPSHOT_WIRE_SIZE;
            encode_process_snapshot_record(
                &snaps[i],
                &mut wire[off..off + PROCESS_SNAPSHOT_WIRE_SIZE],
            );
        }
        if needed_bytes > 0 && uaccess::copy_to_user(user_dst_ptr, &wire[..needed_bytes]).is_err() {
            return (0, SyscallStatus::InvalidArgument);
        }
        (count as u64, SyscallStatus::Ok)
    }

    fn handle_capture_frame(&mut self, frame: &SyscallFrame) -> (u64, SyscallStatus) {
        let required = CapClass::OBSERVE.union(CapClass::PROC_LIFECYCLE);
        if let Err(status) = self.validate_caller_authority(
            frame.arg0,
            self.current_pid.0,
            self.current_epoch,
            required,
        ) {
            return (0, status);
        }
        let target_pid = ProcessId(frame.arg1);
        let target_epoch = Epoch(frame.arg2);
        let user_dst_ptr = frame.arg3;
        let Ok(user_dst_cap) = usize::try_from(frame.arg4) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        if user_dst_cap == 0 {
            return (0, SyscallStatus::InvalidArgument);
        }
        let cap_len = user_dst_cap.min(FRAME_SCRATCH_BYTES);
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
        if uaccess::copy_to_user(user_dst_ptr, &scratch[..captured_len]).is_err() {
            return (0, SyscallStatus::InvalidArgument);
        }
        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
            let domain = self.process_domain(target_pid, target_epoch);
            htrace::emit_probe(ProbeEvent::new(
                ProbeProvider::LIFECYCLE,
                probe_id::LIFECYCLE_CAPTURE,
                target_pid,
                domain,
                [target_epoch.0, captured_len as u64, 0, 0],
            ));
        }
        (captured_len as u64, SyscallStatus::Ok)
    }

    fn handle_privileged_command(
        &mut self,
        selector: OpSelector,
        frame: &SyscallFrame,
    ) -> (u64, SyscallStatus) {
        let required_class = match selector {
            OpSelector::ConstructAddressSpace => CapClass::CONSTRUCT,
            _ => CapClass::PROC_LIFECYCLE,
        };
        let caller_grant = match self.validate_caller_authority(
            frame.arg0,
            self.current_pid.0,
            self.current_epoch,
            required_class,
        ) {
            Ok(g) => g,
            Err(status) => return (0, status),
        };
        let user_ptr = frame.arg1;
        let Ok(user_len) = usize::try_from(frame.arg2) else {
            return (0, SyscallStatus::InvalidArgument);
        };
        if user_len == 0 || user_len > WIRE_SCRATCH_BYTES {
            return (0, SyscallStatus::CapacityExceeded);
        }

        let mut scratch = SYSCALL_WIRE_SCRATCH.lock();
        if uaccess::copy_from_user(user_ptr, &mut scratch[..user_len]).is_err() {
            return (0, SyscallStatus::InvalidArgument);
        }
        let payload = &scratch[..user_len];

        match selector {
            OpSelector::CreateProcess => {
                let Ok(cmd) = CreateProcess::decode_exact(payload) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                // Reject raw 128-bit wire tokens from Ring 3 once epoch exceeds 32 bits
                // (prevents 32-bit wire token laundering across epoch wraparound).
                if !cmd.initial_caps().is_empty() && cmd.epoch.0 >= (1u64 << 32) {
                    return (0, SyscallStatus::StaleEpoch);
                }
                if frame.arg3 != 0
                    && frame.arg3 != cmd.pid.0
                    && !CapClass::SANDBOX.is_subset_of(caller_grant.class)
                {
                    return (0, SyscallStatus::PermissionDenied);
                }
                let domain = if frame.arg3 != 0 {
                    DomainId(frame.arg3)
                } else {
                    DomainId(cmd.pid.0)
                };
                let trace_cap_count = {
                    let auth = self.coord.runtime().authority();
                    cmd.initial_caps()
                        .iter()
                        .filter(|&&c| auth.decode_trace(c).is_ok())
                        .count()
                };
                if trace_cap_count > 0
                    && !htrace::has_cursor_capacity_for(cmd.pid, trace_cap_count)
                {
                    return (0, SyscallStatus::CapacityExceeded);
                }
                match self
                    .coord
                    .create_process_shell(cmd.pid, cmd.epoch, domain, cmd.initial_caps())
                {
                    Ok(()) => {
                        if trace_cap_count > 0 {
                            let mut trace_slots = [(CapSlot(0), false); MAX_CSPACE_SLOTS];
                            let mut trace_len = 0usize;
                            if let Ok(cs) = self.coord.runtime().cspace(cmd.pid, cmd.epoch) {
                                for (slot, entry) in cs.iter() {
                                    if entry.kind == CSpaceKind::Trace
                                        && trace_len < MAX_CSPACE_SLOTS
                                    {
                                        trace_slots[trace_len] = (slot, false);
                                        trace_len += 1;
                                    }
                                }
                            }
                            if let Err(st) = htrace::reconcile_process_cursors(
                                cmd.pid,
                                cmd.epoch,
                                &trace_slots[..trace_len],
                            ) {
                                let _ = self.coord.runtime_mut().destroy_process(cmd.pid, cmd.epoch);
                                return (0, st);
                            }
                        }
                        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                            htrace::emit_probe(ProbeEvent::new(
                                ProbeProvider::LIFECYCLE,
                                probe_id::LIFECYCLE_CREATE,
                                cmd.pid,
                                domain,
                                [cmd.epoch.0, self.current_pid.0, 0, 0],
                            ));
                        }
                        (cmd.pid.0, SyscallStatus::Ok)
                    }
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(_)) => (0, SyscallStatus::InvalidArgument),
                }
            }
            OpSelector::ConstructAddressSpace => {
                let mut reader = WireReader::new(payload);
                let mut manifest = SYSCALL_MANIFEST_SCRATCH.lock();
                let Ok(decoded) = decode_construct_into(&mut reader, &mut manifest) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                if reader.remaining() != 0 {
                    return (0, SyscallStatus::InvalidArgument);
                }
                if decoded.cap_count > 0 && decoded.epoch.0 >= (1u64 << 32) {
                    return (0, SyscallStatus::StaleEpoch);
                }
                if decoded.ep_count > 0 && !CapClass::IPC_ROUTE.is_subset_of(caller_grant.class) {
                    return (0, SyscallStatus::PermissionDenied);
                }

                let image_bytes: &[u8] = if frame.arg3 == 0 {
                    &[]
                } else {
                    let Some(reg) = self.modules else {
                        return (0, SyscallStatus::NotFound);
                    };
                    let Some(rec) = reg.get(frame.arg3) else {
                        return (0, SyscallStatus::NotFound);
                    };
                    rec.bytes
                };

                let frame_ptr = frame.arg4;
                let frame_len = (frame.arg5 & 0x00FF_FFFF) as usize;
                let synth_va_page = frame.arg5 >> 24;
                let synth_va_base = if synth_va_page == 0 {
                    DEFAULT_SYNTH_VA_BASE
                } else {
                    let Some(va_u64) = synth_va_page.checked_shl(12) else {
                        return (0, SyscallStatus::InvalidArgument);
                    };
                    if va_u64 < USER_VA_MIN as u64
                        || va_u64 >= USER_IO_DMA_BASE
                        || !(va_u64 as usize).is_multiple_of(FRAME_SIZE)
                    {
                        return (0, SyscallStatus::InvalidArgument);
                    }
                    va_u64 as usize
                };

                let mut frame_scratch = SYSCALL_FRAME_SCRATCH.lock();
                let initial_frame: Option<&[u8]> = if frame_ptr != 0 || frame_len > 0 {
                    if frame_ptr == 0 || frame_len == 0 {
                        return (0, SyscallStatus::InvalidArgument);
                    }
                    if frame_len > FRAME_SCRATCH_BYTES {
                        return (0, SyscallStatus::CapacityExceeded);
                    }
                    if uaccess::copy_from_user(frame_ptr, &mut frame_scratch[..frame_len]).is_err()
                    {
                        return (0, SyscallStatus::InvalidArgument);
                    }
                    Some(&frame_scratch[..frame_len])
                } else {
                    None
                };

                let req = ConstructRequest {
                    pid: decoded.pid,
                    epoch: decoded.epoch,
                    manifest: &manifest,
                    budget: decoded.budget,
                    image_bytes,
                    install_caps: &decoded.install_caps[..decoded.cap_count],
                    ipc_endpoints: &decoded.ipc_endpoints[..decoded.ep_count],
                    allow_systemv_amd64: false,
                    load_bias: 0,
                    synth_va_base,
                    synth_va_limit: USER_IO_DMA_BASE as usize,
                    core: 0,
                };
                let mut staging = SYSCALL_STAGING_SCRATCH.lock();
                match self.coord.construct_process_with_rehydration(
                    &req,
                    initial_frame,
                    self.mapper,
                    self.frame_alloc,
                    &mut *staging,
                ) {
                    Ok(_) => {
                        let mut trace_slots = [CapSlot(0); MAX_CSPACE_SLOTS];
                        let mut trace_len = 0usize;
                        if let Ok(cs) = self.coord.runtime().cspace(decoded.pid, decoded.epoch) {
                            for (slot, entry) in cs.iter() {
                                if entry.kind == CSpaceKind::Trace && trace_len < MAX_CSPACE_SLOTS {
                                    trace_slots[trace_len] = slot;
                                    trace_len += 1;
                                }
                            }
                        }
                        if trace_len > 0 {
                            let _ = htrace::ensure_process_trace_cursors(
                                decoded.pid,
                                decoded.epoch,
                                &trace_slots[..trace_len],
                            );
                        }
                        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                            let dom = self.process_domain(decoded.pid, decoded.epoch);
                            htrace::emit_probe(ProbeEvent::new(
                                ProbeProvider::LIFECYCLE,
                                probe_id::LIFECYCLE_CONSTRUCT,
                                decoded.pid,
                                dom,
                                [decoded.epoch.0, frame.arg3, 0, 0],
                            ));
                        }
                        (decoded.pid.0, SyscallStatus::Ok)
                    }
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(e)) => (0, e.to_syscall_status()),
                }
            }
            OpSelector::ActivateProcess => {
                let Ok(cmd) = ActivateProcess::decode_exact(payload) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                let priority = if frame.arg3 == 0 {
                    Priority::DEFAULT
                } else {
                    match u8::try_from(frame.arg3 - 1).ok().and_then(Priority::new) {
                        Some(p) => p,
                        None => return (0, SyscallStatus::InvalidArgument),
                    }
                };
                match self
                    .coord
                    .activate_process(cmd.pid, cmd.epoch, cmd.entry_endpoint, priority)
                {
                    Ok(()) => {
                        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                            let dom = self.process_domain(cmd.pid, cmd.epoch);
                            htrace::emit_probe(ProbeEvent::new(
                                ProbeProvider::LIFECYCLE,
                                probe_id::LIFECYCLE_ACTIVATE,
                                cmd.pid,
                                dom,
                                [cmd.epoch.0, cmd.entry_endpoint.0, 0, 0],
                            ));
                        }
                        (cmd.pid.0, SyscallStatus::Ok)
                    }
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(_)) => (0, SyscallStatus::InvalidArgument),
                }
            }
            OpSelector::SuspendProcess => {
                let Ok(cmd) = SuspendProcess::decode_exact(payload) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                match self.coord.runtime_mut().suspend_process(cmd.pid, cmd.epoch) {
                    Ok(()) => {
                        self.reclaim_delivered_bulk(cmd.pid, cmd.epoch);
                        let _ = self.take_pending_recv(cmd.pid, cmd.epoch);
                        if (cmd.pid, cmd.epoch) == (self.current_pid, self.current_epoch) {
                            self.reschedule_needed = true;
                        }
                        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                            let dom = self.process_domain(cmd.pid, cmd.epoch);
                            htrace::emit_probe(ProbeEvent::new(
                                ProbeProvider::LIFECYCLE,
                                probe_id::LIFECYCLE_SUSPEND,
                                cmd.pid,
                                dom,
                                [cmd.epoch.0, 0, 0, 0],
                            ));
                        }
                        (cmd.pid.0, SyscallStatus::Ok)
                    }
                    Err(err) => (0, err.to_syscall_status()),
                }
            }
            OpSelector::DestroyProcess => {
                let Ok(cmd) = DestroyProcess::decode_exact(payload) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                // Never destroy the currently active hardware CR3 from inside a syscall.
                if cmd.pid == self.current_pid {
                    return (0, SyscallStatus::InvalidArgument);
                }
                let destroy_domain = self.process_domain(cmd.pid, cmd.epoch);
                match self.destroy_process_and_clear(cmd.pid, cmd.epoch) {
                    Ok(next_epoch) => {
                        if htrace::is_provider_enabled(ProbeProvider::LIFECYCLE) {
                            htrace::emit_probe(ProbeEvent::new(
                                ProbeProvider::LIFECYCLE,
                                probe_id::LIFECYCLE_DESTROY,
                                cmd.pid,
                                destroy_domain,
                                [cmd.epoch.0, next_epoch.0, 0, 0],
                            ));
                        }
                        (next_epoch.0, SyscallStatus::Ok)
                    }
                    Err(KernelError::Ipc(e)) => (0, e.to_syscall_status()),
                    Err(KernelError::Mem(_)) => (0, SyscallStatus::InvalidArgument),
                }
            }
            OpSelector::RebindCapabilities => {
                let Ok(cmd) = RebindCapabilities::decode_exact(payload) else {
                    return (0, SyscallStatus::InvalidArgument);
                };
                if !cmd.new_caps().is_empty() && cmd.epoch.0 >= (1u64 << 32) {
                    return (0, SyscallStatus::StaleEpoch);
                }
                let mut old_trace_grants: [Option<(TraceScope, TraceClass)>; MAX_CSPACE_SLOTS] =
                    [None; MAX_CSPACE_SLOTS];
                if let Ok(old_cs) = self.coord.runtime().cspace(cmd.pid, cmd.epoch) {
                    let auth = self.coord.runtime().authority();
                    for (slot, entry) in old_cs.iter() {
                        if entry.kind == CSpaceKind::Trace
                            && let Ok(g) = auth.decode_trace(entry.cap)
                        {
                            old_trace_grants[slot.0 as usize] = Some((g.scope, g.rights));
                        }
                    }
                }
                let new_trace_count = {
                    let auth = self.coord.runtime().authority();
                    cmd.new_caps()
                        .iter()
                        .filter(|&&c| auth.decode_trace(c).is_ok())
                        .count()
                };
                if new_trace_count > 0 && !htrace::has_cursor_capacity_for(cmd.pid, new_trace_count)
                {
                    return (0, SyscallStatus::CapacityExceeded);
                }
                match self
                    .coord
                    .runtime_mut()
                    .rebind_capabilities(cmd.pid, cmd.epoch, cmd.new_caps())
                {
                    Ok(n) => {
                        // Enforce immediate hardware MMIO/DMA revocation if the rebound
                        // CSpace no longer retains the required IoClass rights (`[MF-4]`).
                        if let Some((dev_id, required_rights)) =
                            self.io_tracker.active_requirements(cmd.pid, cmd.epoch)
                        {
                            let retained = self
                                .coord
                                .runtime()
                                .cspace(cmd.pid, cmd.epoch)
                                .ok()
                                .is_some_and(|cs| {
                                    let auth = self.coord.runtime().authority();
                                    let mut granted = IoClass::NONE;
                                    for (_, entry) in cs.iter() {
                                        if entry.kind == CSpaceKind::DeviceIo
                                            && let Ok(g) = auth.decode_device_io(entry.cap)
                                            && g.device_id == dev_id
                                            && g.epoch.low32() == cmd.epoch.low32()
                                            && entry.check_full_epoch(cmd.epoch).is_ok()
                                        {
                                            granted = granted.union(g.rights);
                                        }
                                    }
                                    required_rights.is_subset_of(granted)
                                });
                            if !retained {
                                self.cleanup_process_io(cmd.pid, cmd.epoch);
                            }
                        }
                        let mut reconcile_slots = [(CapSlot(0), false); MAX_CSPACE_SLOTS];
                        let mut reconcile_len = 0usize;
                        if let Ok(new_cs) = self.coord.runtime().cspace(cmd.pid, cmd.epoch) {
                            let auth = self.coord.runtime().authority();
                            for (slot, entry) in new_cs.iter() {
                                if entry.kind == CSpaceKind::Trace
                                    && reconcile_len < MAX_CSPACE_SLOTS
                                {
                                    let preserve = auth.decode_trace(entry.cap).ok().is_some_and(
                                        |g| {
                                            old_trace_grants[slot.0 as usize]
                                                == Some((g.scope, g.rights))
                                        },
                                    );
                                    reconcile_slots[reconcile_len] = (slot, preserve);
                                    reconcile_len += 1;
                                }
                            }
                        }
                        let _ = htrace::reconcile_process_cursors(
                            cmd.pid,
                            cmd.epoch,
                            &reconcile_slots[..reconcile_len],
                        );
                        if htrace::is_provider_enabled(ProbeProvider::CAP) {
                            let dom = self.process_domain(cmd.pid, cmd.epoch);
                            htrace::emit_probe(ProbeEvent::new(
                                ProbeProvider::CAP,
                                probe_id::CAP_REBIND,
                                cmd.pid,
                                dom,
                                [cmd.pid.0, cmd.epoch.0, n as u64, 0],
                            ));
                        }
                        (n as u64, SyscallStatus::Ok)
                    }
                    Err(err) => (0, err.to_syscall_status()),
                }
            }
            _ => (0, SyscallStatus::InvalidSelector),
        }
    }
}

struct DecodedConstruct {
    pid: ProcessId,
    epoch: Epoch,
    budget: ResourceBudget,
    install_caps: [Capability; MAX_INSTALL_CAPS],
    cap_count: usize,
    ipc_endpoints: [EndpointId; MAX_INSTALL_ENDPOINTS],
    ep_count: usize,
}

/// Zero-stack-copy decoder for `ConstructAddressSpace` wire payloads, decoding
/// `ManifestBuf` directly into `manifest_out` without placing 7.5 KiB on stack.
fn decode_construct_into(
    r: &mut WireReader<'_>,
    manifest_out: &mut ManifestBuf,
) -> Result<DecodedConstruct, WireError> {
    let pid = ProcessId::decode(r)?;
    let epoch = Epoch::decode(r)?;
    manifest_out.decode_into(r)?;
    let budget = ResourceBudget::decode(r)?;
    let mut install_caps = [Capability(0); MAX_INSTALL_CAPS];
    let cap_count = r.read_bounded_array(&mut install_caps)? as usize;
    let mut ipc_endpoints = [EndpointId(0); MAX_INSTALL_ENDPOINTS];
    let ep_count = r.read_bounded_array(&mut ipc_endpoints)? as usize;
    Ok(DecodedConstruct {
        pid,
        epoch,
        budget,
        install_caps,
        cap_count,
        ipc_endpoints,
        ep_count,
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
                cap_invoke::TRACE_DRAIN | cap_invoke::TRACE_CONFIGURE
            );
        let trace_syscall = !is_trace_meta_op && htrace::is_provider_enabled(ProbeProvider::SYSCALL);
        let start_tsc = if trace_syscall { idt::read_tsc() } else { 0 };

        let (ret_val, status) = match selector {
            OpSelector::EndpointSend => self.handle_endpoint_send(frame),
            OpSelector::EndpointRecv => self.handle_endpoint_recv(frame),
            OpSelector::CapInvoke => self.handle_cap_invoke(frame),
            OpSelector::Trace => {
                let event_id = syscall::emit_trace_from_frame(frame);
                if htrace::is_provider_enabled(ProbeProvider::USDT) {
                    let mut evt = ProbeEvent::new(
                        ProbeProvider::USDT,
                        probe_id::USDT_USER,
                        self.current_pid,
                        self.caller_domain(),
                        [event_id as u64, frame.arg2, frame.arg3, frame.arg4],
                    );
                    evt.flags = frame.arg1 as u16;
                    htrace::emit_probe(evt);
                }
                if self.trace_logging {
                    crate::serial_println!(
                        "  [R3-TRACE] pid={} ep={} event={:#x} args=[{:#x}, {:#x}, {:#x}, {:#x}]",
                        self.current_pid.0,
                        self.current_epoch.0,
                        event_id,
                        frame.arg2,
                        frame.arg3,
                        frame.arg4,
                        frame.arg5,
                    );
                }
                if self
                    .completion_trace_pid
                    .is_none_or(|owner| owner == self.current_pid)
                    && self.completion_trace_ids.contains(&Some(event_id))
                {
                    self.completion_observed = true;
                    let _ = self
                        .coord
                        .yield_running(self.current_pid, self.current_epoch);
                    self.reschedule_needed = true;
                }
                (event_id as u64, SyscallStatus::Ok)
            }
            OpSelector::Yield => {
                let n = syscall::record_yield();
                if htrace::is_provider_enabled(ProbeProvider::SCHED) {
                    htrace::emit_probe(ProbeEvent::new(
                        ProbeProvider::SCHED,
                        probe_id::SCHED_YIELD,
                        self.current_pid,
                        self.caller_domain(),
                        [self.current_epoch.0, 0, 0, 0],
                    ));
                }
                let _ = self
                    .coord
                    .yield_running(self.current_pid, self.current_epoch);
                self.reschedule_needed = true;
                (n, SyscallStatus::Ok)
            }
            OpSelector::QueryProcessTable => self.handle_query_process_table(frame),
            OpSelector::CaptureFrame => self.handle_capture_frame(frame),
            OpSelector::CreateProcess
            | OpSelector::ConstructAddressSpace
            | OpSelector::ActivateProcess
            | OpSelector::SuspendProcess
            | OpSelector::DestroyProcess
            | OpSelector::RebindCapabilities => self.handle_privileged_command(selector, frame),
        };

        if trace_syscall {
            let end_tsc = idt::read_tsc();
            let elapsed = end_tsc.wrapping_sub(start_tsc);
            let mut evt = ProbeEvent::new(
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
