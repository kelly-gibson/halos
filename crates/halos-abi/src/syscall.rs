//! Syscall invocation convention, unified v0.6.0 `OpSelector` & hex `cap_invoke`
//! tables, `SyscallStatus` (`0..=13`), `ProcessState` (`0..=8`), 40-byte
//! `ProcessSnapshotRecord`, canonical 40-byte `RecvMeta`, and `TraceRecord`
//! (`SENTINEL-SPEC-v0_6_0.md §5.1–§5.2`, `EXEC-MODEL-SPEC §3.1–§3.3`, `QA-000`).
//!
//! `CapPair` and `Capability(u128)` are permanently deleted: every capability
//! argument is a single `CapSlot(u32)` index.

use crate::types::{DomainId, Epoch, ProcessId};

/// `OpSelector::PollPark` `wait_ep_mask` bit reserved for cooperative immediate
/// self-wake (`await yield_state()` / `Opcode::YieldCoop`, `ARCH-QA-LOG QA-019 §2`).
///
/// Collision-free across `CapSlot(1..64)` because `CapSlot(0)` is universally
/// and immutably `SLOT_SELF_HEAP` (`ExpectedCapKind::HeapGrant`) and can never
/// hold an `Endpoint`.
pub const POLL_PARK_SELF_WAKE_MASK: u64 = 1u64 << 0;

/// Normative alias for [`POLL_PARK_SELF_WAKE_MASK`] (`SENTINELPROC-CONTRACT §3.4`).
pub const SELF_WAKE_IMMEDIATE: u64 = POLL_PARK_SELF_WAKE_MASK;

/// Reason a stackless `poll_step` was invoked by Ring 0 (`EXEC-MODEL-SPEC §4.1`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PollInput {
    /// First proactive state-0 poll enqueued by `ActivateProcess`.
    Initial,
    /// Woken from `QuiescentAwait` because `(wait_ep_mask & ready_ep_mask) != 0`.
    Ready {
        resume_state: u32,
        ready_ep_mask: u64,
    },
    /// First poll in a fresh [`Epoch`] after `ConstructAddressSpace` rehydration.
    Rehydrated {
        resume_state: u32,
        prior_epoch: Epoch,
        ready_ep_mask: u64,
    },
}

/// Terminal disposition returned by a stackless `poll_step` (`EXEC-MODEL-SPEC §4.1`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PollDisposition {
    /// Unwind `CorePollStack` and park in `QuiescentAwait` on `mask` (`mask != 0`).
    WaitEndpoints { mask: u64, next_state: u32 },
    /// Cleanly exit the process with status `code`.
    Exit(i32),
}

impl PollDisposition {
    /// Cooperative immediate self-wake (`await yield_state()` / `Opcode::YieldCoop`),
    /// encoding [`POLL_PARK_SELF_WAKE_MASK`] (`1u64 << 0`, `QA-019 §2`).
    #[inline]
    pub const fn yield_coop(next_state: u32) -> Self {
        Self::WaitEndpoints {
            mask: POLL_PARK_SELF_WAKE_MASK,
            next_state,
        }
    }
}

/// Operation selector passed in `RAX` across the `syscall` boundary
/// (`SENTINEL-SPEC §5.2` Table 5.2a, `QA-000`).
///
/// Unprivileged selectors occupy `0x00..=0x07`; privileged Sentinel-Core
/// primitive selectors occupy `0x100..=0x109`.
#[repr(u64)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum OpSelector {
    // ── Unprivileged application & Rune bound-native operations (`0x00..=0x07`) ──
    EndpointSend = 0x00,
    EndpointRecv = 0x01,
    CapInvoke = 0x02,
    Trace = 0x03,
    Yield = 0x04,
    PollPark = 0x05,
    EndpointWait = 0x06,
    ProcessExit = 0x07,

    // ── Privileged Sentinel-Core primitive operations (`0x100..=0x109`) ──
    CreateProcess = 0x100,
    ConstructAddressSpace = 0x101,
    ActivateProcess = 0x102,
    SuspendProcess = 0x103,
    DestroyProcess = 0x104,
    RebindCapabilities = 0x105,
    QueryProcessTable = 0x106,
    CaptureFrame = 0x107,
    ManageDomain = 0x108,
    CommitTopologyRegion = 0x109,
}

impl OpSelector {
    /// Normative alias for [`OpSelector::ProcessExit`] (`SENTINEL-SPEC` Table 5.2a).
    pub const EXIT: Self = Self::ProcessExit;

    /// Decode a raw `RAX` register value into a known [`OpSelector`].
    #[inline]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0x00 => Some(Self::EndpointSend),
            0x01 => Some(Self::EndpointRecv),
            0x02 => Some(Self::CapInvoke),
            0x03 => Some(Self::Trace),
            0x04 => Some(Self::Yield),
            0x05 => Some(Self::PollPark),
            0x06 => Some(Self::EndpointWait),
            0x07 => Some(Self::ProcessExit),
            0x100 => Some(Self::CreateProcess),
            0x101 => Some(Self::ConstructAddressSpace),
            0x102 => Some(Self::ActivateProcess),
            0x103 => Some(Self::SuspendProcess),
            0x104 => Some(Self::DestroyProcess),
            0x105 => Some(Self::RebindCapabilities),
            0x106 => Some(Self::QueryProcessTable),
            0x107 => Some(Self::CaptureFrame),
            0x108 => Some(Self::ManageDomain),
            0x109 => Some(Self::CommitTopologyRegion),
            _ => None,
        }
    }

    /// Returns `true` if this selector belongs to the privileged Sentinel-Core
    /// primitive surface (`>= 0x100`).
    #[inline]
    pub const fn is_privileged(self) -> bool {
        (self as u64) >= 0x100
    }
}

/// Typed process lifecycle state wire enum emitted by `QueryProcessTable`
/// (`SENTINEL-SPEC §5.2` Table 5.2d, `QA-000`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum ProcessState {
    ShellReserved = 0,
    Constructed = 1,
    Runnable = 2,
    Running = 3,
    /// Cooperative stackless park via `OpSelector::PollPark`. Sole valid state for `CaptureFrame`.
    QuiescentAwait = 4,
    /// Stackful process blocked in `EndpointRecv(Blocking)` or `EndpointWait`.
    ParkedOnEndpoint = 5,
    /// Administrative stop via `SuspendProcess`; NOT valid for `CaptureFrame`.
    Suspended = 6,
    Faulted = 7,
    Exited = 8,
}

impl ProcessState {
    /// Decode a raw `u32` discriminant (`0..=8`) into a [`ProcessState`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::ShellReserved),
            1 => Some(Self::Constructed),
            2 => Some(Self::Runnable),
            3 => Some(Self::Running),
            4 => Some(Self::QuiescentAwait),
            5 => Some(Self::ParkedOnEndpoint),
            6 => Some(Self::Suspended),
            7 => Some(Self::Faulted),
            8 => Some(Self::Exited),
            _ => None,
        }
    }
}

/// Fixed little-endian byte size of one [`ProcessSnapshotRecord`] (`40` bytes).
pub const PROCESS_SNAPSHOT_WIRE_SIZE: usize = 40;

/// Canonical 40-byte little-endian wire record returned by
/// `OpSelector::QueryProcessTable` (`SENTINEL-SPEC §5.2` Table 5.2d).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProcessSnapshotRecord {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainId,
    pub state: ProcessState,
    pub priority: u32,
    /// `EndpointId.get()` or `0` if none.
    pub entry_endpoint: u64,
}

const _: () = assert!(core::mem::size_of::<ProcessSnapshotRecord>() == PROCESS_SNAPSHOT_WIRE_SIZE);

/// Flags word inside canonical 40-byte [`RecvMeta`] (`SENTINEL-SPEC` Table 5.2e).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct RecvFlags(pub u32);

impl RecvFlags {
    pub const NONE: Self = Self(0);
    pub const TIER_A_INLINE: Self = Self(1 << 0);
    pub const TIER_B_BULK: Self = Self(1 << 1);
    pub const LEASE_ATTACHED: Self = Self(1 << 2);

    const ALL_BITS: u32 = Self::TIER_A_INLINE.0 | Self::TIER_B_BULK.0 | Self::LEASE_ATTACHED.0;

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if (bits & !Self::ALL_BITS) == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[must_use]
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Fixed little-endian byte size of [`RecvMeta`] (`40` bytes exact).
pub const RECV_META_WIRE_SIZE: usize = 40;

/// Sentinel `leased_cap_slot` value in [`RecvMeta`] when no capability/lease
/// was attached to the received IPC message.
pub const RECV_NO_LEASED_SLOT: u32 = u32::MAX;

/// Canonical 40-byte kernel-authenticated envelope metadata written on
/// `OpSelector::EndpointRecv` (`SENTINEL-SPEC` Table 5.2e, `EXEC-MODEL §3.3`,
/// `VFS-SPEC §5.1`, `QA-000`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct RecvMeta {
    pub sender_pid: ProcessId,
    pub sender_domain: DomainId,
    pub sender_epoch: Epoch,
    pub tag: u32,
    pub len: u32,
    pub flags: RecvFlags,
    pub leased_cap_slot: u32,
}

const _: () = assert!(core::mem::size_of::<RecvMeta>() == RECV_META_WIRE_SIZE);

/// Unified collision-free hex sub-selector constants for [`OpSelector::CapInvoke`]
/// (`RSI` register; `SENTINEL-SPEC §5.2` Table 5.2b, `QA-000`).
///
/// All imperative v0.5.0 `MINT_*_CAP` sub-selectors are permanently retired;
/// capability installation executes atomically via `SlotOp::Replace(CapGrantSpec)`.
pub mod cap_invoke {
    // ── Core / Boot / IPC (`0x01..=0x07`) ──
    pub const IMAGE_READ_LEN: u64 = 0x01;
    pub const IMAGE_READ_SLICE: u64 = 0x02;
    pub const POP_KERNEL_EVENT: u64 = 0x03;
    pub const CREATE_ENDPOINT: u64 = 0x04;
    pub const CLOSE_ENDPOINT: u64 = 0x05;
    pub const FIND_BOOT_MODULE: u64 = 0x06;
    pub const FIND_PCI_DEVICE: u64 = 0x07;

    // ── Hardware I/O & Mediated `IoQueue` (`0x10..=0x19`) ──
    pub const IO_MAP_MMIO: u64 = 0x10;
    pub const IO_ALLOC_DMA: u64 = 0x11;
    pub const IO_FREE_DMA: u64 = 0x12;
    pub const IO_BIND_IRQ: u64 = 0x13;
    pub const IO_ACK_IRQ: u64 = 0x14;
    pub const IO_RESET_DEVICE: u64 = 0x15;
    pub const IO_QUEUE_SETUP: u64 = 0x16;
    pub const IO_QUEUE_SUBMIT: u64 = 0x17;
    pub const IO_QUEUE_COMPLETE: u64 = 0x18;
    pub const IO_READ_DEVICE_CFG: u64 = 0x19;

    // ── HTrace Session Control (`0x20..=0x21`) ──
    pub const TRACE_SESSION_CONFIGURE: u64 = 0x20;
    pub const TRACE_SESSION_DRAIN: u64 = 0x21;

    // ── Persistent VFS Mount Verification (`0x25`) ──
    pub const VFS_VERIFY_CLIENT_MOUNT: u64 = 0x25;

    // ── Qualification-Only Controlled Hypervisor Shutdown (`0x30`) ──
    pub const SYSTEM_SHUTDOWN: u64 = 0x30;

    /// Sentinel `rdx` value for [`TRACE_SESSION_CONFIGURE`] that queries the
    /// active session mask without modifying it.
    pub const TRACE_CONFIGURE_QUERY: u64 = u64::MAX;

    /// Fixed little-endian byte size of `TraceSessionStatus` written by
    /// [`TRACE_SESSION_CONFIGURE`] (`HTRACE-SPEC §4.2`).
    pub const TRACE_SESSION_STATUS_WIRE_SIZE: usize = crate::trace::TRACE_SESSION_STATUS_WIRE_SIZE;

    /// Pack `(events_written, missed_clamped)` into the `RAX` return word for
    /// [`TRACE_SESSION_DRAIN`].
    #[inline]
    pub const fn pack_trace_drain_rax(events_written: u32, missed_clamped: u32) -> u64 {
        ((missed_clamped as u64) << 32) | (events_written as u64)
    }

    /// Unpack `(events_written, missed_clamped)` from the `RAX` return word of
    /// [`TRACE_SESSION_DRAIN`].
    #[inline]
    pub const fn unpack_trace_drain_rax(rax: u64) -> (u32, u32) {
        let b = rax.to_le_bytes();
        (
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        )
    }

    /// Pack `(client_slot, required_rights)` into `R8` for [`VFS_VERIFY_CLIENT_MOUNT`]
    /// (`0x25`), keeping `R9` free for the full untruncated 64-bit `VolumeId`
    /// (`VFS-SPEC §5.1`, `QA-031 §1`).
    #[inline]
    pub const fn pack_vfs_verify_r8(
        client_slot: crate::types::CapSlot,
        required_rights: crate::cap::MountRights,
    ) -> u64 {
        (client_slot.0 as u64) | ((required_rights as u64) << 32)
    }

    /// Unpack and fail-closed validate `R8` for [`VFS_VERIFY_CLIENT_MOUNT`] (`0x25`)
    /// (`VFS-SPEC §5.1`, `QA-031 §1`).
    ///
    /// Rejects any non-zero reserved upper bits (`r8 >> 40 != 0`) or undefined
    /// `MountRights` discriminant. Ring 0 subsequently checks `client_slot.is_valid()`.
    #[inline]
    pub const fn unpack_vfs_verify_r8(
        r8: u64,
    ) -> Option<(crate::types::CapSlot, crate::cap::MountRights)> {
        if (r8 >> 40) != 0 {
            return None;
        }
        let b = r8.to_le_bytes();
        let Some(rights) = crate::cap::MountRights::from_u8(b[4]) else {
            return None;
        };
        let slot = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        Some((crate::types::CapSlot(slot), rights))
    }

    pub use crate::trace::{
        TraceNotifyBindOp, pack_trace_notify_bind, unpack_trace_notify_bind,
    };
}

/// Receive mode flag for [`OpSelector::EndpointRecv`] (`SENTINEL-SPEC` Table 5.2a).
#[repr(u64)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum RecvMode {
    NonBlocking = 0,
    Blocking = 1,
}

impl RecvMode {
    /// Decode a raw register flag into a [`RecvMode`].
    #[inline]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::NonBlocking),
            1 => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// Return status code delivered in `RDX` on syscall return (`0..=13`;
/// `SENTINEL-SPEC §5.2` Table 5.2c, `QA-000`).
#[repr(u64)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum SyscallStatus {
    Ok = 0,
    InvalidSelector = 1,
    InvalidCapability = 2,
    StaleEpoch = 3,
    WouldBlock = 4,
    InvalidArgument = 5,
    PermissionDenied = 6,
    OutOfMemory = 7,
    NotFound = 8,
    AlreadyExists = 9,
    CapacityExceeded = 10,
    InvalidState = 11,
    SchemaMismatch = 12,
    IntegrityError = 13,
}

impl SyscallStatus {
    /// Decode a raw `RDX` status word (`0..=13`) into a [`SyscallStatus`].
    #[inline]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::InvalidSelector),
            2 => Some(Self::InvalidCapability),
            3 => Some(Self::StaleEpoch),
            4 => Some(Self::WouldBlock),
            5 => Some(Self::InvalidArgument),
            6 => Some(Self::PermissionDenied),
            7 => Some(Self::OutOfMemory),
            8 => Some(Self::NotFound),
            9 => Some(Self::AlreadyExists),
            10 => Some(Self::CapacityExceeded),
            11 => Some(Self::InvalidState),
            12 => Some(Self::SchemaMismatch),
            13 => Some(Self::IntegrityError),
            _ => None,
        }
    }
}

/// Maximum number of inline `u64` payload arguments in a [`TraceRecord`].
pub const MAX_TRACE_ARGS: usize = 4;

/// Severity level for structured audit tracing (`OpSelector::Trace`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub enum TraceLevel {
    Trace = 0,
    Debug = 1,
    #[default]
    Info = 2,
    Warn = 3,
    Error = 4,
}

impl TraceLevel {
    /// Convert a raw `u32` discriminant into a [`TraceLevel`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Trace),
            1 => Some(Self::Debug),
            2 => Some(Self::Info),
            3 => Some(Self::Warn),
            4 => Some(Self::Error),
            _ => None,
        }
    }
}

/// Fixed-layout, zero-authority structured USDT trace record emitted via
/// [`OpSelector::Trace`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct TraceRecord {
    pub event_id: u32,
    pub level: TraceLevel,
    pub arg_count: u32,
    pub timestamp: u64,
    pub args: [u64; MAX_TRACE_ARGS],
}

impl TraceRecord {
    /// Build a [`TraceRecord`] with up to [`MAX_TRACE_ARGS`] arguments.
    pub fn new(event_id: u32, level: TraceLevel, timestamp: u64, src_args: &[u64]) -> Self {
        let mut args = [0u64; MAX_TRACE_ARGS];
        let count = src_args.len().min(MAX_TRACE_ARGS);
        args[..count].copy_from_slice(&src_args[..count]);
        Self {
            event_id,
            level,
            arg_count: u32::try_from(count).unwrap_or(0),
            timestamp,
            args,
        }
    }

    /// Active argument slice, clamped to [`MAX_TRACE_ARGS`].
    #[inline]
    pub fn args(&self) -> &[u64] {
        let n = (self.arg_count as usize).min(MAX_TRACE_ARGS);
        &self.args[..n]
    }
}

impl PartialEq for TraceRecord {
    fn eq(&self, other: &Self) -> bool {
        self.event_id == other.event_id
            && self.level == other.level
            && self.arg_count == other.arg_count
            && self.timestamp == other.timestamp
            && self.args() == other.args()
    }
}

impl Eq for TraceRecord {}
