//! Syscall invocation convention, operation selectors, capability register-pair
//! marshalling, and structured trace records.
//!
//! Implements SENTINEL-SPEC v0.5.0 §4.4 and §5.3.1:
//! - Operation selector in `RAX`
//! - Arguments in `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9` (`R10` substitutes for `RCX`)
//! - Return value in `RAX`, return status in `RDX`
//! - `Capability(u128)` marshalled as `(lo, hi)` register pair (`CapPair`)

use crate::types::{Capability, DomainId, Epoch, ProcessId};

/// Operation selector passed in `RAX` across the `syscall` boundary
/// (SENTINEL §5.3.1).
///
/// Unprivileged selectors occupy `0x0000..0x00FF`; privileged Sentinel-Core
/// primitive selectors occupy `0x0100..`.
#[repr(u64)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum OpSelector {
    // ── Unprivileged application & Rune bound-native operations ──
    EndpointSend = 0,
    EndpointRecv = 1,
    CapInvoke = 2,
    Trace = 3,
    Yield = 4,

    // ── Privileged Sentinel-Core primitive operations ──
    CreateProcess = 0x100,
    ConstructAddressSpace = 0x101,
    ActivateProcess = 0x102,
    SuspendProcess = 0x103,
    DestroyProcess = 0x104,
    RebindCapabilities = 0x105,
    /// Read-only live process table snapshot for Core recovery reconciliation (`CAP_OBSERVE`).
    QueryProcessTable = 0x106,
    /// Capture a quiescent stackless process's live `Frame` bytes (`CAP_OBSERVE | CAP_PROC_LIFECYCLE`).
    CaptureFrame = 0x107,
}

impl OpSelector {
    /// Decode a raw `RAX` register value into a known [`OpSelector`].
    #[inline]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::EndpointSend),
            1 => Some(Self::EndpointRecv),
            2 => Some(Self::CapInvoke),
            3 => Some(Self::Trace),
            4 => Some(Self::Yield),
            0x100 => Some(Self::CreateProcess),
            0x101 => Some(Self::ConstructAddressSpace),
            0x102 => Some(Self::ActivateProcess),
            0x103 => Some(Self::SuspendProcess),
            0x104 => Some(Self::DestroyProcess),
            0x105 => Some(Self::RebindCapabilities),
            0x106 => Some(Self::QueryProcessTable),
            0x107 => Some(Self::CaptureFrame),
            _ => None,
        }
    }

    /// Returns `true` if this selector belongs to the privileged Sentinel-Core
    /// primitive surface.
    #[inline]
    pub const fn is_privileged(self) -> bool {
        (self as u64) >= 0x100
    }
}

/// Fixed little-endian byte size of one [`ProcessSnapshotRecord`] written by
/// `OpSelector::QueryProcessTable` (`pid, epoch, domain, state_u32, prio_u32, entry_ep_u64`).
pub const PROCESS_SNAPSHOT_WIRE_SIZE: usize = 40;

/// Canonical 40-byte little-endian wire record returned by
/// `OpSelector::QueryProcessTable` (`SENTINEL §6.3`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProcessSnapshotRecord {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain: DomainId,
    pub state: u32,
    pub priority: u32,
    pub entry_endpoint: u64,
}

/// Sub-selector constants for [`OpSelector::CapInvoke`] (`RSI` register).
pub mod cap_invoke {
    /// Return byte length of the boot module authorized by `CapClass::IMAGE_READ`.
    pub const IMAGE_READ_LEN: u64 = 1;
    /// Copy a slice of an immutable boot module (`rdx = offset, r10 = dst_ptr, r8 = len`).
    pub const IMAGE_READ_SLICE: u64 = 2;
    /// Pop and wire-encode the next `KernelEvent` (`CapClass::OBSERVE`; `rdx = dst_ptr, r10 = cap`).
    pub const POP_KERNEL_EVENT: u64 = 3;
    /// Create a domain-scoped or bridged IPC endpoint (`CapClass::SENTINEL_CORE`;
    /// `rdx = ep_id, r10 = domain_id, r8 = peer_domain_or_zero`).
    pub const CREATE_ENDPOINT: u64 = 4;
    /// Mint a `CapClass::IMAGE_READ` cap into a target process's CSpace (`CapClass::SENTINEL_CORE`;
    /// `rdx = target_pid, r10 = target_epoch, r8 = module_id`).
    pub const MINT_IMAGE_CAP: u64 = 5;
    /// Mint an endpoint Send/Recv cap into a target process's CSpace (`CapClass::SENTINEL_CORE`;
    /// `rdx = target_pid, r10 = ep_id, r8 = perms_bits (1=Send, 2=Recv, 3=Both), r9 = target_epoch`).
    pub const MINT_ENDPOINT_CAP: u64 = 6;
    /// Close an IPC endpoint and reclaim any unread Tier-B bulk frames (`CapClass::SENTINEL_CORE`;
    /// `rdx = ep_id`).
    pub const CLOSE_ENDPOINT: u64 = 7;
    /// Look up a BLAKE3-verified boot module ID by exact UTF-8 name (`CapClass::OBSERVE`;
    /// `rdx = name_ptr, r10 = name_len`).
    pub const FIND_BOOT_MODULE: u64 = 8;
    /// Mint a `CSpaceEntry::device_io` capability into a target driver's CSpace
    /// (`CapClass::SENTINEL_CORE`; `rdx = target_pid, r10 = target_epoch, r8 = device_id, r9 = io_rights_bits`).
    pub const MINT_DEVICE_IO_CAP: u64 = 9;
    /// Map a verified PCIe MMIO BAR into the calling driver's isolated Ring-3 CR3
    /// (`IoClass::MMIO`; `rdx = info_dst_ptr, r10 = info_dst_cap`).
    pub const IO_MAP_MMIO: u64 = 10;
    /// Allocate and map a zeroed 4 KiB physical DMA frame into the calling driver's
    /// isolated Ring-3 CR3 (`IoClass::DMA`; `rdx = out_info_ptr, r10 = out_info_cap, r8 = num_pages`).
    pub const IO_ALLOC_DMA: u64 = 11;
    /// Mint a `CSpaceEntry::trace` capability into a target process's CSpace
    /// (`CapClass::SENTINEL_CORE`; `rdx = target_pid, r10 = target_epoch, r8 = scope_subject, r9 = trace_rights_bits`).
    pub const MINT_TRACE_CAP: u64 = 12;
    /// Enable, disable, or query global Ring-0 static HTrace probe providers
    /// (`TraceClass::CONFIGURE` + `TraceScope::System`; `rdx = new_provider_mask` or `TRACE_CONFIGURE_QUERY`,
    /// optional `r10 = out_status_ptr, r8 = out_status_cap`; returns active 32-bit mask in `RAX`).
    pub const TRACE_CONFIGURE: u64 = 13;
    /// Drain scope-confined 64-byte `ProbeEvent` wire records across online CPUs into Ring 3
    /// (`TraceClass::READ_RING`; `rdx = dst_ptr, r10 = dst_cap_bytes, r8 = max_events (0 = buffer cap),
    /// optional r9 = out_missed_ptr`; returns `(missed_clamped_u32 << 32) | events_written_u32` in `RAX`).
    pub const TRACE_DRAIN: u64 = 14;

    /// Sentinel `rdx` value for [`TRACE_CONFIGURE`] that queries the active mask without modifying it.
    pub const TRACE_CONFIGURE_QUERY: u64 = u64::MAX;

    /// Fixed little-endian byte size of the optional `TraceStatus` record written by [`TRACE_CONFIGURE`].
    pub const TRACE_STATUS_WIRE_SIZE: usize = 24;

    /// Pack `(events_written, missed_clamped)` into the `RAX` return word for [`TRACE_DRAIN`].
    #[inline]
    pub const fn pack_trace_drain_rax(events_written: u32, missed_clamped: u32) -> u64 {
        ((missed_clamped as u64) << 32) | (events_written as u64)
    }

    /// Unpack `(events_written, missed_clamped)` from the `RAX` return word of [`TRACE_DRAIN`].
    #[inline]
    pub const fn unpack_trace_drain_rax(rax: u64) -> (u32, u32) {
        (rax as u32, (rax >> 32) as u32)
    }
}

/// Receive mode flag for [`OpSelector::EndpointRecv`] (SENTINEL §5.3.1,
/// EXEC-MODEL §5.5).
///
/// The receive primitive is a single selector parameterized by this mode so
/// `halos-rt` can expose both blocking (stackful) and `Future`-based
/// (stackless) receives over one syscall trampoline.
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

/// Return status code delivered in `RDX` on syscall return (SENTINEL §5.3.1).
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
}

impl SyscallStatus {
    /// Decode a raw `RDX` status word into a [`SyscallStatus`].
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
            _ => None,
        }
    }
}

/// Two-register marshalling layout for a 128-bit [`Capability`] (SENTINEL §5.3.1).
///
/// Marshalled low 64 bits first, then high 64 bits, consuming two consecutive
/// integer argument registers without spilling to memory.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct CapPair {
    pub lo: u64,
    pub hi: u64,
}

impl From<Capability> for CapPair {
    #[inline]
    fn from(cap: Capability) -> Self {
        cap.to_reg_pair()
    }
}

impl From<CapPair> for Capability {
    #[inline]
    fn from(pair: CapPair) -> Self {
        Capability::from_reg_pair(pair)
    }
}

/// Maximum number of inline `u64` payload arguments in a [`TraceRecord`].
pub const MAX_TRACE_ARGS: usize = 4;

/// Severity level for structured audit tracing (SENTINEL §4.4).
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

/// Fixed-layout, zero-authority structured trace record emitted via
/// [`OpSelector::Trace`] and the Rune bound-native `trace` function
/// (SENTINEL §4.4).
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
    ///
    /// Excess arguments beyond [`MAX_TRACE_ARGS`] are truncated.
    pub fn new(event_id: u32, level: TraceLevel, timestamp: u64, src_args: &[u64]) -> Self {
        let mut args = [0u64; MAX_TRACE_ARGS];
        let count = src_args.len().min(MAX_TRACE_ARGS);
        args[..count].copy_from_slice(&src_args[..count]);
        Self {
            event_id,
            level,
            arg_count: count as u32,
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
