//! Lifecycle states, kernel fault/exit events (`FaultKind` `0..=7`,
//! `SentinelFaultEvent`), resource budgets, and topology requests
//! (`SENTINEL-SPEC-v0_6_0.md §5.3.2, §5.6`, `QA-000`).

use crate::types::{CapacityError, Epoch, ModuleId, ProcessId};

/// Maximum number of process members in a [`DefineRestartScopeBuf`].
pub const MAX_SCOPE_MEMBERS: usize = 32;

/// Synthetic fault-injection IPC tag instructing `apps/echo-stackless` to trigger
/// a deliberate `#PF` (`SENTINEL-SPEC §6`, `QA-022 §5`).
///
/// Gated strictly behind `#[cfg(feature = "fault-injection")]`; forbidden in
/// default features and production release builds.
#[cfg(feature = "fault-injection")]
pub const ECHO_FAULT_TAG: u32 = 0xE0FF;

/// Synthetic fault-injection IPC tag instructing `services/sentinel-core` to
/// trigger a deliberate Core `#PF` for live `CoreRecovery` qualification
/// (`SENTINEL-SPEC §6`, `QA-022 §5`).
///
/// Gated strictly behind `#[cfg(feature = "fault-injection")]`; forbidden in
/// default features and production release builds.
#[cfg(feature = "fault-injection")]
pub const CORE_FAULT_TRIGGER_TAG: u32 = 0xC0FF;

/// Lifecycle state of a topology node owned and advanced solely by
/// Sentinel-Core (`SENTINEL-SPEC §4.1`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum LifecycleState {
    Loading = 0,
    Parsing = 1,
    Validated = 2,
    Constructed = 3,
    Active = 4,
    Running = 5,
    Crashed = 6,
    Restarting = 7,
    Dead = 8,
}

impl LifecycleState {
    /// Decode a `u32` discriminant into a [`LifecycleState`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Loading),
            1 => Some(Self::Parsing),
            2 => Some(Self::Validated),
            3 => Some(Self::Constructed),
            4 => Some(Self::Active),
            5 => Some(Self::Running),
            6 => Some(Self::Crashed),
            7 => Some(Self::Restarting),
            8 => Some(Self::Dead),
            _ => None,
        }
    }
}

/// Typed relationship kind between Sentinel-Core topology nodes.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum EdgeKind {
    Link = 0,
    Monitor = 1,
    DependsOn = 2,
    MemberOf = 3,
    Observes = 4,
}

impl EdgeKind {
    /// Decode a `u32` discriminant into an [`EdgeKind`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Link),
            1 => Some(Self::Monitor),
            2 => Some(Self::DependsOn),
            3 => Some(Self::MemberOf),
            4 => Some(Self::Observes),
            _ => None,
        }
    }
}

/// Precise hardware, capability, watchdog, or IOMMU fault classification
/// (`0..=7`; `SENTINEL-SPEC §5.6`, `QA-000`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum FaultKind {
    PageFault = 0,
    IllegalInstruction = 1,
    CapabilityViolation = 2,
    EndpointFault = 3,
    /// Stackless `poll_step` exceeded `ResourceBudget.poll_quota_tsc` without calling `PollPark`.
    PollTimeout = 4,
    ArithmeticTrap = 5,
    GeneralProtection = 6,
    /// Hardware IOMMU (`VT-d`/`AMD-Vi`/`virtio-iommu`) blocked an illegal DMA/MSI transaction.
    DmaViolation = 7,
}

impl FaultKind {
    /// Decode a `u32` discriminant (`0..=7`) into a [`FaultKind`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::PageFault),
            1 => Some(Self::IllegalInstruction),
            2 => Some(Self::CapabilityViolation),
            3 => Some(Self::EndpointFault),
            4 => Some(Self::PollTimeout),
            5 => Some(Self::ArithmeticTrap),
            6 => Some(Self::GeneralProtection),
            7 => Some(Self::DmaViolation),
            _ => None,
        }
    }
}

/// Fact-only fault notification emitted by the kernel to Sentinel-Core
/// (`SENTINEL-SPEC §5.6`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct FaultNotification {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub fault: FaultKind,
    pub instruction_pointer: u64,
    pub timestamp: u64,
}

/// Process termination notification emitted by the kernel (`SENTINEL-SPEC §5.6`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ProcessExit {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub exit_code: i32,
}

/// Latched notification delivered first to reborn `SupervisorCore` after a Core
/// fault triggers Ring-0 `CoreRecovery` (`SENTINEL-SPEC §4.3.1, §5.6`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SentinelFaultEvent {
    pub fault: FaultKind,
    pub faulted_core_epoch: Epoch,
    pub new_core_epoch: Epoch,
    pub recovery_seq: u32,
}

/// Asynchronous event delivered from the kernel to Sentinel-Core (`SENTINEL-SPEC §5.6`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum KernelEvent {
    Fault(FaultNotification),
    ProcessExited(ProcessExit),
    SentinelFault(SentinelFaultEvent),
}

/// Policy-chosen resource envelope for a process (`SENTINEL-SPEC §5.3.2`).
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct ResourceBudget {
    /// Sizes the constructor-synthesized `HEAP`/arena region.
    pub arena_bytes: u64,
    /// Must be `0` for stackless; page-aligned `> 0` for stackful.
    pub stack_bytes: u64,
    /// Upper bound on synthesized + mapped regions (`<= MAX_REGIONS`).
    pub max_regions: u32,
    /// Max TSC cycles per stackless poll burst (`0` -> kernel default `2_000_000`).
    pub poll_quota_tsc: u32,
}

/// Advisory scheduler placement hint.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct PlacementHint {
    pub preferred_core: Option<u32>,
}

/// Client request asking Sentinel to admit and start a program by verified
/// boot [`ModuleId`] (slot-pure; `Capability(u128)` deleted).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct StartProgram {
    pub module_id: ModuleId,
    pub budget: ResourceBudget,
    pub placement: PlacementHint,
}

/// Proposal to link two processes in the topology graph.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct LinkProcesses {
    pub a: ProcessId,
    pub b: ProcessId,
}

/// Proposal for `observer` to monitor `target`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MonitorProcess {
    pub observer: ProcessId,
    pub target: ProcessId,
}

/// Fixed-capacity, copy-only restart scope definition using `Option<ProcessId>`
/// (zero sentinel `ProcessId(0)` unrepresentable).
#[derive(Copy, Clone, Debug)]
pub struct DefineRestartScopeBuf {
    pub members: [Option<ProcessId>; MAX_SCOPE_MEMBERS],
    pub count: u32,
    pub scope_id: u64,
}

impl DefineRestartScopeBuf {
    /// Construct an empty restart scope with the given `scope_id`.
    #[inline]
    pub const fn new(scope_id: u64) -> Self {
        Self {
            members: [None; MAX_SCOPE_MEMBERS],
            count: 0,
            scope_id,
        }
    }

    /// Append a member process ID to this restart scope.
    pub fn push_member(&mut self, pid: ProcessId) -> Result<(), CapacityError> {
        let idx = self.count as usize;
        if idx >= MAX_SCOPE_MEMBERS {
            return Err(CapacityError);
        }
        self.members[idx] = Some(pid);
        self.count += 1;
        Ok(())
    }

    /// Active member slice, clamped to [`MAX_SCOPE_MEMBERS`].
    #[inline]
    pub fn members(&self) -> &[Option<ProcessId>] {
        let n = (self.count as usize).min(MAX_SCOPE_MEMBERS);
        &self.members[..n]
    }

    /// Strictly checked active member slice; returns `None` if `count` exceeds
    /// [`MAX_SCOPE_MEMBERS`].
    #[inline]
    pub fn try_members(&self) -> Option<&[Option<ProcessId>]> {
        let n = self.count as usize;
        if n <= MAX_SCOPE_MEMBERS {
            Some(&self.members[..n])
        } else {
            None
        }
    }
}

impl PartialEq for DefineRestartScopeBuf {
    fn eq(&self, other: &Self) -> bool {
        self.scope_id == other.scope_id
            && self.count == other.count
            && self.members() == other.members()
    }
}

impl Eq for DefineRestartScopeBuf {}

/// Topology graph configuration request (purely structural links, monitors, and scopes).
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum TopologyRequest {
    LinkProcesses(LinkProcesses),
    MonitorProcess(MonitorProcess),
    DefineRestartScope(DefineRestartScopeBuf),
}
