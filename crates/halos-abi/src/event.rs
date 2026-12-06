//! Lifecycle states, kernel fault/exit events, resource budgets, and
//! Sentinel Logic ↔ Core topology requests.
//!
//! Implements SENTINEL-SPEC v0.5.0 §4.1, §5.5, and §6.3.

use crate::types::{Capability, CapacityError, Epoch, ProcessId};

/// Maximum number of process members in a [`DefineRestartScopeBuf`].
pub const MAX_SCOPE_MEMBERS: usize = 32;

/// Lifecycle state of a topology node owned and advanced solely by
/// Sentinel-Core (SENTINEL §4.1).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum LifecycleState {
    /// Node inserted into the topology; image not yet parsed.
    Loading = 0,
    /// `ParseImage` outstanding at Berth.
    Parsing = 1,
    /// Manifest returned and validated by Core; not yet constructed.
    Validated = 2,
    /// `ConstructAddressSpace` committed; not yet activated.
    Constructed = 3,
    /// `ActivateProcess` issued; admitted to the scheduler.
    Active = 4,
    /// Executing, or schedulably suspended at an await point.
    Running = 5,
    /// Fault reported; process stopped and address space preserved.
    Crashed = 6,
    /// Teardown plus reconstruction under a fresh epoch is in flight.
    Restarting = 7,
    /// Destroyed; all regions reclaimed.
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

/// Typed relationship kind between Sentinel-Core topology nodes (SENTINEL §4.1).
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

/// Precise hardware or capability fault classification reported by the kernel
/// (SENTINEL §6.3).
///
/// There is intentionally no catch-all "unknown" variant.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum FaultKind {
    PageFault = 0,
    IllegalInstruction = 1,
    CapabilityViolation = 2,
    EndpointFault = 3,
}

impl FaultKind {
    /// Decode a `u32` discriminant into a [`FaultKind`].
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::PageFault),
            1 => Some(Self::IllegalInstruction),
            2 => Some(Self::CapabilityViolation),
            3 => Some(Self::EndpointFault),
            _ => None,
        }
    }
}

/// Fact-only fault notification emitted by the kernel to Sentinel-Core
/// (SENTINEL §6.3).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct FaultNotification {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub fault: FaultKind,
    pub instruction_pointer: u64,
    pub timestamp: u64,
}

/// Process termination notification emitted by the kernel (SENTINEL §6.3).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ProcessExit {
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub exit_code: i32,
}

/// Notification emitted when Sentinel-Core itself faults, triggering the
/// kernel's Core-recovery primitive (SENTINEL §6.3).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SentinelFaultEvent {
    pub fault: FaultKind,
    pub core_epoch: Epoch,
}

/// Asynchronous event delivered from the kernel to Sentinel-Core
/// (SENTINEL §6.3).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum KernelEvent {
    Fault(FaultNotification),
    ProcessExited(ProcessExit),
    SentinelFault(SentinelFaultEvent),
}

/// Policy-chosen resource envelope for a process (SENTINEL §5.5).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct ResourceBudget {
    /// Sizes the constructor-synthesized `HEAP`/arena region.
    pub arena_bytes: u64,
    /// Process-stack size for stackful arms; ignored for stackless arms.
    pub stack_bytes: u64,
    /// Upper bound on synthesized + mapped regions; must be `<= MAX_REGIONS`.
    pub max_regions: u32,
}

/// Advisory scheduler placement hint (SENTINEL §5.5).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct PlacementHint {
    pub preferred_core: Option<u32>,
}

/// Client request asking Sentinel to admit and start a program (SENTINEL §5.5).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct StartProgram {
    pub image: Capability,
    pub budget: ResourceBudget,
    pub placement: PlacementHint,
}

/// Proposal to link two processes in the topology graph (SENTINEL §5.5).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct LinkProcesses {
    pub a: ProcessId,
    pub b: ProcessId,
}

/// Proposal for `observer` to monitor `target` (SENTINEL §5.5).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct MonitorProcess {
    pub observer: ProcessId,
    pub target: ProcessId,
}

/// Fixed-capacity, copy-only restart scope definition (SENTINEL §5.5, §5.6.1).
#[derive(Copy, Clone, Debug)]
pub struct DefineRestartScopeBuf {
    pub members: [ProcessId; MAX_SCOPE_MEMBERS],
    pub count: u32,
    pub scope_id: u64,
}

impl DefineRestartScopeBuf {
    /// Construct an empty restart scope with the given `scope_id`.
    #[inline]
    pub const fn new(scope_id: u64) -> Self {
        Self {
            members: [ProcessId(0); MAX_SCOPE_MEMBERS],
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
        self.members[idx] = pid;
        self.count += 1;
        Ok(())
    }

    /// Active member slice, clamped to [`MAX_SCOPE_MEMBERS`].
    #[inline]
    pub fn members(&self) -> &[ProcessId] {
        let n = (self.count as usize).min(MAX_SCOPE_MEMBERS);
        &self.members[..n]
    }

    /// Strictly checked active member slice; returns `None` if `count` exceeds
    /// [`MAX_SCOPE_MEMBERS`].
    #[inline]
    pub fn try_members(&self) -> Option<&[ProcessId]> {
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

/// Proposal from Sentinel-Logic asking Core to restart `target` (SENTINEL §5.5).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ProposeRestart {
    pub target: ProcessId,
    /// Opaque to Core; meaningful to Logic.
    pub reason_hint: u32,
}

/// Proposal from Sentinel-Logic asking Core to tear down `target` (SENTINEL §5.5).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ProposeTeardown {
    pub target: ProcessId,
    /// Opaque to Core; meaningful to Logic.
    pub reason_hint: u32,
}

/// Logic-to-Core supervision proposal (SENTINEL §5.5).
///
/// Inline fixed-capacity buffers are mandated by the zero-pointer `#![no_std]`
/// wire discipline (SENTINEL §5.6.1).
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum TopologyRequest {
    LinkProcesses(LinkProcesses),
    MonitorProcess(MonitorProcess),
    DefineRestartScope(DefineRestartScopeBuf),
    ProposeRestart(ProposeRestart),
    ProposeTeardown(ProposeTeardown),
}
