//! Core <-> Sentinel-Logic IPC wire protocol (`SENTINEL-SPEC-v0_6_0.md §4.2, §6`).
//!
//! Uses `NonZeroU64` identity types (`ProcessId`, `Epoch`, `Option<GroupId>`)
//! and gates synthetic fault-injection tags behind `#[cfg(feature = "fault-injection")]`.

use crate::cap::SlotMutation;
use crate::event::{PlacementHint, ResourceBudget};
use crate::types::{CapSlot, CapacityError, DomainId, Epoch, GroupId, ModuleId, ProcessId};
use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

// ── Core <-> Sentinel-Logic IPC message tags ──

/// IPC tag: Core -> Logic request to load a `HRNEUNIT` policy via `IMAGE_READ`.
pub const LOGIC_LOAD_UNIT_TAG: u32 = 0xD001;
/// IPC tag: Logic -> Core reply to [`LOGIC_LOAD_UNIT_TAG`].
pub const LOGIC_LOAD_REPLY_TAG: u32 = 0xD002;
/// IPC tag: Core -> Logic policy evaluation request (`on_event`).
pub const LOGIC_POLICY_EVENT_TAG: u32 = 0xD003;
/// IPC tag: Logic -> Core reply carrying unified v0.6.0 [`TopologyActionBatch`] (`SENTINEL-SPEC §4.2`).
pub const LOGIC_ACTION_REPLY_TAG: u32 = 0xD004;

/// Gated strictly behind `#[cfg(feature = "fault-injection")]`; forbidden in
/// default features and production release builds (`SENTINEL-SPEC §6`).
#[cfg(feature = "fault-injection")]
pub const LOGIC_FAULT_TRIGGER_TAG: u32 = 0xD0FF;

// ── Policy event kinds ──

pub const EVENT_KIND_FAULT: u32 = 1;
pub const EVENT_KIND_EXIT: u32 = 2;
pub const EVENT_KIND_START: u32 = 3;
pub const EVENT_KIND_TICK: u32 = 4;
pub const EVENT_KIND_PARSE_FAILED: u32 = 5;
pub const EVENT_KIND_CORE_RECOVERED: u32 = 6;

/// Execution status reported by Sentinel-Logic (`SENTINEL-SPEC §4.2`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum LogicVmStatus {
    #[default]
    Ok = 0,
    FuelExhausted = 1,
    NoUnit = 2,
    EffectsOverflow = 3,
    TrapError = 4,
}

impl LogicVmStatus {
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::FuelExhausted),
            2 => Some(Self::NoUnit),
            3 => Some(Self::EffectsOverflow),
            4 => Some(Self::TrapError),
            _ => None,
        }
    }
}

/// Core -> Logic request to load a `HRNEUNIT` v2 policy image from `CSpace` `unit_cap_slot`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct LogicLoadReq {
    pub unit_cap_slot: CapSlot,
}

/// Logic -> Core response to [`LogicLoadReq`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct LogicLoadReply {
    pub status: u32,
    pub unit_len: u32,
    pub global_slots: u32,
}

/// Core -> Logic policy evaluation request (`on_event(event)` with `fuel` budget).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct LogicPolicyReq {
    pub event: PolicyEvent,
    pub fuel: u32,
}

// ── Canonical WireCodec implementations ──

impl WireCodec for LogicVmStatus {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        Self::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

impl WireCodec for LogicLoadReq {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.unit_cap_slot.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            unit_cap_slot: CapSlot::decode(r)?,
        })
    }
}

impl WireCodec for LogicLoadReply {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.status)?;
        w.write_u32(self.unit_len)?;
        w.write_u32(self.global_slots)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            status: r.read_u32()?,
            unit_len: r.read_u32()?,
            global_slots: r.read_u32()?,
        })
    }
}

impl WireCodec for LogicPolicyReq {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.event.encode(w)?;
        w.write_u32(self.fuel)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            event: PolicyEvent::decode(r)?,
            fuel: r.read_u32()?,
        })
    }
}

// ── v0.6.0 Unified Mechanism/Policy Wire Protocol (`SENTINEL-SPEC §4.2`, `QA-018`) ──

/// Maximum ordered group member PIDs carried inline in [`PolicyEvent`] (`SENTINEL-SPEC §4.2`).
pub const MAX_GROUP_MEMBERS: usize = 32;

/// Maximum atomic topology actions in one [`TopologyActionBatch`] (`SENTINEL-SPEC §4.2`).
pub const MAX_TOPOLOGY_ACTIONS: usize = 16;

/// Maximum slot mutations in one [`TopologyAction::RebindSlots`] (`SENTINEL-SPEC §4.2`).
pub const MAX_REBIND_MUTATIONS: usize = 8;

/// Typed supervision fact event kind (`SENTINEL-SPEC §4.2`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum PolicyEventKind {
    Fault = 1,
    Exit = 2,
    Start = 3,
    Tick = 4,
    ParseFailed = 5,
    CoreRecovered = 6,
}

impl PolicyEventKind {
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Fault),
            2 => Some(Self::Exit),
            3 => Some(Self::Start),
            4 => Some(Self::Tick),
            5 => Some(Self::ParseFailed),
            6 => Some(Self::CoreRecovered),
            _ => None,
        }
    }
}

/// Fact-only v0.6.0 supervision event delivered by Sentinel-Core to
/// Sentinel-Logic (`SENTINEL-SPEC §4.2`, `QA-018`).
#[derive(Copy, Clone, Debug)]
pub struct PolicyEvent {
    pub kind: PolicyEventKind,
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub domain_id: DomainId,
    pub group_id: Option<GroupId>,
    pub reason_code: u32,
    pub timestamp_tsc: u64,
    pub group_member_count: u32,
    pub group_members: [Option<ProcessId>; MAX_GROUP_MEMBERS],
}

impl PolicyEvent {
    /// Construct a [`PolicyEvent`] with an initially empty `group_members` list;
    /// chain [`Self::with_group_members`] to attach ordered group member PIDs.
    #[inline]
    pub const fn new(
        kind: PolicyEventKind,
        pid: ProcessId,
        epoch: Epoch,
        domain_id: DomainId,
        group_id: Option<GroupId>,
        reason_code: u32,
        timestamp_tsc: u64,
    ) -> Self {
        Self {
            kind,
            pid,
            epoch,
            domain_id,
            group_id,
            reason_code,
            timestamp_tsc,
            group_member_count: 0,
            group_members: [None; MAX_GROUP_MEMBERS],
        }
    }

    /// Attach up to [`MAX_GROUP_MEMBERS`] ordered group member PIDs.
    pub fn with_group_members(mut self, members: &[ProcessId]) -> Result<Self, CapacityError> {
        if members.len() > MAX_GROUP_MEMBERS {
            return Err(CapacityError);
        }
        self.group_members = [None; MAX_GROUP_MEMBERS];
        for (dst, &member) in self.group_members.iter_mut().zip(members.iter()) {
            *dst = Some(member);
        }
        self.group_member_count = u32::try_from(members.len()).map_err(|_| CapacityError)?;
        Ok(self)
    }

    /// Active slice of ordered group members, clamped to [`MAX_GROUP_MEMBERS`].
    #[inline]
    pub fn group_members(&self) -> &[Option<ProcessId>] {
        let n = (self.group_member_count as usize).min(MAX_GROUP_MEMBERS);
        &self.group_members[..n]
    }
}

impl PartialEq for PolicyEvent {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.pid == other.pid
            && self.epoch == other.epoch
            && self.domain_id == other.domain_id
            && self.group_id == other.group_id
            && self.reason_code == other.reason_code
            && self.timestamp_tsc == other.timestamp_tsc
            && self.group_member_count == other.group_member_count
            && self.group_members() == other.group_members()
    }
}

impl Eq for PolicyEvent {}

/// Restart mode requested by [`TopologyAction::RestartProcess`] (`SENTINEL-SPEC §4.2`).
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum RestartMode {
    /// Provision a fresh address space from state 0 / entry point.
    #[default]
    Cold = 0,
    /// Rehydrate from the last captured `QuiescentAwait` frame if available; else `Cold`.
    RehydrateIfAvailable = 1,
}

impl RestartMode {
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Cold),
            1 => Some(Self::RehydrateIfAvailable),
            _ => None,
        }
    }
}

/// Single mechanism-level action proposed by Sentinel-Logic (`SENTINEL-SPEC §4.2`).
#[derive(Copy, Clone, Debug)]
pub enum TopologyAction {
    RestartProcess {
        target: ProcessId,
        mode: RestartMode,
        reason_hint: u32,
    },
    TeardownProcess {
        target: ProcessId,
        reason_hint: u32,
    },
    StartProgram {
        module_id: ModuleId,
        domain_id: DomainId,
        group_id: Option<GroupId>,
        budget: ResourceBudget,
        placement: PlacementHint,
    },
    RebindSlots {
        target: ProcessId,
        mutation_count: u32,
        mutations: [SlotMutation; MAX_REBIND_MUTATIONS],
    },
}

impl PartialEq for TopologyAction {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::RestartProcess {
                    target: t1,
                    mode: m1,
                    reason_hint: r1,
                },
                Self::RestartProcess {
                    target: t2,
                    mode: m2,
                    reason_hint: r2,
                },
            ) => t1 == t2 && m1 == m2 && r1 == r2,
            (
                Self::TeardownProcess {
                    target: t1,
                    reason_hint: r1,
                },
                Self::TeardownProcess {
                    target: t2,
                    reason_hint: r2,
                },
            ) => t1 == t2 && r1 == r2,
            (
                Self::StartProgram {
                    module_id: m1,
                    domain_id: d1,
                    group_id: g1,
                    budget: b1,
                    placement: p1,
                },
                Self::StartProgram {
                    module_id: m2,
                    domain_id: d2,
                    group_id: g2,
                    budget: b2,
                    placement: p2,
                },
            ) => m1 == m2 && d1 == d2 && g1 == g2 && b1 == b2 && p1 == p2,
            (
                Self::RebindSlots {
                    target: t1,
                    mutation_count: c1,
                    mutations: m1,
                },
                Self::RebindSlots {
                    target: t2,
                    mutation_count: c2,
                    mutations: m2,
                },
            ) => {
                let n1 = (*c1 as usize).min(MAX_REBIND_MUTATIONS);
                let n2 = (*c2 as usize).min(MAX_REBIND_MUTATIONS);
                t1 == t2 && c1 == c2 && m1[..n1] == m2[..n2]
            }
            _ => false,
        }
    }
}

impl Eq for TopologyAction {}

/// Unified atomic output of Sentinel-Logic (`SENTINEL-SPEC §4.2`, `QA-018`).
#[derive(Copy, Clone, Debug)]
pub struct TopologyActionBatch {
    pub action_count: u32,
    pub actions: [Option<TopologyAction>; MAX_TOPOLOGY_ACTIONS],
}

impl TopologyActionBatch {
    /// Construct an empty action batch (no-op / ignore).
    #[inline]
    pub const fn empty() -> Self {
        Self {
            action_count: 0,
            actions: [None; MAX_TOPOLOGY_ACTIONS],
        }
    }

    /// Append one [`TopologyAction`] to this batch.
    pub fn push(&mut self, action: TopologyAction) -> Result<(), CapacityError> {
        let idx = self.action_count as usize;
        if idx >= MAX_TOPOLOGY_ACTIONS {
            return Err(CapacityError);
        }
        self.actions[idx] = Some(action);
        self.action_count += 1;
        Ok(())
    }

    /// Active slice of queued actions, clamped to [`MAX_TOPOLOGY_ACTIONS`].
    #[inline]
    pub fn actions(&self) -> &[Option<TopologyAction>] {
        let n = (self.action_count as usize).min(MAX_TOPOLOGY_ACTIONS);
        &self.actions[..n]
    }

    /// Number of queued actions.
    #[inline]
    pub const fn len(&self) -> usize {
        self.action_count as usize
    }

    /// Returns `true` if the batch contains zero actions.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.action_count == 0
    }
}

impl Default for TopologyActionBatch {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl PartialEq for TopologyActionBatch {
    fn eq(&self, other: &Self) -> bool {
        self.action_count == other.action_count && self.actions() == other.actions()
    }
}

impl Eq for TopologyActionBatch {}

/// Unified v0.6.0 Logic -> Core policy evaluation response (`SENTINEL-SPEC §4.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct LogicActionReply {
    pub vm_status: LogicVmStatus,
    pub fuel_remaining: u32,
    pub batch: TopologyActionBatch,
}

impl WireCodec for PolicyEventKind {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        Self::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

impl WireCodec for PolicyEvent {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.kind.encode(w)?;
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        self.domain_id.encode(w)?;
        w.write_option(&self.group_id)?;
        w.write_u32(self.reason_code)?;
        w.write_u64(self.timestamp_tsc)?;
        let count = self.group_member_count as usize;
        if count > MAX_GROUP_MEMBERS {
            return Err(WireError::CountExceedsMax {
                count: self.group_member_count,
                max: u32::try_from(MAX_GROUP_MEMBERS).unwrap_or(u32::MAX),
            });
        }
        w.write_u32(self.group_member_count)?;
        for slot in &self.group_members[..count] {
            let member = slot.ok_or(WireError::ZeroSentinelForbidden)?;
            member.encode(w)?;
        }
        Ok(())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let kind = PolicyEventKind::decode(r)?;
        let pid = ProcessId::decode(r)?;
        let epoch = Epoch::decode(r)?;
        let domain_id = DomainId::decode(r)?;
        let group_id = r.read_option()?;
        let reason_code = r.read_u32()?;
        let timestamp_tsc = r.read_u64()?;
        let group_member_count = r.read_count(MAX_GROUP_MEMBERS)?;
        let mut group_members = [None; MAX_GROUP_MEMBERS];
        for slot in group_members.iter_mut().take(group_member_count as usize) {
            *slot = Some(ProcessId::decode(r)?);
        }
        Ok(Self {
            kind,
            pid,
            epoch,
            domain_id,
            group_id,
            reason_code,
            timestamp_tsc,
            group_member_count,
            group_members,
        })
    }
}

impl WireCodec for RestartMode {
    #[inline]
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    #[inline]
    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        Self::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

impl WireCodec for TopologyAction {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match self {
            Self::RestartProcess {
                target,
                mode,
                reason_hint,
            } => {
                w.write_u32(0)?;
                target.encode(w)?;
                mode.encode(w)?;
                w.write_u32(*reason_hint)
            }
            Self::TeardownProcess {
                target,
                reason_hint,
            } => {
                w.write_u32(1)?;
                target.encode(w)?;
                w.write_u32(*reason_hint)
            }
            Self::StartProgram {
                module_id,
                domain_id,
                group_id,
                budget,
                placement,
            } => {
                w.write_u32(2)?;
                module_id.encode(w)?;
                domain_id.encode(w)?;
                w.write_option(group_id)?;
                budget.encode(w)?;
                placement.encode(w)
            }
            Self::RebindSlots {
                target,
                mutation_count,
                mutations,
            } => {
                w.write_u32(3)?;
                target.encode(w)?;
                w.write_bounded_slice(mutations, *mutation_count, MAX_REBIND_MUTATIONS)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::RestartProcess {
                target: ProcessId::decode(r)?,
                mode: RestartMode::decode(r)?,
                reason_hint: r.read_u32()?,
            }),
            1 => Ok(Self::TeardownProcess {
                target: ProcessId::decode(r)?,
                reason_hint: r.read_u32()?,
            }),
            2 => Ok(Self::StartProgram {
                module_id: ModuleId::decode(r)?,
                domain_id: DomainId::decode(r)?,
                group_id: r.read_option()?,
                budget: ResourceBudget::decode(r)?,
                placement: PlacementHint::decode(r)?,
            }),
            3 => {
                let target = ProcessId::decode(r)?;
                let mut mutations = [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS];
                let mutation_count = r.read_bounded_array(&mut mutations)?;
                Ok(Self::RebindSlots {
                    target,
                    mutation_count,
                    mutations,
                })
            }
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

impl WireCodec for TopologyActionBatch {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        let count = self.action_count as usize;
        if count > MAX_TOPOLOGY_ACTIONS {
            return Err(WireError::CountExceedsMax {
                count: self.action_count,
                max: u32::try_from(MAX_TOPOLOGY_ACTIONS).unwrap_or(u32::MAX),
            });
        }
        w.write_u32(self.action_count)?;
        for slot in &self.actions[..count] {
            let action = slot.ok_or(WireError::ZeroSentinelForbidden)?;
            action.encode(w)?;
        }
        Ok(())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let action_count = r.read_count(MAX_TOPOLOGY_ACTIONS)?;
        let mut actions = [None; MAX_TOPOLOGY_ACTIONS];
        for slot in actions.iter_mut().take(action_count as usize) {
            *slot = Some(TopologyAction::decode(r)?);
        }
        Ok(Self {
            action_count,
            actions,
        })
    }
}

impl WireCodec for LogicActionReply {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.vm_status.encode(w)?;
        w.write_u32(self.fuel_remaining)?;
        self.batch.encode(w)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            vm_status: LogicVmStatus::decode(r)?,
            fuel_remaining: r.read_u32()?,
            batch: TopologyActionBatch::decode(r)?,
        })
    }
}
