//! Core <-> Sentinel-Logic IPC wire protocol (`SENTINEL-SPEC-v0_6_0.md §4.2, §6`).
//!
//! Uses `NonZeroU64` identity types (`ProcessId`, `Epoch`, `Option<GroupId>`)
//! and gates synthetic fault-injection tags behind `#[cfg(feature = "fault-injection")]`.

use crate::types::{CapSlot, Epoch, GroupId, ProcessId};
use crate::wire::{WireCodec, WireError, WireReader, WireWriter};

// ── Core <-> Sentinel-Logic IPC message tags ──

/// IPC tag: Core -> Logic request to load a `HRNEUNIT` policy via `IMAGE_READ`.
pub const LOGIC_LOAD_UNIT_TAG: u32 = 0xD001;
/// IPC tag: Logic -> Core reply to [`LOGIC_LOAD_UNIT_TAG`].
pub const LOGIC_LOAD_REPLY_TAG: u32 = 0xD002;
/// IPC tag: Core -> Logic policy evaluation request (`on_event`).
pub const LOGIC_POLICY_EVENT_TAG: u32 = 0xD003;
/// IPC tag: Logic -> Core reply carrying policy output.
pub const LOGIC_DECISION_REPLY_TAG: u32 = 0xD004;
/// Normative v0.6.0 alias for [`LOGIC_DECISION_REPLY_TAG`] (`SENTINEL-SPEC §4.2`).
pub const LOGIC_ACTION_REPLY_TAG: u32 = LOGIC_DECISION_REPLY_TAG;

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

/// Maximum `bound_native` proposals carried inline in a [`LogicDecisionReply`].
pub const MAX_LOGIC_PROPOSALS: usize = 8;

/// Event record delivered by Sentinel-Core to Sentinel-Logic (`on_event(ev)`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PolicyEvent {
    pub kind: u32,
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub group_id: Option<GroupId>,
    pub fault_kind: u32,
    pub timestamp: u64,
}

/// Supervision decision returned by `on_event(ev)` (retained through `v0.6-M2`;
/// unified into `TopologyActionBatch` in `v0.6-M3`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Decision {
    Ignore,
    Restart { pid: ProcessId, reason: u32 },
    RestartGroup { group_id: GroupId, reason: u32 },
    Teardown { pid: ProcessId, reason: u32 },
    Escalate { group_id: GroupId, reason: u32 },
}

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

/// Proposal kind emitted by Rune bytecode via `propose_restart` / `propose_teardown`.
#[repr(u32)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub enum LogicProposalKind {
    #[default]
    Restart = 1,
    Teardown = 2,
}

impl LogicProposalKind {
    #[inline]
    pub const fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::Restart),
            2 => Some(Self::Teardown),
            _ => None,
        }
    }
}

/// Single `bound_native` supervision proposal returned by Sentinel-Logic.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct LogicProposal {
    pub kind: LogicProposalKind,
    pub target_pid: ProcessId,
    pub reason_hint: u32,
}

/// Core -> Logic request to load a `HRNEUNIT` policy image from CSpace `unit_cap_slot`.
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

/// Logic -> Core policy evaluation response.
#[derive(Copy, Clone, Debug)]
pub struct LogicDecisionReply {
    pub vm_status: LogicVmStatus,
    pub decision: Decision,
    pub fuel_remaining: u32,
    pub proposals_overflowed: bool,
    pub proposal_count: u32,
    pub proposals: [Option<LogicProposal>; MAX_LOGIC_PROPOSALS],
}

impl LogicDecisionReply {
    /// Construct a decision reply copying up to [`MAX_LOGIC_PROPOSALS`] proposals.
    pub fn new(
        vm_status: LogicVmStatus,
        decision: Decision,
        fuel_remaining: u32,
        proposals_overflowed: bool,
        src: &[LogicProposal],
    ) -> Self {
        let mut proposals = [None; MAX_LOGIC_PROPOSALS];
        let count = src.len().min(MAX_LOGIC_PROPOSALS);
        for (dst, &item) in proposals.iter_mut().take(count).zip(src.iter()) {
            *dst = Some(item);
        }
        Self {
            vm_status,
            decision,
            fuel_remaining,
            proposals_overflowed: proposals_overflowed || src.len() > MAX_LOGIC_PROPOSALS,
            proposal_count: count as u32,
            proposals,
        }
    }

    /// Active slice of emitted proposals (`<= MAX_LOGIC_PROPOSALS`).
    #[inline]
    pub fn proposals(&self) -> &[Option<LogicProposal>] {
        let n = (self.proposal_count as usize).min(MAX_LOGIC_PROPOSALS);
        &self.proposals[..n]
    }
}

impl PartialEq for LogicDecisionReply {
    fn eq(&self, other: &Self) -> bool {
        self.vm_status == other.vm_status
            && self.decision == other.decision
            && self.fuel_remaining == other.fuel_remaining
            && self.proposals_overflowed == other.proposals_overflowed
            && self.proposal_count == other.proposal_count
            && self.proposals() == other.proposals()
    }
}

impl Eq for LogicDecisionReply {}

// ── Canonical WireCodec implementations ──

impl WireCodec for PolicyEvent {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(self.kind)?;
        self.pid.encode(w)?;
        self.epoch.encode(w)?;
        w.write_option(&self.group_id)?;
        w.write_u32(self.fault_kind)?;
        w.write_u64(self.timestamp)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            kind: r.read_u32()?,
            pid: ProcessId::decode(r)?,
            epoch: Epoch::decode(r)?,
            group_id: r.read_option()?,
            fault_kind: r.read_u32()?,
            timestamp: r.read_u64()?,
        })
    }
}

impl WireCodec for Decision {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match *self {
            Decision::Ignore => w.write_u32(0),
            Decision::Restart { pid, reason } => {
                w.write_u32(1)?;
                pid.encode(w)?;
                w.write_u32(reason)
            }
            Decision::RestartGroup { group_id, reason } => {
                w.write_u32(2)?;
                group_id.encode(w)?;
                w.write_u32(reason)
            }
            Decision::Teardown { pid, reason } => {
                w.write_u32(3)?;
                pid.encode(w)?;
                w.write_u32(reason)
            }
            Decision::Escalate { group_id, reason } => {
                w.write_u32(4)?;
                group_id.encode(w)?;
                w.write_u32(reason)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Decision::Ignore),
            1 => Ok(Decision::Restart {
                pid: ProcessId::decode(r)?,
                reason: r.read_u32()?,
            }),
            2 => Ok(Decision::RestartGroup {
                group_id: GroupId::decode(r)?,
                reason: r.read_u32()?,
            }),
            3 => Ok(Decision::Teardown {
                pid: ProcessId::decode(r)?,
                reason: r.read_u32()?,
            }),
            4 => Ok(Decision::Escalate {
                group_id: GroupId::decode(r)?,
                reason: r.read_u32()?,
            }),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

impl WireCodec for LogicVmStatus {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        Self::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

impl WireCodec for LogicProposalKind {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        w.write_u32(*self as u32)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let disc = r.read_u32()?;
        Self::from_u32(disc).ok_or(WireError::InvalidDiscriminant(disc))
    }
}

impl WireCodec for LogicProposal {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.kind.encode(w)?;
        self.target_pid.encode(w)?;
        w.write_u32(self.reason_hint)
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        Ok(Self {
            kind: LogicProposalKind::decode(r)?,
            target_pid: ProcessId::decode(r)?,
            reason_hint: r.read_u32()?,
        })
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

impl WireCodec for LogicDecisionReply {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        self.vm_status.encode(w)?;
        self.decision.encode(w)?;
        w.write_u32(self.fuel_remaining)?;
        w.write_u8(u8::from(self.proposals_overflowed))?;
        let count = self.proposal_count as usize;
        if count > MAX_LOGIC_PROPOSALS {
            return Err(WireError::CountExceedsMax {
                count: self.proposal_count,
                max: MAX_LOGIC_PROPOSALS as u32,
            });
        }
        w.write_u32(self.proposal_count)?;
        for slot in &self.proposals[..count] {
            let item = slot.ok_or(WireError::ZeroSentinelForbidden)?;
            item.encode(w)?;
        }
        Ok(())
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        let vm_status = LogicVmStatus::decode(r)?;
        let decision = Decision::decode(r)?;
        let fuel_remaining = r.read_u32()?;
        let overflow_tag = r.read_u8()?;
        let proposals_overflowed = match overflow_tag {
            0 => false,
            1 => true,
            other => return Err(WireError::InvalidOptionTag(other)),
        };
        let proposal_count = r.read_count(MAX_LOGIC_PROPOSALS)?;
        let mut proposals = [None; MAX_LOGIC_PROPOSALS];
        for slot in proposals.iter_mut().take(proposal_count as usize) {
            *slot = Some(LogicProposal::decode(r)?);
        }
        Ok(Self {
            vm_status,
            decision,
            fuel_remaining,
            proposals_overflowed,
            proposal_count,
            proposals,
        })
    }
}
