//! HALOS v0.6.0 Mandatory Unified Rune Host Choke Point (`halos-rune-host`).
//!
//! Implements `SENTINELPROC-CONTRACT-v0_6_0.md §1, §5`, `HTRACE-SPEC-v0_6_0.md §5`,
//! `ARCH-QA-LOG QA-018 §3`, and `ARCH-QA-LOG QA-019 §1, §3`:
//! - Strictly `#![no_std]` and `#![forbid(unsafe_code)]`, zero external crates,
//!   zero heap allocations.
//! - Owns the four strongly typed host execution engines:
//!   1. [`PolicyEngine`] (`UnitKind::Policy` -> `services/sentinel-logic`)
//!   2. [`StacklessProcEngine`] (`UnitKind::SentinelProcStackless` -> `apps/rune-stackless`)
//!   3. [`StackfulEngine`] (`UnitKind::Stackful` -> `apps/rune-stackful`)
//!   4. [`TraceProbeEngine`] (`UnitKind::TraceProbe` -> `services/trace-svc`)
//! - Enforces `UnitKind` separation and unit-vs-host `CSpaceLayout` verification
//!   at load time (allowing host `EndpointSendRecv` to satisfy unit `EndpointSend`
//!   or `EndpointRecv` per `QA-018 §3`).
//! - **Pure-Transducer vs. Capability-Bearing Scoping (`SENTINELPROC-CONTRACT §2.1`):**
//!   - [`PolicyEngine`] (`UnitKind::Policy`) and [`TraceProbeEngine`] (`UnitKind::TraceProbe`)
//!     are pure transducers: they never accept a [`CapInvokeHost`], their units
//!     statically reject `Opcode::NativeCapInvoke` at parse time, and the underlying
//!     VM executes them against its private `NoCapHost` sentinel so every trap rolls
//!     back 100% cleanly with zero external side effects.
//!   - [`StacklessProcEngine`] (`UnitKind::SentinelProcStackless`) and [`StackfulEngine`]
//!     (`UnitKind::Stackful`) are capability-bearing hosts: they verify the unit's
//!     declarative `CSpaceLayout` against the host ELF's layout at load time and
//!     dispatch `Opcode::NativeCapInvoke` through a caller-supplied [`CapInvokeHost`]
//!     bridge (`StacklessHostBridge` / `StackfulHostBridge`).
//! - Commits transactional [`StepEffects`] atomically **if and only if** the VM
//!   step returns `Ok(...)`, leaving globals, frame bytes, scratch maps, and
//!   aggregations bit-for-bit unchanged on any [`VmError`].

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::{
    CSpaceLayout, CSpaceSlotSpec, CapClass, CapSlot, ExpectedCapKind, IoClass, LogicActionReply,
    LogicVmStatus, MountRights, PolicyEvent, PollDisposition, PollInput, SyscallStatus,
    TopologyActionBatch, TraceClass, TraceLevel, TraceRecord,
};
use halos_cap::{CSpace, DomainTable};
use halos_rune_vm::{
    CapInvokeHost, OwnedUnit, SentinelProcOutcome, SentinelProcStepInput, StagedIpcMsg,
    StepEffects, UnitError, UnitHeader, UnitKind, UnitView, Vm, VmError,
};
use halos_trace::{
    AggregationTableV2, DEFAULT_SCRATCH_MAP_CAP, NUM_SCRATCH_MAPS, ProbeEvent, ProbeOutcome,
    ScratchMap,
};

pub use halos_abi::{MAX_CSPACE_SLOTS, POLL_PARK_SELF_WAKE_MASK as SELF_WAKE_IMMEDIATE};
pub use halos_rune_vm::{
    CapInvokeHost as RuneCapInvokeHost, MAX_CAP_INVOKE_ARGS, MAX_FRAME_SLOTS, MAX_GLOBALS,
    OwnedUnit as HostOwnedUnit, StagedIpcMsg as HostStagedIpcMsg, StepEffects as HostStepEffects,
    UnitError as HostUnitError, UnitHeader as HostUnitHeader, UnitKind as HostUnitKind,
    VmError as HostVmError,
};
pub use halos_trace::{
    AggEntryV2, AggKey, AggKind, AggregationTableV2 as HostAggregationTableV2, ProbeEvent as HostProbeEvent,
    ProbeOutcome as HostProbeOutcome, ScratchMap as HostScratchMap,
};

/// Errors returned when loading a `HRNEUNIT` v2 binary into one of the four
/// typed `halos-rune-host` engines.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum HostLoadError {
    /// Underlying `HRNEUNIT` v2 parse, digest, capability matrix, or kind mismatch error.
    Unit(UnitError),
    /// Host ELF's declared [`CSpaceLayout`] itself failed `is_valid()`.
    InvalidHostCSpaceLayout,
    /// Unit declared a `CSpace` slot incompatible with or absent from the host's [`CSpaceLayout`].
    CSpaceSchemaMismatch { slot: u8 },
}

impl From<UnitError> for HostLoadError {
    #[inline]
    fn from(err: UnitError) -> Self {
        Self::Unit(err)
    }
}

/// Zero-authority USDT trace sink flushed strictly AFTER a VM step commits `Ok(...)`.
pub trait TraceSink {
    fn emit_trace(&mut self, record: &TraceRecord);
}

impl<T: TraceSink + ?Sized> TraceSink for &mut T {
    #[inline]
    fn emit_trace(&mut self, record: &TraceRecord) {
        (**self).emit_trace(record);
    }
}

/// No-op [`TraceSink`] for callers that do not record USDT traces.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct NoopTraceSink;

impl TraceSink for NoopTraceSink {
    #[inline]
    fn emit_trace(&mut self, _record: &TraceRecord) {}
}

/// Fixed-capacity `#![no_std]` [`TraceSink`] capturing committed trace records
/// for tests and deterministic replay harnesses.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct RecordingTraceSink<const MAX_TRACES: usize = 32> {
    records: [TraceRecord; MAX_TRACES],
    len: usize,
}

const EMPTY_TRACE: TraceRecord = TraceRecord {
    event_id: 0,
    level: TraceLevel::Info,
    arg_count: 0,
    timestamp: 0,
    args: [0; 4],
};

impl<const MAX_TRACES: usize> Default for RecordingTraceSink<MAX_TRACES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_TRACES: usize> RecordingTraceSink<MAX_TRACES> {
    #[inline]
    pub const fn new() -> Self {
        Self {
            records: [EMPTY_TRACE; MAX_TRACES],
            len: 0,
        }
    }

    #[inline]
    pub fn records(&self) -> &[TraceRecord] {
        &self.records[..self.len]
    }

    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl<const MAX_TRACES: usize> TraceSink for RecordingTraceSink<MAX_TRACES> {
    fn emit_trace(&mut self, record: &TraceRecord) {
        if self.len < MAX_TRACES {
            self.records[self.len] = *record;
            self.len += 1;
        }
    }
}

/// Host bridge required by [`StacklessProcEngine`]: combines verified capability
/// invocation, non-blocking endpoint drain for `await ipc_recv(SLOT)`, and
/// post-commit USDT trace flushing.
pub trait StacklessHostBridge: CapInvokeHost + TraceSink {
    /// Drain one non-blocking IPC message from `ep_slot` when woken from
    /// `QuiescentAwait`, returning `Some(StagedIpcMsg)` if a message was ready.
    fn try_recv_nonblocking(&mut self, ep_slot: u16) -> Option<StagedIpcMsg>;
}

/// Host bridge required by [`StackfulEngine`]: combines verified capability
/// invocation and post-commit USDT trace flushing.
pub trait StackfulHostBridge: CapInvokeHost + TraceSink {}

impl<T: CapInvokeHost + TraceSink + ?Sized> StackfulHostBridge for T {}

/// Verify that every [`CSpaceSlotSpec`] required by a `HRNEUNIT` v2 unit is
/// satisfied by the host process's `.note.halos` [`CSpaceLayout`]
/// (`SENTINELPROC-CONTRACT §3.2, §5`, `ARCH-QA-LOG QA-018 §3`).
///
/// Per `QA-018 §3`, a host slot declared `ExpectedCapKind::EndpointSendRecv`
/// satisfies a unit slot requesting `EndpointSend` or `EndpointRecv`.
pub fn verify_unit_cspace_against_host(
    unit: &UnitView<'_>,
    host_layout: &CSpaceLayout,
) -> Result<(), HostLoadError> {
    if !host_layout.is_valid() {
        return Err(HostLoadError::InvalidHostCSpaceLayout);
    }
    for i in 0..unit.cspace_slot_count() {
        let Some(unit_spec) = unit.cspace_slot(i) else {
            return Err(HostLoadError::Unit(UnitError::InvalidCSpaceLayout));
        };
        let Some(host_spec) = host_layout.find_slot(CapSlot(u32::from(unit_spec.slot))) else {
            return Err(HostLoadError::CSpaceSchemaMismatch {
                slot: unit_spec.slot,
            });
        };
        if !unit_slot_satisfied_by_host(unit_spec, *host_spec) {
            return Err(HostLoadError::CSpaceSchemaMismatch {
                slot: unit_spec.slot,
            });
        }
    }
    Ok(())
}

fn unit_slot_satisfied_by_host(unit_spec: CSpaceSlotSpec, host_spec: CSpaceSlotSpec) -> bool {
    if unit_spec.slot != host_spec.slot || unit_spec.is_lease_target() != host_spec.is_lease_target()
    {
        return false;
    }
    // If the unit requires a mandatory slot, the host may not leave it optional.
    if !unit_spec.is_optional() && host_spec.is_optional() {
        return false;
    }
    let kind_ok = match (unit_spec.expected_kind, host_spec.expected_kind) {
        (a, b) if a == b => true,
        // QA-018 §3: host `EndpointSendRecv` satisfies unit `EndpointSend` or `EndpointRecv`.
        (
            ExpectedCapKind::EndpointSend | ExpectedCapKind::EndpointRecv,
            ExpectedCapKind::EndpointSendRecv,
        ) => true,
        _ => false,
    };
    if !kind_ok {
        return false;
    }
    match unit_spec.expected_kind {
        ExpectedCapKind::SupervisorCore => {
            match (
                CapClass::from_bits(unit_spec.rights_mask),
                CapClass::from_bits(host_spec.rights_mask),
            ) {
                (Some(u), Some(h)) => u.is_subset_of(h),
                _ => false,
            }
        }
        ExpectedCapKind::DeviceIo => {
            match (
                IoClass::from_bits(unit_spec.rights_mask),
                IoClass::from_bits(host_spec.rights_mask),
            ) {
                (Some(u), Some(h)) => u.is_subset_of(h),
                _ => false,
            }
        }
        ExpectedCapKind::TraceSession => {
            match (
                TraceClass::from_bits(unit_spec.rights_mask),
                TraceClass::from_bits(host_spec.rights_mask),
            ) {
                (Some(u), Some(h)) => u.is_subset_of(h),
                _ => false,
            }
        }
        ExpectedCapKind::VfsMount => {
            match (
                MountRights::from_u8(unit_spec.rights_mask),
                MountRights::from_u8(host_spec.rights_mask),
            ) {
                (Some(u), Some(h)) => u.is_subset_of(h),
                _ => false,
            }
        }
        _ => true,
    }
}

/// Validate a runtime `CSpace` slot index against a process's [`CSpace`] and live
/// [`DomainTable`] before forwarding a capability invocation.
#[inline]
pub fn check_cspace_slot(
    cspace: &CSpace,
    domains: &DomainTable,
    slot: u32,
) -> Result<(), SyscallStatus> {
    let cap_slot = CapSlot(slot);
    if !cap_slot.is_valid() {
        return Err(SyscallStatus::InvalidCapability);
    }
    match cspace.get_live(domains, cap_slot) {
        Ok(_) => Ok(()),
        Err(err) => Err(err.to_syscall_status()),
    }
}

#[inline]
fn flush_traces(effects: &StepEffects, sink: &mut impl TraceSink) {
    for rec in effects.traces() {
        sink.emit_trace(rec);
    }
}

// ── Engine 1: `PolicyEngine` (`UnitKind::Policy`, `services/sentinel-logic`) ──

/// Mandatory host choke-point engine for `UnitKind::Policy` (`SENTINELPROC-CONTRACT §5`).
///
/// Structurally forbids `CapInvokeHost`, commits `globals` and flushes USDT
/// traces strictly on `Ok`, and produces a canonical [`LogicActionReply`].
pub struct PolicyEngine<const MAX_UNIT_BYTES: usize> {
    unit: OwnedUnit<MAX_UNIT_BYTES>,
    vm: Vm,
}

impl<const MAX_UNIT_BYTES: usize> Default for PolicyEngine<MAX_UNIT_BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_UNIT_BYTES: usize> PolicyEngine<MAX_UNIT_BYTES> {
    /// Construct an empty, unloaded [`PolicyEngine`].
    pub const fn new() -> Self {
        Self {
            unit: OwnedUnit::empty(),
            vm: Vm::new(),
        }
    }

    /// Returns `true` if a verified `UnitKind::Policy` unit is loaded.
    #[inline]
    pub const fn is_loaded(&self) -> bool {
        self.unit.is_loaded()
    }

    /// Header of the currently loaded policy unit, if any.
    #[inline]
    pub fn header(&self) -> Option<UnitHeader> {
        self.unit.view().map(|v| *v.header())
    }

    /// Inspect committed persistent global slot `idx`.
    #[inline]
    pub fn global(&self, idx: u16) -> Option<i64> {
        self.vm.global(idx)
    }

    /// Parse, BLAKE3-verify, and install a `UnitKind::Policy` `HRNEUNIT` v2 unit,
    /// initializing persistent globals verbatim from `init_globals`.
    ///
    /// On error, any previously loaded policy and its globals remain intact.
    pub fn load_unit(&mut self, bytes: &[u8]) -> Result<UnitHeader, HostLoadError> {
        let view = self.unit.load_checked(bytes, Some(UnitKind::Policy))?;
        let hdr = *view.header();
        self.vm.load_unit_globals(&view);
        Ok(hdr)
    }

    /// Evaluate one [`PolicyEvent`] transactionally under `fuel`.
    ///
    /// Commits `globals_staging` and flushes `StepEffects.traces` iff `Ok`.
    /// On any VM error (`FuelExhausted`, `EffectsOverflow`, `DivisionByZero`,
    /// `GroupIndexOutOfBounds`, etc.), drops `StepEffects` with zero state mutation
    /// and returns an empty [`TopologyActionBatch`].
    pub fn eval_event(
        &mut self,
        event: &PolicyEvent,
        fuel: u32,
        trace_sink: &mut impl TraceSink,
    ) -> LogicActionReply {
        let Some(view) = self.unit.view() else {
            return LogicActionReply {
                vm_status: LogicVmStatus::NoUnit,
                fuel_remaining: fuel,
                batch: TopologyActionBatch::empty(),
            };
        };
        match self.vm.eval_policy_step(&view, event, fuel) {
            Ok(effects) => {
                self.vm.commit_globals(&effects);
                flush_traces(&effects, trace_sink);
                LogicActionReply {
                    vm_status: LogicVmStatus::Ok,
                    fuel_remaining: self.vm.last_fuel_remaining(),
                    batch: effects.actions,
                }
            }
            Err(err) => {
                let vm_status = match err {
                    VmError::FuelExhausted => LogicVmStatus::FuelExhausted,
                    VmError::EffectsOverflow => LogicVmStatus::EffectsOverflow,
                    _ => LogicVmStatus::TrapError,
                };
                LogicActionReply {
                    vm_status,
                    fuel_remaining: self.vm.last_fuel_remaining(),
                    batch: TopologyActionBatch::empty(),
                }
            }
        }
    }
}

// ── Engine 2: `StacklessProcEngine` (`UnitKind::SentinelProcStackless`, `apps/rune-stackless`) ──

/// Mandatory host choke-point engine for `UnitKind::SentinelProcStackless`
/// (`SENTINELPROC-CONTRACT §5`, `EXEC-MODEL-SPEC §5.4`).
///
/// Loads and verifies the `HRNEUNIT` v2 unit **once** per epoch against the host
/// ELF's [`CSpaceLayout`], executes `PodContinuation`-backed frame bytes
/// transactionally (`&[u8]` during VM execution -> atomic commit on `Ok`), and
/// maps `ParkAwait` / `YieldCoop` directly to [`PollDisposition`].
///
/// Messages are pulled lazily on `Opcode::TryRecvEndpoint(ep_slot)` and buffered
/// in `pending_msg` until `poll_sentinelproc_step` commits `Ok` with
/// `msg_consumed == true`, guaranteeing zero message drops on traps, unconsumed
/// wakeups, or multi-bit `ready_ep_mask` dispatch.
pub struct StacklessProcEngine<const MAX_UNIT_BYTES: usize> {
    unit: OwnedUnit<MAX_UNIT_BYTES>,
    vm: Vm,
    effects: StepEffects,
    pending_msg: Option<(CapSlot, StagedIpcMsg)>,
}

impl<const MAX_UNIT_BYTES: usize> Default for StacklessProcEngine<MAX_UNIT_BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_UNIT_BYTES: usize> StacklessProcEngine<MAX_UNIT_BYTES> {
    /// Construct an empty, unloaded [`StacklessProcEngine`].
    pub const fn new() -> Self {
        Self {
            unit: OwnedUnit::empty(),
            vm: Vm::new(),
            effects: StepEffects::EMPTY,
            pending_msg: None,
        }
    }

    #[inline]
    pub const fn is_loaded(&self) -> bool {
        self.unit.is_loaded()
    }

    #[inline]
    pub fn header(&self) -> Option<UnitHeader> {
        self.unit.view().map(|v| *v.header())
    }

    #[inline]
    pub fn global(&self, idx: u16) -> Option<i64> {
        self.vm.global(idx)
    }

    /// Remaining fuel from the most recent poll step.
    #[inline]
    pub const fn last_fuel_remaining(&self) -> u32 {
        self.vm.last_fuel_remaining()
    }

    /// Parse, BLAKE3-verify, and cross-check a `UnitKind::SentinelProcStackless`
    /// unit against `host_cspace` **once** per epoch (`QA-018 §3`), initializing
    /// globals from `init_globals`.
    pub fn load_unit(
        &mut self,
        bytes: &[u8],
        host_cspace: &CSpaceLayout,
    ) -> Result<UnitHeader, HostLoadError> {
        // Parse & cross-check CSpace BEFORE replacing self.unit so errors preserve prior unit.
        let parsed = halos_rune_vm::Unit::parse(bytes)?;
        if parsed.kind() != UnitKind::SentinelProcStackless {
            return Err(HostLoadError::Unit(UnitError::InvalidKind));
        }
        verify_unit_cspace_against_host(&parsed, host_cspace)?;
        let view = self
            .unit
            .load_checked(bytes, Some(UnitKind::SentinelProcStackless))?;
        let hdr = *view.header();
        self.vm.load_unit_globals(&view);
        self.pending_msg = None;
        Ok(hdr)
    }

    /// Inspect any buffered IPC message preserved across an unconsumed or trapped
    /// poll step, if present.
    #[inline]
    pub const fn pending_msg(&self) -> Option<(CapSlot, StagedIpcMsg)> {
        self.pending_msg
    }

    /// Execute one transactional poll step over `frame_bytes` (`frame_slots * 8` bytes,
    /// zero user `FrameHeader`) driven by `input`.
    ///
    /// On `Ok`, commits `globals_staging` and `frame_slot_writes`, clears any
    /// buffered `pending_msg` **only** when `msg_consumed == true`, and flushes
    /// USDT traces before returning [`PollDisposition`]. On `Err(VmError)`, leaves
    /// `frame_bytes`, `globals`, and any buffered `pending_msg` intact.
    pub fn poll_step(
        &mut self,
        frame_bytes: &mut [u8],
        input: PollInput,
        fuel: u32,
        bridge: &mut impl StacklessHostBridge,
    ) -> Result<PollDisposition, VmError> {
        let view = self.unit.view().ok_or(VmError::WrongUnitKind)?;
        let resume_state = match input {
            PollInput::Initial => 0u32,
            PollInput::Ready { resume_state, .. }
            | PollInput::Rehydrated { resume_state, .. } => resume_state,
        };

        let mut tx_host = TransactionalStacklessHost {
            bridge,
            pending: &mut self.pending_msg,
        };

        let outcome = self.vm.poll_sentinelproc_step_into(
            &view,
            &mut tx_host,
            SentinelProcStepInput {
                committed_frame_bytes: &*frame_bytes,
                resume_state,
                staged_msg: None,
                fuel,
            },
            &mut self.effects,
        )?;

        let msg_consumed = match outcome {
            SentinelProcOutcome::Park { msg_consumed, .. }
            | SentinelProcOutcome::Exit { msg_consumed, .. } => msg_consumed,
        };
        if msg_consumed {
            self.pending_msg = None;
        }

        self.vm.commit_globals(&self.effects);
        self.effects
            .commit_frame_writes(frame_bytes, view.frame_slots());
        flush_traces(&self.effects, bridge);

        match outcome {
            SentinelProcOutcome::Park {
                next_state,
                wait_ep_mask,
                ..
            } => Ok(PollDisposition::WaitEndpoints {
                mask: wait_ep_mask,
                next_state,
            }),
            SentinelProcOutcome::Exit { code, .. } => Ok(PollDisposition::Exit(code)),
        }
    }
}

struct TransactionalStacklessHost<'a, B: StacklessHostBridge> {
    bridge: &'a mut B,
    pending: &'a mut Option<(CapSlot, StagedIpcMsg)>,
}

impl<B: StacklessHostBridge> CapInvokeHost for TransactionalStacklessHost<'_, B> {
    #[inline]
    fn cap_invoke(&mut self, slot: u16, selector: u32, args: &[u64]) -> (i64, u32) {
        self.bridge.cap_invoke(slot, selector, args)
    }

    #[inline]
    fn try_recv_endpoint(&mut self, ep_slot: u16) -> Option<StagedIpcMsg> {
        if let Some((buffered_slot, msg)) = *self.pending {
            return if buffered_slot.0 == u32::from(ep_slot) && msg.ep_slot == ep_slot {
                Some(msg)
            } else {
                None
            };
        }
        if let Some(msg) = self.bridge.try_recv_nonblocking(ep_slot) {
            let normalized = StagedIpcMsg { ep_slot, ..msg };
            *self.pending = Some((CapSlot(u32::from(ep_slot)), normalized));
            Some(normalized)
        } else {
            None
        }
    }
}

// ── Engine 3: `StackfulEngine` (`UnitKind::Stackful`, `apps/rune-stackful`) ──

/// Mandatory host choke-point engine for `UnitKind::Stackful` (`SENTINELPROC-CONTRACT §5`).
pub struct StackfulEngine<const MAX_UNIT_BYTES: usize> {
    unit: OwnedUnit<MAX_UNIT_BYTES>,
    vm: Vm,
}

impl<const MAX_UNIT_BYTES: usize> Default for StackfulEngine<MAX_UNIT_BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_UNIT_BYTES: usize> StackfulEngine<MAX_UNIT_BYTES> {
    /// Construct an empty, unloaded [`StackfulEngine`].
    pub const fn new() -> Self {
        Self {
            unit: OwnedUnit::empty(),
            vm: Vm::new(),
        }
    }

    #[inline]
    pub const fn is_loaded(&self) -> bool {
        self.unit.is_loaded()
    }

    #[inline]
    pub fn header(&self) -> Option<UnitHeader> {
        self.unit.view().map(|v| *v.header())
    }

    #[inline]
    pub fn global(&self, idx: u16) -> Option<i64> {
        self.vm.global(idx)
    }

    #[inline]
    pub const fn last_fuel_remaining(&self) -> u32 {
        self.vm.last_fuel_remaining()
    }

    /// Parse, BLAKE3-verify, and cross-check a `UnitKind::Stackful` unit against
    /// `host_cspace` (`QA-018 §3`), initializing globals from `init_globals`.
    pub fn load_unit(
        &mut self,
        bytes: &[u8],
        host_cspace: &CSpaceLayout,
    ) -> Result<UnitHeader, HostLoadError> {
        let parsed = halos_rune_vm::Unit::parse(bytes)?;
        if parsed.kind() != UnitKind::Stackful {
            return Err(HostLoadError::Unit(UnitError::InvalidKind));
        }
        verify_unit_cspace_against_host(&parsed, host_cspace)?;
        let view = self.unit.load_checked(bytes, Some(UnitKind::Stackful))?;
        let hdr = *view.header();
        self.vm.load_unit_globals(&view);
        Ok(hdr)
    }

    /// Execute `fn main() -> i32` transactionally under `fuel`.
    pub fn run_main(
        &mut self,
        fuel: u32,
        bridge: &mut impl StackfulHostBridge,
    ) -> Result<i32, VmError> {
        let view = self.unit.view().ok_or(VmError::WrongUnitKind)?;
        let (code, effects) = self.vm.run_stackful_step(&view, bridge, fuel)?;
        self.vm.commit_globals(&effects);
        flush_traces(&effects, bridge);
        Ok(code)
    }
}

// ── Engine 4: `TraceProbeEngine` (`UnitKind::TraceProbe`, `services/trace-svc`) ──

/// Mandatory host choke-point engine for `UnitKind::TraceProbe`
/// (`SENTINELPROC-CONTRACT §5`, `HTRACE-SPEC §5`).
///
/// Executes lossless 64-byte [`ProbeEvent`]s directly with zero `PolicyEvent`
/// type-punning and zero `CapInvokeHost` surface, committing `globals`,
/// `[ScratchMap<256>; 4]`, [`AggregationTableV2`], and USDT traces atomically iff `Ok`.
pub struct TraceProbeEngine<const MAX_UNIT_BYTES: usize> {
    unit: OwnedUnit<MAX_UNIT_BYTES>,
    vm: Vm,
}

impl<const MAX_UNIT_BYTES: usize> Default for TraceProbeEngine<MAX_UNIT_BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_UNIT_BYTES: usize> TraceProbeEngine<MAX_UNIT_BYTES> {
    /// Construct an empty, unloaded [`TraceProbeEngine`].
    pub const fn new() -> Self {
        Self {
            unit: OwnedUnit::empty(),
            vm: Vm::new(),
        }
    }

    #[inline]
    pub const fn is_loaded(&self) -> bool {
        self.unit.is_loaded()
    }

    #[inline]
    pub fn header(&self) -> Option<UnitHeader> {
        self.unit.view().map(|v| *v.header())
    }

    #[inline]
    pub fn global(&self, idx: u16) -> Option<i64> {
        self.vm.global(idx)
    }

    #[inline]
    pub const fn last_fuel_remaining(&self) -> u32 {
        self.vm.last_fuel_remaining()
    }

    /// Parse, BLAKE3-verify, and install a `UnitKind::TraceProbe` unit,
    /// initializing globals verbatim from `init_globals`.
    pub fn load_unit(&mut self, bytes: &[u8]) -> Result<UnitHeader, HostLoadError> {
        let view = self.unit.load_checked(bytes, Some(UnitKind::TraceProbe))?;
        let hdr = *view.header();
        self.vm.load_unit_globals(&view);
        Ok(hdr)
    }

    /// Evaluate one 64-byte [`ProbeEvent`] transactionally against `scratch` and
    /// `agg` under `fuel`, committing all staged mutations iff `Ok`.
    pub fn eval_probe(
        &mut self,
        event: &ProbeEvent,
        scratch: &mut [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS],
        agg: &mut AggregationTableV2,
        fuel: u32,
        trace_sink: &mut impl TraceSink,
    ) -> Result<ProbeOutcome, VmError> {
        let view = self.unit.view().ok_or(VmError::WrongUnitKind)?;
        let (outcome, effects) = self.vm.eval_probe_step(&view, event, &*scratch, fuel)?;
        self.vm.commit_globals(&effects);
        effects.commit_scratch_ops(scratch);
        effects.commit_probe_emissions(agg);
        flush_traces(&effects, trace_sink);
        Ok(outcome)
    }
}
