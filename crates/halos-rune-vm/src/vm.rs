//! Deterministic, fuel-bounded, purely transactional `#![no_std]` Rune VM
//! (`SENTINELPROC-CONTRACT-v0_6_0.md §4, §6.3`, `EXEC-MODEL-SPEC §5`,
//! `HTRACE-SPEC §5.2`, `ARCH-QA-LOG QA-019`).
//!
//! ## `VM-STEP-ATOMICITY` Invariant
//! During bytecode execution, `Vm` NEVER mutates committed `self.globals`,
//! committed `frame_bytes` (borrowed strictly as `&[u8]`), committed
//! `ScratchMap`s (borrowed strictly as `&[ScratchMap<256>; 4]`), or
//! `AggregationTableV2`. Every mutation is staged into an isolated
//! [`StepEffects`] buffer returned on `Ok(...)` and committed atomically by
//! `halos-rune-host` (or [`Vm::commit_globals`]). On ANY [`VmError`],
//! `StepEffects` is dropped uncommitted, leaving 100% of state bit-for-bit
//! unchanged.

use halos_abi::{
    CapGrantSpec, CapSlot, DomainId, EndpointId, EpRights, GroupId, MAX_REBIND_MUTATIONS,
    ModuleId, POLL_PARK_SELF_WAKE_MASK, PlacementHint, PolicyEvent, ProcessId, ResourceBudget,
    RestartMode, SlotMutation, SlotOp, TopologyAction, TraceLevel, TraceRecord,
};
use halos_trace::{
    AggKey, DEFAULT_SCRATCH_MAP_CAP, NUM_SCRATCH_MAPS, ProbeEvent, ProbeOutcome, ScratchMap,
};

use crate::bytecode::{
    Opcode, POLICY_FIELD_DOMAIN_ID, POLICY_FIELD_EPOCH, POLICY_FIELD_GROUP_ID,
    POLICY_FIELD_GROUP_LEN, POLICY_FIELD_KIND, POLICY_FIELD_PID, POLICY_FIELD_REASON_CODE,
    POLICY_FIELD_TIMESTAMP_TSC, PROBE_FIELD_ARG0, PROBE_FIELD_ARG1, PROBE_FIELD_ARG2,
    PROBE_FIELD_ARG3, PROBE_FIELD_CPU_ID, PROBE_FIELD_DOMAIN, PROBE_FIELD_FLAGS, PROBE_FIELD_PID,
    PROBE_FIELD_PROBE_ID, PROBE_FIELD_PROVIDER, PROBE_FIELD_TSC, REBIND_SUB_ENDPOINT,
    REBIND_SUB_REVOKE_SLOT, RESTART_MODE_COLD, RESTART_MODE_REHYDRATE,
};
use crate::effects::{
    MAX_FRAME_SLOTS, MAX_GLOBALS, MAX_LOCALS, MAX_STEP_SCRATCH_OPS, ProbeSampleEmission, ScratchOp,
    StepEffects,
};
use crate::unit::{UnitKind, UnitView};

/// Maximum operand stack depth (in `i64` words).
pub const MAX_STACK: usize = 64;

/// Maximum nested function call depth.
pub const MAX_CALL_DEPTH: usize = 16;

/// Maximum extra arguments passed to `Opcode::NativeCapInvoke` (`RDX, R10, R8, R9`).
pub const MAX_CAP_INVOKE_ARGS: usize = 4;

/// Narrow capability invocation bridge used **exclusively** by
/// `UnitKind::SentinelProcStackless` and `UnitKind::Stackful` (`QA-019 §3`).
///
/// `UnitKind::Policy` and `UnitKind::TraceProbe` are strictly pure transducers
/// that reject `Opcode::NativeCapInvoke` statically at `Unit::parse` AND run
/// internally against the private `NoCapHost` sentinel (never exposing any
/// caller-supplied `CapInvokeHost`), guaranteeing 100% rollback purity on any trap.
pub trait CapInvokeHost {
    /// Invoke a verified capability slot returning `(ret_val: i64, status: u32)`.
    fn cap_invoke(&mut self, slot: u16, selector: u32, args: &[u64]) -> (i64, u32);

    /// Optional lazy non-blocking IPC receive hook invoked by
    /// `Opcode::TryRecvEndpoint(ep_slot)` when no pre-staged message is active.
    ///
    /// Used by `StacklessProcEngine` to pull strictly from the awaited `ep_slot`
    /// (preserving other slots on multi-bit `ready_ep_mask` wakeups and allowing
    /// immediate consumption on `PollInput::Initial`) while buffering the pulled
    /// message transactionally until `poll_sentinelproc_step` commits `Ok` with
    /// `msg_consumed == true`.
    #[inline]
    fn try_recv_endpoint(&mut self, _ep_slot: u16) -> Option<StagedIpcMsg> {
        None
    }
}

impl<T: CapInvokeHost + ?Sized> CapInvokeHost for &mut T {
    #[inline]
    fn cap_invoke(&mut self, slot: u16, selector: u32, args: &[u64]) -> (i64, u32) {
        (**self).cap_invoke(slot, selector, args)
    }

    #[inline]
    fn try_recv_endpoint(&mut self, ep_slot: u16) -> Option<StagedIpcMsg> {
        (**self).try_recv_endpoint(ep_slot)
    }
}

/// Null capability host used internally by pure transducer modes (`Policy` and
/// `TraceProbe`), which statically forbid `Opcode::NativeCapInvoke`.
struct NoCapHost;

impl CapInvokeHost for NoCapHost {
    #[inline]
    fn cap_invoke(&mut self, _slot: u16, _selector: u32, _args: &[u64]) -> (i64, u32) {
        (0, halos_abi::SyscallStatus::PermissionDenied as u32)
    }
}

/// Staged non-blocking IPC message delivered to `StacklessProcEngine` on wakeup
/// so `Opcode::TryRecvEndpoint(slot)` can consume it inside a transactional step
/// (`SENTINELPROC-CONTRACT §3.4`).
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct StagedIpcMsg {
    pub ep_slot: u16,
    pub sender_pid: u64,
    pub msg_tag: u64,
    pub words: [u64; 4],
}

/// Terminal outcome of one transactional `SentinelProcStackless` step
/// (`SENTINELPROC-CONTRACT §3.4`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SentinelProcOutcome {
    /// Unwind `CorePollStack` and invoke `OpSelector::PollPark(next_state, wait_ep_mask, ...)`.
    /// For `Opcode::YieldCoop`, `wait_ep_mask == POLL_PARK_SELF_WAKE_MASK` (`1u64 << 0`).
    /// For `Opcode::ParkAwait`, `wait_ep_mask == 1u64 << ep_slot`.
    Park {
        next_state: u32,
        wait_ep_mask: u64,
        msg_consumed: bool,
    },
    /// Clean completion with `i32` exit code (`OpSelector::ProcessExit`).
    Exit { code: i32, msg_consumed: bool },
}

/// Grouped step parameters for [`Vm::poll_sentinelproc_step_into`].
#[derive(Copy, Clone, Debug)]
pub struct SentinelProcStepInput<'a> {
    pub committed_frame_bytes: &'a [u8],
    pub resume_state: u32,
    pub staged_msg: Option<StagedIpcMsg>,
    pub fuel: u32,
}

/// Deterministic runtime trap / validation error raised by [`Vm`].
///
/// Every `Err(VmError)` guarantees `StepEffects` is discarded with zero mutation
/// to committed globals, frame bytes, scratch maps, or aggregations.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum VmError {
    WrongUnitKind,
    FuelExhausted,
    StackOverflow,
    StackUnderflow,
    CallDepthExceeded,
    CallStackUnderflow,
    LocalOutOfBounds,
    GlobalOutOfBounds,
    ConstOutOfBounds,
    DivisionByZero,
    InvalidJumpTarget,
    FrameTooSmall,
    FrameSlotOutOfBounds,
    EffectsOverflow,
    GroupIndexOutOfBounds,
    InvalidPolicyArg,
    InvalidProbeArg,
    InvalidProbeOutcome,
    TooManyNativeArgs,
    UnexpectedYield,
    InvalidInstruction,
    ModeIllegalOpcode,
}

#[derive(Copy, Clone)]
struct CallFrame {
    return_pc: u32,
    caller_base_sp: usize,
    locals: [i64; MAX_LOCALS],
}

impl CallFrame {
    const EMPTY: Self = Self {
        return_pc: 0,
        caller_base_sp: 0,
        locals: [0; MAX_LOCALS],
    };
}

enum StepStop {
    Continue,
    Halted(i64),
    Parked { next_state: u32, wait_ep_mask: u64 },
}

enum ExecMode<'a> {
    Policy {
        event: &'a PolicyEvent,
    },
    SentinelProc {
        /// Strictly immutable borrow of committed continuation payload (`VM-STEP-ATOMICITY`)!
        frame: &'a [u8],
        resume_state: u32,
        staged_msg: Option<StagedIpcMsg>,
        msg_consumed: bool,
    },
    Stackful,
    TraceProbe {
        event: &'a ProbeEvent,
        /// Strictly immutable borrow of committed scratch maps (`VM-STEP-ATOMICITY`)!
        scratch: &'a [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS],
    },
}

/// Deterministic, zero-allocation `#![no_std]` transactional Rune bytecode VM.
pub struct Vm {
    stack: [i64; MAX_STACK],
    sp: usize,
    current_base_sp: usize,
    locals: [i64; MAX_LOCALS],
    frames: [CallFrame; MAX_CALL_DEPTH],
    call_depth: usize,
    globals: [i64; MAX_GLOBALS],
    last_fuel_remaining: u32,
}

impl Default for Vm {
    fn default() -> Self {
        Self::new()
    }
}

impl Vm {
    /// Construct a fresh VM with zeroed stack, locals, and persistent globals.
    pub const fn new() -> Self {
        Self {
            stack: [0; MAX_STACK],
            sp: 0,
            current_base_sp: 0,
            locals: [0; MAX_LOCALS],
            frames: [CallFrame::EMPTY; MAX_CALL_DEPTH],
            call_depth: 0,
            globals: [0; MAX_GLOBALS],
            last_fuel_remaining: 0,
        }
    }

    /// Initialize persistent globals from a `HRNEUNIT` v2 `init_globals` section
    /// (zeroing any slots beyond `unit.global_slots()`).
    pub fn load_unit_globals(&mut self, unit: &UnitView<'_>) {
        unit.load_init_globals(&mut self.globals);
    }

    /// Reset all persistent global state slots to zero.
    pub fn reset_globals(&mut self) {
        self.globals = [0; MAX_GLOBALS];
    }

    /// Snapshot of all committed globals.
    #[inline]
    pub const fn globals(&self) -> &[i64; MAX_GLOBALS] {
        &self.globals
    }

    /// Read committed global slot `idx`.
    #[inline]
    pub fn global(&self, idx: u16) -> Option<i64> {
        self.globals.get(idx as usize).copied()
    }

    /// Write committed global slot `idx`.
    #[inline]
    pub fn set_global(&mut self, idx: u16, value: i64) -> Result<(), VmError> {
        let slot = self
            .globals
            .get_mut(idx as usize)
            .ok_or(VmError::GlobalOutOfBounds)?;
        *slot = value;
        Ok(())
    }

    /// Atomically commit `effects.globals_staging` into `self.globals` after an
    /// `Ok(...)` step completes.
    #[inline]
    pub fn commit_globals(&mut self, effects: &StepEffects) {
        self.globals = effects.globals_staging;
    }

    /// Remaining fuel observed at the end of the most recent VM invocation.
    #[inline]
    pub const fn last_fuel_remaining(&self) -> u32 {
        self.last_fuel_remaining
    }

    /// Execute one purely transactional `UnitKind::Policy` step.
    ///
    /// Does NOT mutate `self.globals`; caller (i.e. `PolicyEngine`) commits
    /// `effects` atomically via [`Self::commit_globals`] iff `Ok` is returned.
    pub fn eval_policy_step(
        &mut self,
        unit: &UnitView<'_>,
        event: &PolicyEvent,
        fuel: u32,
    ) -> Result<StepEffects, VmError> {
        if unit.kind() != UnitKind::Policy {
            return Err(VmError::WrongUnitKind);
        }
        let mut effects = StepEffects::init_from(&self.globals);
        let mut mode = ExecMode::Policy { event };
        let mut no_cap = NoCapHost;
        match self.run_loop(unit, &mut no_cap, &mut mode, &mut effects, fuel)? {
            StepStop::Halted(_) => Ok(effects),
            StepStop::Parked { .. } => Err(VmError::UnexpectedYield),
            StepStop::Continue => Err(VmError::FuelExhausted),
        }
    }

    /// Execute one purely transactional `UnitKind::SentinelProcStackless` step.
    ///
    /// Borrows `committed_frame_bytes` strictly as `&[u8]` (never mutated on trap).
    /// Caller (`StacklessProcEngine`) commits `effects.globals_staging` and
    /// `effects.frame_slot_writes` atomically iff `Ok` is returned.
    /// Execute one purely transactional `UnitKind::SentinelProcStackless` poll step
    /// writing staged effects into caller-provided `effects` in place (avoiding
    /// multi-KiB `StepEffects` stack copies on the 16 KiB `CorePollStack`).
    pub fn poll_sentinelproc_step_into<H: CapInvokeHost>(
        &mut self,
        unit: &UnitView<'_>,
        host: &mut H,
        input: SentinelProcStepInput<'_>,
        effects: &mut StepEffects,
    ) -> Result<SentinelProcOutcome, VmError> {
        if unit.kind() != UnitKind::SentinelProcStackless {
            return Err(VmError::WrongUnitKind);
        }
        let required = unit.frame_bytes() as usize;
        if input.committed_frame_bytes.len() < required || required == 0 {
            return Err(VmError::FrameTooSmall);
        }
        effects.reset_from(&self.globals);
        let mut mode = ExecMode::SentinelProc {
            frame: input.committed_frame_bytes,
            resume_state: input.resume_state,
            staged_msg: input.staged_msg,
            msg_consumed: false,
        };
        let stop = self.run_loop(unit, host, &mut mode, effects, input.fuel)?;
        let msg_consumed = match mode {
            ExecMode::SentinelProc { msg_consumed, .. } => msg_consumed,
            _ => false,
        };
        match stop {
            StepStop::Parked {
                next_state,
                wait_ep_mask,
            } => Ok(SentinelProcOutcome::Park {
                next_state,
                wait_ep_mask,
                msg_consumed,
            }),
            StepStop::Halted(val) => Ok(SentinelProcOutcome::Exit {
                code: low_i32(val),
                msg_consumed,
            }),
            StepStop::Continue => Err(VmError::FuelExhausted),
        }
    }

    pub fn poll_sentinelproc_step<H: CapInvokeHost>(
        &mut self,
        unit: &UnitView<'_>,
        host: &mut H,
        committed_frame_bytes: &[u8],
        resume_state: u32,
        staged_msg: Option<StagedIpcMsg>,
        fuel: u32,
    ) -> Result<(SentinelProcOutcome, StepEffects), VmError> {
        let mut effects = StepEffects::EMPTY;
        let outcome = self.poll_sentinelproc_step_into(
            unit,
            host,
            SentinelProcStepInput {
                committed_frame_bytes,
                resume_state,
                staged_msg,
                fuel,
            },
            &mut effects,
        )?;
        Ok((outcome, effects))
    }

    /// Execute one purely transactional `UnitKind::Stackful` step.
    ///
    /// Caller (`StackfulEngine`) commits `effects` atomically iff `Ok` is returned.
    pub fn run_stackful_step<H: CapInvokeHost>(
        &mut self,
        unit: &UnitView<'_>,
        host: &mut H,
        fuel: u32,
    ) -> Result<(i32, StepEffects), VmError> {
        if unit.kind() != UnitKind::Stackful {
            return Err(VmError::WrongUnitKind);
        }
        let mut effects = StepEffects::init_from(&self.globals);
        let mut mode = ExecMode::Stackful;
        match self.run_loop(unit, host, &mut mode, &mut effects, fuel)? {
            StepStop::Halted(val) => Ok((low_i32(val), effects)),
            StepStop::Parked { .. } => Err(VmError::UnexpectedYield),
            StepStop::Continue => Err(VmError::FuelExhausted),
        }
    }

    /// Execute one purely transactional `UnitKind::TraceProbe` step over a lossless
    /// 64-byte [`ProbeEvent`] and read-only committed `[ScratchMap<256>; 4]`.
    ///
    /// Caller (`TraceProbeEngine`) commits `effects` (`globals_staging`,
    /// `scratch_ops`, `probe_emissions`, `traces`) atomically iff `Ok` is returned.
    pub fn eval_probe_step(
        &mut self,
        unit: &UnitView<'_>,
        event: &ProbeEvent,
        committed_scratch: &[ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS],
        fuel: u32,
    ) -> Result<(ProbeOutcome, StepEffects), VmError> {
        if unit.kind() != UnitKind::TraceProbe {
            return Err(VmError::WrongUnitKind);
        }
        let mut effects = StepEffects::init_from(&self.globals);
        let mut mode = ExecMode::TraceProbe {
            event,
            scratch: committed_scratch,
        };
        let mut no_cap = NoCapHost;
        match self.run_loop(unit, &mut no_cap, &mut mode, &mut effects, fuel)? {
            StepStop::Halted(val) => {
                let outcome = ProbeOutcome::from_i64(val).ok_or(VmError::InvalidProbeOutcome)?;
                Ok((outcome, effects))
            }
            StepStop::Parked { .. } => Err(VmError::UnexpectedYield),
            StepStop::Continue => Err(VmError::FuelExhausted),
        }
    }

    #[inline]
    fn reset_execution_frame(&mut self) {
        self.sp = 0;
        self.current_base_sp = 0;
        self.call_depth = 0;
        self.locals = [0; MAX_LOCALS];
    }

    #[inline]
    fn push(&mut self, value: i64) -> Result<(), VmError> {
        if self.sp >= MAX_STACK {
            return Err(VmError::StackOverflow);
        }
        self.stack[self.sp] = value;
        self.sp += 1;
        Ok(())
    }

    #[inline]
    fn pop(&mut self) -> Result<i64, VmError> {
        if self.sp <= self.current_base_sp {
            return Err(VmError::StackUnderflow);
        }
        self.sp -= 1;
        Ok(self.stack[self.sp])
    }

    #[inline]
    fn peek(&self) -> Result<i64, VmError> {
        if self.sp <= self.current_base_sp {
            return Err(VmError::StackUnderflow);
        }
        Ok(self.stack[self.sp - 1])
    }

    fn run_loop<H: CapInvokeHost>(
        &mut self,
        unit: &UnitView<'_>,
        host: &mut H,
        mode: &mut ExecMode<'_>,
        effects: &mut StepEffects,
        mut fuel: u32,
    ) -> Result<StepStop, VmError> {
        self.reset_execution_frame();
        let mut pc = unit.entry_pc();
        let insn_count = u32::try_from(unit.insn_count()).map_err(|_| VmError::InvalidInstruction)?;

        loop {
            if fuel == 0 {
                self.last_fuel_remaining = 0;
                return Err(VmError::FuelExhausted);
            }
            fuel -= 1;

            let op = unit.fetch_insn(pc).ok_or(VmError::InvalidInstruction)?;
            if !op.allowed_in(unit.kind()) {
                self.last_fuel_remaining = fuel;
                return Err(VmError::ModeIllegalOpcode);
            }

            let mut next_pc = pc.wrapping_add(1);
            let step = match self.exec_opcode(op, unit, host, mode, effects, &mut next_pc) {
                Ok(s) => s,
                Err(err) => {
                    self.last_fuel_remaining = fuel;
                    return Err(err);
                }
            };

            match step {
                StepStop::Continue => {
                    if next_pc >= insn_count {
                        self.last_fuel_remaining = fuel;
                        return Err(VmError::InvalidJumpTarget);
                    }
                    pc = next_pc;
                }
                done => {
                    self.last_fuel_remaining = fuel;
                    return Ok(done);
                }
            }
        }
    }

    fn exec_opcode<H: CapInvokeHost>(
        &mut self,
        op: Opcode,
        unit: &UnitView<'_>,
        host: &mut H,
        mode: &mut ExecMode<'_>,
        effects: &mut StepEffects,
        next_pc: &mut u32,
    ) -> Result<StepStop, VmError> {
        let insn_count =
            u32::try_from(unit.insn_count()).map_err(|_| VmError::InvalidInstruction)?;
        match op {
            Opcode::PushConst(idx) => {
                let val = unit.get_const(idx).ok_or(VmError::ConstOutOfBounds)?;
                self.push(val)?;
            }
            Opcode::PushInt(v) => self.push(i64::from(v))?,
            Opcode::Pop => {
                let _ = self.pop()?;
            }
            Opcode::Dup => {
                let v = self.peek()?;
                self.push(v)?;
            }
            Opcode::LoadLocal(_)
            | Opcode::StoreLocal(_)
            | Opcode::LoadGlobal(_)
            | Opcode::StoreGlobal(_)
            | Opcode::LoadFrameSlot(_)
            | Opcode::StoreFrameSlot(_)
            | Opcode::GetResumeState => self.exec_slot_op(op, unit, mode, effects)?,

            Opcode::Add
            | Opcode::Sub
            | Opcode::Mul
            | Opcode::Div
            | Opcode::Mod
            | Opcode::Neg
            | Opcode::BitAnd
            | Opcode::BitOr
            | Opcode::BitXor
            | Opcode::Shl
            | Opcode::Shr
            | Opcode::Eq
            | Opcode::Ne
            | Opcode::Lt
            | Opcode::Le
            | Opcode::Gt
            | Opcode::Ge
            | Opcode::And
            | Opcode::Or
            | Opcode::Not => self.exec_alu_op(op)?,

            Opcode::Jump(_)
            | Opcode::JumpIfFalse(_)
            | Opcode::Call { .. }
            | Opcode::Ret
            | Opcode::YieldCoop(_)
            | Opcode::Halt
            | Opcode::TryRecvEndpoint(_)
            | Opcode::ParkAwait { .. } => {
                return self.exec_control_op(op, insn_count, host, mode, next_pc);
            }

            Opcode::NativeCapInvoke { .. } | Opcode::NativeTrace => {
                self.exec_native_op(op, host, mode, effects)?;
            }

            Opcode::LoadPolicyField(_)
            | Opcode::LoadPolicyGroupMember
            | Opcode::EmitPolicyRestart(_)
            | Opcode::EmitPolicyTeardown
            | Opcode::EmitPolicyStart
            | Opcode::EmitPolicyRebind(_) => {
                self.exec_policy_op(op, mode, effects)?;
            }

            Opcode::LoadProbeField(_)
            | Opcode::ScratchSet(_)
            | Opcode::ScratchGet { .. }
            | Opcode::ScratchDelete(_)
            | Opcode::EmitProbeCount(_)
            | Opcode::EmitProbeQuantize(_)
            | Opcode::EmitProbeLQuantize { .. }
            | Opcode::EmitProbeScalar { .. } => {
                self.exec_probe_op(op, mode, effects)?;
            }
        }
        Ok(StepStop::Continue)
    }

    fn exec_slot_op(
        &mut self,
        op: Opcode,
        unit: &UnitView<'_>,
        mode: &ExecMode<'_>,
        effects: &mut StepEffects,
    ) -> Result<(), VmError> {
        match op {
            Opcode::LoadLocal(slot) => {
                let val = *self
                    .locals
                    .get(slot as usize)
                    .ok_or(VmError::LocalOutOfBounds)?;
                self.push(val)
            }
            Opcode::StoreLocal(slot) => {
                let val = self.pop()?;
                let dst = self
                    .locals
                    .get_mut(slot as usize)
                    .ok_or(VmError::LocalOutOfBounds)?;
                *dst = val;
                Ok(())
            }
            Opcode::LoadGlobal(slot) => {
                if slot >= unit.global_slots() {
                    return Err(VmError::GlobalOutOfBounds);
                }
                let val = *effects
                    .globals_staging
                    .get(slot as usize)
                    .ok_or(VmError::GlobalOutOfBounds)?;
                self.push(val)
            }
            Opcode::StoreGlobal(slot) => {
                if slot >= unit.global_slots() {
                    return Err(VmError::GlobalOutOfBounds);
                }
                let val = self.pop()?;
                let dst = effects
                    .globals_staging
                    .get_mut(slot as usize)
                    .ok_or(VmError::GlobalOutOfBounds)?;
                *dst = val;
                Ok(())
            }
            Opcode::LoadFrameSlot(slot) => {
                let frame = match mode {
                    ExecMode::SentinelProc { frame, .. } => *frame,
                    _ => return Err(VmError::ModeIllegalOpcode),
                };
                if slot >= unit.frame_slots() || (slot as usize) >= MAX_FRAME_SLOTS {
                    return Err(VmError::FrameSlotOutOfBounds);
                }
                let val = if let Some(staged) = effects.frame_slot_writes[slot as usize] {
                    staged
                } else {
                    let off = (slot as usize) * 8;
                    let s = frame.get(off..off + 8).ok_or(VmError::FrameTooSmall)?;
                    i64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
                };
                self.push(val)
            }
            Opcode::StoreFrameSlot(slot) => {
                if !matches!(mode, ExecMode::SentinelProc { .. }) {
                    return Err(VmError::ModeIllegalOpcode);
                }
                if slot >= unit.frame_slots() || (slot as usize) >= MAX_FRAME_SLOTS {
                    return Err(VmError::FrameSlotOutOfBounds);
                }
                let val = self.pop()?;
                effects.frame_slot_writes[slot as usize] = Some(val);
                Ok(())
            }
            Opcode::GetResumeState => {
                let resume_state = match mode {
                    ExecMode::SentinelProc { resume_state, .. } => *resume_state,
                    _ => return Err(VmError::ModeIllegalOpcode),
                };
                self.push(i64::from(resume_state))
            }
            _ => Err(VmError::InvalidInstruction),
        }
    }

    fn exec_alu_op(&mut self, op: Opcode) -> Result<(), VmError> {
        match op {
            Opcode::Add => self.binop(|a, b| Ok(a.wrapping_add(b))),
            Opcode::Sub => self.binop(|a, b| Ok(a.wrapping_sub(b))),
            Opcode::Mul => self.binop(|a, b| Ok(a.wrapping_mul(b))),
            Opcode::Div => self.binop(|a, b| {
                if b == 0 {
                    Err(VmError::DivisionByZero)
                } else {
                    Ok(a.wrapping_div(b))
                }
            }),
            Opcode::Mod => self.binop(|a, b| {
                if b == 0 {
                    Err(VmError::DivisionByZero)
                } else {
                    Ok(a.wrapping_rem(b))
                }
            }),
            Opcode::Neg => {
                let a = self.pop()?;
                self.push(a.wrapping_neg())
            }
            Opcode::BitAnd => self.binop(|a, b| Ok(a & b)),
            Opcode::BitOr => self.binop(|a, b| Ok(a | b)),
            Opcode::BitXor => self.binop(|a, b| Ok(a ^ b)),
            Opcode::Shl => self.binop(|a, b| Ok(a.wrapping_shl(low_u32(b) & 63))),
            Opcode::Shr => self.binop(|a, b| Ok(a.wrapping_shr(low_u32(b) & 63))),
            Opcode::Eq => self.binop(|a, b| Ok(i64::from(a == b))),
            Opcode::Ne => self.binop(|a, b| Ok(i64::from(a != b))),
            Opcode::Lt => self.binop(|a, b| Ok(i64::from(a < b))),
            Opcode::Le => self.binop(|a, b| Ok(i64::from(a <= b))),
            Opcode::Gt => self.binop(|a, b| Ok(i64::from(a > b))),
            Opcode::Ge => self.binop(|a, b| Ok(i64::from(a >= b))),
            Opcode::And => self.binop(|a, b| Ok(i64::from(a != 0 && b != 0))),
            Opcode::Or => self.binop(|a, b| Ok(i64::from(a != 0 || b != 0))),
            Opcode::Not => {
                let a = self.pop()?;
                self.push(i64::from(a == 0))
            }
            _ => Err(VmError::InvalidInstruction),
        }
    }

    fn exec_control_op<H: CapInvokeHost>(
        &mut self,
        op: Opcode,
        insn_count: u32,
        host: &mut H,
        mode: &mut ExecMode<'_>,
        next_pc: &mut u32,
    ) -> Result<StepStop, VmError> {
        match op {
            Opcode::Jump(target) => {
                if target >= insn_count {
                    return Err(VmError::InvalidJumpTarget);
                }
                *next_pc = target;
            }
            Opcode::JumpIfFalse(target) => {
                let cond = self.pop()?;
                if cond == 0 {
                    if target >= insn_count {
                        return Err(VmError::InvalidJumpTarget);
                    }
                    *next_pc = target;
                }
            }
            Opcode::Call { target, argc } => {
                if target >= insn_count {
                    return Err(VmError::InvalidJumpTarget);
                }
                let argc_usize = argc as usize;
                if argc_usize > MAX_LOCALS {
                    return Err(VmError::LocalOutOfBounds);
                }
                if self.call_depth >= MAX_CALL_DEPTH {
                    return Err(VmError::CallDepthExceeded);
                }
                let mut callee_locals = [0i64; MAX_LOCALS];
                let mut i = argc_usize;
                while i > 0 {
                    i -= 1;
                    callee_locals[i] = self.pop()?;
                }
                self.frames[self.call_depth] = CallFrame {
                    return_pc: *next_pc,
                    caller_base_sp: self.current_base_sp,
                    locals: self.locals,
                };
                self.call_depth += 1;
                self.current_base_sp = self.sp;
                self.locals = callee_locals;
                *next_pc = target;
            }
            Opcode::Ret => {
                if self.call_depth == 0 {
                    return Err(VmError::CallStackUnderflow);
                }
                let ret_val = if self.sp > self.current_base_sp {
                    self.pop()?
                } else {
                    0
                };
                self.sp = self.current_base_sp;
                self.call_depth -= 1;
                let frame = self.frames[self.call_depth];
                self.current_base_sp = frame.caller_base_sp;
                self.locals = frame.locals;
                self.push(ret_val)?;
                *next_pc = frame.return_pc;
            }
            Opcode::YieldCoop(next_state) => {
                if !matches!(mode, ExecMode::SentinelProc { .. }) {
                    return Err(VmError::UnexpectedYield);
                }
                return Ok(StepStop::Parked {
                    next_state,
                    wait_ep_mask: POLL_PARK_SELF_WAKE_MASK,
                });
            }
            Opcode::Halt => {
                let ret = if self.sp > self.current_base_sp {
                    self.pop()?
                } else {
                    0
                };
                return Ok(StepStop::Halted(ret));
            }
            Opcode::TryRecvEndpoint(ep_slot) => self.exec_try_recv_endpoint(ep_slot, host, mode)?,
            Opcode::ParkAwait {
                ep_slot,
                next_state,
            } => {
                if !matches!(mode, ExecMode::SentinelProc { .. }) {
                    return Err(VmError::UnexpectedYield);
                }
                if ep_slot == 0 || ep_slot >= 64 {
                    return Err(VmError::InvalidInstruction);
                }
                return Ok(StepStop::Parked {
                    next_state,
                    wait_ep_mask: 1u64 << ep_slot,
                });
            }
            _ => return Err(VmError::InvalidInstruction),
        }
        Ok(StepStop::Continue)
    }

    fn exec_try_recv_endpoint<H: CapInvokeHost>(
        &mut self,
        ep_slot: u16,
        host: &mut H,
        mode: &mut ExecMode<'_>,
    ) -> Result<(), VmError> {
        let delivered = match mode {
            ExecMode::SentinelProc {
                staged_msg,
                msg_consumed,
                ..
            } => {
                if *msg_consumed {
                    None
                } else if let Some(msg) = *staged_msg {
                    if msg.ep_slot == ep_slot {
                        *msg_consumed = true;
                        Some(msg)
                    } else {
                        None
                    }
                } else if let Some(msg) = host.try_recv_endpoint(ep_slot) {
                    if msg.ep_slot == ep_slot {
                        *staged_msg = Some(msg);
                        *msg_consumed = true;
                        Some(msg)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            _ => return Err(VmError::ModeIllegalOpcode),
        };
        if let Some(msg) = delivered {
            self.push(msg.sender_pid.cast_signed())?;
            self.push(msg.msg_tag.cast_signed())?;
            self.push(msg.words[0].cast_signed())?;
            self.push(msg.words[1].cast_signed())?;
            self.push(msg.words[2].cast_signed())?;
            self.push(msg.words[3].cast_signed())?;
            self.push(1)?;
        } else {
            self.push(0)?;
        }
        Ok(())
    }

    fn exec_native_op<H: CapInvokeHost>(
        &mut self,
        op: Opcode,
        host: &mut H,
        mode: &ExecMode<'_>,
        effects: &mut StepEffects,
    ) -> Result<(), VmError> {
        match op {
            Opcode::NativeCapInvoke { argc, cap_slot } => {
                if !matches!(mode, ExecMode::SentinelProc { .. } | ExecMode::Stackful) {
                    return Err(VmError::ModeIllegalOpcode);
                }
                let n = argc as usize;
                if n > MAX_CAP_INVOKE_ARGS {
                    return Err(VmError::TooManyNativeArgs);
                }
                let mut args = [0u64; MAX_CAP_INVOKE_ARGS];
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    args[i] = self.pop()?.cast_unsigned();
                }
                let selector = low_u32(self.pop()?);
                let (ret_val, status) = host.cap_invoke(cap_slot, selector, &args[..n]);
                self.push(ret_val)?;
                self.push(i64::from(status))
            }
            Opcode::NativeTrace => {
                let a3 = self.pop()?.cast_unsigned();
                let a2 = self.pop()?.cast_unsigned();
                let a1 = self.pop()?.cast_unsigned();
                let a0 = self.pop()?.cast_unsigned();
                let level_raw = low_u32(self.pop()?);
                let event_id = low_u32(self.pop()?);
                let level = TraceLevel::from_u32(level_raw).unwrap_or(TraceLevel::Info);
                let ts = match mode {
                    ExecMode::Policy { event } => event.timestamp_tsc,
                    ExecMode::TraceProbe { event, .. } => event.timestamp_tsc,
                    _ => 0,
                };
                let rec = TraceRecord::new(event_id, level, ts, &[a0, a1, a2, a3]);
                effects.push_trace(rec)
            }
            _ => Err(VmError::InvalidInstruction),
        }
    }

    fn exec_policy_op(
        &mut self,
        op: Opcode,
        mode: &ExecMode<'_>,
        effects: &mut StepEffects,
    ) -> Result<(), VmError> {
        let ev = match mode {
            ExecMode::Policy { event } => *event,
            _ => return Err(VmError::ModeIllegalOpcode),
        };
        match op {
            Opcode::LoadPolicyField(field) => {
                let val = match field {
                    POLICY_FIELD_KIND => i64::from(ev.kind as u32),
                    POLICY_FIELD_PID => ev.pid.get().cast_signed(),
                    POLICY_FIELD_EPOCH => ev.epoch.get().cast_signed(),
                    POLICY_FIELD_DOMAIN_ID => ev.domain_id.get().cast_signed(),
                    POLICY_FIELD_GROUP_ID => ev.group_id.map_or(0, GroupId::get).cast_signed(),
                    POLICY_FIELD_REASON_CODE => i64::from(ev.reason_code),
                    POLICY_FIELD_TIMESTAMP_TSC => ev.timestamp_tsc.cast_signed(),
                    POLICY_FIELD_GROUP_LEN => i64::from(ev.group_member_count),
                    _ => return Err(VmError::InvalidInstruction),
                };
                self.push(val)
            }
            Opcode::LoadPolicyGroupMember => {
                let idx = self.pop()?;
                let members = ev.group_members();
                let idx_usize = usize::try_from(idx).map_err(|_| VmError::GroupIndexOutOfBounds)?;
                let pid = *members
                    .get(idx_usize)
                    .and_then(Option::as_ref)
                    .ok_or(VmError::GroupIndexOutOfBounds)?;
                self.push(pid.get().cast_signed())
            }
            Opcode::EmitPolicyRestart(mode_raw) => {
                let restart_mode = match mode_raw {
                    RESTART_MODE_COLD => RestartMode::Cold,
                    RESTART_MODE_REHYDRATE => RestartMode::RehydrateIfAvailable,
                    _ => return Err(VmError::InvalidPolicyArg),
                };
                let reason_raw = self.pop()?;
                let target_raw = self.pop()?;
                let reason_hint = u32::try_from(reason_raw).map_err(|_| VmError::InvalidPolicyArg)?;
                if target_raw <= 0 {
                    return Err(VmError::InvalidPolicyArg);
                }
                let target =
                    ProcessId::new(target_raw.cast_unsigned()).ok_or(VmError::InvalidPolicyArg)?;
                effects.push_action(TopologyAction::RestartProcess {
                    target,
                    mode: restart_mode,
                    reason_hint,
                })
            }
            Opcode::EmitPolicyTeardown => {
                let reason_raw = self.pop()?;
                let target_raw = self.pop()?;
                let reason_hint = u32::try_from(reason_raw).map_err(|_| VmError::InvalidPolicyArg)?;
                if target_raw <= 0 {
                    return Err(VmError::InvalidPolicyArg);
                }
                let target =
                    ProcessId::new(target_raw.cast_unsigned()).ok_or(VmError::InvalidPolicyArg)?;
                effects.push_action(TopologyAction::TeardownProcess {
                    target,
                    reason_hint,
                })
            }
            Opcode::EmitPolicyStart => self.exec_emit_policy_start(effects),
            Opcode::EmitPolicyRebind(sub_kind) => self.exec_emit_policy_rebind(sub_kind, effects),
            _ => Err(VmError::InvalidInstruction),
        }
    }

    fn exec_emit_policy_start(&mut self, effects: &mut StepEffects) -> Result<(), VmError> {
        let poll_quota_raw = self.pop()?;
        let max_regions_raw = self.pop()?;
        let stack_raw = self.pop()?;
        let arena_raw = self.pop()?;
        let group_raw = self.pop()?;
        let dom_raw = self.pop()?;
        let mod_raw = self.pop()?;

        let mod_u32 = u32::try_from(mod_raw).map_err(|_| VmError::InvalidPolicyArg)?;
        let module_id = ModuleId::new(mod_u32).ok_or(VmError::InvalidPolicyArg)?;
        if dom_raw <= 0 || group_raw < 0 || arena_raw < 0 || stack_raw < 0 {
            return Err(VmError::InvalidPolicyArg);
        }
        let domain_id = DomainId::new(dom_raw.cast_unsigned()).ok_or(VmError::InvalidPolicyArg)?;
        let group_id = if group_raw == 0 {
            None
        } else {
            Some(GroupId::new(group_raw.cast_unsigned()).ok_or(VmError::InvalidPolicyArg)?)
        };
        let max_regions = u32::try_from(max_regions_raw).map_err(|_| VmError::InvalidPolicyArg)?;
        let poll_quota_tsc =
            u32::try_from(poll_quota_raw).map_err(|_| VmError::InvalidPolicyArg)?;

        effects.push_action(TopologyAction::StartProgram {
            module_id,
            domain_id,
            group_id,
            budget: ResourceBudget {
                arena_bytes: arena_raw.cast_unsigned(),
                stack_bytes: stack_raw.cast_unsigned(),
                max_regions,
                poll_quota_tsc,
            },
            placement: PlacementHint::default(),
        })
    }

    fn exec_emit_policy_rebind(
        &mut self,
        sub_kind: u8,
        effects: &mut StepEffects,
    ) -> Result<(), VmError> {
        let mut mutations = [SlotMutation::EMPTY; MAX_REBIND_MUTATIONS];
        let target = match sub_kind {
            REBIND_SUB_REVOKE_SLOT => {
                let slot_raw = self.pop()?;
                let target_raw = self.pop()?;
                if target_raw <= 0 || !(1..64).contains(&slot_raw) {
                    return Err(VmError::InvalidPolicyArg);
                }
                let target =
                    ProcessId::new(target_raw.cast_unsigned()).ok_or(VmError::InvalidPolicyArg)?;
                let slot_u32 = u32::try_from(slot_raw).map_err(|_| VmError::InvalidPolicyArg)?;
                mutations[0] = SlotMutation {
                    target_slot: CapSlot(slot_u32),
                    op: SlotOp::Revoke,
                };
                target
            }
            REBIND_SUB_ENDPOINT => {
                let rights_raw = self.pop()?;
                let ep_raw = self.pop()?;
                let slot_raw = self.pop()?;
                let target_raw = self.pop()?;
                if target_raw <= 0 || ep_raw <= 0 || !(1..64).contains(&slot_raw) {
                    return Err(VmError::InvalidPolicyArg);
                }
                let target =
                    ProcessId::new(target_raw.cast_unsigned()).ok_or(VmError::InvalidPolicyArg)?;
                let endpoint =
                    EndpointId::new(ep_raw.cast_unsigned()).ok_or(VmError::InvalidPolicyArg)?;
                let rights_u8 = u8::try_from(rights_raw).map_err(|_| VmError::InvalidPolicyArg)?;
                let rights = EpRights::from_u8(rights_u8).ok_or(VmError::InvalidPolicyArg)?;
                let slot_u32 = u32::try_from(slot_raw).map_err(|_| VmError::InvalidPolicyArg)?;
                mutations[0] = SlotMutation {
                    target_slot: CapSlot(slot_u32),
                    op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint, rights }),
                };
                target
            }
            _ => return Err(VmError::InvalidPolicyArg),
        };
        effects.push_action(TopologyAction::RebindSlots {
            target,
            mutation_count: 1,
            mutations,
        })
    }

    fn exec_probe_op(
        &mut self,
        op: Opcode,
        mode: &ExecMode<'_>,
        effects: &mut StepEffects,
    ) -> Result<(), VmError> {
        let (ev, scratch) = match mode {
            ExecMode::TraceProbe { event, scratch } => (*event, *scratch),
            _ => return Err(VmError::ModeIllegalOpcode),
        };
        match op {
            Opcode::LoadProbeField(field) => {
                let val = match field {
                    PROBE_FIELD_TSC => ev.timestamp_tsc.cast_signed(),
                    PROBE_FIELD_PID => ev.pid.cast_signed(),
                    PROBE_FIELD_DOMAIN => ev.domain.cast_signed(),
                    PROBE_FIELD_PROBE_ID => i64::from(ev.probe_id),
                    PROBE_FIELD_PROVIDER => i64::from(ev.provider),
                    PROBE_FIELD_CPU_ID => i64::from(ev.cpu_id),
                    PROBE_FIELD_FLAGS => i64::from(ev.flags),
                    PROBE_FIELD_ARG0 => ev.arg0.cast_signed(),
                    PROBE_FIELD_ARG1 => ev.arg1.cast_signed(),
                    PROBE_FIELD_ARG2 => ev.arg2.cast_signed(),
                    PROBE_FIELD_ARG3 => ev.arg3.cast_signed(),
                    _ => return Err(VmError::InvalidInstruction),
                };
                self.push(val)
            }
            Opcode::ScratchSet(map_id) => {
                if (map_id as usize) >= NUM_SCRATCH_MAPS {
                    return Err(VmError::InvalidProbeArg);
                }
                let val = self.pop()?.cast_unsigned();
                let key = self.pop()?.cast_unsigned();
                let fits = effective_scratch_can_set(
                    &scratch[map_id as usize],
                    effects.scratch_ops(),
                    map_id,
                    key,
                );
                if fits {
                    effects.push_scratch_op(ScratchOp::Set { map_id, key, val })?;
                } else {
                    effects.push_scratch_op(ScratchOp::RecordDrop { map_id })?;
                }
                self.push(i64::from(fits))
            }
            Opcode::ScratchGet { map_id, take } => {
                if (map_id as usize) >= NUM_SCRATCH_MAPS {
                    return Err(VmError::InvalidProbeArg);
                }
                let key = self.pop()?.cast_unsigned();
                if let Some(val) = effective_scratch_lookup(
                    &scratch[map_id as usize],
                    effects.scratch_ops(),
                    map_id,
                    key,
                ) {
                    if take {
                        effects.push_scratch_op(ScratchOp::Delete { map_id, key })?;
                    }
                    self.push(val.cast_signed())?;
                    self.push(1)
                } else {
                    self.push(0)?;
                    self.push(0)
                }
            }
            Opcode::ScratchDelete(map_id) => {
                if (map_id as usize) >= NUM_SCRATCH_MAPS {
                    return Err(VmError::InvalidProbeArg);
                }
                let key = self.pop()?.cast_unsigned();
                effects.push_scratch_op(ScratchOp::Delete { map_id, key })
            }
            Opcode::EmitProbeCount(_)
            | Opcode::EmitProbeQuantize(_)
            | Opcode::EmitProbeLQuantize { .. }
            | Opcode::EmitProbeScalar { .. } => self.exec_probe_emit_op(op, effects),
            _ => Err(VmError::InvalidInstruction),
        }
    }

    fn exec_probe_emit_op(&mut self, op: Opcode, effects: &mut StepEffects) -> Result<(), VmError> {
        match op {
            Opcode::EmitProbeCount(agg_id) => {
                let delta = self.pop()?.max(0).cast_unsigned();
                let k1 = self.pop()?.cast_unsigned();
                let k0 = self.pop()?.cast_unsigned();
                effects.push_probe_emission(ProbeSampleEmission::Count {
                    agg_id,
                    key: AggKey { k0, k1 },
                    delta,
                })
            }
            Opcode::EmitProbeQuantize(agg_id) => {
                let sample = self.pop()?.max(0).cast_unsigned();
                let k1 = self.pop()?.cast_unsigned();
                let k0 = self.pop()?.cast_unsigned();
                effects.push_probe_emission(ProbeSampleEmission::Quantize {
                    agg_id,
                    key: AggKey { k0, k1 },
                    value: sample,
                })
            }
            Opcode::EmitProbeLQuantize {
                steps,
                agg_id,
                step,
            } => {
                let base_raw = self.pop()?;
                if base_raw < 0 || step == 0 || steps == 0 || steps > 62 {
                    return Err(VmError::InvalidProbeArg);
                }
                let sample = self.pop()?.max(0).cast_unsigned();
                let k1 = self.pop()?.cast_unsigned();
                let k0 = self.pop()?.cast_unsigned();
                effects.push_probe_emission(ProbeSampleEmission::LQuantize {
                    agg_id,
                    key: AggKey { k0, k1 },
                    value: sample,
                    base: base_raw.cast_unsigned(),
                    step,
                    steps,
                })
            }
            Opcode::EmitProbeScalar { scalar_op, agg_id } => {
                let sample = self.pop()?.max(0).cast_unsigned();
                let k1 = self.pop()?.cast_unsigned();
                let k0 = self.pop()?.cast_unsigned();
                effects.push_probe_emission(ProbeSampleEmission::Scalar {
                    agg_id,
                    scalar_op,
                    key: AggKey { k0, k1 },
                    value: sample,
                })
            }
            _ => Err(VmError::InvalidInstruction),
        }
    }

    #[inline]
    fn binop<F: FnOnce(i64, i64) -> Result<i64, VmError>>(&mut self, f: F) -> Result<(), VmError> {
        let rhs = self.pop()?;
        let lhs = self.pop()?;
        let out = f(lhs, rhs)?;
        self.push(out)
    }
}

#[inline]
const fn low_i32(v: i64) -> i32 {
    let b = v.to_le_bytes();
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
const fn low_u32(v: i64) -> u32 {
    let b = v.to_le_bytes();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Read-your-own-writes lookup through `ops` layered over immutable `committed`.
fn effective_scratch_lookup(
    committed: &ScratchMap<DEFAULT_SCRATCH_MAP_CAP>,
    ops: &[ScratchOp],
    map_id: u8,
    key: u64,
) -> Option<u64> {
    for &op in ops.iter().rev() {
        match op {
            ScratchOp::Set {
                map_id: m,
                key: k,
                val,
            } if m == map_id && k == key => return Some(val),
            ScratchOp::Delete { map_id: m, key: k } if m == map_id && k == key => return None,
            _ => {}
        }
    }
    committed.get(key)
}

/// Simulate whether inserting/updating `new_key` into `map_id` will succeed without
/// mutating `committed`, honoring all prior staged `ops` in this step.
fn effective_scratch_can_set(
    committed: &ScratchMap<DEFAULT_SCRATCH_MAP_CAP>,
    ops: &[ScratchOp],
    map_id: u8,
    new_key: u64,
) -> bool {
    if effective_scratch_lookup(committed, ops, map_id, new_key).is_some() {
        return true;
    }
    // Replay net occupancy of `map_id` across at most `MAX_STEP_SCRATCH_OPS` (16) staged ops.
    let mut sim_len = committed.len();
    let mut inserted = [0u64; MAX_STEP_SCRATCH_OPS];
    let mut inserted_len = 0usize;
    let mut deleted = [0u64; MAX_STEP_SCRATCH_OPS];
    let mut deleted_len = 0usize;

    let contains = |arr: &[u64], len: usize, k: u64| -> bool { arr[..len].contains(&k) };
    let remove = |arr: &mut [u64], len: &mut usize, k: u64| {
        if let Some(pos) = arr[..*len].iter().position(|&x| x == k) {
            *len -= 1;
            arr[pos] = arr[*len];
        }
    };

    for &op in ops {
        match op {
            ScratchOp::Set {
                map_id: m,
                key: k,
                ..
            } if m == map_id => {
                let in_committed = committed.contains_key(k);
                let currently_present = if in_committed {
                    !contains(&deleted, deleted_len, k)
                } else {
                    contains(&inserted, inserted_len, k)
                };
                if !currently_present && sim_len < DEFAULT_SCRATCH_MAP_CAP {
                    if in_committed {
                        remove(&mut deleted, &mut deleted_len, k);
                    } else if inserted_len < MAX_STEP_SCRATCH_OPS {
                        inserted[inserted_len] = k;
                        inserted_len += 1;
                    }
                    sim_len += 1;
                }
            }
            ScratchOp::Delete { map_id: m, key: k } if m == map_id => {
                let in_committed = committed.contains_key(k);
                let currently_present = if in_committed {
                    !contains(&deleted, deleted_len, k)
                } else {
                    contains(&inserted, inserted_len, k)
                };
                if currently_present {
                    if in_committed {
                        if deleted_len < MAX_STEP_SCRATCH_OPS {
                            deleted[deleted_len] = k;
                            deleted_len += 1;
                        }
                    } else {
                        remove(&mut inserted, &mut inserted_len, k);
                    }
                    sim_len = sim_len.saturating_sub(1);
                }
            }
            _ => {}
        }
    }

    sim_len < DEFAULT_SCRATCH_MAP_CAP
}
