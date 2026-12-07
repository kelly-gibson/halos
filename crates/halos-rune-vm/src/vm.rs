//! Deterministic, fuel-bounded, fixed-memory Rune VM (`halos-rune-vm`).
//!
//! Enforces:
//! - Strictly bounded operand stack (`MAX_STACK = 64`), locals (`MAX_LOCALS = 32`),
//!   call depth (`MAX_CALL_DEPTH = 16`), and persistent globals (`MAX_GLOBALS = 64`).
//! - Per-instruction deterministic `fuel: u32` metering (`VmError::FuelExhausted` at 0).
//! - Exhaustive 4-function [`BoundNativeHost`] trait (`SENTINEL-SPEC v0.5.0 §4.4`).
//! - Flat-state `#[sentinelproc]` execution over `&mut [u8]` matching `FrameHeader`
//!   (`state` at `0..4`, hoisted `i64` locals starting at byte offset `16`).

use halos_abi::{GroupId, ProcessId, TraceLevel, TraceRecord};

pub use halos_abi::{
    Decision, EVENT_KIND_EXIT, EVENT_KIND_FAULT, EVENT_KIND_START, EVENT_KIND_TICK, PolicyEvent,
};

use crate::bound_native;
use crate::bytecode::{
    DECISION_ESCALATE, DECISION_IGNORE, DECISION_RESTART, DECISION_RESTART_GROUP,
    DECISION_TEARDOWN, EVENT_FIELD_EPOCH, EVENT_FIELD_FAULT_KIND, EVENT_FIELD_GROUP_ID,
    EVENT_FIELD_KIND, EVENT_FIELD_PID, EVENT_FIELD_TIMESTAMP, Opcode,
};
use crate::unit::{UnitKind, UnitView};

/// Maximum operand stack depth (in `i64` words).
pub const MAX_STACK: usize = 64;

/// Maximum local variable slots per call frame.
pub const MAX_LOCALS: usize = 32;

/// Maximum nested function call depth.
pub const MAX_CALL_DEPTH: usize = 16;

/// Maximum persistent policy global state slots.
pub const MAX_GLOBALS: usize = 64;

/// Maximum arguments passed to `BoundNativeHost::cap_invoke` (matches the
/// 4 extra register slots `RDX, R10, R8, R9` of `SENTINEL §5.3.1` `SYSCALL` ABI).
pub const MAX_CAP_INVOKE_ARGS: usize = 4;

/// Canonical byte offset of hoisted `#[sentinelproc]` `i64` slots immediately
/// following `FrameHeader` (`state: u32`, `size: u32`, `poll_entry: u64`).
pub const FRAME_HEADER_BYTES: usize = 16;

/// Outcome of one cooperative poll of a `#[sentinelproc]` stackless actor.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SentinelProcStatus {
    /// Suspended at a `YieldSuspend(next_state)` point; `FrameHeader.state` has
    /// been updated to `next_state` and hoisted locals persist in `frame_bytes`.
    Pending { next_state: u32 },
    /// Completed execution with final return value.
    Completed(i64),
}

/// Exhaustive 4-function privileged host boundary (`SENTINEL-SPEC v0.5.0 §4.4`).
///
/// Nothing else crosses from Rune bytecode into native authority.
pub trait BoundNativeHost {
    /// Propose that Sentinel-Core restart `target`.
    fn propose_restart(&mut self, target: ProcessId, reason_hint: u32);
    /// Propose that Sentinel-Core tear down `target`.
    fn propose_teardown(&mut self, target: ProcessId, reason_hint: u32);
    /// Invoke a kernel capability held in CSpace `slot`.
    fn cap_invoke(&mut self, slot: u32, selector: u32, args: &[u64]) -> (u64, u32);
    /// Emit a zero-authority structured trace record.
    fn trace(&mut self, record: &TraceRecord);
}

impl<T: BoundNativeHost + ?Sized> BoundNativeHost for &mut T {
    #[inline]
    fn propose_restart(&mut self, target: ProcessId, reason_hint: u32) {
        (**self).propose_restart(target, reason_hint);
    }

    #[inline]
    fn propose_teardown(&mut self, target: ProcessId, reason_hint: u32) {
        (**self).propose_teardown(target, reason_hint);
    }

    #[inline]
    fn cap_invoke(&mut self, slot: u32, selector: u32, args: &[u64]) -> (u64, u32) {
        (**self).cap_invoke(slot, selector, args)
    }

    #[inline]
    fn trace(&mut self, record: &TraceRecord) {
        (**self).trace(record);
    }
}

/// Deterministic runtime trap / validation error raised by [`Vm`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum VmError {
    /// Unit kind does not match the entry point invoked (`call_on_event`,
    /// `poll_sentinelproc`, or `run_stackful`).
    WrongUnitKind,
    /// Instruction budget reached zero before completion or yield.
    FuelExhausted,
    /// Operand stack exceeded [`MAX_STACK`].
    StackOverflow,
    /// Operand stack underflowed.
    StackUnderflow,
    /// Call stack exceeded [`MAX_CALL_DEPTH`].
    CallStackOverflow,
    /// `Ret` executed with an empty call stack.
    CallStackUnderflow,
    /// Local slot index exceeded [`MAX_LOCALS`].
    LocalOutOfBounds,
    /// Global slot index exceeded unit's declared `global_slots` or [`MAX_GLOBALS`].
    GlobalOutOfBounds,
    /// Constant pool index out of range.
    ConstOutOfBounds,
    /// Integer division or modulo by zero.
    DivisionByZero,
    /// Jump, branch, call target, or PC fell outside the code section.
    InvalidJumpTarget,
    /// Frame buffer passed to `poll_sentinelproc` is smaller than `root_frame_size`.
    FrameTooSmall,
    /// Frame opcode executed outside `poll_sentinelproc` or slot out of bounds.
    FrameSlotOutOfBounds,
    /// `LoadEventField` or `ReturnDecision` executed outside `call_on_event`,
    /// or invalid event field selector.
    InvalidEventAccess,
    /// Unknown `Decision` discriminant popped by `ReturnDecision`.
    InvalidDecisionKind,
    /// `NativeCapInvoke` argument count exceeds [`MAX_CAP_INVOKE_ARGS`].
    TooManyNativeArgs,
    /// `YieldSuspend` executed outside `poll_sentinelproc`.
    UnexpectedYield,
    /// Malformed instruction decoded at runtime.
    InvalidInstruction,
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

enum StepOutcome {
    Continue,
    Halted(i64),
    Yielded(u32),
    Decided(Decision),
}

/// Execution mode context passed into the shared deterministic dispatch loop.
enum ExecMode<'f> {
    Policy { event: PolicyEvent },
    SentinelProc { frame: &'f mut [u8] },
    Stackful,
}

/// Deterministic, zero-allocation `#![no_std]` Rune bytecode VM.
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

    /// Reset all persistent global state slots to zero (e.g., on policy hot-swap).
    pub fn reset_globals(&mut self) {
        self.globals = [0; MAX_GLOBALS];
    }

    /// Read persistent global slot `idx`.
    #[inline]
    pub fn global(&self, idx: u16) -> Option<i64> {
        self.globals.get(idx as usize).copied()
    }

    /// Write persistent global slot `idx`.
    #[inline]
    pub fn set_global(&mut self, idx: u16, value: i64) -> Result<(), VmError> {
        let slot = self
            .globals
            .get_mut(idx as usize)
            .ok_or(VmError::GlobalOutOfBounds)?;
        *slot = value;
        Ok(())
    }

    /// Remaining fuel observed at the end of the most recent VM invocation.
    #[inline]
    pub const fn last_fuel_remaining(&self) -> u32 {
        self.last_fuel_remaining
    }

    /// Execute a `UnitKind::Policy` unit's `on_event(ev)` handler.
    ///
    /// Persistent `globals` are preserved across calls to support OTP restart
    /// intensity windows and per-group supervision counters. On any runtime
    /// trap (including `VmError::FuelExhausted`), `globals` are atomically
    /// rolled back to their pre-call snapshot.
    pub fn call_on_event<H: BoundNativeHost>(
        &mut self,
        unit: &UnitView<'_>,
        host: &mut H,
        ev: PolicyEvent,
        fuel: u32,
    ) -> Result<Decision, VmError> {
        if unit.kind() != UnitKind::Policy {
            return Err(VmError::WrongUnitKind);
        }
        let saved_globals = self.globals;
        let mut mode = ExecMode::Policy { event: ev };
        let res = match self.run_loop(unit, host, &mut mode, fuel) {
            Ok(StepOutcome::Decided(decision)) => Ok(decision),
            Ok(StepOutcome::Halted(_)) => Ok(Decision::Ignore),
            Ok(StepOutcome::Yielded(_)) => Err(VmError::UnexpectedYield),
            Ok(StepOutcome::Continue) => Err(VmError::FuelExhausted),
            Err(err) => Err(err),
        };
        if res.is_err() {
            self.globals = saved_globals;
        }
        res
    }

    /// Poll a `#[sentinelproc]` stackless actor once against its flat `frame_bytes`.
    ///
    /// `frame_bytes[0..4]` holds `FrameHeader.state` (u32 LE), `frame_bytes[4..8]`
    /// holds `FrameHeader.size` (u32 LE, validated `>= min_required && <= frame_bytes.len()`),
    /// and hoisted `i64` locals begin immediately after `FrameHeader` at byte offset `16`.
    pub fn poll_sentinelproc<H: BoundNativeHost>(
        &mut self,
        unit: &UnitView<'_>,
        host: &mut H,
        frame_bytes: &mut [u8],
        fuel: u32,
    ) -> Result<SentinelProcStatus, VmError> {
        if unit.kind() != UnitKind::SentinelProcStackless {
            return Err(VmError::WrongUnitKind);
        }
        let min_required = (unit.root_frame_size() as usize)
            .max(FRAME_HEADER_BYTES + (unit.frame_slots() as usize) * 8);
        if frame_bytes.len() < min_required {
            return Err(VmError::FrameTooSmall);
        }
        let header_size = u32::from_le_bytes([
            frame_bytes[4],
            frame_bytes[5],
            frame_bytes[6],
            frame_bytes[7],
        ]) as usize;
        if header_size < min_required || frame_bytes.len() < header_size {
            return Err(VmError::FrameTooSmall);
        }
        let mut mode = ExecMode::SentinelProc { frame: frame_bytes };
        match self.run_loop(unit, host, &mut mode, fuel)? {
            StepOutcome::Yielded(next_state) => Ok(SentinelProcStatus::Pending { next_state }),
            StepOutcome::Halted(val) => Ok(SentinelProcStatus::Completed(val)),
            StepOutcome::Decided(_) => Err(VmError::InvalidEventAccess),
            StepOutcome::Continue => Err(VmError::FuelExhausted),
        }
    }

    /// Execute a `UnitKind::Stackful` (`HalosRune(Stackful)`) program to completion.
    pub fn run_stackful<H: BoundNativeHost>(
        &mut self,
        unit: &UnitView<'_>,
        host: &mut H,
        fuel: u32,
    ) -> Result<i64, VmError> {
        if unit.kind() != UnitKind::Stackful {
            return Err(VmError::WrongUnitKind);
        }
        let mut mode = ExecMode::Stackful;
        match self.run_loop(unit, host, &mut mode, fuel)? {
            StepOutcome::Halted(val) => Ok(val),
            StepOutcome::Yielded(_) => Err(VmError::UnexpectedYield),
            StepOutcome::Decided(_) => Err(VmError::InvalidEventAccess),
            StepOutcome::Continue => Err(VmError::FuelExhausted),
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

    fn run_loop<H: BoundNativeHost>(
        &mut self,
        unit: &UnitView<'_>,
        host: &mut H,
        mode: &mut ExecMode<'_>,
        mut fuel: u32,
    ) -> Result<StepOutcome, VmError> {
        self.reset_execution_frame();
        let mut pc = unit.entry_pc();
        let insn_count = unit.insn_count() as u32;

        loop {
            if fuel == 0 {
                self.last_fuel_remaining = 0;
                return Err(VmError::FuelExhausted);
            }
            fuel -= 1;

            let op = unit.fetch_insn(pc).ok_or(VmError::InvalidInstruction)?;
            let mut next_pc = pc.wrapping_add(1);

            let step = self.exec_opcode(op, unit, host, mode, &mut next_pc, insn_count)?;
            match step {
                StepOutcome::Continue => {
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

    fn exec_opcode<H: BoundNativeHost>(
        &mut self,
        op: Opcode,
        unit: &UnitView<'_>,
        host: &mut H,
        mode: &mut ExecMode<'_>,
        next_pc: &mut u32,
        insn_count: u32,
    ) -> Result<StepOutcome, VmError> {
        match op {
            Opcode::PushConst(idx) => {
                let val = unit.get_const(idx).ok_or(VmError::ConstOutOfBounds)?;
                self.push(val)?;
            }
            Opcode::PushInt(v) => {
                self.push(v as i64)?;
            }
            Opcode::Pop => {
                let _ = self.pop()?;
            }
            Opcode::Dup => {
                let v = self.peek()?;
                self.push(v)?;
            }

            Opcode::LoadLocal(slot) => {
                let val = *self
                    .locals
                    .get(slot as usize)
                    .ok_or(VmError::LocalOutOfBounds)?;
                self.push(val)?;
            }
            Opcode::StoreLocal(slot) => {
                let val = self.pop()?;
                let dst = self
                    .locals
                    .get_mut(slot as usize)
                    .ok_or(VmError::LocalOutOfBounds)?;
                *dst = val;
            }
            Opcode::LoadGlobal(slot) => {
                if slot >= unit.global_slots() {
                    return Err(VmError::GlobalOutOfBounds);
                }
                let val = *self
                    .globals
                    .get(slot as usize)
                    .ok_or(VmError::GlobalOutOfBounds)?;
                self.push(val)?;
            }
            Opcode::StoreGlobal(slot) => {
                if slot >= unit.global_slots() {
                    return Err(VmError::GlobalOutOfBounds);
                }
                let val = self.pop()?;
                let dst = self
                    .globals
                    .get_mut(slot as usize)
                    .ok_or(VmError::GlobalOutOfBounds)?;
                *dst = val;
            }

            Opcode::LoadFrameSlot(slot) => {
                let frame = match mode {
                    ExecMode::SentinelProc { frame } => &**frame,
                    _ => return Err(VmError::FrameSlotOutOfBounds),
                };
                if slot >= unit.frame_slots() {
                    return Err(VmError::FrameSlotOutOfBounds);
                }
                let off = FRAME_HEADER_BYTES + (slot as usize) * 8;
                let s = frame
                    .get(off..off + 8)
                    .ok_or(VmError::FrameTooSmall)?;
                let val = i64::from_le_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ]);
                self.push(val)?;
            }
            Opcode::StoreFrameSlot(slot) => {
                let val = self.pop()?;
                let frame = match mode {
                    ExecMode::SentinelProc { frame } => &mut **frame,
                    _ => return Err(VmError::FrameSlotOutOfBounds),
                };
                if slot >= unit.frame_slots() {
                    return Err(VmError::FrameSlotOutOfBounds);
                }
                let off = FRAME_HEADER_BYTES + (slot as usize) * 8;
                let dst = frame
                    .get_mut(off..off + 8)
                    .ok_or(VmError::FrameTooSmall)?;
                dst.copy_from_slice(&val.to_le_bytes());
            }
            Opcode::SetFrameState(new_state) => {
                let frame = match mode {
                    ExecMode::SentinelProc { frame } => &mut **frame,
                    _ => return Err(VmError::FrameSlotOutOfBounds),
                };
                let dst = frame.get_mut(0..4).ok_or(VmError::FrameTooSmall)?;
                dst.copy_from_slice(&new_state.to_le_bytes());
            }
            Opcode::GetFrameState => {
                let frame = match mode {
                    ExecMode::SentinelProc { frame } => &**frame,
                    _ => return Err(VmError::FrameSlotOutOfBounds),
                };
                let s = frame.get(0..4).ok_or(VmError::FrameTooSmall)?;
                let st = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
                self.push(st as i64)?;
            }

            Opcode::Add => self.binop(|a, b| Ok(a.wrapping_add(b)))?,
            Opcode::Sub => self.binop(|a, b| Ok(a.wrapping_sub(b)))?,
            Opcode::Mul => self.binop(|a, b| Ok(a.wrapping_mul(b)))?,
            Opcode::Div => self.binop(|a, b| {
                if b == 0 {
                    Err(VmError::DivisionByZero)
                } else {
                    Ok(a.wrapping_div(b))
                }
            })?,
            Opcode::Mod => self.binop(|a, b| {
                if b == 0 {
                    Err(VmError::DivisionByZero)
                } else {
                    Ok(a.wrapping_rem(b))
                }
            })?,
            Opcode::Neg => {
                let a = self.pop()?;
                self.push(a.wrapping_neg())?;
            }

            Opcode::Eq => self.binop(|a, b| Ok(i64::from(a == b)))?,
            Opcode::Ne => self.binop(|a, b| Ok(i64::from(a != b)))?,
            Opcode::Lt => self.binop(|a, b| Ok(i64::from(a < b)))?,
            Opcode::Le => self.binop(|a, b| Ok(i64::from(a <= b)))?,
            Opcode::Gt => self.binop(|a, b| Ok(i64::from(a > b)))?,
            Opcode::Ge => self.binop(|a, b| Ok(i64::from(a >= b)))?,
            Opcode::And => self.binop(|a, b| Ok(i64::from(a != 0 && b != 0)))?,
            Opcode::Or => self.binop(|a, b| Ok(i64::from(a != 0 || b != 0)))?,
            Opcode::Not => {
                let a = self.pop()?;
                self.push(i64::from(a == 0))?;
            }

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
            Opcode::Call(target, argc) => {
                if target >= insn_count {
                    return Err(VmError::InvalidJumpTarget);
                }
                let argc_usize = argc as usize;
                if argc_usize > MAX_LOCALS {
                    return Err(VmError::LocalOutOfBounds);
                }
                if self.call_depth >= MAX_CALL_DEPTH {
                    return Err(VmError::CallStackOverflow);
                }
                // Pop arguments in reverse order into callee's fresh locals.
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
            Opcode::YieldSuspend(next_state) => {
                let frame = match mode {
                    ExecMode::SentinelProc { frame } => &mut **frame,
                    _ => return Err(VmError::UnexpectedYield),
                };
                let dst = frame.get_mut(0..4).ok_or(VmError::FrameTooSmall)?;
                dst.copy_from_slice(&next_state.to_le_bytes());
                return Ok(StepOutcome::Yielded(next_state));
            }
            Opcode::Halt => {
                let ret = if self.sp > self.current_base_sp {
                    self.pop()?
                } else {
                    0
                };
                return Ok(StepOutcome::Halted(ret));
            }

            // ── Exhaustive 4-function bound_native dispatch (SENTINEL §4.4) ──
            Opcode::NativeProposeRestart => {
                let reason_hint = self.pop()? as u32;
                let target_pid =
                    ProcessId::new(self.pop()? as u64).ok_or(VmError::InvalidDecisionKind)?;
                bound_native::propose_restart(host, target_pid, reason_hint);
            }
            Opcode::NativeProposeTeardown => {
                let reason_hint = self.pop()? as u32;
                let target_pid =
                    ProcessId::new(self.pop()? as u64).ok_or(VmError::InvalidDecisionKind)?;
                bound_native::propose_teardown(host, target_pid, reason_hint);
            }
            Opcode::NativeCapInvoke(argc) => {
                let n = argc as usize;
                if n > MAX_CAP_INVOKE_ARGS {
                    return Err(VmError::TooManyNativeArgs);
                }
                let mut args = [0u64; MAX_CAP_INVOKE_ARGS];
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    args[i] = self.pop()? as u64;
                }
                let selector = self.pop()? as u32;
                let slot = self.pop()? as u32;
                let (ret_val, status) = bound_native::cap_invoke(host, slot, selector, &args[..n]);
                self.push(ret_val as i64)?;
                self.push(status as i64)?;
            }
            Opcode::NativeTrace => {
                let a3 = self.pop()? as u64;
                let a2 = self.pop()? as u64;
                let a1 = self.pop()? as u64;
                let a0 = self.pop()? as u64;
                let level_raw = self.pop()? as u32;
                let event_id = self.pop()? as u32;
                let level = TraceLevel::from_u32(level_raw).unwrap_or(TraceLevel::Info);
                let ts = match mode {
                    ExecMode::Policy { event } => event.timestamp,
                    _ => 0,
                };
                let rec = TraceRecord::new(event_id, level, ts, &[a0, a1, a2, a3]);
                bound_native::trace(host, &rec);
            }

            Opcode::LoadEventField(field) => {
                let ev = match mode {
                    ExecMode::Policy { event } => *event,
                    _ => return Err(VmError::InvalidEventAccess),
                };
                let val = match field {
                    EVENT_FIELD_KIND => ev.kind as i64,
                    EVENT_FIELD_PID => ev.pid.get() as i64,
                    EVENT_FIELD_EPOCH => ev.epoch.get() as i64,
                    EVENT_FIELD_GROUP_ID => ev.group_id.map_or(0, GroupId::get) as i64,
                    EVENT_FIELD_FAULT_KIND => ev.fault_kind as i64,
                    EVENT_FIELD_TIMESTAMP => ev.timestamp as i64,
                    _ => return Err(VmError::InvalidEventAccess),
                };
                self.push(val)?;
            }
            Opcode::ReturnDecision => {
                if !matches!(mode, ExecMode::Policy { .. }) {
                    return Err(VmError::InvalidEventAccess);
                }
                let reason_hint = self.pop()? as u32;
                let target_id = self.pop()? as u64;
                let kind = self.pop()?;
                let decision = match kind {
                    DECISION_IGNORE => Decision::Ignore,
                    DECISION_RESTART => Decision::Restart {
                        pid: ProcessId::new(target_id).ok_or(VmError::InvalidDecisionKind)?,
                        reason: reason_hint,
                    },
                    DECISION_RESTART_GROUP => Decision::RestartGroup {
                        group_id: GroupId::new(target_id).ok_or(VmError::InvalidDecisionKind)?,
                        reason: reason_hint,
                    },
                    DECISION_TEARDOWN => Decision::Teardown {
                        pid: ProcessId::new(target_id).ok_or(VmError::InvalidDecisionKind)?,
                        reason: reason_hint,
                    },
                    DECISION_ESCALATE => Decision::Escalate {
                        group_id: GroupId::new(target_id).ok_or(VmError::InvalidDecisionKind)?,
                        reason: reason_hint,
                    },
                    _ => return Err(VmError::InvalidDecisionKind),
                };
                return Ok(StepOutcome::Decided(decision));
            }
        }
        Ok(StepOutcome::Continue)
    }

    #[inline]
    fn binop<F: FnOnce(i64, i64) -> Result<i64, VmError>>(&mut self, f: F) -> Result<(), VmError> {
        let rhs = self.pop()?;
        let lhs = self.pop()?;
        let out = f(lhs, rhs)?;
        self.push(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unit::{Unit, UnitBuilder, UnitError};

    #[derive(Default)]
    struct TestHost {
        restarts: [(u64, u32); 8],
        restart_count: usize,
        teardowns: [(u64, u32); 8],
        teardown_count: usize,
        traces: [TraceRecord; 8],
        trace_count: usize,
        last_cap: Option<(u32, u32, u64)>,
    }

    impl BoundNativeHost for TestHost {
        fn propose_restart(&mut self, target: ProcessId, reason_hint: u32) {
            if self.restart_count < self.restarts.len() {
                self.restarts[self.restart_count] = (target.get(), reason_hint);
                self.restart_count += 1;
            }
        }

        fn propose_teardown(&mut self, target: ProcessId, reason_hint: u32) {
            if self.teardown_count < self.teardowns.len() {
                self.teardowns[self.teardown_count] = (target.get(), reason_hint);
                self.teardown_count += 1;
            }
        }

        fn cap_invoke(&mut self, slot: u32, selector: u32, args: &[u64]) -> (u64, u32) {
            let sum = args.iter().copied().fold(0u64, u64::wrapping_add);
            self.last_cap = Some((slot, selector, sum));
            (sum.wrapping_add(100), 0)
        }

        fn trace(&mut self, record: &TraceRecord) {
            if self.trace_count < self.traces.len() {
                self.traces[self.trace_count] = *record;
                self.trace_count += 1;
            }
        }
    }

    #[test]
    fn blake3_tamper_is_rejected() {
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::PushInt(42)).unwrap();
        b.emit(Opcode::Halt).unwrap();
        let mut buf = [0u8; 256];
        let n = b.encode(&mut buf).unwrap();

        // Untampered parses cleanly.
        assert!(Unit::parse(&buf[..n]).is_ok());

        // Flip 1 bit in code section -> DigestMismatch.
        let mut tampered_code = buf;
        tampered_code[n - 1] ^= 0x01;
        assert_eq!(Unit::parse(&tampered_code[..n]), Err(UnitError::DigestMismatch));

        // Flip 1 bit in header metadata (entry_pc) -> DigestMismatch.
        let mut tampered_hdr = buf;
        tampered_hdr[20] ^= 0x01;
        assert_eq!(Unit::parse(&tampered_hdr[..n]), Err(UnitError::DigestMismatch));

        // Flip 1 bit in stored digest -> DigestMismatch.
        let mut tampered_sig = buf;
        tampered_sig[32] ^= 0x80;
        assert_eq!(Unit::parse(&tampered_sig[..n]), Err(UnitError::DigestMismatch));
    }

    #[test]
    fn infinite_loop_exhausts_fuel_deterministically() {
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::Jump(0)).unwrap();
        let mut buf = [0u8; 256];
        let n = b.encode(&mut buf).unwrap();
        let unit = Unit::parse(&buf[..n]).unwrap();

        let mut vm = Vm::new();
        let mut host = TestHost::default();
        assert_eq!(vm.run_stackful(&unit, &mut host, 50), Err(VmError::FuelExhausted));
        assert_eq!(vm.last_fuel_remaining(), 0);
    }

    #[test]
    fn stack_overflow_and_div_by_zero_trap_cleanly() {
        // Stack overflow: loop pushing ints.
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::PushInt(7)).unwrap();
        b.emit(Opcode::Jump(0)).unwrap();
        let mut buf = [0u8; 256];
        let n = b.encode(&mut buf).unwrap();
        let unit = Unit::parse(&buf[..n]).unwrap();
        let mut vm = Vm::new();
        let mut host = TestHost::default();
        assert_eq!(vm.run_stackful(&unit, &mut host, 1000), Err(VmError::StackOverflow));

        // Division by zero.
        let mut b2 = UnitBuilder::new(UnitKind::Stackful);
        b2.emit(Opcode::PushInt(10)).unwrap();
        b2.emit(Opcode::PushInt(0)).unwrap();
        b2.emit(Opcode::Div).unwrap();
        b2.emit(Opcode::Halt).unwrap();
        let n2 = b2.encode(&mut buf).unwrap();
        let unit2 = Unit::parse(&buf[..n2]).unwrap();
        assert_eq!(vm.run_stackful(&unit2, &mut host, 100), Err(VmError::DivisionByZero));
    }

    #[test]
    fn sentinelproc_multi_yield_flat_state_persists_across_polls() {
        // State 0: slot[0] = 10, YieldSuspend(1)
        // State 1: slot[0] = slot[0] + 25, YieldSuspend(2)
        // State 2: return slot[0] * 2 (= 70)
        let mut b = UnitBuilder::new(UnitKind::SentinelProcStackless);
        b.set_frame_layout((FRAME_HEADER_BYTES + 8) as u32, 1);

        // Dispatch:
        // 0: GetFrameState
        // 1: PushInt(0)
        // 2: Eq
        // 3: JumpIfFalse(7)
        // 4: PushInt(10)
        // 5: StoreFrameSlot(0)
        // 6: YieldSuspend(1)
        // 7: GetFrameState
        // 8: PushInt(1)
        // 9: Eq
        // 10: JumpIfFalse(15)
        // 11: LoadFrameSlot(0)
        // 12: PushInt(25)
        // 13: Add
        // 14: StoreFrameSlot(0)
        // 15: YieldSuspend(2)  <-- wait: jump target for state 2 is 16!
        let _ = b.emit(Opcode::GetFrameState).unwrap(); // 0
        let _ = b.emit(Opcode::PushInt(0)).unwrap(); // 1
        let _ = b.emit(Opcode::Eq).unwrap(); // 2
        let j1 = b.emit(Opcode::JumpIfFalse(0)).unwrap(); // 3
        let _ = b.emit(Opcode::PushInt(10)).unwrap(); // 4
        let _ = b.emit(Opcode::StoreFrameSlot(0)).unwrap(); // 5
        let _ = b.emit(Opcode::YieldSuspend(1)).unwrap(); // 6

        let l_st1 = b.current_pc();
        b.patch(j1, Opcode::JumpIfFalse(l_st1)).unwrap();
        let _ = b.emit(Opcode::GetFrameState).unwrap();
        let _ = b.emit(Opcode::PushInt(1)).unwrap();
        let _ = b.emit(Opcode::Eq).unwrap();
        let j2 = b.emit(Opcode::JumpIfFalse(0)).unwrap();
        let _ = b.emit(Opcode::LoadFrameSlot(0)).unwrap();
        let _ = b.emit(Opcode::PushInt(25)).unwrap();
        let _ = b.emit(Opcode::Add).unwrap();
        let _ = b.emit(Opcode::StoreFrameSlot(0)).unwrap();
        let _ = b.emit(Opcode::YieldSuspend(2)).unwrap();

        let l_st2 = b.current_pc();
        b.patch(j2, Opcode::JumpIfFalse(l_st2)).unwrap();
        let _ = b.emit(Opcode::LoadFrameSlot(0)).unwrap();
        let _ = b.emit(Opcode::PushInt(2)).unwrap();
        let _ = b.emit(Opcode::Mul).unwrap();
        let _ = b.emit(Opcode::Halt).unwrap();

        let mut buf = [0u8; 512];
        let n = b.encode(&mut buf).unwrap();
        let unit = Unit::parse(&buf[..n]).unwrap();

        let mut frame = [0u8; FRAME_HEADER_BYTES + 8];
        let frame_len = frame.len() as u32;
        frame[4..8].copy_from_slice(&frame_len.to_le_bytes());
        let mut vm = Vm::new();
        let mut host = TestHost::default();

        // Unstamped / undersized FrameHeader.size must be rejected cleanly.
        let mut bad_frame = [0u8; FRAME_HEADER_BYTES + 8];
        assert_eq!(
            vm.poll_sentinelproc(&unit, &mut host, &mut bad_frame, 100),
            Err(VmError::FrameTooSmall)
        );

        assert_eq!(
            vm.poll_sentinelproc(&unit, &mut host, &mut frame, 100),
            Ok(SentinelProcStatus::Pending { next_state: 1 })
        );
        assert_eq!(u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]), 1);
        assert_eq!(
            i64::from_le_bytes(frame[16..24].try_into().unwrap()),
            10
        );

        // Migrate frame bytes into a brand-new VM instance to prove 100% flat-state portability!
        let mut vm2 = Vm::new();
        assert_eq!(
            vm2.poll_sentinelproc(&unit, &mut host, &mut frame, 100),
            Ok(SentinelProcStatus::Pending { next_state: 2 })
        );
        assert_eq!(
            i64::from_le_bytes(frame[16..24].try_into().unwrap()),
            35
        );

        let mut vm3 = Vm::new();
        assert_eq!(
            vm3.poll_sentinelproc(&unit, &mut host, &mut frame, 100),
            Ok(SentinelProcStatus::Completed(70))
        );
    }

    #[test]
    fn bound_native_opcodes_and_call_ret_work() {
        // Function at pc=0 calls helper at pc=12 with (5, 7), invokes cap_invoke,
        // emits trace, returns sum + cap_ret.
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::PushInt(5)).unwrap(); // 0
        b.emit(Opcode::PushInt(7)).unwrap(); // 1
        let call_pc = b.emit(Opcode::Call(0, 2)).unwrap(); // 2 -> returns 12
        b.emit(Opcode::PushInt(3)).unwrap(); // slot = 3
        b.emit(Opcode::PushInt(9)).unwrap(); // selector = 9
        b.emit(Opcode::PushInt(10)).unwrap(); // arg0 = 10
        b.emit(Opcode::PushInt(20)).unwrap(); // arg1 = 20
        b.emit(Opcode::NativeCapInvoke(2)).unwrap(); // pushes ret_val (130), status (0)
        b.emit(Opcode::Pop).unwrap(); // drop status
        b.emit(Opcode::Add).unwrap(); // 12 + 130 = 142
        b.emit(Opcode::Halt).unwrap();

        let helper_pc = b.current_pc();
        b.patch(call_pc, Opcode::Call(helper_pc, 2)).unwrap();
        b.emit(Opcode::LoadLocal(0)).unwrap();
        b.emit(Opcode::LoadLocal(1)).unwrap();
        b.emit(Opcode::Add).unwrap();
        b.emit(Opcode::Ret).unwrap();

        let mut buf = [0u8; 512];
        let n = b.encode(&mut buf).unwrap();
        let unit = Unit::parse(&buf[..n]).unwrap();
        let mut vm = Vm::new();
        let mut host = TestHost::default();
        assert_eq!(vm.run_stackful(&unit, &mut host, 200), Ok(142));
        assert_eq!(host.last_cap, Some((3, 9, 30)));
    }

    #[test]
    fn unit_parse_statically_rejects_invalid_operands_and_mode_illegal_ops() {
        let mut buf = [0u8; 256];

        // 1. Out-of-bounds Jump target.
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::Jump(99)).unwrap();
        let n = b.encode(&mut buf).unwrap();
        assert_eq!(
            Unit::parse(&buf[..n]),
            Err(UnitError::InvalidOperand { pc: 0 })
        );

        // 2. Out-of-bounds PushConst index.
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::PushConst(0)).unwrap();
        b.emit(Opcode::Halt).unwrap();
        let n = b.encode(&mut buf).unwrap();
        assert_eq!(
            Unit::parse(&buf[..n]),
            Err(UnitError::InvalidOperand { pc: 0 })
        );

        // 3. Out-of-bounds LoadGlobal index.
        let mut b = UnitBuilder::new(UnitKind::Policy);
        b.set_global_slots(1);
        b.emit(Opcode::LoadGlobal(1)).unwrap();
        let n = b.encode(&mut buf).unwrap();
        assert_eq!(
            Unit::parse(&buf[..n]),
            Err(UnitError::InvalidOperand { pc: 0 })
        );

        // 4. Out-of-bounds LoadLocal index.
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::LoadLocal(MAX_LOCALS as u16)).unwrap();
        let n = b.encode(&mut buf).unwrap();
        assert_eq!(
            Unit::parse(&buf[..n]),
            Err(UnitError::InvalidOperand { pc: 0 })
        );

        // 5. Out-of-bounds LoadFrameSlot in SentinelProcStackless.
        let mut b = UnitBuilder::new(UnitKind::SentinelProcStackless);
        b.set_frame_layout((FRAME_HEADER_BYTES + 8) as u32, 1);
        b.emit(Opcode::LoadFrameSlot(1)).unwrap();
        let n = b.encode(&mut buf).unwrap();
        assert_eq!(
            Unit::parse(&buf[..n]),
            Err(UnitError::InvalidOperand { pc: 0 })
        );

        // 6. Mode-illegal LoadEventField inside Stackful unit.
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::LoadEventField(EVENT_FIELD_PID)).unwrap();
        let n = b.encode(&mut buf).unwrap();
        assert_eq!(
            Unit::parse(&buf[..n]),
            Err(UnitError::InvalidOperand { pc: 0 })
        );

        // 7. Mode-illegal YieldSuspend inside Policy unit.
        let mut b = UnitBuilder::new(UnitKind::Policy);
        b.emit(Opcode::YieldSuspend(1)).unwrap();
        let n = b.encode(&mut buf).unwrap();
        assert_eq!(
            Unit::parse(&buf[..n]),
            Err(UnitError::InvalidOperand { pc: 0 })
        );

        // 8. NativeCapInvoke exceeding MAX_CAP_INVOKE_ARGS (4).
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::NativeCapInvoke((MAX_CAP_INVOKE_ARGS + 1) as u8))
            .unwrap();
        let n = b.encode(&mut buf).unwrap();
        assert_eq!(
            Unit::parse(&buf[..n]),
            Err(UnitError::InvalidOperand { pc: 0 })
        );

        // 9. Non-zero frame_slots / root_frame_size on non-stackless unit rejected.
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.set_frame_layout(32, 2);
        b.emit(Opcode::Halt).unwrap();
        assert_eq!(b.encode(&mut buf), Err(UnitError::InvalidFrameLayout));
    }

    #[test]
    fn call_frame_isolates_callee_stack_and_discards_stray_operands() {
        // Caller pushes 999, then calls callee that tries to Pop without pushing -> StackUnderflow!
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::PushInt(999)).unwrap(); // 0
        let call_pc = b.emit(Opcode::Call(0, 0)).unwrap(); // 1
        b.emit(Opcode::Halt).unwrap(); // 2
        let callee_pc = b.current_pc();
        b.patch(call_pc, Opcode::Call(callee_pc, 0)).unwrap();
        b.emit(Opcode::Pop).unwrap(); // tries to steal caller's 999!
        b.emit(Opcode::Ret).unwrap();

        let mut buf = [0u8; 256];
        let n = b.encode(&mut buf).unwrap();
        let unit = Unit::parse(&buf[..n]).unwrap();
        let mut vm = Vm::new();
        let mut host = TestHost::default();
        assert_eq!(vm.run_stackful(&unit, &mut host, 100), Err(VmError::StackUnderflow));

        // Callee pushes stray operands (111, 222) and returns 42 -> caller receives 999 + 42 = 1041!
        let mut b2 = UnitBuilder::new(UnitKind::Stackful);
        b2.emit(Opcode::PushInt(999)).unwrap();
        let call2 = b2.emit(Opcode::Call(0, 0)).unwrap();
        b2.emit(Opcode::Add).unwrap();
        b2.emit(Opcode::Halt).unwrap();
        let callee2 = b2.current_pc();
        b2.patch(call2, Opcode::Call(callee2, 0)).unwrap();
        b2.emit(Opcode::PushInt(111)).unwrap();
        b2.emit(Opcode::PushInt(222)).unwrap();
        b2.emit(Opcode::PushInt(42)).unwrap();
        b2.emit(Opcode::Ret).unwrap();
        let n2 = b2.encode(&mut buf).unwrap();
        let unit2 = Unit::parse(&buf[..n2]).unwrap();
        assert_eq!(vm.run_stackful(&unit2, &mut host, 100), Ok(1041));
    }

    #[test]
    fn call_on_event_rolls_back_globals_on_fuel_exhaustion() {
        // Policy increments global[0] then enters an infinite loop -> FuelExhausted!
        let mut b = UnitBuilder::new(UnitKind::Policy);
        b.set_global_slots(1);
        b.emit(Opcode::LoadGlobal(0)).unwrap(); // 0
        b.emit(Opcode::PushInt(7)).unwrap(); // 1
        b.emit(Opcode::Add).unwrap(); // 2
        b.emit(Opcode::StoreGlobal(0)).unwrap(); // 3 -> mutates global[0] to 107
        b.emit(Opcode::Jump(4)).unwrap(); // 4 -> infinite loop

        let mut buf = [0u8; 256];
        let n = b.encode(&mut buf).unwrap();
        let unit = Unit::parse(&buf[..n]).unwrap();

        let mut vm = Vm::new();
        vm.set_global(0, 100).unwrap();
        let mut host = TestHost::default();
        let ev = PolicyEvent {
            kind: EVENT_KIND_FAULT,
            pid: ProcessId::new(1).unwrap(),
            epoch: halos_abi::Epoch::INITIAL,
            group_id: None,
            fault_kind: 0,
            timestamp: 0,
        };
        assert_eq!(
            vm.call_on_event(&unit, &mut host, ev, 20),
            Err(VmError::FuelExhausted)
        );
        // Atomic rollback preserved pre-call global[0] == 100!
        assert_eq!(vm.global(0), Some(100));
    }

    #[test]
    fn owned_unit_loads_once_and_preserves_previous_on_error() {
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.emit(Opcode::PushInt(77)).unwrap();
        b.emit(Opcode::Halt).unwrap();
        let mut buf = [0u8; 256];
        let n = b.encode(&mut buf).unwrap();

        let mut owned = crate::unit::OwnedUnit::<256>::empty();
        assert!(!owned.is_loaded());
        let view = owned
            .load_checked(&buf[..n], Some(UnitKind::Stackful))
            .unwrap();
        assert_eq!(view.insn_count(), 2);

        // Wrong kind rejected WITHOUT clobbering already-loaded unit!
        assert_eq!(
            owned.load_checked(&buf[..n], Some(UnitKind::Policy)),
            Err(UnitError::InvalidKind)
        );
        assert!(owned.is_loaded());

        // O(1) view execution succeeds.
        let mut vm = Vm::new();
        let mut host = TestHost::default();
        assert_eq!(
            vm.run_stackful(&owned.view().unwrap(), &mut host, 50),
            Ok(77)
        );
    }
}
