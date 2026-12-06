//! Deterministic 8-byte fixed-width bytecode ISA for `halos-rune-vm`.
//!
//! Every instruction occupies exactly [`INSN_BYTES`] (8) little-endian bytes:
//! - byte `0`: opcode discriminant (`u8`)
//! - byte `1`: auxiliary small operand (`u8`, e.g., `argc` or `field_id`)
//! - bytes `2..4`: 16-bit slot/constant index (`u16` LE)
//! - bytes `4..8`: 32-bit immediate / PC target / state ID (`u32` or `i32` LE)
//!
//! Fixed-width encoding guarantees O(1) instruction fetch, eliminates mid-instruction
//! jump targets, and keeps decode 100% branch-predictable and `#![forbid(unsafe_code)]`.

/// Canonical encoded byte size of a single bytecode instruction.
pub const INSN_BYTES: usize = 8;

/// `LoadEventField` selector for `ev.kind`.
pub const EVENT_FIELD_KIND: u8 = 0;
/// `LoadEventField` selector for `ev.pid`.
pub const EVENT_FIELD_PID: u8 = 1;
/// `LoadEventField` selector for `ev.epoch`.
pub const EVENT_FIELD_EPOCH: u8 = 2;
/// `LoadEventField` selector for `ev.group_id`.
pub const EVENT_FIELD_GROUP_ID: u8 = 3;
/// `LoadEventField` selector for `ev.fault_kind`.
pub const EVENT_FIELD_FAULT_KIND: u8 = 4;
/// `LoadEventField` selector for `ev.timestamp`.
pub const EVENT_FIELD_TIMESTAMP: u8 = 5;

/// `ReturnDecision` discriminant for [`crate::Decision::Ignore`].
pub const DECISION_IGNORE: i64 = 0;
/// `ReturnDecision` discriminant for [`crate::Decision::Restart`].
pub const DECISION_RESTART: i64 = 1;
/// `ReturnDecision` discriminant for [`crate::Decision::RestartGroup`].
pub const DECISION_RESTART_GROUP: i64 = 2;
/// `ReturnDecision` discriminant for [`crate::Decision::Teardown`].
pub const DECISION_TEARDOWN: i64 = 3;
/// `ReturnDecision` discriminant for [`crate::Decision::Escalate`].
pub const DECISION_ESCALATE: i64 = 4;

// Canonical opcode byte discriminants.
const OP_PUSH_CONST: u8 = 0x01;
const OP_PUSH_INT: u8 = 0x02;
const OP_POP: u8 = 0x03;
const OP_DUP: u8 = 0x04;

const OP_LOAD_LOCAL: u8 = 0x10;
const OP_STORE_LOCAL: u8 = 0x11;
const OP_LOAD_GLOBAL: u8 = 0x12;
const OP_STORE_GLOBAL: u8 = 0x13;

const OP_LOAD_FRAME_SLOT: u8 = 0x18;
const OP_STORE_FRAME_SLOT: u8 = 0x19;
const OP_SET_FRAME_STATE: u8 = 0x1A;
const OP_GET_FRAME_STATE: u8 = 0x1B;

const OP_ADD: u8 = 0x20;
const OP_SUB: u8 = 0x21;
const OP_MUL: u8 = 0x22;
const OP_DIV: u8 = 0x23;
const OP_MOD: u8 = 0x24;
const OP_NEG: u8 = 0x25;

const OP_EQ: u8 = 0x30;
const OP_NE: u8 = 0x31;
const OP_LT: u8 = 0x32;
const OP_LE: u8 = 0x33;
const OP_GT: u8 = 0x34;
const OP_GE: u8 = 0x35;
const OP_AND: u8 = 0x36;
const OP_OR: u8 = 0x37;
const OP_NOT: u8 = 0x38;

const OP_JUMP: u8 = 0x40;
const OP_JUMP_IF_FALSE: u8 = 0x41;
const OP_CALL: u8 = 0x42;
const OP_RET: u8 = 0x43;
const OP_YIELD_SUSPEND: u8 = 0x44;
const OP_HALT: u8 = 0x45;

// Exhaustive 4-function bound-native opcodes (SENTINEL §4.4).
const OP_NATIVE_PROPOSE_RESTART: u8 = 0x50;
const OP_NATIVE_PROPOSE_TEARDOWN: u8 = 0x51;
const OP_NATIVE_CAP_INVOKE: u8 = 0x52;
const OP_NATIVE_TRACE: u8 = 0x53;

// Policy event field access & decision return.
const OP_LOAD_EVENT_FIELD: u8 = 0x60;
const OP_RETURN_DECISION: u8 = 0x61;

/// Deterministic Rune VM instruction set.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Opcode {
    // ── Stack & constants ──
    /// Push constant pool entry `consts[idx]`.
    PushConst(u16),
    /// Push sign-extended 32-bit integer immediate.
    PushInt(i32),
    /// Discard top of stack.
    Pop,
    /// Duplicate top of stack.
    Dup,

    // ── Locals & persistent policy globals ──
    /// Push `locals[slot]`.
    LoadLocal(u16),
    /// Pop top of stack into `locals[slot]`.
    StoreLocal(u16),
    /// Push `globals[slot]`.
    LoadGlobal(u16),
    /// Pop top of stack into `globals[slot]`.
    StoreGlobal(u16),

    // ── `#[sentinelproc]` flat-state frame slots ──
    /// Push hoisted `i64` slot from `frame_bytes[16 + slot * 8 ..]`.
    LoadFrameSlot(u16),
    /// Pop top of stack into hoisted `i64` slot `frame_bytes[16 + slot * 8 ..]`.
    StoreFrameSlot(u16),
    /// Write `state` into `FrameHeader.state` (`frame_bytes[0..4]`).
    SetFrameState(u32),
    /// Push `FrameHeader.state` (`frame_bytes[0..4]`) zero-extended to `i64`.
    GetFrameState,

    // ── Arithmetic, comparison, and boolean logic ──
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Neg,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Not,

    // ── Control flow ──
    /// Unconditional jump to instruction index `pc`.
    Jump(u32),
    /// Pop condition; jump to `pc` if condition `== 0`.
    JumpIfFalse(u32),
    /// Call function at instruction index `target` with `argc` arguments.
    Call(u32, u8),
    /// Return from current call frame, preserving top-of-stack return value.
    Ret,
    /// Write `next_state` to `FrameHeader.state` and yield `Pending`.
    YieldSuspend(u32),
    /// Terminate execution cleanly.
    Halt,

    // ── Exhaustive 4-function `bound_native` surface (`SENTINEL §4.4`) ──
    /// Pop `(target_pid, reason_hint)` and invoke `host.propose_restart`.
    NativeProposeRestart,
    /// Pop `(target_pid, reason_hint)` and invoke `host.propose_teardown`.
    NativeProposeTeardown,
    /// Pop `(slot, selector, arg0..arg_{argc-1})`, invoke `host.cap_invoke`,
    /// and push `(ret_val, status)` (with `status` on top of stack).
    NativeCapInvoke(u8),
    /// Pop `(event_id, level, a0, a1, a2, a3)` and invoke `host.trace`.
    NativeTrace,

    // ── Policy event access & decision return ──
    /// Push selected field of `PolicyEvent` (`0..=5`).
    LoadEventField(u8),
    /// Pop `(decision_kind, target_id, reason_hint)` and return [`crate::Decision`].
    ReturnDecision,
}

impl Opcode {
    /// Encode this instruction into its canonical 8-byte little-endian form.
    #[inline]
    pub const fn encode(self) -> [u8; INSN_BYTES] {
        let (tag, aux, arg16, arg32): (u8, u8, u16, u32) = match self {
            Self::PushConst(idx) => (OP_PUSH_CONST, 0, idx, 0),
            Self::PushInt(v) => (OP_PUSH_INT, 0, 0, v as u32),
            Self::Pop => (OP_POP, 0, 0, 0),
            Self::Dup => (OP_DUP, 0, 0, 0),

            Self::LoadLocal(slot) => (OP_LOAD_LOCAL, 0, slot, 0),
            Self::StoreLocal(slot) => (OP_STORE_LOCAL, 0, slot, 0),
            Self::LoadGlobal(slot) => (OP_LOAD_GLOBAL, 0, slot, 0),
            Self::StoreGlobal(slot) => (OP_STORE_GLOBAL, 0, slot, 0),

            Self::LoadFrameSlot(slot) => (OP_LOAD_FRAME_SLOT, 0, slot, 0),
            Self::StoreFrameSlot(slot) => (OP_STORE_FRAME_SLOT, 0, slot, 0),
            Self::SetFrameState(st) => (OP_SET_FRAME_STATE, 0, 0, st),
            Self::GetFrameState => (OP_GET_FRAME_STATE, 0, 0, 0),

            Self::Add => (OP_ADD, 0, 0, 0),
            Self::Sub => (OP_SUB, 0, 0, 0),
            Self::Mul => (OP_MUL, 0, 0, 0),
            Self::Div => (OP_DIV, 0, 0, 0),
            Self::Mod => (OP_MOD, 0, 0, 0),
            Self::Neg => (OP_NEG, 0, 0, 0),
            Self::Eq => (OP_EQ, 0, 0, 0),
            Self::Ne => (OP_NE, 0, 0, 0),
            Self::Lt => (OP_LT, 0, 0, 0),
            Self::Le => (OP_LE, 0, 0, 0),
            Self::Gt => (OP_GT, 0, 0, 0),
            Self::Ge => (OP_GE, 0, 0, 0),
            Self::And => (OP_AND, 0, 0, 0),
            Self::Or => (OP_OR, 0, 0, 0),
            Self::Not => (OP_NOT, 0, 0, 0),

            Self::Jump(pc) => (OP_JUMP, 0, 0, pc),
            Self::JumpIfFalse(pc) => (OP_JUMP_IF_FALSE, 0, 0, pc),
            Self::Call(pc, argc) => (OP_CALL, argc, 0, pc),
            Self::Ret => (OP_RET, 0, 0, 0),
            Self::YieldSuspend(next_state) => (OP_YIELD_SUSPEND, 0, 0, next_state),
            Self::Halt => (OP_HALT, 0, 0, 0),

            Self::NativeProposeRestart => (OP_NATIVE_PROPOSE_RESTART, 0, 0, 0),
            Self::NativeProposeTeardown => (OP_NATIVE_PROPOSE_TEARDOWN, 0, 0, 0),
            Self::NativeCapInvoke(argc) => (OP_NATIVE_CAP_INVOKE, argc, 0, 0),
            Self::NativeTrace => (OP_NATIVE_TRACE, 0, 0, 0),

            Self::LoadEventField(field) => (OP_LOAD_EVENT_FIELD, field, 0, 0),
            Self::ReturnDecision => (OP_RETURN_DECISION, 0, 0, 0),
        };
        let a16 = arg16.to_le_bytes();
        let a32 = arg32.to_le_bytes();
        [tag, aux, a16[0], a16[1], a32[0], a32[1], a32[2], a32[3]]
    }

    /// Decode a canonical 8-byte little-endian instruction.
    ///
    /// Rejects unknown opcode tags and non-zero unused operand bytes so
    /// canonical verification is airtight.
    #[inline]
    pub const fn decode(raw: [u8; INSN_BYTES]) -> Option<Self> {
        let tag = raw[0];
        let aux = raw[1];
        let arg16 = u16::from_le_bytes([raw[2], raw[3]]);
        let arg32 = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);

        match tag {
            OP_PUSH_CONST if aux == 0 && arg32 == 0 => Some(Self::PushConst(arg16)),
            OP_PUSH_INT if aux == 0 && arg16 == 0 => Some(Self::PushInt(arg32 as i32)),
            OP_POP if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Pop),
            OP_DUP if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Dup),

            OP_LOAD_LOCAL if aux == 0 && arg32 == 0 => Some(Self::LoadLocal(arg16)),
            OP_STORE_LOCAL if aux == 0 && arg32 == 0 => Some(Self::StoreLocal(arg16)),
            OP_LOAD_GLOBAL if aux == 0 && arg32 == 0 => Some(Self::LoadGlobal(arg16)),
            OP_STORE_GLOBAL if aux == 0 && arg32 == 0 => Some(Self::StoreGlobal(arg16)),

            OP_LOAD_FRAME_SLOT if aux == 0 && arg32 == 0 => Some(Self::LoadFrameSlot(arg16)),
            OP_STORE_FRAME_SLOT if aux == 0 && arg32 == 0 => Some(Self::StoreFrameSlot(arg16)),
            OP_SET_FRAME_STATE if aux == 0 && arg16 == 0 => Some(Self::SetFrameState(arg32)),
            OP_GET_FRAME_STATE if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::GetFrameState),

            OP_ADD if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Add),
            OP_SUB if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Sub),
            OP_MUL if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Mul),
            OP_DIV if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Div),
            OP_MOD if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Mod),
            OP_NEG if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Neg),

            OP_EQ if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Eq),
            OP_NE if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Ne),
            OP_LT if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Lt),
            OP_LE if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Le),
            OP_GT if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Gt),
            OP_GE if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Ge),
            OP_AND if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::And),
            OP_OR if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Or),
            OP_NOT if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Not),

            OP_JUMP if aux == 0 && arg16 == 0 => Some(Self::Jump(arg32)),
            OP_JUMP_IF_FALSE if aux == 0 && arg16 == 0 => Some(Self::JumpIfFalse(arg32)),
            OP_CALL if arg16 == 0 => Some(Self::Call(arg32, aux)),
            OP_RET if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Ret),
            OP_YIELD_SUSPEND if aux == 0 && arg16 == 0 => Some(Self::YieldSuspend(arg32)),
            OP_HALT if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Halt),

            OP_NATIVE_PROPOSE_RESTART if aux == 0 && arg16 == 0 && arg32 == 0 => {
                Some(Self::NativeProposeRestart)
            }
            OP_NATIVE_PROPOSE_TEARDOWN if aux == 0 && arg16 == 0 && arg32 == 0 => {
                Some(Self::NativeProposeTeardown)
            }
            OP_NATIVE_CAP_INVOKE if arg16 == 0 && arg32 == 0 => Some(Self::NativeCapInvoke(aux)),
            OP_NATIVE_TRACE if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::NativeTrace),

            OP_LOAD_EVENT_FIELD if arg16 == 0 && arg32 == 0 && aux <= EVENT_FIELD_TIMESTAMP => {
                Some(Self::LoadEventField(aux))
            }
            OP_RETURN_DECISION if aux == 0 && arg16 == 0 && arg32 == 0 => {
                Some(Self::ReturnDecision)
            }
            _ => None,
        }
    }
}
