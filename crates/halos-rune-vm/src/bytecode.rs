//! Complete HALOS v0.6.0 8-byte fixed-width bytecode ISA for `halos-rune-vm`
//! (`SENTINELPROC-CONTRACT-v0_6_0.md §2.1, §6.3`, `HTRACE-SPEC-v0_6_0.md §5.2`,
//! `ARCH-QA-LOG QA-019 §2`).
//!
//! Every instruction occupies exactly [`INSN_BYTES`] (8) little-endian bytes:
//! - byte `0`: opcode tag (`u8`)
//! - byte `1`: auxiliary small operand (`u8`)
//! - bytes `2..4`: 16-bit slot/const/agg index (`u16` LE)
//! - bytes `4..8`: 32-bit immediate / PC target / state / step (`u32` or `i32` LE)
//!
//! Unused `aux`, `arg16`, or `arg32` fields MUST equal `0`; [`Opcode::decode`]
//! rejects any non-zero unused byte fail-closed (`None`).

use crate::unit::UnitKind;

/// Canonical encoded byte size of a single bytecode instruction.
pub const INSN_BYTES: usize = 8;

// ── `LoadPolicyField` (`0x60`) field selectors (`0..=7`) ──

pub const POLICY_FIELD_KIND: u8 = 0;
pub const POLICY_FIELD_PID: u8 = 1;
pub const POLICY_FIELD_EPOCH: u8 = 2;
pub const POLICY_FIELD_DOMAIN_ID: u8 = 3;
pub const POLICY_FIELD_GROUP_ID: u8 = 4;
pub const POLICY_FIELD_REASON_CODE: u8 = 5;
pub const POLICY_FIELD_TIMESTAMP_TSC: u8 = 6;
pub const POLICY_FIELD_GROUP_LEN: u8 = 7;

// ── `EmitPolicyRestart` (`0x62`) `aux` restart mode discriminants ──

pub const RESTART_MODE_COLD: u8 = 0;
pub const RESTART_MODE_REHYDRATE: u8 = 1;

// ── `EmitPolicyRebind` (`0x65`) `aux` sub-kind discriminants (`QA-019 §2`) ──

/// `emit_revoke_slot(target_pid, target_slot)`
pub const REBIND_SUB_REVOKE_SLOT: u8 = 0;
/// `emit_rebind_endpoint(target_pid, target_slot, endpoint_id, ep_rights)`
pub const REBIND_SUB_ENDPOINT: u8 = 1;

// ── `LoadProbeField` (`0x70`) field selectors (`0..=10`) ──

pub const PROBE_FIELD_TSC: u8 = 0;
pub const PROBE_FIELD_PID: u8 = 1;
pub const PROBE_FIELD_DOMAIN: u8 = 2;
pub const PROBE_FIELD_PROBE_ID: u8 = 3;
pub const PROBE_FIELD_PROVIDER: u8 = 4;
pub const PROBE_FIELD_CPU_ID: u8 = 5;
pub const PROBE_FIELD_FLAGS: u8 = 6;
pub const PROBE_FIELD_ARG0: u8 = 7;
pub const PROBE_FIELD_ARG1: u8 = 8;
pub const PROBE_FIELD_ARG2: u8 = 9;
pub const PROBE_FIELD_ARG3: u8 = 10;

/// `EmitProbeScalar` (`0x77`) `aux` discriminant (`QA-019 §2`).
pub const SCALAR_OP_STATS: u8 = 0;

// ── Canonical v0.6.0 opcode tag bytes (`SENTINELPROC-CONTRACT §6.3`) ──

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
const OP_GET_RESUME_STATE: u8 = 0x1B;

const OP_ADD: u8 = 0x20;
const OP_SUB: u8 = 0x21;
const OP_MUL: u8 = 0x22;
const OP_DIV: u8 = 0x23;
const OP_MOD: u8 = 0x24;
const OP_NEG: u8 = 0x25;
const OP_BIT_AND: u8 = 0x26;
const OP_BIT_OR: u8 = 0x27;
const OP_BIT_XOR: u8 = 0x28;
const OP_SHL: u8 = 0x29;
const OP_SHR: u8 = 0x2A;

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
const OP_YIELD_COOP: u8 = 0x44;
const OP_HALT: u8 = 0x45;
const OP_TRY_RECV_EP: u8 = 0x46;
const OP_PARK_AWAIT: u8 = 0x47;

const OP_NATIVE_CAP_INVOKE: u8 = 0x52;
const OP_NATIVE_TRACE: u8 = 0x53;

const OP_LOAD_POLICY_FIELD: u8 = 0x60;
const OP_LOAD_POLICY_GROUP_MEMBER: u8 = 0x61;
const OP_EMIT_POLICY_RESTART: u8 = 0x62;
const OP_EMIT_POLICY_TEARDOWN: u8 = 0x63;
const OP_EMIT_POLICY_START: u8 = 0x64;
const OP_EMIT_POLICY_REBIND: u8 = 0x65;

const OP_LOAD_PROBE_FIELD: u8 = 0x70;
const OP_SCRATCH_SET: u8 = 0x71;
const OP_SCRATCH_GET: u8 = 0x72;
const OP_SCRATCH_DELETE: u8 = 0x73;
const OP_EMIT_PROBE_COUNT: u8 = 0x74;
const OP_EMIT_PROBE_QUANTIZE: u8 = 0x75;
const OP_EMIT_PROBE_LQUANTIZE: u8 = 0x76;
const OP_EMIT_PROBE_SCALAR: u8 = 0x77;

/// Deterministic HALOS v0.6.0 Rune VM instruction set (`SENTINELPROC-CONTRACT §6.3`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Opcode {
    // ── Stack & constants (`0x01..=0x04`) ──
    PushConst(u16),
    PushInt(i32),
    Pop,
    Dup,

    // ── Locals & persistent globals (`0x10..=0x13`) ──
    LoadLocal(u16),
    StoreLocal(u16),
    LoadGlobal(u16),
    StoreGlobal(u16),

    // ── `SentinelProcStackless` continuation slots (`0x18..=0x1B`, kind 2 only) ──
    LoadFrameSlot(u16),
    StoreFrameSlot(u16),
    GetResumeState,

    // ── Deterministic `i64` arithmetic & bitwise ops (`0x20..=0x2A`) ──
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Neg,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,

    // ── Relational & logical ops (`0x30..=0x38`) ──
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Not,

    // ── Control flow & stackless suspension (`0x40..=0x47`) ──
    Jump(u32),
    JumpIfFalse(u32),
    Call { target: u32, argc: u8 },
    Ret,
    /// Commit `StepEffects` and yield cooperatively (`wait_ep_mask = SELF_WAKE_IMMEDIATE`).
    YieldCoop(u32),
    /// Commit `StepEffects` and exit cleanly with TOS (`i32` / `ProbeOutcome`).
    Halt,
    /// Kind 2 only: check staged IPC message on verified `ep_slot`; push 6 fields + `1`, else `0`.
    TryRecvEndpoint(u16),
    /// Kind 2 only: commit `StepEffects` and park in `QuiescentAwait` on `1u64 << ep_slot`.
    ParkAwait { ep_slot: u16, next_state: u32 },

    // ── Host capability invocation & USDT trace (`0x52..=0x53`) ──
    /// Kind 2 & 3 only: `cap_slot` verified against `cspace_layout` at load time!
    /// Pops `selector` + `argc` args; pushes `ret_val`, then `status_u32`.
    NativeCapInvoke { argc: u8, cap_slot: u16 },
    /// Stages `(event_id, level, a0, a1, a2, a3)` into `StepEffects.traces`.
    NativeTrace,

    // ── `Policy` opcodes (`0x60..=0x65`, kind 1 only) ──
    LoadPolicyField(u8),
    LoadPolicyGroupMember,
    EmitPolicyRestart(u8),
    EmitPolicyTeardown,
    EmitPolicyStart,
    EmitPolicyRebind(u8),

    // ── `TraceProbe` opcodes (`0x70..=0x77`, kind 4 only) ──
    LoadProbeField(u8),
    ScratchSet(u8),
    ScratchGet { map_id: u8, take: bool },
    ScratchDelete(u8),
    EmitProbeCount(u16),
    EmitProbeQuantize(u16),
    EmitProbeLQuantize { steps: u8, agg_id: u16, step: u32 },
    EmitProbeScalar { scalar_op: u8, agg_id: u16 },
}

impl Opcode {
    /// Raw 1-byte opcode tag discriminant.
    #[inline]
    pub const fn tag(self) -> u8 {
        match self {
            Self::PushConst(_) => OP_PUSH_CONST,
            Self::PushInt(_) => OP_PUSH_INT,
            Self::Pop => OP_POP,
            Self::Dup => OP_DUP,
            Self::LoadLocal(_) => OP_LOAD_LOCAL,
            Self::StoreLocal(_) => OP_STORE_LOCAL,
            Self::LoadGlobal(_) => OP_LOAD_GLOBAL,
            Self::StoreGlobal(_) => OP_STORE_GLOBAL,
            Self::LoadFrameSlot(_) => OP_LOAD_FRAME_SLOT,
            Self::StoreFrameSlot(_) => OP_STORE_FRAME_SLOT,
            Self::GetResumeState => OP_GET_RESUME_STATE,
            Self::Add => OP_ADD,
            Self::Sub => OP_SUB,
            Self::Mul => OP_MUL,
            Self::Div => OP_DIV,
            Self::Mod => OP_MOD,
            Self::Neg => OP_NEG,
            Self::BitAnd => OP_BIT_AND,
            Self::BitOr => OP_BIT_OR,
            Self::BitXor => OP_BIT_XOR,
            Self::Shl => OP_SHL,
            Self::Shr => OP_SHR,
            Self::Eq => OP_EQ,
            Self::Ne => OP_NE,
            Self::Lt => OP_LT,
            Self::Le => OP_LE,
            Self::Gt => OP_GT,
            Self::Ge => OP_GE,
            Self::And => OP_AND,
            Self::Or => OP_OR,
            Self::Not => OP_NOT,
            Self::Jump(_) => OP_JUMP,
            Self::JumpIfFalse(_) => OP_JUMP_IF_FALSE,
            Self::Call { .. } => OP_CALL,
            Self::Ret => OP_RET,
            Self::YieldCoop(_) => OP_YIELD_COOP,
            Self::Halt => OP_HALT,
            Self::TryRecvEndpoint(_) => OP_TRY_RECV_EP,
            Self::ParkAwait { .. } => OP_PARK_AWAIT,
            Self::NativeCapInvoke { .. } => OP_NATIVE_CAP_INVOKE,
            Self::NativeTrace => OP_NATIVE_TRACE,
            Self::LoadPolicyField(_) => OP_LOAD_POLICY_FIELD,
            Self::LoadPolicyGroupMember => OP_LOAD_POLICY_GROUP_MEMBER,
            Self::EmitPolicyRestart(_) => OP_EMIT_POLICY_RESTART,
            Self::EmitPolicyTeardown => OP_EMIT_POLICY_TEARDOWN,
            Self::EmitPolicyStart => OP_EMIT_POLICY_START,
            Self::EmitPolicyRebind(_) => OP_EMIT_POLICY_REBIND,
            Self::LoadProbeField(_) => OP_LOAD_PROBE_FIELD,
            Self::ScratchSet(_) => OP_SCRATCH_SET,
            Self::ScratchGet { .. } => OP_SCRATCH_GET,
            Self::ScratchDelete(_) => OP_SCRATCH_DELETE,
            Self::EmitProbeCount(_) => OP_EMIT_PROBE_COUNT,
            Self::EmitProbeQuantize(_) => OP_EMIT_PROBE_QUANTIZE,
            Self::EmitProbeLQuantize { .. } => OP_EMIT_PROBE_LQUANTIZE,
            Self::EmitProbeScalar { .. } => OP_EMIT_PROBE_SCALAR,
        }
    }

    /// Normative `UnitKind` capability matrix (`SENTINELPROC-CONTRACT §2.1, §6.3`).
    #[inline]
    pub const fn allowed_in(self, kind: UnitKind) -> bool {
        match self {
            Self::LoadFrameSlot(_)
            | Self::StoreFrameSlot(_)
            | Self::GetResumeState
            | Self::YieldCoop(_)
            | Self::TryRecvEndpoint(_)
            | Self::ParkAwait { .. } => matches!(kind, UnitKind::SentinelProcStackless),

            Self::NativeCapInvoke { .. } => {
                matches!(kind, UnitKind::SentinelProcStackless | UnitKind::Stackful)
            }

            Self::LoadPolicyField(_)
            | Self::LoadPolicyGroupMember
            | Self::EmitPolicyRestart(_)
            | Self::EmitPolicyTeardown
            | Self::EmitPolicyStart
            | Self::EmitPolicyRebind(_) => matches!(kind, UnitKind::Policy),

            Self::LoadProbeField(_)
            | Self::ScratchSet(_)
            | Self::ScratchGet { .. }
            | Self::ScratchDelete(_)
            | Self::EmitProbeCount(_)
            | Self::EmitProbeQuantize(_)
            | Self::EmitProbeLQuantize { .. }
            | Self::EmitProbeScalar { .. } => matches!(kind, UnitKind::TraceProbe),

            _ => true,
        }
    }

    /// Encode this instruction into its canonical 8-byte little-endian form.
    #[inline]
    pub const fn encode(self) -> [u8; INSN_BYTES] {
        let (tag, aux, arg16, arg32): (u8, u8, u16, u32) = match self {
            Self::PushConst(idx) => (OP_PUSH_CONST, 0, idx, 0),
            Self::PushInt(v) => (OP_PUSH_INT, 0, 0, v.cast_unsigned()),
            Self::Pop => (OP_POP, 0, 0, 0),
            Self::Dup => (OP_DUP, 0, 0, 0),

            Self::LoadLocal(slot) => (OP_LOAD_LOCAL, 0, slot, 0),
            Self::StoreLocal(slot) => (OP_STORE_LOCAL, 0, slot, 0),
            Self::LoadGlobal(slot) => (OP_LOAD_GLOBAL, 0, slot, 0),
            Self::StoreGlobal(slot) => (OP_STORE_GLOBAL, 0, slot, 0),

            Self::LoadFrameSlot(slot) => (OP_LOAD_FRAME_SLOT, 0, slot, 0),
            Self::StoreFrameSlot(slot) => (OP_STORE_FRAME_SLOT, 0, slot, 0),
            Self::GetResumeState => (OP_GET_RESUME_STATE, 0, 0, 0),

            Self::Add => (OP_ADD, 0, 0, 0),
            Self::Sub => (OP_SUB, 0, 0, 0),
            Self::Mul => (OP_MUL, 0, 0, 0),
            Self::Div => (OP_DIV, 0, 0, 0),
            Self::Mod => (OP_MOD, 0, 0, 0),
            Self::Neg => (OP_NEG, 0, 0, 0),
            Self::BitAnd => (OP_BIT_AND, 0, 0, 0),
            Self::BitOr => (OP_BIT_OR, 0, 0, 0),
            Self::BitXor => (OP_BIT_XOR, 0, 0, 0),
            Self::Shl => (OP_SHL, 0, 0, 0),
            Self::Shr => (OP_SHR, 0, 0, 0),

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
            Self::Call { target, argc } => (OP_CALL, argc, 0, target),
            Self::Ret => (OP_RET, 0, 0, 0),
            Self::YieldCoop(next_state) => (OP_YIELD_COOP, 0, 0, next_state),
            Self::Halt => (OP_HALT, 0, 0, 0),
            Self::TryRecvEndpoint(ep_slot) => (OP_TRY_RECV_EP, 0, ep_slot, 0),
            Self::ParkAwait {
                ep_slot,
                next_state,
            } => (OP_PARK_AWAIT, 0, ep_slot, next_state),

            Self::NativeCapInvoke { argc, cap_slot } => (OP_NATIVE_CAP_INVOKE, argc, cap_slot, 0),
            Self::NativeTrace => (OP_NATIVE_TRACE, 0, 0, 0),

            Self::LoadPolicyField(field) => (OP_LOAD_POLICY_FIELD, field, 0, 0),
            Self::LoadPolicyGroupMember => (OP_LOAD_POLICY_GROUP_MEMBER, 0, 0, 0),
            Self::EmitPolicyRestart(mode) => (OP_EMIT_POLICY_RESTART, mode, 0, 0),
            Self::EmitPolicyTeardown => (OP_EMIT_POLICY_TEARDOWN, 0, 0, 0),
            Self::EmitPolicyStart => (OP_EMIT_POLICY_START, 0, 0, 0),
            Self::EmitPolicyRebind(sub_kind) => (OP_EMIT_POLICY_REBIND, sub_kind, 0, 0),

            Self::LoadProbeField(field) => (OP_LOAD_PROBE_FIELD, field, 0, 0),
            Self::ScratchSet(map_id) => (OP_SCRATCH_SET, map_id, 0, 0),
            Self::ScratchGet { map_id, take } => {
                (OP_SCRATCH_GET, (if take { 1 } else { 0 }) | (map_id << 1), 0, 0)
            }
            Self::ScratchDelete(map_id) => (OP_SCRATCH_DELETE, map_id, 0, 0),
            Self::EmitProbeCount(agg_id) => (OP_EMIT_PROBE_COUNT, 0, agg_id, 0),
            Self::EmitProbeQuantize(agg_id) => (OP_EMIT_PROBE_QUANTIZE, 0, agg_id, 0),
            Self::EmitProbeLQuantize {
                steps,
                agg_id,
                step,
            } => (OP_EMIT_PROBE_LQUANTIZE, steps, agg_id, step),
            Self::EmitProbeScalar { scalar_op, agg_id } => {
                (OP_EMIT_PROBE_SCALAR, scalar_op, agg_id, 0)
            }
        };
        let a16 = arg16.to_le_bytes();
        let a32 = arg32.to_le_bytes();
        [tag, aux, a16[0], a16[1], a32[0], a32[1], a32[2], a32[3]]
    }

    /// Decode a canonical 8-byte little-endian instruction fail-closed.
    ///
    /// Rejects unknown opcode tags, out-of-range sub-discriminants, and any
    /// non-zero unused operand bytes.
    #[inline]
    pub const fn decode(raw: [u8; INSN_BYTES]) -> Option<Self> {
        let tag = raw[0];
        let aux = raw[1];
        let arg16 = u16::from_le_bytes([raw[2], raw[3]]);
        let arg32 = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);

        match tag {
            OP_PUSH_CONST if aux == 0 && arg32 == 0 => Some(Self::PushConst(arg16)),
            OP_PUSH_INT if aux == 0 && arg16 == 0 => Some(Self::PushInt(arg32.cast_signed())),
            OP_POP if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Pop),
            OP_DUP if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Dup),

            OP_LOAD_LOCAL if aux == 0 && arg32 == 0 => Some(Self::LoadLocal(arg16)),
            OP_STORE_LOCAL if aux == 0 && arg32 == 0 => Some(Self::StoreLocal(arg16)),
            OP_LOAD_GLOBAL if aux == 0 && arg32 == 0 => Some(Self::LoadGlobal(arg16)),
            OP_STORE_GLOBAL if aux == 0 && arg32 == 0 => Some(Self::StoreGlobal(arg16)),

            OP_LOAD_FRAME_SLOT if aux == 0 && arg32 == 0 => Some(Self::LoadFrameSlot(arg16)),
            OP_STORE_FRAME_SLOT if aux == 0 && arg32 == 0 => Some(Self::StoreFrameSlot(arg16)),
            OP_GET_RESUME_STATE if aux == 0 && arg16 == 0 && arg32 == 0 => {
                Some(Self::GetResumeState)
            }

            OP_ADD if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Add),
            OP_SUB if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Sub),
            OP_MUL if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Mul),
            OP_DIV if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Div),
            OP_MOD if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Mod),
            OP_NEG if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Neg),
            OP_BIT_AND if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::BitAnd),
            OP_BIT_OR if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::BitOr),
            OP_BIT_XOR if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::BitXor),
            OP_SHL if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Shl),
            OP_SHR if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Shr),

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
            OP_CALL if arg16 == 0 => Some(Self::Call {
                target: arg32,
                argc: aux,
            }),
            OP_RET if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Ret),
            OP_YIELD_COOP if aux == 0 && arg16 == 0 => Some(Self::YieldCoop(arg32)),
            OP_HALT if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::Halt),
            OP_TRY_RECV_EP if aux == 0 && arg32 == 0 => Some(Self::TryRecvEndpoint(arg16)),
            OP_PARK_AWAIT if aux == 0 => Some(Self::ParkAwait {
                ep_slot: arg16,
                next_state: arg32,
            }),

            OP_NATIVE_CAP_INVOKE if arg32 == 0 => Some(Self::NativeCapInvoke {
                argc: aux,
                cap_slot: arg16,
            }),
            OP_NATIVE_TRACE if aux == 0 && arg16 == 0 && arg32 == 0 => Some(Self::NativeTrace),

            _ => Self::decode_domain_opcode(tag, aux, arg16, arg32),
        }
    }

    #[inline]
    const fn decode_domain_opcode(tag: u8, aux: u8, arg16: u16, arg32: u32) -> Option<Self> {
        match tag {
            OP_LOAD_POLICY_FIELD if arg16 == 0 && arg32 == 0 && aux <= POLICY_FIELD_GROUP_LEN => {
                Some(Self::LoadPolicyField(aux))
            }
            OP_LOAD_POLICY_GROUP_MEMBER if aux == 0 && arg16 == 0 && arg32 == 0 => {
                Some(Self::LoadPolicyGroupMember)
            }
            OP_EMIT_POLICY_RESTART if arg16 == 0 && arg32 == 0 && aux <= RESTART_MODE_REHYDRATE => {
                Some(Self::EmitPolicyRestart(aux))
            }
            OP_EMIT_POLICY_TEARDOWN if aux == 0 && arg16 == 0 && arg32 == 0 => {
                Some(Self::EmitPolicyTeardown)
            }
            OP_EMIT_POLICY_START if aux == 0 && arg16 == 0 && arg32 == 0 => {
                Some(Self::EmitPolicyStart)
            }
            OP_EMIT_POLICY_REBIND if arg16 == 0 && arg32 == 0 && aux <= REBIND_SUB_ENDPOINT => {
                Some(Self::EmitPolicyRebind(aux))
            }

            OP_LOAD_PROBE_FIELD if arg16 == 0 && arg32 == 0 && aux <= PROBE_FIELD_ARG3 => {
                Some(Self::LoadProbeField(aux))
            }
            OP_SCRATCH_SET if arg16 == 0 && arg32 == 0 && aux < 4 => Some(Self::ScratchSet(aux)),
            OP_SCRATCH_GET if arg16 == 0 && arg32 == 0 && aux < 8 => Some(Self::ScratchGet {
                map_id: aux >> 1,
                take: (aux & 1) != 0,
            }),
            OP_SCRATCH_DELETE if arg16 == 0 && arg32 == 0 && aux < 4 => {
                Some(Self::ScratchDelete(aux))
            }
            OP_EMIT_PROBE_COUNT if aux == 0 && arg32 == 0 => Some(Self::EmitProbeCount(arg16)),
            OP_EMIT_PROBE_QUANTIZE if aux == 0 && arg32 == 0 => {
                Some(Self::EmitProbeQuantize(arg16))
            }
            OP_EMIT_PROBE_LQUANTIZE if aux >= 1 && aux <= 62 && arg32 > 0 => {
                Some(Self::EmitProbeLQuantize {
                    steps: aux,
                    agg_id: arg16,
                    step: arg32,
                })
            }
            OP_EMIT_PROBE_SCALAR if aux == SCALAR_OP_STATS && arg32 == 0 => {
                Some(Self::EmitProbeScalar {
                    scalar_op: aux,
                    agg_id: arg16,
                })
            }
            _ => None,
        }
    }
}
