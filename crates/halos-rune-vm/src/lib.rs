//! HALOS v0.5.0 Clean-Room Deterministic Rune VM (`halos-rune-vm`).
//!
//! Implements the RFD-03 C-2 clean-room minimal native VM fallback per
//! `EXEC-MODEL-SPEC v0.5.0 §5.1` and `SENTINEL-SPEC v0.5.0 §4.2, §4.4`:
//! - Strictly `#![no_std]` and `#![forbid(unsafe_code)]`.
//! - Zero external crates (depends solely on `halos-abi` and `halos-hash`).
//! - Canonical little-endian BLAKE3-verified `HRNEUNIT` binary format (`unit`).
//! - Fixed-width 8-byte deterministic stack/register bytecode ISA (`bytecode`).
//! - Strictly fuel-bounded, fixed-stack VM supporting:
//!   - `Policy` (`on_event(ev) -> Decision`) with persistent global slots,
//!   - `#[sentinelproc]` stackless state machines over flat `FrameHeader` +
//!     hoisted `i64` slots (`poll_sentinelproc`),
//!   - `HalosRune(Stackful)` programs (`run_stackful`),
//!   - Exhaustive 4-function [`BoundNativeHost`] surface (`SENTINEL §4.4`).

#![no_std]
#![forbid(unsafe_code)]

pub mod bound_native;
pub mod bytecode;
pub mod unit;
pub mod vm;

/// Exhaustive, normative list of bound native function exports (`SENTINEL §4.4`).
///
/// The entire privileged reach of any Rune program fits on one screen and is
/// audited strictly against these four symbols.
pub const BOUND_NATIVE_EXPORTS: [&str; 4] = [
    "propose_restart",
    "propose_teardown",
    "cap_invoke",
    "trace",
];

pub use crate::bytecode::{
    DECISION_ESCALATE, DECISION_IGNORE, DECISION_RESTART, DECISION_RESTART_GROUP,
    DECISION_TEARDOWN, EVENT_FIELD_EPOCH, EVENT_FIELD_FAULT_KIND, EVENT_FIELD_GROUP_ID,
    EVENT_FIELD_KIND, EVENT_FIELD_PID, EVENT_FIELD_TIMESTAMP, INSN_BYTES, Opcode,
};
pub use crate::unit::{
    DEFAULT_MAX_CONSTS, DEFAULT_MAX_INSNS, OwnedUnit, UNIT_HEADER_SIZE, UNIT_MAGIC, UNIT_VERSION,
    Unit, UnitBuilder, UnitError, UnitHeader, UnitKind, UnitView,
};
pub use crate::vm::{
    BoundNativeHost, Decision, EVENT_KIND_EXIT, EVENT_KIND_FAULT, EVENT_KIND_START,
    EVENT_KIND_TICK, FRAME_HEADER_BYTES, MAX_CALL_DEPTH, MAX_CAP_INVOKE_ARGS, MAX_GLOBALS,
    MAX_LOCALS, MAX_STACK, PolicyEvent, SentinelProcStatus, Vm, VmError,
};
