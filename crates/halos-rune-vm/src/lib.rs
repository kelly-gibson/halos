//! HALOS v0.6.0 Clean-Room Transactional Deterministic Rune VM (`halos-rune-vm`).
//!
//! Implements `SENTINELPROC-CONTRACT-v0_6_0.md`, `EXEC-MODEL-SPEC-v0_6_0.md §5`,
//! `HTRACE-SPEC-v0_6_0.md §5`, and `ARCH-QA-LOG QA-019`:
//! - Strictly `#![no_std]` and `#![forbid(unsafe_code)]`, zero external crates,
//!   zero heap allocations.
//! - Canonical 96-byte domain-separated BLAKE3-verified `HRNEUNIT` v2 binary format
//!   with `init_globals`, sorted zero-padded `cspace_layout`, `consts`, and 8-byte
//!   fixed-width `Opcode` stream (`unit`, `bytecode`).
//! - Static `UnitKind` (`Policy`, `SentinelProcStackless`, `Stackful`, `TraceProbe`)
//!   capability matrix, `CSpaceSlotSpec` immediate verification, and call-graph
//!   acyclicity verification in `Unit::parse`.
//! - Purely transactional `StepEffects` execution (`VM-STEP-ATOMICITY`): zero
//!   eager mutation of globals, frame bytes, scratch maps, or aggregations on trap.

#![no_std]
#![forbid(unsafe_code)]

pub mod bytecode;
pub mod effects;
pub mod unit;
pub mod vm;

pub use halos_abi::{
    PolicyEvent, PolicyEventKind, RestartMode, TopologyAction, TopologyActionBatch,
};
pub use halos_trace::{AggKey, ProbeEvent, ProbeOutcome, ScratchMap};

pub use crate::bytecode::{
    INSN_BYTES, Opcode, POLICY_FIELD_DOMAIN_ID, POLICY_FIELD_EPOCH, POLICY_FIELD_GROUP_ID,
    POLICY_FIELD_GROUP_LEN, POLICY_FIELD_KIND, POLICY_FIELD_PID, POLICY_FIELD_REASON_CODE,
    POLICY_FIELD_TIMESTAMP_TSC, PROBE_FIELD_ARG0, PROBE_FIELD_ARG1, PROBE_FIELD_ARG2,
    PROBE_FIELD_ARG3, PROBE_FIELD_CPU_ID, PROBE_FIELD_DOMAIN, PROBE_FIELD_FLAGS, PROBE_FIELD_PID,
    PROBE_FIELD_PROBE_ID, PROBE_FIELD_PROVIDER, PROBE_FIELD_TSC, REBIND_SUB_ENDPOINT,
    REBIND_SUB_REVOKE_SLOT, RESTART_MODE_COLD, RESTART_MODE_REHYDRATE, SCALAR_OP_STATS,
};
pub use crate::effects::{
    MAX_FRAME_SLOTS, MAX_GLOBALS, MAX_LOCALS, MAX_STEP_EMISSIONS, MAX_STEP_SCRATCH_OPS,
    MAX_STEP_TRACES, ProbeSampleEmission, ScratchOp, StepEffects,
};
pub use crate::unit::{
    DEFAULT_MAX_CONSTS, DEFAULT_MAX_INSNS, MAX_UNIT_CONSTS, MAX_UNIT_CSPACE_SLOTS, OwnedUnit,
    RUNE_FRAME_SCHEMA_DOMAIN, UNIT_HASH_DOMAIN, UNIT_HEADER_SIZE, UNIT_MAGIC, UNIT_VERSION, Unit,
    UnitBuilder, UnitError, UnitHeader, UnitKind, UnitView, cspace_section_aligned_len,
};
pub use crate::vm::{
    CapInvokeHost, MAX_CALL_DEPTH, MAX_CAP_INVOKE_ARGS, MAX_STACK, SentinelProcOutcome,
    SentinelProcStepInput, StagedIpcMsg, Vm, VmError,
};
