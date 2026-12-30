//! HALOS v0.6.0 Sentinel-Core (`halos-sentinel-core`).
//!
//! Zero-dependency (beyond `halos-abi`), `#![no_std]`, `#![forbid(unsafe_code)]`
//! implementation of the Sentinel-Core privileged chokepoint specified by:
//!
//! - `SENTINEL-SPEC-v0_6_0.md` (§3, §4.1, §5.4–§5.5)
//! - `HALOS-MEMORY-SPEC-v0_6_0.md` (§4.4, §6.1)
//!
//! ## Architectural Boundaries
//!
//! Sentinel-Core is strictly mechanical:
//! - **No binary/ELF parsing** (confined to Berth).
//! - **No MMU / page-table manipulation** (confined to the kernel constructor primitive).
//! - **No supervision policy** (`one_for_one`, restart intensity, escalation belong
//!   exclusively to Sentinel-Logic).
//! - **Pure slot-capability ABI** (zero `Capability(u128)` wire tokens).
//!
//! Core owns three responsibilities:
//! 1. [`validator`] — independent validation of Berth-emitted [`halos_abi::privileged::ManifestBuf`]
//!    records against structural, `NO-TEXT-RELOC-EVER`, `PT_TLS`-stackless, `RelRo`,
//!    `USER_SPACE_VA_LIMIT`, and [`CorePolicyBounds`] checks.
//! 2. [`topology`] — the authoritative, fixed-capacity, transactional process topology
//!    graph (`Domain`, `Group`, `Node`, `Edge`) with bidirectional invariant auditing.
//! 3. [`core_ctrl`] — the validating chokepoint controller driving program start,
//!    Berth parse completion, kernel fault/exit events, and Logic topology proposals.

#![no_std]
#![forbid(unsafe_code)]

pub mod core_ctrl;
pub mod persistence;
pub mod topology;
pub mod validator;

pub use core_ctrl::{
    AppliedAction, AppliedActionBatch, CoreAction, CoreController, CoreError, CoreFactEvent,
};
pub use persistence::{
    LogicRebindEndpoints, ReconcileReport, TOPOLOGY_SNAPSHOT_PAYLOAD_VERSION,
};
pub use topology::{
    Domain, Edge, Group, InvariantViolation, MAX_DOMAINS, MAX_EDGES, MAX_GROUP_MEMBERS, MAX_GROUPS,
    MAX_NODES, Node, Topology, TopologyError, is_valid_transition,
};
pub use validator::{
    CorePolicyBounds, DEFAULT_MAX_ARENA_BYTES, DEFAULT_MAX_STACK_BYTES, USER_SPACE_VA_LIMIT,
    USER_VA_MAX, USER_VA_MIN, ValidationError, synthesized_region_count, validate_manifest,
};
