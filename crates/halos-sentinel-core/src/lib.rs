//! HALOS v0.5.0 Sentinel-Core (`halos-sentinel-core`).
//!
//! Zero-dependency (beyond `halos-abi`), `#![no_std]`, `#![forbid(unsafe_code)]`
//! implementation of the Sentinel-Core privileged chokepoint specified by:
//!
//! - `SENTINEL-SPEC v0.5.0` (§4.1, §5.3–§5.5, §6, §7)
//! - `HALOS-MEMORY-SPEC v0.5.0` (§4.6, §4.8, §7)
//!
//! ## Architectural Boundaries
//!
//! Sentinel-Core is strictly mechanical:
//! - **No binary/ELF parsing** (confined to Berth).
//! - **No MMU / page-table manipulation** (confined to the kernel constructor primitive).
//! - **No supervision policy** (`one_for_one`, restart intensity, escalation belong
//!   exclusively to Sentinel-Logic).
//!
//! Core owns three responsibilities:
//! 1. [`validator`] — independent validation of Berth-emitted [`halos_abi::privileged::ManifestBuf`]
//!    records against structural, W^X, ABI, and [`CorePolicyBounds`] checks.
//! 2. [`topology`] — the authoritative, fixed-capacity, transactional process topology
//!    graph (`Domain`, `Group`, `Node`, `Edge`) with bidirectional invariant auditing.
//! 3. [`core_ctrl`] — the validating chokepoint controller driving program start,
//!    Berth parse completion, kernel fault/exit events, and Logic topology proposals.

#![no_std]
#![forbid(unsafe_code)]

pub mod core_ctrl;
pub mod topology;
pub mod validator;

pub use core_ctrl::{CoreAction, CoreController, CoreError, CoreFactEvent};
pub use topology::{
    Domain, Edge, Group, InvariantViolation, MAX_DOMAINS, MAX_EDGES, MAX_GROUP_MEMBERS, MAX_GROUPS,
    MAX_NODES, Node, Topology, TopologyError, is_valid_transition,
};
pub use validator::{
    CorePolicyBounds, DEFAULT_MAX_ARENA_BYTES, DEFAULT_MAX_STACK_BYTES, USER_VA_MAX, USER_VA_MIN,
    ValidationError, synthesized_region_count, validate_manifest,
};
