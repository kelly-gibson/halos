//! HALOS v0.6.0 `HTrace` Observability Core (`halos-trace`).
//!
//! Zero-dependency (beyond `halos-abi`), `#![no_std]`, `#![forbid(unsafe_code)]`
//! capability-scoped DTrace-inspired observability primitives shared across
//! Ring-0 (`src/kernel/htrace.rs`), Ring-3 (`services/trace-svc`), and host
//! replay/analysis tooling (`tools/halos-trace-replay`):
//!
//! - **Static SDT/USDT Providers & Probe IDs** (`provider`): bitflag provider
//!   mask (`ProbeProvider`) and stable numeric `probe_id` namespace.
//! - **Cache-Line-Aligned 64-Byte `ProbeEvent` & `TraceScope`** (`event`):
//!   exact 64-byte little-endian wire encoding and scope-confinement matching
//!   (`System`, `Process(pid)`, `Domain(dom)`).
//! - **Wait-Free / Lock-Free Per-CPU Seqlock Ring** (`ring`):
//!   non-destructive, multi-consumer cursor-based `PerCpuTraceRing<SLOTS>`
//!   with exact overwrite drop accounting and zero `unsafe`.
//! - **DTrace-Style `AggregationTableV2`** (`agg`):
//!   fixed-capacity per-key `Count`, 64-bucket log2 `Quantize`, linear
//!   `LQuantize`, and `Scalar` (`sum`/`min`/`max`/`avg`) aggregations with
//!   deterministic `merge`, `reset`, and compact wire helpers.
//! - **Bounded Associative `ScratchMap`** (`scratch`): fixed-capacity
//!   `[ScratchMap<256>; 4]` tables for paired entry/exit correlation in
//!   `UnitKind::TraceProbe`.

#![no_std]
#![forbid(unsafe_code)]

pub mod agg;
pub mod event;
pub mod provider;
pub mod ring;
pub mod scratch;
pub mod wire;

pub use halos_abi::{HtraceSymbolRecord, TraceClass, TraceScope};

pub use agg::*;
pub use event::*;
pub use provider::*;
pub use ring::*;
pub use scratch::*;
pub use wire::*;
