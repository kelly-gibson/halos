//! HALOS v0.5.0 HTrace Observability Core (`halos-trace`).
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
//! - **DTrace-Style `AggregationTable`** (`agg`): fixed-capacity per-key
//!   `count`/`sum`/`min`/`max` + 64-bucket power-of-2 log2 `quantize`
//!   histograms with deterministic `merge`, `reset`, and compact wire helpers.

#![no_std]
#![forbid(unsafe_code)]

pub mod agg;
pub mod event;
pub mod provider;
pub mod ring;

pub use halos_abi::{TraceClass, TraceScope};

pub use agg::*;
pub use event::*;
pub use provider::*;
pub use ring::*;
