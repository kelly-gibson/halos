//! HALOS v0.5.0 Kernel IPC, `ProcessTable`, Stackless Proactive Poll Driver,
//! Scheduler Wait-Queue, and Overwriting Audit Ring (`halos-ipc`).
//!
//! Zero-dependency (beyond `halos-abi` and `halos-cap`), `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero-allocation kernel runtime crate implementing:
//!
//! - **Bounded Overwriting `AuditRing<T, CAP>`** (`audit`, `SENTINEL §4.4, §8`):
//!   `const fn` power-of-two ring with hardened `u64` counters and
//!   oldest-to-newest draining.
//! - **Bounded Copy-Only IPC `EndpointTable`** (`endpoint`, `SENTINEL §5.3.1, §5.6`):
//!   capability-validated, domain-scoped, copy-only message passing with single
//!   blocking/non-blocking `recv`, dynamic score + monotonic FIFO `enqueue_seq`
//!   waiter selection, and leak-free endpoint/domain teardown.
//! - **Kernel `ProcessTable`, `RunQueue`, & Stackless Poll Driver** (`scheduler`,
//!   `EXEC-MODEL §4.2–§4.4`, `SENTINEL §5.3, §6.2–§6.3`): shell-first process
//!   lifecycle, unconditional proactive state-0 poll on stackless activation,
//!   immediate fault isolation with exact-once `KernelEvent::Fault`, in-place
//!   `CSpace` rebinding, and bidirectional cross-table invariant auditing.

#![no_std]
#![forbid(unsafe_code)]

pub mod audit;
pub mod endpoint;
pub mod error;
pub mod scheduler;

pub use audit::*;
pub use endpoint::*;
pub use error::*;
pub use scheduler::*;
