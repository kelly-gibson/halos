//! HALOS v0.6.0 Kernel IPC, Live `DomainTable`, Generational `EndpointTable`
//! & `ProcessTable`, `LeaseUntilReply` Auto-Revocation, O(1) `BitmapRunQueue`
//! Scheduler, and Overwriting Audit Ring (`halos-ipc`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero external crates,
//! zero-allocation, and zero dependency on `halos-rt` (`SENTINEL-SPEC-v0_6_0.md`,
//! `HALOS-MEMORY-SPEC-v0_6_0.md`, `ARCH-QA-LOG QA-003, QA-004, QA-006, QA-007`):
//!
//! - **Bounded Overwriting `AuditRing<T, CAP>`** (`audit`):
//!   `const fn` power-of-two ring with hardened `u64` counters and
//!   oldest-to-newest draining.
//! - **Bounded Copy-Only IPC `EndpointTable`** (`endpoint`):
//!   MAC-free generational [`halos_cap::EndpointHandle`] validation, live
//!   [`halos_cap::DomainTable`] checks, canonical 40-byte [`halos_abi::RecvMeta`],
//!   queued [`halos_cap::InFlightCapTransfer`] with two-phase ceiling enforcement
//!   and HoL-DoS prevention (`QA-007`), deterministic `(Priority, enqueue_seq)`
//!   waiter selection, and leak-free [`halos_cap::CapReclaimer`] teardown.
//! - **Kernel `ProcessTable`, O(1) `BitmapRunQueue`, & `KernelRuntime`** (`scheduler`):
//!   shell-first process lifecycle, atomic `SlotMutation` capability rebinding
//!   preserving `CapSlot(0)` `HEAP`, automatic `LeaseUntilReply` revocation on
//!   reply/fault/exit/destroy, `DomainTable::revoke_subtree` cascading teardown,
//!   unconditional stackless proactive state-0 poll + `QuiescentAwait` (`PollPark`),
//!   exact-once `KernelEvent` delivery, 40-byte `ProcessSnapshotRecord` snapshots,
//!   and bidirectional cross-table invariant auditing.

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
