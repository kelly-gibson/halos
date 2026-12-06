//! Exhaustive 4-function privileged host boundary (`SENTINEL-SPEC v0.5.0 §4.4`).
//!
//! This module is the **sole runtime dispatch choke point** for all native
//! calls executed by [`crate::Vm`] (`Opcode::NativeProposeRestart`,
//! `Opcode::NativeProposeTeardown`, `Opcode::NativeCapInvoke`,
//! `Opcode::NativeTrace`) and is re-exported verbatim by `halos-rune-host`.

use halos_abi::{ProcessId, TraceRecord};

use crate::vm::BoundNativeHost;

/// Propose that Sentinel-Core restart `target`. Maps to
/// `TopologyRequest::ProposeRestart`.
#[inline]
pub fn propose_restart<H: BoundNativeHost>(host: &mut H, target: ProcessId, reason_hint: u32) {
    host.propose_restart(target, reason_hint);
}

/// Propose that Sentinel-Core tear down `target`. Maps to
/// `TopologyRequest::ProposeTeardown`.
#[inline]
pub fn propose_teardown<H: BoundNativeHost>(host: &mut H, target: ProcessId, reason_hint: u32) {
    host.propose_teardown(target, reason_hint);
}

/// Invoke a capability held in CSpace `slot`. The slot index is an opaque
/// handle validated by the kernel at invocation (`SENTINEL §5.3.1`).
#[inline]
pub fn cap_invoke<H: BoundNativeHost>(
    host: &mut H,
    slot: u32,
    selector: u32,
    args: &[u64],
) -> (u64, u32) {
    host.cap_invoke(slot, selector, args)
}

/// Emit a zero-authority structured [`TraceRecord`].
#[inline]
pub fn trace<H: BoundNativeHost>(host: &mut H, record: &TraceRecord) {
    host.trace(record);
}
