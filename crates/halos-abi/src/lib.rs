//! HALOS v0.6.0 Pure Slot-Capability Application Binary Interface (`halos-abi`).
//!
//! Zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` crate defining the
//! shared ABI types, `NonZero*` identity newtypes, pure slot-capability
//! descriptors (`DomainPolicy`, `SlotMutation`, `CapGrantSpec`, `CapTransfer`),
//! memory-subsystem contracts (`Protection::None`, `RegionBacking`, `StartRecord`
//! v2), unified syscall/IPC conventions (`OpSelector`, hex `cap_invoke`,
//! `SyscallStatus`, `ProcessState`, 40-byte `RecvMeta`), hardware I/O records
//! (`PciBdf`, `IoVa`, `DmaGrantInfo`, `IoQueue*`), and canonical fixed-record
//! wire codec (`WireCodec`, `WireError::ZeroSentinelForbidden`).

#![no_std]
#![forbid(unsafe_code)]

pub mod boot;
pub mod bundle;
pub mod cap;
pub mod event;
pub mod io;
pub mod logic;
pub mod memory;
#[cfg(feature = "manifest")]
pub mod privileged;
pub mod storage;
pub mod syscall;
pub mod topology;
pub mod trace;
pub mod types;
pub mod wire;

pub use boot::*;
pub use bundle::*;
pub use cap::*;
pub use event::*;
pub use io::*;
pub use logic::*;
pub use memory::*;
pub use storage::*;
pub use syscall::*;
pub use topology::*;
pub use trace::*;
pub use types::*;
pub use wire::*;

/// Immutable 32-byte `.rodata` audit sentinel embedded whenever `fault-injection`
/// is enabled so release ELF binary audits (`scripts/audit_tcb.sh --release`) are
/// genuinely falsifiable even under LTO / `--gc-sections` / stripped `.symtab`
/// (`SENTINEL-SPEC §6`, `BOOT-SUPPLY-CHAIN-SPEC §3.3`).
#[cfg(feature = "fault-injection")]
#[used]
pub static __HALOS_FAULT_INJECTION_ACTIVE: [u8; 32] = *b"__HALOS_FAULT_INJECTION_ACTIVE__";

/// Anchor [`__HALOS_FAULT_INJECTION_ACTIVE`] from live `.text` in every
/// `#[cfg(feature = "fault-injection")]` crash-trigger arm so link-time
/// `--gc-sections` can never discard the sentinel from qualification ELFs.
#[inline(never)]
#[cfg(feature = "fault-injection")]
pub fn mark_fault_injection_active() {
    core::hint::black_box(&__HALOS_FAULT_INJECTION_ACTIVE);
}
