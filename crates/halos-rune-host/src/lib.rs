//! HALOS v0.6.0 Normative Rune Bound-Native Host Module (`halos-rune-host`).
//!
//! Implements `SENTINEL-SPEC v0.6.0 §4.4` and `EXEC-MODEL-SPEC v0.6.0 §5.6`:
//! - Strictly `#![no_std]` and `#![forbid(unsafe_code)]`.
//! - Zero external crates (depends solely on `halos-abi`, `halos-cap`, and
//!   `halos-rune-vm`).
//! - Exposes [`bound_native`], containing **exclusively** the 4 normative
//!   functions (`propose_restart`, `propose_teardown`, `cap_invoke`, `trace`).
//! - Exposes the compile-time CSpace-slot-bounds-checked [`invoke!`] macro.

#![no_std]
#![forbid(unsafe_code)]

pub use halos_abi::MAX_CSPACE_SLOTS;
use halos_abi::{CapSlot, ProcessId, SyscallStatus, TraceRecord};
use halos_cap::{CSpace, CapReclaimer, DomainTable};
pub use halos_rune_vm::{BOUND_NATIVE_EXPORTS, BoundNativeHost, MAX_CAP_INVOKE_ARGS, bound_native};

/// Invoke a capability held in CSpace `slot` with a **compile-time**
/// CSpace-slot-bounds check (`SENTINEL §4.4`, `EXEC-MODEL §5.6`).
///
/// Any slot index `>= MAX_CSPACE_SLOTS` (`64`) is rejected at compile time
/// rather than reaching the kernel at runtime.
///
/// # Examples
///
/// Valid slot compiles and dispatches to `bound_native::cap_invoke`:
/// ```
/// use halos_rune_host::{RecordingHost, invoke};
/// let mut host = RecordingHost::new();
/// let (ret, status) = invoke!(host, 3, 1, &[42]);
/// assert_eq!(status, 0);
/// assert_eq!(ret, 42);
/// ```
///
/// Out-of-bounds CSpace slot fails at compile time:
/// ```compile_fail
/// use halos_rune_host::{RecordingHost, invoke};
/// let mut host = RecordingHost::new();
/// let _ = invoke!(host, 64, 0, &[]);
/// ```
#[macro_export]
macro_rules! invoke {
    ($host:expr, $slot:expr, $selector:expr, $args:expr $(,)?) => {{
        const __HALOS_SLOT: u32 = $slot;
        const {
            assert!(
                __HALOS_SLOT < $crate::MAX_CSPACE_SLOTS as u32,
                "HALOS invoke!: CSpace slot index exceeds MAX_CSPACE_SLOTS"
            );
        }
        $crate::bound_native::cap_invoke(&mut $host, __HALOS_SLOT, $selector, $args)
    }};
}

/// Validate a CSpace slot index against a process's [`CSpace`] and live
/// [`DomainTable`] before forwarding a capability invocation.
///
/// Returns `Ok(())` if `slot` is in-bounds, occupied, and backed by a live
/// granting domain, or the corresponding [`SyscallStatus`] error code otherwise.
#[inline]
pub fn check_cspace_slot(
    cspace: &CSpace,
    domains: &DomainTable,
    slot: u32,
) -> Result<(), SyscallStatus> {
    let cap_slot = CapSlot(slot);
    if !cap_slot.is_valid() {
        return Err(SyscallStatus::InvalidCapability);
    }
    match cspace.get_live(domains, cap_slot) {
        Ok(_) => Ok(()),
        Err(err) => Err(err.to_syscall_status()),
    }
}

/// Maximum recorded proposals or traces in [`RecordingHost`].
pub const MAX_RECORDED_EVENTS: usize = 32;

/// Recorded proposal emitted via `propose_restart` or `propose_teardown`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct RecordedProposal {
    pub target: ProcessId,
    pub reason_hint: u32,
}

/// Recorded capability invocation emitted via `cap_invoke` / `invoke!`.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct RecordedCapInvoke {
    pub slot: u32,
    pub selector: u32,
    pub arg_count: u8,
    pub first_arg: u64,
}

/// Zero-allocation `#![no_std]` [`BoundNativeHost`] implementation for host
/// tests, doctests, and deterministic replay harnesses.
///
/// Optionally binds a `(DomainTable, CSpace)` pair to reject empty or revoked
/// capability slots with the exact [`SyscallStatus`] code.
#[derive(Debug)]
pub struct RecordingHost {
    restarts: [Option<RecordedProposal>; MAX_RECORDED_EVENTS],
    restart_len: usize,
    teardowns: [Option<RecordedProposal>; MAX_RECORDED_EVENTS],
    teardown_len: usize,
    cap_invokes: [RecordedCapInvoke; MAX_RECORDED_EVENTS],
    cap_invoke_len: usize,
    traces: [TraceRecord; MAX_RECORDED_EVENTS],
    trace_len: usize,
    cspace: Option<(DomainTable, CSpace)>,
}

impl Default for RecordingHost {
    fn default() -> Self {
        Self::new()
    }
}

impl RecordingHost {
    /// Create a fresh [`RecordingHost`] without a strict `CSpace` filter.
    pub const fn new() -> Self {
        Self {
            restarts: [None; MAX_RECORDED_EVENTS],
            restart_len: 0,
            teardowns: [None; MAX_RECORDED_EVENTS],
            teardown_len: 0,
            cap_invokes: [RecordedCapInvoke {
                slot: 0,
                selector: 0,
                arg_count: 0,
                first_arg: 0,
            }; MAX_RECORDED_EVENTS],
            cap_invoke_len: 0,
            traces: [TraceRecord {
                event_id: 0,
                level: halos_abi::TraceLevel::Info,
                arg_count: 0,
                timestamp: 0,
                args: [0; 4],
            }; MAX_RECORDED_EVENTS],
            trace_len: 0,
            cspace: None,
        }
    }

    /// Create a [`RecordingHost`] backed by an explicit `(DomainTable, CSpace)`
    /// so unoccupied or domain-revoked slots fail with their exact
    /// [`SyscallStatus`].
    pub const fn with_cspace(domains: DomainTable, cspace: CSpace) -> Self {
        Self {
            restarts: [None; MAX_RECORDED_EVENTS],
            restart_len: 0,
            teardowns: [None; MAX_RECORDED_EVENTS],
            teardown_len: 0,
            cap_invokes: [RecordedCapInvoke {
                slot: 0,
                selector: 0,
                arg_count: 0,
                first_arg: 0,
            }; MAX_RECORDED_EVENTS],
            cap_invoke_len: 0,
            traces: [TraceRecord {
                event_id: 0,
                level: halos_abi::TraceLevel::Info,
                arg_count: 0,
                timestamp: 0,
                args: [0; 4],
            }; MAX_RECORDED_EVENTS],
            trace_len: 0,
            cspace: Some((domains, cspace)),
        }
    }

    /// Deterministically drain any bound `CSpace` via `reclaimer` before drop.
    pub fn drain_cspace(&mut self, reclaimer: &mut impl CapReclaimer) {
        if let Some((_, ref mut cspace)) = self.cspace {
            cspace.drain_all(reclaimer);
        }
    }

    /// Slice of recorded `propose_restart` calls (`Some` for `0..len`).
    #[inline]
    pub fn restarts(&self) -> &[Option<RecordedProposal>] {
        &self.restarts[..self.restart_len]
    }

    /// Slice of recorded `propose_teardown` calls (`Some` for `0..len`).
    #[inline]
    pub fn teardowns(&self) -> &[Option<RecordedProposal>] {
        &self.teardowns[..self.teardown_len]
    }

    /// Slice of recorded `cap_invoke` calls.
    #[inline]
    pub fn cap_invokes(&self) -> &[RecordedCapInvoke] {
        &self.cap_invokes[..self.cap_invoke_len]
    }

    /// Slice of recorded `trace` calls.
    #[inline]
    pub fn traces(&self) -> &[TraceRecord] {
        &self.traces[..self.trace_len]
    }
}

impl BoundNativeHost for RecordingHost {
    fn propose_restart(&mut self, target: ProcessId, reason_hint: u32) {
        if self.restart_len < MAX_RECORDED_EVENTS {
            self.restarts[self.restart_len] = Some(RecordedProposal {
                target,
                reason_hint,
            });
            self.restart_len += 1;
        }
    }

    fn propose_teardown(&mut self, target: ProcessId, reason_hint: u32) {
        if self.teardown_len < MAX_RECORDED_EVENTS {
            self.teardowns[self.teardown_len] = Some(RecordedProposal {
                target,
                reason_hint,
            });
            self.teardown_len += 1;
        }
    }

    fn cap_invoke(&mut self, slot: u32, selector: u32, args: &[u64]) -> (u64, u32) {
        if args.len() > MAX_CAP_INVOKE_ARGS {
            return (0, SyscallStatus::InvalidArgument as u32);
        }
        if let Some((ref domains, ref cspace)) = self.cspace
            && let Err(status) = check_cspace_slot(cspace, domains, slot)
        {
            return (0, status as u32);
        }
        if self.cap_invoke_len < MAX_RECORDED_EVENTS {
            self.cap_invokes[self.cap_invoke_len] = RecordedCapInvoke {
                slot,
                selector,
                arg_count: args.len().min(u8::MAX as usize) as u8,
                first_arg: args.first().copied().unwrap_or(0),
            };
            self.cap_invoke_len += 1;
        }
        let sum = args.iter().copied().fold(0u64, u64::wrapping_add);
        (sum, SyscallStatus::Ok as u32)
    }

    fn trace(&mut self, record: &TraceRecord) {
        if self.trace_len < MAX_RECORDED_EVENTS {
            self.traces[self.trace_len] = *record;
            self.trace_len += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halos_abi::{
        DomainId, DomainPolicy, EpRights, Epoch, IoClass, MountRights, PciBdf, TraceClass,
        TraceLevel, TraceScope, VolumeId,
    };
    use halos_cap::{
        CSpaceSlotEntry, CapError, EndpointTag, KernelCap, OwnedVfsMount, TableMinter,
        TraceSessionHandle, VfsMountHandle,
    };

    struct NoopReclaimer;

    impl CapReclaimer for NoopReclaimer {
        fn reclaim_device_io(&mut self, _bdf: PciBdf, _iommu_domain: DomainId, _rights: IoClass) {}
        fn reclaim_io_queue(&mut self, _bdf: PciBdf, _queue_index: u16, _max_descriptors: u16) {}
        fn reclaim_trace_session(
            &mut self,
            _handle: TraceSessionHandle,
            _scope: TraceScope,
            _owner_domain: DomainId,
            _ring_pages_per_cpu: u16,
            _exclude_owner_domain: bool,
            _rights: TraceClass,
        ) {
        }
        fn reclaim_vfs_mount(
            &mut self,
            _handle: VfsMountHandle,
            _volume_id: VolumeId,
            _volume_epoch: Epoch,
            _rights: MountRights,
        ) {
        }
        fn reclaim_shutdown(&mut self) {}
        fn clone_vfs_mount(
            &mut self,
            handle: VfsMountHandle,
            volume_id: VolumeId,
            volume_epoch: Epoch,
            new_rights: MountRights,
        ) -> Result<OwnedVfsMount, CapError> {
            Ok(OwnedVfsMount::new(handle, volume_id, volume_epoch, new_rights))
        }
    }

    #[test]
    fn bound_native_exports_is_strictly_4_functions() {
        assert_eq!(BOUND_NATIVE_EXPORTS.len(), 4);
        assert_eq!(
            BOUND_NATIVE_EXPORTS,
            ["propose_restart", "propose_teardown", "cap_invoke", "trace"]
        );
    }

    #[test]
    fn invoke_macro_valid_slot_dispatches_cleanly() {
        let mut host = RecordingHost::new();
        let (ret, status) = invoke!(host, 3, 1, &[42]);
        assert_eq!(ret, 42);
        assert_eq!(status, SyscallStatus::Ok as u32);
        assert_eq!(host.cap_invokes().len(), 1);
        assert_eq!(host.cap_invokes()[0].slot, 3);
        assert_eq!(host.cap_invokes()[0].selector, 1);
        assert_eq!(host.cap_invokes()[0].first_arg, 42);
    }

    #[test]
    fn bound_native_all_four_functions_and_cspace_validation() {
        let mut domains = DomainTable::new();
        let dom = domains
            .create_root(
                DomainId::new(1).unwrap(),
                DomainPolicy::SENTINEL_CORE_ROOT,
            )
            .unwrap();
        let ep_minter: TableMinter<EndpointTag> = TableMinter::new();
        let ep_handle = ep_minter.mint(0, Epoch::INITIAL);
        let mut reclaimer = NoopReclaimer;

        let mut cspace = CSpace::new();
        cspace
            .install_at(
                &domains,
                dom,
                CapSlot(3),
                CSpaceSlotEntry::new(
                    dom,
                    KernelCap::Endpoint {
                        ep: ep_handle,
                        rights: EpRights::Send,
                    },
                ),
                &mut reclaimer,
            )
            .unwrap();

        let mut host = RecordingHost::with_cspace(domains, cspace);

        let p7 = ProcessId::new(7).unwrap();
        let p9 = ProcessId::new(9).unwrap();
        bound_native::propose_restart(&mut host, p7, 0x1001);
        bound_native::propose_teardown(&mut host, p9, 0x10FF);
        let rec = TraceRecord::new(0x5001, TraceLevel::Info, 123, &[1, 2]);
        bound_native::trace(&mut host, &rec);

        // Slot 3 is occupied & live -> Ok.
        let (val, st_ok) = invoke!(host, 3, 1, &[42]);
        assert_eq!(val, 42);
        assert_eq!(st_ok, SyscallStatus::Ok as u32);

        // Slot 4 is empty in CSpace -> InvalidCapability at runtime.
        let (_, st_empty) = invoke!(host, 4, 1, &[42]);
        assert_eq!(st_empty, SyscallStatus::InvalidCapability as u32);

        assert_eq!(host.restarts().len(), 1);
        assert_eq!(host.restarts()[0].unwrap().target, p7);
        assert_eq!(host.teardowns().len(), 1);
        assert_eq!(host.teardowns()[0].unwrap().target, p9);
        assert_eq!(host.traces().len(), 1);
        assert_eq!(host.traces()[0].event_id, 0x5001);

        host.drain_cspace(&mut reclaimer);
    }
}
