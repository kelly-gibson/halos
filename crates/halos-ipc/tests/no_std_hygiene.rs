//! `#![no_std]` + `#![forbid(unsafe_code)]` hygiene, `AuditRing` wrap-around,
//! canonical 40-byte `RecvMeta` / `ProcessSnapshotRecord`, and copy-only ABI
//! boundary tests for `halos-ipc` v0.6.0.

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::{
    CapGrantSpec, CapSlot, DomainId, DomainPolicy, EndpointId, EpRights, Epoch, IoClass,
    MountRights, PciBdf, ProcessId, RECV_NO_LEASED_SLOT, RecvFlags, RegionId, SlotMutation, SlotOp,
    SyscallStatus, TraceClass, TraceLevel, TraceRecord, TraceScope, VirtAddr, VolumeId,
};
use halos_mem::ExecState;
use halos_mem::exec::FrameMeta;
use halos_cap::{
    CSpaceSlotEntry, CapError, CapReclaimer, KernelCap, OwnedVfsMount, TraceSessionHandle,
    VfsMountHandle,
};
use halos_ipc::{
    AuditRing, BitmapRunQueue, CommitConstructedSpec, CreateProcessShellSpec, ENDPOINT_QUEUE_CAP,
    IpcError, IpcMessage, KERNEL_AUDIT_CAP, KERNEL_EVENT_QUEUE_CAP, KernelRuntime, MAX_ENDPOINTS,
    MAX_MSG_BYTES, MAX_PROCESSES, MAX_WAITERS, NUM_PRIORITIES, Priority, ProcessSnapshot,
};

struct NoopReclaimer;

impl CapReclaimer for NoopReclaimer {
    fn reclaim_device_io(
        &mut self,
        _bdf: PciBdf,
        _iommu_domain: DomainId,
        _grant_epoch: Epoch,
        _rights: IoClass,
    ) {
    }
    fn reclaim_io_queue(
        &mut self,
        _bdf: PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        _grant_epoch: Epoch,
    ) {
    }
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

/// Compile-time construction of `AuditRing`, `BitmapRunQueue`, and `KernelRuntime`
/// in `const` / `static` `.bss` context (zero `CapSecret`, zero MACs).
const CONST_RING: AuditRing<u32, 8> = AuditRing::new();
const CONST_RUN_QUEUE: BitmapRunQueue = BitmapRunQueue::new();
static CONST_RUNTIME: KernelRuntime = KernelRuntime::EMPTY;

#[test]
fn no_std_constants_and_const_constructors_match_spec() {
    assert_eq!(MAX_ENDPOINTS, 64);
    assert_eq!(MAX_MSG_BYTES, 512);
    assert_eq!(ENDPOINT_QUEUE_CAP, 8);
    assert_eq!(MAX_WAITERS, 64);
    assert_eq!(MAX_PROCESSES, 64);
    assert_eq!(NUM_PRIORITIES, 64);
    assert_eq!(KERNEL_AUDIT_CAP, 64);
    assert_eq!(KERNEL_EVENT_QUEUE_CAP, 128);

    assert_eq!(Priority::HIGHEST.as_u8(), 0);
    assert_eq!(Priority::DEFAULT.as_u8(), 32);
    assert_eq!(Priority::LOWEST.as_u8(), 63);
    assert!(Priority::HIGHEST < Priority::DEFAULT);
    assert!(Priority::DEFAULT < Priority::LOWEST);
    for level in 0..64u8 {
        let p = Priority::new(level).expect("0..64 must be valid");
        assert_eq!(p.as_u8(), level);
        assert_eq!(p.as_index(), level as usize);
    }
    for level in 64..=u8::MAX {
        assert_eq!(Priority::new(level), None, "levels >= 64 must be rejected");
    }

    assert_eq!(AuditRing::<u32, 8>::capacity(), 8);
    assert!(CONST_RING.is_empty());
    assert_eq!(CONST_RING.len(), 0);
    assert_eq!(CONST_RING.total_logged(), 0);
    assert_eq!(CONST_RING.dropped_count(), 0);

    assert!(CONST_RUN_QUEUE.is_empty());
    assert_eq!(CONST_RUN_QUEUE.bitmap(), 0);
    assert_eq!(CONST_RUN_QUEUE.highest_priority(), None);
    assert_eq!(CONST_RUN_QUEUE.verify_invariants(), Ok(()));

    assert_eq!(CONST_RUNTIME.domains().len(), 0);
    assert_eq!(CONST_RUNTIME.processes().live_count(), 0);
    assert_eq!(CONST_RUNTIME.endpoints().open_count(), 0);
    assert_eq!(CONST_RUNTIME.run_queue().len(), 0);
    assert_eq!(CONST_RUNTIME.verify_invariants(), Ok(()));
}

#[test]
fn audit_ring_wrap_around_dropped_count_and_oldest_to_newest_drain() {
    let mut ring: AuditRing<u32, 4> = AuditRing::new();
    assert!(ring.is_empty());
    assert_eq!(ring.get_oldest(0), None);
    assert_eq!(ring.latest(), None);

    ring.push(10);
    ring.push(20);
    ring.push(30);
    assert_eq!(ring.len(), 3);
    assert_eq!(ring.total_logged(), 3);
    assert_eq!(ring.dropped_count(), 0);
    assert_eq!(ring.get_oldest(0), Some(&10));
    assert_eq!(ring.get_oldest(1), Some(&20));
    assert_eq!(ring.get_oldest(2), Some(&30));
    assert_eq!(ring.get_oldest(3), None);
    assert_eq!(ring.latest(), Some(&30));

    ring.push(40);
    assert_eq!(ring.len(), 4);
    assert_eq!(ring.total_logged(), 4);
    assert_eq!(ring.dropped_count(), 0);

    ring.push(50);
    ring.push(60);
    ring.push(70);
    assert_eq!(ring.len(), 4);
    assert_eq!(ring.total_logged(), 7);
    assert_eq!(ring.dropped_count(), 3);
    assert_eq!(ring.get_oldest(0), Some(&40));
    assert_eq!(ring.get_oldest(1), Some(&50));
    assert_eq!(ring.get_oldest(2), Some(&60));
    assert_eq!(ring.get_oldest(3), Some(&70));
    assert_eq!(ring.get_oldest(4), None);
    assert_eq!(ring.latest(), Some(&70));

    let mut snap = [0u32; 4];
    assert_eq!(ring.snapshot_oldest(&mut snap), 4);
    assert_eq!(snap, [40, 50, 60, 70]);
    assert_eq!(ring.len(), 4);

    let mut partial = [0u32; 2];
    assert_eq!(ring.drain_oldest(&mut partial), 2);
    assert_eq!(partial, [40, 50]);
    assert_eq!(ring.len(), 2);
    assert_eq!(ring.get_oldest(0), Some(&60));
    assert_eq!(ring.get_oldest(1), Some(&70));

    ring.push(80);
    assert_eq!(ring.len(), 3);
    assert_eq!(ring.total_logged(), 8);
    assert_eq!(ring.dropped_count(), 3);

    let mut rest = [0u32; 8];
    assert_eq!(ring.drain_oldest(&mut rest), 3);
    assert_eq!(&rest[..3], &[60, 70, 80]);
    assert!(ring.is_empty());
    assert_eq!(ring.drain_oldest(&mut rest), 0);
}

#[test]
fn audit_ring_capacity_one_and_trace_records() {
    let mut ring: AuditRing<TraceRecord, 1> = AuditRing::new();
    let r1 = TraceRecord::new(1, TraceLevel::Info, 100, &[11, 22]);
    let r2 = TraceRecord::new(2, TraceLevel::Warn, 200, &[33]);
    let r3 = TraceRecord::new(3, TraceLevel::Error, 300, &[44, 55, 66]);

    ring.push(r1);
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.dropped_count(), 0);
    assert_eq!(ring.get_oldest(0), Some(&r1));

    ring.push(r2);
    ring.push(r3);
    assert_eq!(ring.len(), 1);
    assert_eq!(ring.total_logged(), 3);
    assert_eq!(ring.dropped_count(), 2);
    assert_eq!(ring.get_oldest(0), Some(&r3));

    let mut out = [TraceRecord::default(); 2];
    assert_eq!(ring.drain_oldest(&mut out), 1);
    assert_eq!(out[0], r3);
    assert!(ring.is_empty());
}

#[test]
fn copy_only_ipc_message_recv_meta_and_syscall_status_mapping() {
    let pid = ProcessId::new(7).unwrap();
    let dom = DomainId::new(2).unwrap();
    let epoch = Epoch::new(3).unwrap();
    let payload = [0xABu8; MAX_MSG_BYTES];
    let msg = IpcMessage::new(pid, dom, epoch, 0x42, &payload).unwrap();
    assert_eq!(msg.sender_pid(), pid);
    assert_eq!(msg.sender_domain(), dom);
    assert_eq!(msg.sender_epoch(), epoch);
    assert_eq!(msg.tag(), 0x42);
    assert_eq!(msg.len(), MAX_MSG_BYTES);
    assert_eq!(msg.payload(), &payload[..]);
    assert_eq!(msg.meta.flags, RecvFlags::TIER_A_INLINE);
    assert_eq!(msg.meta.leased_cap_slot, RECV_NO_LEASED_SLOT);
    assert_eq!(msg.leased_cap_slot(), None);
    assert!(!msg.is_lease_attached());

    let leased = msg.with_attached_cap(CapSlot(5), true);
    assert_eq!(leased.leased_cap_slot(), Some(CapSlot(5)));
    assert!(leased.is_lease_attached());

    let msg2 = IpcMessage::new(pid, dom, epoch, 0x42, &payload).unwrap();
    let transferred = msg2.with_attached_cap(CapSlot(6), false);
    assert_eq!(transferred.leased_cap_slot(), Some(CapSlot(6)));
    assert!(!transferred.is_lease_attached());

    let too_big = [0u8; MAX_MSG_BYTES + 1];
    assert_eq!(
        IpcMessage::new(pid, dom, epoch, 1, &too_big),
        Err(IpcError::MessageTooLarge)
    );

    assert_eq!(
        IpcError::Cap(CapError::DomainCeilingExceeded).to_syscall_status(),
        SyscallStatus::PermissionDenied
    );
    assert_eq!(
        IpcError::Cap(CapError::HeapSlotImmutable).to_syscall_status(),
        SyscallStatus::PermissionDenied
    );
    assert_eq!(
        IpcError::Cap(CapError::SlotOccupied).to_syscall_status(),
        SyscallStatus::AlreadyExists
    );
    assert_eq!(
        IpcError::StaleEpoch.to_syscall_status(),
        SyscallStatus::StaleEpoch
    );
    assert_eq!(
        IpcError::CrossDomainDenied.to_syscall_status(),
        SyscallStatus::PermissionDenied
    );
    assert_eq!(
        IpcError::InvalidStateTransition.to_syscall_status(),
        SyscallStatus::InvalidState
    );
    assert_eq!(
        IpcError::MailboxFull.to_syscall_status(),
        SyscallStatus::CapacityExceeded
    );
    assert_eq!(
        IpcError::EndpointNotFound.to_syscall_status(),
        SyscallStatus::NotFound
    );
    assert_eq!(
        IpcError::ProcessAlreadyExists.to_syscall_status(),
        SyscallStatus::AlreadyExists
    );
}

#[test]
fn kernel_runtime_smoke_works_in_no_std() {
    let mut rt = KernelRuntime::EMPTY;
    let mut reclaimer = NoopReclaimer;
    let dom = rt
        .create_root_domain(DomainId::new(1).unwrap(), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let ep = EndpointId::new(1).unwrap();
    let ep_handle = rt.create_endpoint(ep, dom, Epoch::INITIAL).unwrap();

    let pid = ProcessId::new(1).unwrap();
    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep,
            rights: EpRights::Recv,
        }),
    }];
    let proc_handle = rt
        .create_process_shell(
            CreateProcessShellSpec {
                pid,
                epoch: Epoch::INITIAL,
                domain: dom,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &mutations,
            },
            |_spec, _| {
                Ok(CSpaceSlotEntry::new(
                    dom,
                    KernelCap::Endpoint {
                        ep: ep_handle,
                        rights: EpRights::Recv,
                    },
                ))
            },
            &mut reclaimer,
        )
        .unwrap();
    assert_eq!(proc_handle.epoch(), Epoch::INITIAL);

    let exec = ExecState::Stackless(FrameMeta {
        schema_hash: [0x42; 32],
        frame_bytes: 128,
        resume_state: 0,
        arena_bump_off: 0,
        poll_entry: VirtAddr(0x0040_1000),
        frame_va: VirtAddr(0x4000_00A0),
    });
    rt.commit_constructed(
        CommitConstructedSpec {
            pid,
            epoch: Epoch::INITIAL,
            exec,
            heap_region: Some(RegionId(0)),
            arena_capacity: 4096,
            is_rehydrated: false,
            cspace_layout: None,
            caller: None,
            mutations: &[],
            mem: (),
            ctx: (),
        },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    )
    .unwrap();
    rt.activate_process(pid, Epoch::INITIAL, ep).unwrap();

    let mut snaps: [Option<ProcessSnapshot>; 4] = [None; 4];
    assert_eq!(rt.snapshot_processes(&mut snaps), 1);
    let rec = snaps[0].unwrap().to_abi_record().unwrap();
    assert_eq!(rec.pid, pid);
    assert_eq!(rec.state, halos_abi::ProcessState::Runnable);
    assert_eq!(rec.entry_endpoint, ep.get());

    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}
