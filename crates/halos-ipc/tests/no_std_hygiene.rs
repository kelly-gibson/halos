//! `#![no_std]` + `#![forbid(unsafe_code)]` hygiene, `AuditRing` wrap-around,
//! and copy-only ABI boundary tests for `halos-ipc`.

#![no_std]
#![forbid(unsafe_code)]

use halos_abi::{
    DomainId, EndpointId, Epoch, ExecModel, FrameRef, ProcessId, RegionId, ResumeContext,
    SyscallStatus, TraceLevel, TraceRecord,
};
use halos_cap::{CapClass, CapError, CapSecret};
use halos_ipc::{
    AuditRing, BitmapRunQueue, ENDPOINT_QUEUE_CAP, IpcError, IpcMessage, KERNEL_AUDIT_CAP,
    KERNEL_EVENT_QUEUE_CAP, KernelRuntime, MAX_ENDPOINTS, MAX_MSG_BYTES, MAX_PROCESSES,
    MAX_WAITERS, NUM_PRIORITIES, Priority,
};

const TEST_SECRET: CapSecret = CapSecret::new([
    0xA5, 0x5A, 0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED,
    0xFE, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78, 0x87, 0x96, 0xA5, 0xB4, 0xC3, 0xD2, 0xE1,
]);

/// Compile-time construction of `AuditRing` and `KernelRuntime` in `const` context.
const CONST_RING: AuditRing<u32, 8> = AuditRing::new();
const CONST_RUN_QUEUE: BitmapRunQueue = BitmapRunQueue::new();
static CONST_RUNTIME: KernelRuntime = KernelRuntime::new(TEST_SECRET);

#[test]
fn no_std_constants_and_const_constructors_match_spec() {
    assert_eq!(MAX_ENDPOINTS, 32);
    assert_eq!(MAX_MSG_BYTES, 256);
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

    // Push 3 items (no overwrite yet).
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

    // Fill to capacity (still 0 dropped).
    ring.push(40);
    assert_eq!(ring.len(), 4);
    assert_eq!(ring.total_logged(), 4);
    assert_eq!(ring.dropped_count(), 0);

    // Wrap around by 3 items (10, 20, 30 overwritten -> 40, 50, 60, 70 resident).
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

    // Non-destructive snapshot preserves oldest-to-newest order.
    let mut snap = [0u32; 4];
    assert_eq!(ring.snapshot_oldest(&mut snap), 4);
    assert_eq!(snap, [40, 50, 60, 70]);
    assert_eq!(ring.len(), 4);

    // Partial drain pops oldest 2, leaving [60, 70].
    let mut partial = [0u32; 2];
    assert_eq!(ring.drain_oldest(&mut partial), 2);
    assert_eq!(partial, [40, 50]);
    assert_eq!(ring.len(), 2);
    assert_eq!(ring.get_oldest(0), Some(&60));
    assert_eq!(ring.get_oldest(1), Some(&70));
    assert_eq!(ring.total_logged(), 7);
    assert_eq!(ring.dropped_count(), 3);

    // Push after partial drain without overwriting.
    ring.push(80);
    assert_eq!(ring.len(), 3);
    assert_eq!(ring.total_logged(), 8);
    assert_eq!(ring.dropped_count(), 3);

    // Drain remaining into larger output buffer.
    let mut rest = [0u32; 8];
    assert_eq!(ring.drain_oldest(&mut rest), 3);
    assert_eq!(&rest[..3], &[60, 70, 80]);
    assert!(ring.is_empty());
    assert_eq!(ring.len(), 0);
    assert_eq!(ring.total_logged(), 8);
    assert_eq!(ring.dropped_count(), 3);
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
fn copy_only_ipc_message_and_syscall_status_mapping() {
    let payload = [0xABu8; MAX_MSG_BYTES];
    let msg = IpcMessage::new(ProcessId(7), Epoch(3), 0x42, &payload).unwrap();
    assert_eq!(msg.sender_pid, ProcessId(7));
    assert_eq!(msg.sender_epoch, Epoch(3));
    assert_eq!(msg.tag, 0x42);
    assert_eq!(msg.len, MAX_MSG_BYTES as u16);
    assert_eq!(msg.payload(), &payload[..]);

    let too_big = [0u8; MAX_MSG_BYTES + 1];
    assert_eq!(
        IpcMessage::new(ProcessId(7), Epoch(3), 1, &too_big),
        Err(IpcError::MessageTooLarge)
    );

    assert_eq!(
        IpcError::Cap(CapError::InvalidMac).to_syscall_status(),
        SyscallStatus::InvalidCapability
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
    let mut rt = KernelRuntime::new(TEST_SECRET);
    let ep = EndpointId(1);
    rt.create_endpoint(ep, DomainId(1), Epoch(1)).unwrap();

    let recv_cap = rt
        .authority()
        .mint_authority(ep.0, Epoch(1), CapClass::ENDPOINT_RECV);
    rt.create_process_shell(ProcessId(1), Epoch(1), DomainId(1), &[recv_cap])
        .unwrap();

    let frame = FrameRef {
        region: RegionId(10),
        offset: 0,
    };
    rt.commit_constructed(
        ProcessId(1),
        Epoch(1),
        ExecModel::Stackless { frame },
        ResumeContext::Stackless { frame },
        &[],
        &[ep],
    )
    .unwrap();
    rt.activate_process(ProcessId(1), Epoch(1), ep).unwrap();
    assert_eq!(rt.verify_invariants(), Ok(()));
}
