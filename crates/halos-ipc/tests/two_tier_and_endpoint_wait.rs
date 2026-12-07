//! Comprehensive HALOS v0.6-M2 tests for `halos-ipc` (`QA-013`, `QA-014`):
//! - Clean 512 B Tier-A inline + RAII 64 KiB Tier-B (`OwnedIpcPayload::TierBBulk`)
//!   with per-endpoint bulk frame quotas, HoL discard reclamation, `close_endpoint`
//!   reclamation, domain teardown reclamation, and release-mode armed-Drop panic.
//! - Single-root zero-allocation direct `PHYS_MAP_BASE` rendezvous (`send_user_va_message`
//!   and `park_on_recv_user_va` across non-contiguous 64 KiB straddling user slices) and
//!   undersized `ParkedRecv` / queued `EndpointRecv` (`dst_cap < msg.len`) queue-head
//!   & `InFlightCapTransfer` preservation + retry.
//! - Full `EndpointWait (0x06)` contract: `ep_slot_mask == 0`, stackless blocking
//!   rejection, empty/non-endpoint/no-RECV/revoked-grant/cross-domain validation,
//!   immediate ready (queued + `PeerClosed`), `NonBlockingProbe`, atomic park,
//!   `WokenWaiters` on send/close/rebind, and `tick_deadlines(now_tsc)` timeout.
//! - Single-root `KernelRuntime<ProcessMemory<SoftwarePublishedRoot<..>>, ()>` +
//!   `MemReclaimer` automatic reclamation on fault, exit, destroy, and domain
//!   subtree revocation with zero leaked physical frames.
//! - `BitmapRunQueue::steal()` highest-priority (`Priority(0)` = highest) FIFO tail stealing
//!   and cross-core `pending_teardown` orphan-prevention invariants.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use halos_abi::cap::CSpaceLayout;
use halos_abi::privileged::{ManifestBuf, ProgramAbi, Segment, SegmentPerms, StackRequest};
use halos_abi::{
    CAP_SLOT_HEAP, CAPTURED_FRAME_HEADER_SIZE, CORE_POLL_GUARD_LOWER_VA, CORE_POLL_STACK_PAGES,
    CORE_POLL_STACK_TOP_VA, CORE_POLL_STACK_VA, CapGrantSpec, CapSlot, CapTransfer,
    CapTransferMode, CapturedFrameHeader, DomainId, DomainPolicy, EndpointId, EpRights, Epoch,
    FRAME_SIZE, FaultKind, IoClass, MountRights, PciBdf, PollKind, ProcessId, RECV_META_WIRE_SIZE,
    RECV_NO_LEASED_SLOT, RecvFlags, RecvMeta, RecvMode, RegionId, ResourceBudget,
    RightsAttenuation, SlotMutation, SlotOp, SyscallStatus, TraceClass, TraceScope, VirtAddr,
    VolumeId, WireCodec,
};
use halos_cap::{
    CSpace, CSpaceSlotEntry, CapError, CapReclaimer, DomainHandle, KernelCap, MAX_DOMAINS,
    OwnedDeviceGrant, OwnedVfsMount, TraceSessionHandle, VfsMountHandle,
};
use halos_ipc::{
    BitmapRunQueue, CommitConstructedSpec, CreateProcessShellSpec, DEFAULT_ENDPOINT_BULK_QUOTA,
    EndpointWaitOutcome, FaultReport, IpcError, KernelReclaimers, KernelRuntime, MAX_BULK_BYTES,
    MAX_BULK_FRAMES, MAX_MSG_BYTES, MemReclaimer, NoopMemReclaimer, OwnedIpcPayload,
    OwnedSendRequest, ParkRecvRequest, PollParkOutcome, PollParkRequest, Priority, ProcessState,
    RecvOutcome, RunEntry, SendOutcome, SendRequest, UserIpcServices, UserRecvOutcome,
    UserVaRecvRequest, UserVaSendRequest, WaitTimeout, WakeReason,
};
use halos_kmem::{FrameAllocator, FrameMeta, FrameState};
use halos_mem::exec::FrameMeta as ExecFrameMeta;
use halos_mem::{
    ActivePollStackFrames, ConstructRequest, DEFAULT_SYNTH_VA_BASE, ExecState, MemError,
    PageMapper, ProcessMemory, SoftwarePageMapper, SoftwarePublishedRoot, USER_SPACE_VA_LIMIT,
    reclaim_published_memory, stage_address_space_standalone, write_virt_bytes,
};

#[derive(Default, Debug)]
struct CountingReclaimer {
    reclaimed_devices: usize,
    reclaimed_io_queues: usize,
    reclaimed_traces: usize,
    reclaimed_mounts: usize,
    reclaimed_shutdowns: usize,
}

impl CapReclaimer for CountingReclaimer {
    fn reclaim_device_io(
        &mut self,
        _bdf: PciBdf,
        _iommu_domain: DomainId,
        _grant_epoch: Epoch,
        _rights: IoClass,
    ) {
        self.reclaimed_devices += 1;
    }
    fn reclaim_io_queue(
        &mut self,
        _bdf: PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        _grant_epoch: Epoch,
    ) {
        self.reclaimed_io_queues += 1;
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
        self.reclaimed_traces += 1;
    }
    fn reclaim_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _rights: MountRights,
    ) {
        self.reclaimed_mounts += 1;
    }
    fn reclaim_shutdown(&mut self) {
        self.reclaimed_shutdowns += 1;
    }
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

fn pid(n: u64) -> ProcessId {
    ProcessId::new(n).unwrap()
}
fn dom_id(n: u64) -> DomainId {
    DomainId::new(n).unwrap()
}
fn ep_id(n: u64) -> EndpointId {
    EndpointId::new(n).unwrap()
}
fn ep(n: u64) -> Epoch {
    Epoch::new(n).unwrap()
}

fn make_frame_pool(
    bitmap: &'static [AtomicU64],
    meta: &'static [FrameMeta],
    hints: &'static [AtomicUsize; 1],
    frame_count: usize,
) -> FrameAllocator {
    for w in bitmap {
        w.store(0, Ordering::Relaxed);
    }
    hints[0].store(0, Ordering::Relaxed);
    for m in &meta[..frame_count] {
        m.next_frame
            .store(halos_kmem::FRAME_LIST_END, Ordering::Relaxed);
        m.owner_tag.store(0, Ordering::Relaxed);
        m.flags.store(0, Ordering::Relaxed);
        m.state.store(FrameState::Free as u8, Ordering::Relaxed);
    }
    let words = frame_count.div_ceil(64);
    FrameAllocator::new(&bitmap[..words], &meta[..frame_count], frame_count, hints)
}

fn stackful_manifest(p: ProcessId, e: Epoch, stack_pages: u32) -> ManifestBuf {
    let mut m = ManifestBuf::new(p, e, ProgramAbi::systemv_amd64(stack_pages), 0x0040_1000);
    m.push_segment(Segment {
        virt_addr: 0x0040_1000,
        file_size: 64,
        mem_size: 64,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    m.stack = StackRequest {
        size: (stack_pages as u64) * (FRAME_SIZE as u64),
    };
    m
}

fn stackless_manifest(p: ProcessId, e: Epoch) -> ManifestBuf {
    let mut m = ManifestBuf::new(
        p,
        e,
        ProgramAbi::halos_native_stackless(128, 0, [0x42; 32]),
        0x0040_1000,
    );
    m.set_cspace_layout(&CSpaceLayout::heap_only());
    m.push_segment(Segment {
        virt_addr: 0x0040_1000,
        file_size: 64,
        mem_size: 64,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    m
}

struct PublishedMemReclaimer<'a, const FRAMES: usize, const MAPS: usize> {
    mapper: &'a mut SoftwarePageMapper<FRAMES, MAPS>,
    alloc: &'a FrameAllocator,
    reclaimed_spaces: usize,
}

impl<'a, const FRAMES: usize, const MAPS: usize>
    MemReclaimer<ProcessMemory<SoftwarePublishedRoot<MAPS>>>
    for PublishedMemReclaimer<'a, FRAMES, MAPS>
{
    fn reclaim_mem(
        &mut self,
        mem: ProcessMemory<SoftwarePublishedRoot<MAPS>>,
        domains: &mut halos_cap::DomainTable,
    ) {
        reclaim_published_memory(mem, self.mapper, self.alloc, domains);
        self.reclaimed_spaces += 1;
    }
}

fn spawn_simple_stackful(
    rt: &mut KernelRuntime,
    proc_id: (ProcessId, Epoch),
    domain: DomainHandle,
    sched: (EndpointId, Priority),
    mutations: &[SlotMutation],
    resolve: impl FnMut(&CapGrantSpec, &mut CountingReclaimer) -> Result<CSpaceSlotEntry, CapError>,
    reclaimer: &mut CountingReclaimer,
) {
    let (p, epoch) = proc_id;
    let (entry_ep, prio) = sched;
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: p,
            epoch,
            domain,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: mutations,
        },
        resolve,
        reclaimer,
    )
    .unwrap();
    rt.commit_constructed(
        CommitConstructedSpec {
            pid: p,
            epoch,
            exec: ExecState::Stackful {
                stack_region: RegionId(2),
                guard_region: RegionId(1),
                entry_ip: VirtAddr(0x4000),
                initial_sp: VirtAddr(0x8000),
            },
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
        reclaimer,
    )
    .unwrap();
    rt.activate_process_with_priority(p, epoch, entry_ep, prio)
        .unwrap();
}

#[test]
fn tier_a_full_512b_and_tier_b_64kib_raii_quota_and_reclaim() {
    const TOTAL_FRAMES: usize = 48;
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; TOTAL_FRAMES] =
        [const { FrameMeta::new(FrameState::Free) }; TOTAL_FRAMES];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper: Box<SoftwarePageMapper<TOTAL_FRAMES, 16>> = Box::new(SoftwarePageMapper::new());
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> =
        std::sync::Mutex::new(KernelRuntime::new());
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = CountingReclaimer::default();

    let initial_free = alloc.free_frame_count();
    assert_eq!(initial_free, TOTAL_FRAMES);

    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let sub_dom = rt
        .create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    let e1 = ep_id(1);
    let eh1 = rt.create_endpoint(e1, root_dom, ep(1)).unwrap();

    // 1. Full 512 B Tier-A inline: zero stolen bytes; 513 B rejected by Tier-A-only constructor.
    let inline_512: Vec<u8> = (0..MAX_MSG_BYTES)
        .map(|i| ((i * 7 + 3) & 0xFF) as u8)
        .collect();
    let p_inline = OwnedIpcPayload::new_inline(&inline_512).unwrap();
    assert_eq!(p_inline.len(), MAX_MSG_BYTES);
    assert_eq!(p_inline.tier_flag(), RecvFlags::TIER_A_INLINE);
    assert_eq!(p_inline.inline_bytes(), Some(inline_512.as_slice()));
    assert_eq!(
        OwnedIpcPayload::new_inline(&[0u8; MAX_MSG_BYTES + 1]),
        Err(IpcError::MessageTooLarge)
    );

    // Spawn sender (pid 1) and receiver (pid 2) with SendRecv on e1.
    let muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: e1,
            rights: EpRights::SendRecv,
        }),
    }];
    for p in [pid(1), pid(2)] {
        spawn_simple_stackful(
            &mut rt,
            (p, ep(1)),
            root_dom,
            (e1, Priority::DEFAULT),
            &muts,
            |_, _| {
                Ok(CSpaceSlotEntry::new(
                    root_dom,
                    KernelCap::Endpoint {
                        ep: eh1,
                        rights: EpRights::SendRecv,
                    },
                ))
            },
            &mut reclaimer,
        );
    }

    let (p_s, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_s, pid(1));

    // Send full 512 B Tier-A inline.
    let (out_a, _) = rt
        .send_message(
            pid(1),
            ep(1),
            SendRequest {
                slot: CapSlot(1),
                tag: 0xA512,
                payload: &inline_512,
                cap_transfer: None,
            },
            &mut reclaimer,
        )
        .unwrap();
    assert_eq!(out_a, SendOutcome::Enqueued { queued_len: 1 });
    assert_eq!(alloc.free_frame_count(), initial_free);

    // 2. Stage & send 513 B (1 IpcBulk frame) and 65,536 B (16 IpcBulk frames).
    let bulk_513: Vec<u8> = (0..513).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
    let payload_513 =
        OwnedIpcPayload::stage_bulk_from_bytes(&alloc, 0, &mut *mapper, &bulk_513).unwrap();
    assert_eq!(payload_513.frame_count(), 1);
    assert_eq!(alloc.free_frame_count(), initial_free - 1);
    let (out_513, _) = rt
        .send_owned_message(
            pid(1),
            ep(1),
            OwnedSendRequest {
                slot: CapSlot(1),
                tag: 0xB513,
                payload: payload_513,
                cap_transfer: None,
            },
            &mut reclaimer,
            Some(&alloc),
        )
        .unwrap();
    assert_eq!(out_513, SendOutcome::Enqueued { queued_len: 2 });

    let bulk_64k: Vec<u8> = (0..MAX_BULK_BYTES)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8)
        .collect();
    let payload_64k =
        OwnedIpcPayload::stage_bulk_from_bytes(&alloc, 0, &mut *mapper, &bulk_64k).unwrap();
    assert_eq!(payload_64k.frame_count(), MAX_BULK_FRAMES as u32);
    assert_eq!(alloc.free_frame_count(), initial_free - 1 - MAX_BULK_FRAMES);
    let (out_64k, _) = rt
        .send_owned_message(
            pid(1),
            ep(1),
            OwnedSendRequest {
                slot: CapSlot(1),
                tag: 0xB640,
                payload: payload_64k,
                cap_transfer: None,
            },
            &mut reclaimer,
            Some(&alloc),
        )
        .unwrap();
    assert_eq!(out_64k, SendOutcome::Enqueued { queued_len: 3 });

    // 3. Per-endpoint bulk frame quota enforcement (DEFAULT_ENDPOINT_BULK_QUOTA = 32; 17 used,
    //    sending another 16 frames = 33 > 32 must reject with BulkQuotaExceeded and reclaim 16 frames!).
    assert_eq!(DEFAULT_ENDPOINT_BULK_QUOTA, 32);
    let payload_over =
        OwnedIpcPayload::stage_bulk_from_bytes(&alloc, 0, &mut *mapper, &bulk_64k).unwrap();
    assert_eq!(
        rt.send_owned_message(
            pid(1),
            ep(1),
            OwnedSendRequest {
                slot: CapSlot(1),
                tag: 0xBAD0,
                payload: payload_over,
                cap_transfer: None,
            },
            &mut reclaimer,
            Some(&alloc),
        )
        .unwrap_err(),
        IpcError::BulkQuotaExceeded
    );
    assert_eq!(
        alloc.free_frame_count(),
        initial_free - 1 - MAX_BULK_FRAMES,
        "BulkQuotaExceeded MUST reclaim rejected TierBBulk frames immediately"
    );

    // 4. Receive all three in FIFO order and verify byte-exact contents + full reclamation.
    rt.yield_running(pid(1), ep(1)).unwrap();
    let (p_r, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_r, pid(2));

    let RecvOutcome::Message(m_a) = rt
        .park_on_recv_with(
            pid(2),
            ep(1),
            ParkRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::NonBlocking,
                dst_cap: MAX_MSG_BYTES,
                dst_payload: None,
                dst_meta: None,
            },
            &mut reclaimer,
            Some(&alloc),
        )
        .unwrap()
    else {
        panic!("expected 512B inline message");
    };
    assert_eq!(m_a.tag(), 0xA512);
    assert_eq!(m_a.payload(), inline_512.as_slice());
    assert_eq!(m_a.payload.reclaim(Some(&alloc)), 0);

    let RecvOutcome::Message(m_513) = rt
        .park_on_recv_with(
            pid(2),
            ep(1),
            ParkRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::NonBlocking,
                dst_cap: MAX_BULK_BYTES,
                dst_payload: None,
                dst_meta: None,
            },
            &mut reclaimer,
            Some(&alloc),
        )
        .unwrap()
    else {
        panic!("expected 513B bulk message");
    };
    assert_eq!(m_513.tag(), 0xB513);
    assert_eq!(m_513.meta.flags, RecvFlags::TIER_B_BULK);
    let mut got_513 = vec![0u8; 513];
    assert_eq!(
        m_513
            .payload
            .copy_into_slice(&*mapper, &mut got_513)
            .unwrap(),
        513
    );
    assert_eq!(got_513, bulk_513);
    assert_eq!(m_513.payload.reclaim(Some(&alloc)), 1);

    let RecvOutcome::Message(m_64k) = rt
        .park_on_recv_with(
            pid(2),
            ep(1),
            ParkRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::NonBlocking,
                dst_cap: MAX_BULK_BYTES,
                dst_payload: None,
                dst_meta: None,
            },
            &mut reclaimer,
            Some(&alloc),
        )
        .unwrap()
    else {
        panic!("expected 64KiB bulk message");
    };
    assert_eq!(m_64k.tag(), 0xB640);
    assert_eq!(m_64k.len(), MAX_BULK_BYTES);
    let mut got_64k = vec![0u8; MAX_BULK_BYTES];
    assert_eq!(
        m_64k
            .payload
            .copy_into_slice(&*mapper, &mut got_64k)
            .unwrap(),
        MAX_BULK_BYTES
    );
    assert_eq!(got_64k, bulk_64k);
    assert_eq!(m_64k.payload.reclaim(Some(&alloc)), MAX_BULK_FRAMES);
    assert_eq!(alloc.free_frame_count(), initial_free);

    // 5. HoL poisoned TierBBulk message discard (revoked grant_domain) reclaims bulk frames + cap!
    let bdf = PciBdf::new(0, 0, 1, 0).unwrap();
    let _ = rt.rebind_capabilities(
        pid(2),
        ep(1),
        None,
        &[SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintDeviceIo {
                bdf,
                iommu_domain: dom_id(2),
                rights: IoClass::MMIO,
            }),
        }],
        |_, _| {
            Ok(CSpaceSlotEntry::new(
                sub_dom,
                KernelCap::DeviceIo {
                    grant: OwnedDeviceGrant::mint(bdf, dom_id(2), Epoch::INITIAL),
                    rights: IoClass::MMIO,
                },
            ))
        },
        &mut reclaimer,
    )
    .unwrap();
    let payload_poison =
        OwnedIpcPayload::stage_bulk_from_bytes(&alloc, 0, &mut *mapper, &bulk_513).unwrap();
    let _ = rt.send_owned_message(
        pid(2),
        ep(1),
        OwnedSendRequest {
            slot: CapSlot(1),
            tag: 0xDEAD,
            payload: payload_poison,
            cap_transfer: Some(CapTransfer {
                src_slot: CapSlot(3),
                mode: CapTransferMode::Move {
                    dst_slot: CapSlot(4),
                },
                attenuate_rights: RightsAttenuation::Keep,
            }),
        },
        &mut reclaimer,
        Some(&alloc),
    )
    .unwrap();
    assert_eq!(alloc.free_frame_count(), initial_free - 1);

    let mut revoked = [None; MAX_DOMAINS];
    let mut noop_mem = NoopMemReclaimer;
    let _ = rt.revoke_domain_subtree_with(
        sub_dom,
        &mut revoked,
        &mut KernelReclaimers {
            cap: &mut reclaimer,
            mem: &mut noop_mem,
            frames: Some(&alloc),
        },
    )
    .unwrap();
    assert_eq!(
        rt.park_on_recv_with(
            pid(2),
            ep(1),
            ParkRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::NonBlocking,
                dst_cap: MAX_BULK_BYTES,
                dst_payload: None,
                dst_meta: None,
            },
            &mut reclaimer,
            Some(&alloc),
        )
        .unwrap_err(),
        IpcError::Cap(CapError::DomainRevoked)
    );
    assert_eq!(reclaimer.reclaimed_devices, 1);
    assert_eq!(
        alloc.free_frame_count(),
        initial_free,
        "HoL poisoned TierBBulk discard MUST reclaim bulk frames"
    );

    // 6. close_endpoint_with reclaims queued TierBBulk frames cleanly!
    let payload_close =
        OwnedIpcPayload::stage_bulk_from_bytes(&alloc, 0, &mut *mapper, &bulk_64k).unwrap();
    let _ = rt.send_owned_message(
        pid(2),
        ep(1),
        OwnedSendRequest {
            slot: CapSlot(1),
            tag: 0xC105,
            payload: payload_close,
            cap_transfer: None,
        },
        &mut reclaimer,
        Some(&alloc),
    )
    .unwrap();
    assert_eq!(alloc.free_frame_count(), initial_free - MAX_BULK_FRAMES);
    let _ = rt.close_endpoint_with(e1, &mut reclaimer, Some(&alloc))
        .unwrap();
    assert_eq!(
        alloc.free_frame_count(),
        initial_free,
        "close_endpoint_with MUST reclaim all queued TierBBulk frames"
    );

    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown_with(&mut KernelReclaimers {
        cap: &mut reclaimer,
        mem: &mut noop_mem,
        frames: Some(&alloc),
    });
}

#[test]
#[should_panic(expected = "OwnedIpcPayload::TierBBulk dropped without FrameAllocator reclamation")]
fn tier_b_armed_drop_panics_even_in_release() {
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; 16] = [const { FrameMeta::new(FrameState::Free) }; 16];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];

    let alloc = make_frame_pool(&BM, &META, &HINTS, 16);
    let mut mapper: Box<SoftwarePageMapper<16, 8>> = Box::new(SoftwarePageMapper::new());
    let data = [0x5Au8; 600];
    let leaked = OwnedIpcPayload::stage_bulk_from_bytes(&alloc, 0, &mut *mapper, &data).unwrap();
    drop(leaked);
}

#[test]
fn direct_rendezvous_64kib_zero_frame_alloc_and_undersized_parked_recv_retry() {
    const TOTAL_FRAMES: usize = 64;
    const MAPS: usize = 32;
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; TOTAL_FRAMES] =
        [const { FrameMeta::new(FrameState::Free) }; TOTAL_FRAMES];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    static MAPPER: std::sync::Mutex<SoftwarePageMapper<TOTAL_FRAMES, MAPS>> =
        std::sync::Mutex::new(SoftwarePageMapper::new());
    static RT: std::sync::Mutex<KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>> =
        std::sync::Mutex::new(KernelRuntime::new());

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper = MAPPER.lock().unwrap();
    let mut rt = RT.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();

    let initial_free = alloc.free_frame_count();
    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let ep_a = ep_id(10);
    let eh_a = rt.create_endpoint(ep_a, root_dom, ep(1)).unwrap();

    // 20-page (80 KiB) HEAP per process: 64 KiB misaligned at +0x1217 spans pages 1..=17,
    // leaving page 19 free for the 40-byte RecvMeta!
    let budget = ResourceBudget {
        arena_bytes: (20 * FRAME_SIZE) as u64,
        stack_bytes: (4 * FRAME_SIZE) as u64,
        max_regions: 16,
        poll_quota_tsc: 0,
    };
    let image = [0x90u8; 64];

    let mut build_proc = |p: ProcessId, rights: EpRights, extra_dev: Option<PciBdf>| -> VirtAddr {
        let mut muts = [
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: ep_a,
                    rights,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(3),
                op: SlotOp::Revoke,
            },
        ];
        let mut_len = if let Some(bdf) = extra_dev {
            muts[1] = SlotMutation {
                target_slot: CapSlot(3),
                op: SlotOp::Replace(CapGrantSpec::MintDeviceIo {
                    bdf,
                    iommu_domain: dom_id(1),
                    rights: IoClass::MMIO,
                }),
            };
            2
        } else {
            1
        };

        rt.create_process_shell(
            CreateProcessShellSpec {
                pid: p,
                epoch: ep(1),
                domain: root_dom,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &muts[..mut_len],
            },
            |spec, _| match spec {
                CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                    root_dom,
                    KernelCap::Endpoint {
                        ep: eh_a,
                        rights: *rights,
                    },
                )),
                CapGrantSpec::MintDeviceIo {
                    bdf,
                    iommu_domain,
                    rights,
                } => Ok(CSpaceSlotEntry::new(
                    root_dom,
                    KernelCap::DeviceIo {
                        grant: OwnedDeviceGrant::mint(*bdf, *iommu_domain, Epoch::INITIAL),
                        rights: *rights,
                    },
                )),
                _ => Err(CapError::InvalidGrantSpec),
            },
            &mut cap_reclaimer,
        )
        .unwrap();

        let manifest = stackful_manifest(p, ep(1), 2);
        let empty_cs = CSpace::new();
        let req = ConstructRequest {
            pid: p,
            epoch: ep(1),
            target_domain: root_dom,
            grant_domain: root_dom,
            manifest: &manifest,
            budget,
            image_bytes: &image,
            install_mutations: &[],
            allow_systemv_amd64: true,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        let staged = stage_address_space_standalone(
            &req,
            None,
            (&mut *mapper, &alloc, rt.domains_mut()),
            (&empty_cs, None),
        )
        .unwrap();
        let published_mem = staged
            .publish_into_memory(&mut *mapper, &alloc, rt.domains_mut())
            .unwrap();
        assert_eq!(mapper.staging_shootdowns(), 0);
        assert_eq!(mapper.published_shootdowns(), 0);
        let heap_base = published_mem.heap_range.start;
        let exec = published_mem.exec;
        let arena_capacity = published_mem.arena_capacity() as u32;

        let mut commit_mem_rec = PublishedMemReclaimer {
            mapper: &mut *mapper,
            alloc: &alloc,
            reclaimed_spaces: 0,
        };
        rt.commit_constructed_with(
            CommitConstructedSpec {
                pid: p,
                epoch: ep(1),
                exec,
                heap_region: Some(RegionId(1)),
                arena_capacity,
                is_rehydrated: false,
                cspace_layout: None,
                caller: None,
                mutations: &[],
                mem: published_mem,
                ctx: (),
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut KernelReclaimers {
                cap: &mut cap_reclaimer,
                mem: &mut commit_mem_rec,
                frames: Some(&alloc),
            },
        )
        .unwrap();
        assert_eq!(commit_mem_rec.reclaimed_spaces, 0);
        rt.activate_process_with_priority(p, ep(1), ep_a, Priority::DEFAULT)
            .unwrap();
        heap_base
    };

    let bdf_xfer = PciBdf::new(0, 0, 4, 0).unwrap();
    let rx_heap = build_proc(pid(1), EpRights::Recv, None);
    let tx_heap = build_proc(pid(2), EpRights::Send, Some(bdf_xfer));

    // Misaligned VAs (+0x1217 / +0x13A9) so 64 KiB straddles 17 non-contiguous 4 KiB frames!
    let rx_buf_va = VirtAddr(rx_heap.as_usize() + 0x1217);
    let rx_meta_va = VirtAddr(rx_heap.as_usize() + 19 * FRAME_SIZE);
    let tx_buf_va = VirtAddr(tx_heap.as_usize() + 0x13A9);

    let pattern_64k: Vec<u8> = (0..MAX_BULK_BYTES)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5) ^ 0x5A) & 0xFF) as u8)
        .collect();
    {
        let tx_mem = &rt.processes().get(pid(2)).unwrap().body().unwrap().mem;
        let tx_mut = tx_mem
            .validate_user_write(&*mapper, tx_buf_va, MAX_BULK_BYTES)
            .unwrap();
        assert_eq!(tx_mut.chunk_count(), 17);
        tx_mut
            .copy_from_slice(&mut *mapper, &pattern_64k)
            .unwrap();
    }

    // ── Phase A: Direct Rendezvous 64 KiB -> ZERO IpcBulk frame allocations! ──
    let (p_rx, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_rx, pid(1));
    assert_eq!(
        rt.park_on_recv_user_va(
            pid(1),
            ep(1),
            UserVaRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::Blocking,
                dst_va: rx_buf_va,
                dst_cap: MAX_BULK_BYTES,
                meta_va: rx_meta_va,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: None,
            },
        )
        .unwrap(),
        UserRecvOutcome::Parked
    );

    let (p_tx, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_tx, pid(2));

    let free_before_rv = alloc.free_frame_count();
    let (rv_out, rv_woken) = rt
        .send_user_va_message(
            pid(2),
            ep(1),
            UserVaSendRequest {
                slot: CapSlot(1),
                tag: 0x6464,
                src_va: tx_buf_va,
                src_len: MAX_BULK_BYTES,
                cap_transfer: None,
                core: 0,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: None,
            },
        )
        .unwrap();
    assert_eq!(
        alloc.free_frame_count(),
        free_before_rv,
        "Direct 64 KiB rendezvous MUST allocate ZERO IpcBulk frames"
    );
    assert_eq!(
        rv_out,
        SendOutcome::DeliveredToWaiter {
            woken_pid: pid(1),
            woken_epoch: ep(1),
            bytes_len: MAX_BULK_BYTES as u32,
            msg: None,
        }
    );
    assert_eq!(rv_woken.len(), 1);
    assert_eq!(
        rv_woken.get(0).unwrap().reason,
        WakeReason::RecvDelivered {
            bytes_len: MAX_BULK_BYTES as u32
        }
    );

    // Verify receiver's 64 KiB payload AND 40-byte RecvMeta byte-for-byte!
    {
        let rx_mem = &rt.processes().get(pid(1)).unwrap().body().unwrap().mem;
        let rx_read = rx_mem
            .validate_user_read(&*mapper, rx_buf_va, MAX_BULK_BYTES)
            .unwrap();
        let mut got = vec![0u8; MAX_BULK_BYTES];
        rx_read.copy_to_slice(&*mapper, &mut got).unwrap();
        assert_eq!(got, pattern_64k);

        let meta_read = rx_mem
            .validate_user_read(&*mapper, rx_meta_va, RECV_META_WIRE_SIZE)
            .unwrap();
        let mut wire = [0u8; RECV_META_WIRE_SIZE];
        meta_read.copy_to_slice(&*mapper, &mut wire).unwrap();
        let (meta, _) = RecvMeta::decode_from_slice(&wire).unwrap();
        assert_eq!(meta.sender_pid, pid(2));
        assert_eq!(meta.sender_domain, dom_id(1));
        assert_eq!(meta.sender_epoch, ep(1));
        assert_eq!(meta.tag, 0x6464);
        assert_eq!(meta.len, MAX_BULK_BYTES as u32);
        assert_eq!(meta.flags, RecvFlags::TIER_B_BULK);
        assert_eq!(meta.leased_cap_slot, RECV_NO_LEASED_SLOT);
    }

    // ── Phase B: Undersized ParkedRecv + CapTransfer preservation + retry! ──
    rt.yield_running(pid(2), ep(1)).unwrap();
    let (p_rx2, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_rx2, pid(1));

    // Park receiver with undersized dst_cap = 256 B.
    assert_eq!(
        rt.park_on_recv_user_va(
            pid(1),
            ep(1),
            UserVaRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::Blocking,
                dst_va: rx_buf_va,
                dst_cap: 256,
                meta_va: rx_meta_va,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: None,
            },
        )
        .unwrap(),
        UserRecvOutcome::Parked
    );

    // Sender sends 600 B Tier-B message + Move(DeviceIo slot 3 -> slot 5).
    let (p_tx2, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_tx2, pid(2));
    let (under_out, under_woken) = rt
        .send_user_va_message(
            pid(2),
            ep(1),
            UserVaSendRequest {
                slot: CapSlot(1),
                tag: 0x0600,
                src_va: tx_buf_va,
                src_len: 600,
                cap_transfer: Some(CapTransfer {
                    src_slot: CapSlot(3),
                    mode: CapTransferMode::Move {
                        dst_slot: CapSlot(5),
                    },
                    attenuate_rights: RightsAttenuation::Keep,
                }),
                core: 0,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: None,
            },
        )
        .unwrap();
    // Sender succeeds (Enqueued), 1 IpcBulk frame allocated, receiver woken with RecvCapacityExceeded!
    assert_eq!(under_out, SendOutcome::Enqueued { queued_len: 1 });
    assert_eq!(alloc.free_frame_count(), free_before_rv - 1);
    assert_eq!(under_woken.len(), 1);
    assert_eq!(
        under_woken.get(0).unwrap().reason,
        WakeReason::RecvCapacityExceeded { required_len: 600 }
    );

    // Verify receiver's meta_va was stamped with required len = 600 & NO leased slot!
    {
        let rx_mem = &rt.processes().get(pid(1)).unwrap().body().unwrap().mem;
        let meta_read = rx_mem
            .validate_user_read(&*mapper, rx_meta_va, RECV_META_WIRE_SIZE)
            .unwrap();
        let mut wire = [0u8; RECV_META_WIRE_SIZE];
        meta_read.copy_to_slice(&*mapper, &mut wire).unwrap();
        let (meta, _) = RecvMeta::decode_from_slice(&wire).unwrap();
        assert_eq!(meta.len, 600);
        assert_eq!(meta.leased_cap_slot, RECV_NO_LEASED_SLOT);
        assert!(!meta.flags.contains(RecvFlags::LEASE_ATTACHED));
    }

    // Dispatch receiver: retry with still-undersized dst_cap = 300 -> CapacityExceeded, message & cap STILL intact!
    rt.yield_running(pid(2), ep(1)).unwrap();
    let (p_rx3, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_rx3, pid(1));
    let UserRecvOutcome::CapacityExceeded(cap_meta) = rt
        .park_on_recv_user_va(
            pid(1),
            ep(1),
            UserVaRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::NonBlocking,
                dst_va: rx_buf_va,
                dst_cap: 300,
                meta_va: rx_meta_va,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: None,
            },
        )
        .unwrap()
    else {
        panic!("expected CapacityExceeded on 300B retry");
    };
    assert_eq!(cap_meta.len, 600);
    assert_eq!(cap_meta.leased_cap_slot, RECV_NO_LEASED_SLOT);
    assert_eq!(alloc.free_frame_count(), free_before_rv - 1);

    // Retry with enlarged dst_cap = 1024 -> succeeds, copies 600 B, installs DeviceIo in slot 5, frees IpcBulk frame!
    let UserRecvOutcome::Delivered(ok_meta) = rt
        .park_on_recv_user_va(
            pid(1),
            ep(1),
            UserVaRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::NonBlocking,
                dst_va: rx_buf_va,
                dst_cap: 1024,
                meta_va: rx_meta_va,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: None,
            },
        )
        .unwrap()
    else {
        panic!("expected Delivered on 1024B retry");
    };
    assert_eq!(ok_meta.len, 600);
    assert_eq!(ok_meta.leased_cap_slot, 5);
    assert_eq!(alloc.free_frame_count(), free_before_rv);
    assert!(
        rt.cspace(pid(1), ep(1))
            .unwrap()
            .get_raw(CapSlot(5))
            .is_ok()
    );

    // Verify 600 copied bytes match pattern_64k[..600].
    {
        let rx_mem = &rt.processes().get(pid(1)).unwrap().body().unwrap().mem;
        let rx_read = rx_mem
            .validate_user_read(&*mapper, rx_buf_va, 600)
            .unwrap();
        let mut got = [0u8; 600];
        rx_read.copy_to_slice(&*mapper, &mut got).unwrap();
        assert_eq!(&got[..], &pattern_64k[..600]);
    }

    // Teardown via PublishedMemReclaimer -> ZERO leaked frames, ZERO leaked devices!
    assert_eq!(rt.verify_invariants(), Ok(()));
    let mut mem_rec = PublishedMemReclaimer {
        mapper: &mut *mapper,
        alloc: &alloc,
        reclaimed_spaces: 0,
    };
    rt.drain_all_for_teardown_with(&mut KernelReclaimers {
        cap: &mut cap_reclaimer,
        mem: &mut mem_rec,
        frames: Some(&alloc),
    });
    assert_eq!(mem_rec.reclaimed_spaces, 2);
    assert_eq!(cap_reclaimer.reclaimed_devices, 1);
    assert_eq!(alloc.free_frame_count(), initial_free);
}

#[test]
fn endpoint_wait_full_qa014_contract() {
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> =
        std::sync::Mutex::new(KernelRuntime::new());
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = CountingReclaimer::default();

    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let sub_dom = rt
        .create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let other_dom = rt
        .create_child_domain(root_dom, dom_id(3), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    let e1 = ep_id(1);
    let e2 = ep_id(2);
    let e_closed = ep_id(3);
    let e_other = ep_id(4);
    let eh1 = rt.create_endpoint(e1, root_dom, ep(1)).unwrap();
    let eh2 = rt.create_endpoint(e2, root_dom, ep(1)).unwrap();
    let eh_closed = rt.create_endpoint(e_closed, root_dom, ep(1)).unwrap();
    let eh_other = rt.create_endpoint(e_other, other_dom, ep(1)).unwrap();

    // Waiter (pid 1, Stackful) holds:
    // - slot 1: e1 (Recv, grant=root_dom)
    // - slot 2: e2 (Recv, grant=root_dom)
    // - slot 3: e_closed (Recv, grant=root_dom) — will be closed to test PeerClosed!
    // - slot 4: e1 (Send only) — invalid rights for EndpointWait
    // - slot 5: e1 (Recv, grant=sub_dom) — will revoke sub_dom -> StaleEpoch!
    // - slot 6: e_other (Recv, grant=root_dom, owned by other_dom) -> CrossDomainDenied!
    let waiter_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e1,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e2,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e_closed,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(4),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e1,
                rights: EpRights::Send,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(5),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e1,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(6),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e_other,
                rights: EpRights::Recv,
            }),
        },
    ];
    let mut slot_idx = 0usize;
    spawn_simple_stackful(
        &mut rt,
        (pid(1), ep(1)),
        root_dom,
        (e1, Priority::new(5).unwrap()),
        &waiter_muts,
        |spec, _| {
            slot_idx += 1;
            let CapGrantSpec::MintEndpoint { endpoint, rights } = *spec else {
                return Err(CapError::InvalidGrantSpec);
            };
            let (eh, grant_dom) = if slot_idx == 5 {
                (eh1, sub_dom)
            } else if endpoint == e1 {
                (eh1, root_dom)
            } else if endpoint == e2 {
                (eh2, root_dom)
            } else if endpoint == e_closed {
                (eh_closed, root_dom)
            } else {
                (eh_other, root_dom)
            };
            Ok(CSpaceSlotEntry::new(
                grant_dom,
                KernelCap::Endpoint { ep: eh, rights },
            ))
        },
        &mut reclaimer,
    );

    // Sender (pid 2, Stackful) with Send on e1 and e2.
    let sender_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e1,
                rights: EpRights::Send,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e2,
                rights: EpRights::Send,
            }),
        },
    ];
    spawn_simple_stackful(
        &mut rt,
        (pid(2), ep(1)),
        root_dom,
        (e1, Priority::new(10).unwrap()),
        &sender_muts,
        |spec, _| {
            let CapGrantSpec::MintEndpoint { endpoint, rights } = *spec else {
                return Err(CapError::InvalidGrantSpec);
            };
            let eh = if endpoint == e1 { eh1 } else { eh2 };
            Ok(CSpaceSlotEntry::new(
                root_dom,
                KernelCap::Endpoint { ep: eh, rights },
            ))
        },
        &mut reclaimer,
    );

    // Stackless process (pid 3) with Recv on e1 to verify blocking rejection upfront!
    let sl_exec = ExecState::Stackless(ExecFrameMeta {
        schema_hash: [0x42; 32],
        frame_bytes: 128,
        resume_state: 0,
        arena_bump_off: 0,
        poll_entry: VirtAddr(0x401000),
        frame_va: VirtAddr(0x4000_00A0),
    });
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: pid(3),
            epoch: ep(1),
            domain: root_dom,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &[SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: e1,
                    rights: EpRights::Recv,
                }),
            }],
        },
        |_, _| {
            Ok(CSpaceSlotEntry::new(
                root_dom,
                KernelCap::Endpoint {
                    ep: eh1,
                    rights: EpRights::Recv,
                },
            ))
        },
        &mut reclaimer,
    )
    .unwrap();
    rt.commit_constructed(
        CommitConstructedSpec {
            pid: pid(3),
            epoch: ep(1),
            exec: sl_exec,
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
    rt.activate_process_with_priority(pid(3), ep(1), e1, Priority::new(2).unwrap())
        .unwrap();

    // 1. Stackless caller: Finite & Infinite rejected upfront (InvalidState); NonBlockingProbe allowed!
    let (p_sl, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_sl, pid(3));
    assert_eq!(
        rt.endpoint_wait(
            pid(3),
            ep(1),
            1u64 << 1,
            WaitTimeout::Finite { deadline_tsc: 100 }
        ),
        Err(IpcError::InvalidStateTransition)
    );
    assert_eq!(
        rt.endpoint_wait(pid(3), ep(1), 1u64 << 1, WaitTimeout::Infinite),
        Err(IpcError::InvalidStateTransition)
    );
    assert_eq!(
        rt.endpoint_wait(pid(3), ep(1), 1u64 << 1, WaitTimeout::NonBlockingProbe),
        Ok(EndpointWaitOutcome::WouldBlock)
    );
    assert_eq!(
        rt.poll_park_mask(pid(3), ep(1), 1u64 << 1),
        Ok(PollParkOutcome::Parked)
    );
    rt.suspend_process(pid(3), ep(1)).unwrap();

    // 2. Dispatch stackful waiter (pid 1): test all validation error paths!
    let (p_w, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_w, pid(1));

    // ep_slot_mask == 0 -> InvalidArgument
    let err_zero = rt
        .endpoint_wait(pid(1), ep(1), 0, WaitTimeout::NonBlockingProbe)
        .unwrap_err();
    assert_eq!(err_zero, IpcError::InvalidArgument);
    assert_eq!(err_zero.to_syscall_status(), SyscallStatus::InvalidArgument);

    // Empty slot (bit 10) -> SlotEmpty -> InvalidCapability
    let err_empty = rt
        .endpoint_wait(pid(1), ep(1), 1u64 << 10, WaitTimeout::NonBlockingProbe)
        .unwrap_err();
    assert_eq!(err_empty, IpcError::Cap(CapError::SlotEmpty));
    assert_eq!(
        err_empty.to_syscall_status(),
        SyscallStatus::InvalidCapability
    );

    // Non-endpoint slot (CapSlot(0) HEAP Memory) -> KindMismatch -> InvalidCapability
    let err_kind = rt
        .endpoint_wait(
            pid(1),
            ep(1),
            1u64 << CAP_SLOT_HEAP.0,
            WaitTimeout::NonBlockingProbe,
        )
        .unwrap_err();
    assert_eq!(err_kind, IpcError::Cap(CapError::KindMismatch));
    assert_eq!(
        err_kind.to_syscall_status(),
        SyscallStatus::InvalidCapability
    );

    // Send-only slot (bit 4) -> InvalidRights -> InvalidCapability
    let err_rights = rt
        .endpoint_wait(pid(1), ep(1), 1u64 << 4, WaitTimeout::NonBlockingProbe)
        .unwrap_err();
    assert_eq!(err_rights, IpcError::Cap(CapError::InvalidRights));
    assert_eq!(
        err_rights.to_syscall_status(),
        SyscallStatus::InvalidCapability
    );

    // Revoked grant_domain (slot 5 after revoking sub_dom) -> StaleEpoch!
    let mut revoked = [None; MAX_DOMAINS];
    let _ = rt.revoke_domain_subtree(sub_dom, &mut revoked, &mut reclaimer)
        .unwrap();
    let err_stale = rt
        .endpoint_wait(pid(1), ep(1), 1u64 << 5, WaitTimeout::NonBlockingProbe)
        .unwrap_err();
    assert_eq!(err_stale, IpcError::StaleEpoch);
    assert_eq!(err_stale.to_syscall_status(), SyscallStatus::StaleEpoch);

    // Cross-domain endpoint (slot 6) -> CrossDomainDenied -> PermissionDenied!
    let err_xdom = rt
        .endpoint_wait(pid(1), ep(1), 1u64 << 6, WaitTimeout::NonBlockingProbe)
        .unwrap_err();
    assert_eq!(err_xdom, IpcError::CrossDomainDenied);
    assert_eq!(
        err_xdom.to_syscall_status(),
        SyscallStatus::PermissionDenied
    );

    // 3. PeerClosed counts as READY immediately without blocking, and subsequent
    //    EndpointRecv on the closed endpoint returns EndpointClosed -> SyscallStatus::NotFound (`QA-014` Rule 1)!
    let _ = rt.close_endpoint(e_closed, &mut reclaimer).unwrap();
    assert_eq!(
        rt.endpoint_wait(
            pid(1),
            ep(1),
            (1u64 << 1) | (1u64 << 3),
            WaitTimeout::Infinite
        ),
        Ok(EndpointWaitOutcome::Ready(1u64 << 3))
    );
    let closed_recv_err = rt
        .park_on_recv(
            pid(1),
            ep(1),
            CapSlot(3),
            RecvMode::NonBlocking,
            &mut reclaimer,
        )
        .unwrap_err();
    assert_eq!(closed_recv_err, IpcError::EndpointClosed);
    assert_eq!(
        closed_recv_err.to_syscall_status(),
        SyscallStatus::NotFound
    );

    // 4. Empty live endpoints: NonBlockingProbe -> WouldBlock; Infinite -> atomic ParkedWaitSet!
    assert_eq!(
        rt.endpoint_wait(
            pid(1),
            ep(1),
            (1u64 << 1) | (1u64 << 2),
            WaitTimeout::NonBlockingProbe
        ),
        Ok(EndpointWaitOutcome::WouldBlock)
    );
    assert_eq!(
        rt.endpoint_wait(
            pid(1),
            ep(1),
            (1u64 << 1) | (1u64 << 2),
            WaitTimeout::Infinite
        ),
        Ok(EndpointWaitOutcome::Parked)
    );
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::ParkedWaitSet
    );

    // 5. Sender sends on e2 -> wakes ParkedWaitSet waiter with ready_mask == (1 << 2)!
    let (p_s, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_s, pid(2));
    let (send_out, woken_send) = rt
        .send_message(
            pid(2),
            ep(1),
            SendRequest {
                slot: CapSlot(2),
                tag: 1,
                payload: b"ping-e2",
                cap_transfer: None,
            },
            &mut reclaimer,
        )
        .unwrap();
    assert_eq!(send_out, SendOutcome::Enqueued { queued_len: 1 });
    assert_eq!(woken_send.len(), 1);
    assert_eq!(woken_send.get(0).unwrap().pid, pid(1));
    assert_eq!(
        woken_send.get(0).unwrap().reason,
        WakeReason::EndpointWaitReady {
            ready_mask: 1u64 << 2
        }
    );

    // Dispatch pid 1: immediate EndpointWait sees queued msg on slot 2 -> Ready(1 << 2)!
    rt.yield_running(pid(2), ep(1)).unwrap();
    let (p_w2, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_w2, pid(1));
    assert_eq!(
        rt.endpoint_wait(
            pid(1),
            ep(1),
            (1u64 << 1) | (1u64 << 2),
            WaitTimeout::Infinite
        ),
        Ok(EndpointWaitOutcome::Ready(1u64 << 2))
    );
    // Drain the queued message on slot 2 so e2 is empty again.
    let RecvOutcome::Message(_) = rt
        .park_on_recv(pid(1), ep(1), CapSlot(2), RecvMode::NonBlocking, &mut reclaimer)
        .unwrap()
    else {
        panic!("expected queued msg on slot 2");
    };

    // 6. Park with Finite deadline = 1000 -> tick_deadlines(999) wakes 0, tick_deadlines(1000) wakes with TimedOut!
    assert_eq!(
        rt.endpoint_wait(
            pid(1),
            ep(1),
            (1u64 << 1) | (1u64 << 2),
            WaitTimeout::Finite { deadline_tsc: 1000 }
        ),
        Ok(EndpointWaitOutcome::Parked)
    );
    assert_eq!(rt.tick_deadlines(999).len(), 0);
    let timed = rt.tick_deadlines(1000);
    assert_eq!(timed.len(), 1);
    assert_eq!(timed.get(0).unwrap().pid, pid(1));
    assert_eq!(
        timed.get(0).unwrap().reason,
        WakeReason::EndpointWaitTimedOut
    );

    // 7. Park again -> close_endpoint(e1) wakes waiter with PeerClosed bit (1 << 1)!
    let (p_w3, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_w3, pid(1));
    assert_eq!(
        rt.endpoint_wait(
            pid(1),
            ep(1),
            (1u64 << 1) | (1u64 << 2),
            WaitTimeout::Infinite
        ),
        Ok(EndpointWaitOutcome::Parked)
    );
    let (_, woken_close) = rt.close_endpoint(e1, &mut reclaimer).unwrap();
    assert_eq!(woken_close.len(), 1);
    assert_eq!(
        woken_close.get(0).unwrap().reason,
        WakeReason::EndpointWaitReady {
            ready_mask: 1u64 << 1
        }
    );

    // 8. Park on slot 2 -> rebind_capabilities clearing slot 2 wakes waiter with (1 << 2)!
    let (p_w4, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_w4, pid(1));
    assert_eq!(
        rt.endpoint_wait(pid(1), ep(1), 1u64 << 2, WaitTimeout::Infinite),
        Ok(EndpointWaitOutcome::Parked)
    );
    let (_, woken_rebind) = rt
        .rebind_capabilities(
            pid(1),
            ep(1),
            None,
            &[SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Revoke,
            }],
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut reclaimer,
        )
        .unwrap();
    assert_eq!(woken_rebind.len(), 1);
    assert_eq!(
        woken_rebind.get(0).unwrap().reason,
        WakeReason::EndpointWaitReady {
            ready_mask: 1u64 << 2
        }
    );

    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}

#[test]
fn single_root_mem_reclaimer_automatic_reclaim_on_fault_exit_destroy_and_revoke() {
    const TOTAL_FRAMES: usize = 64;
    const MAPS: usize = 24;
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; TOTAL_FRAMES] =
        [const { FrameMeta::new(FrameState::Free) }; TOTAL_FRAMES];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    static MAPPER: std::sync::Mutex<SoftwarePageMapper<TOTAL_FRAMES, MAPS>> =
        std::sync::Mutex::new(SoftwarePageMapper::new());
    static RT: std::sync::Mutex<KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>> =
        std::sync::Mutex::new(KernelRuntime::new());

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper = MAPPER.lock().unwrap();
    let mut rt = RT.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();

    let initial_free = alloc.free_frame_count();
    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let child_dom = rt
        .create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let e = ep_id(1);
    let _ = rt.create_endpoint(e, root_dom, ep(1)).unwrap();

    let image = [0xC3u8; 64];

    // Spawn 4 processes (including a stackless process with zero per-process stack frames).
    for (p_num, dom, stackless) in [
        (1u64, root_dom, true),
        (2u64, root_dom, false),
        (3u64, root_dom, false),
        (4u64, child_dom, false),
    ] {
        let budget = ResourceBudget {
            arena_bytes: 16 * 1024,
            stack_bytes: if stackless { 0 } else { 8 * 1024 },
            max_regions: 16,
            poll_quota_tsc: 0,
        };
        let p = pid(p_num);
        rt.create_process_shell(
            CreateProcessShellSpec {
                pid: p,
                epoch: ep(1),
                domain: dom,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &[],
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut cap_reclaimer,
        )
        .unwrap();
        let manifest = if stackless {
            stackless_manifest(p, ep(1))
        } else {
            stackful_manifest(p, ep(1), 2)
        };
        let empty_cs = CSpace::new();
        let req = ConstructRequest {
            pid: p,
            epoch: ep(1),
            target_domain: dom,
            grant_domain: dom,
            manifest: &manifest,
            budget,
            image_bytes: &image,
            install_mutations: &[],
            allow_systemv_amd64: true,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        let staged = stage_address_space_standalone(
            &req,
            None,
            (&mut *mapper, &alloc, rt.domains_mut()),
            (&empty_cs, None),
        )
        .unwrap();
        let published_mem = staged
            .publish_into_memory(&mut *mapper, &alloc, rt.domains_mut())
            .unwrap();
        if stackless {
            assert!(published_mem.is_stackless());
            assert!(published_mem.stack_region().is_none());
        }
        let exec = published_mem.exec;
        let arena_capacity = published_mem.arena_capacity() as u32;
        let mut commit_mem_rec = PublishedMemReclaimer {
            mapper: &mut *mapper,
            alloc: &alloc,
            reclaimed_spaces: 0,
        };
        rt.commit_constructed_with(
            CommitConstructedSpec {
                pid: p,
                epoch: ep(1),
                exec,
                heap_region: Some(RegionId(1)),
                arena_capacity,
                is_rehydrated: false,
                cspace_layout: None,
                caller: None,
                mutations: &[],
                mem: published_mem,
                ctx: (),
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut KernelReclaimers {
                cap: &mut cap_reclaimer,
                mem: &mut commit_mem_rec,
                frames: Some(&alloc),
            },
        )
        .unwrap();
        assert_eq!(commit_mem_rec.reclaimed_spaces, 0);
        rt.activate_process_with_priority(p, ep(1), e, Priority::DEFAULT)
            .unwrap();
    }

    assert!(alloc.free_frame_count() < initial_free);

    let mut mem_rec = PublishedMemReclaimer {
        mapper: &mut *mapper,
        alloc: &alloc,
        reclaimed_spaces: 0,
    };

    // 1. report_fault_with immediately reclaims pid 1's ProcessMemory (including 4-page poll stack!).
    rt.dispatch_next().unwrap();
    let _ = rt.report_fault_with(
        FaultReport {
            pid: pid(1),
            epoch: ep(1),
            fault_kind: FaultKind::PageFault,
            ip: 0x401000,
            timestamp: 10,
        },
        &mut KernelReclaimers {
            cap: &mut cap_reclaimer,
            mem: &mut mem_rec,
            frames: Some(&alloc),
        },
    )
    .unwrap();
    assert_eq!(mem_rec.reclaimed_spaces, 1);

    // 2. exit_process_with immediately reclaims pid 2's ProcessMemory!
    rt.dispatch_next().unwrap();
    let _ = rt.exit_process_with(
        pid(2),
        ep(1),
        0,
        &mut KernelReclaimers {
            cap: &mut cap_reclaimer,
            mem: &mut mem_rec,
            frames: Some(&alloc),
        },
    )
    .unwrap();
    assert_eq!(mem_rec.reclaimed_spaces, 2);

    // 3. destroy_process_with reclaims live pid 3's ProcessMemory!
    rt.destroy_process_with(
        pid(3),
        ep(1),
        &mut KernelReclaimers {
            cap: &mut cap_reclaimer,
            mem: &mut mem_rec,
            frames: Some(&alloc),
        },
    )
    .unwrap();
    assert_eq!(mem_rec.reclaimed_spaces, 3);

    // 4. revoke_domain_subtree_with reclaims child_dom's pid 4 ProcessMemory!
    let mut revoked = [None; MAX_DOMAINS];
    let _ = rt.revoke_domain_subtree_with(
        child_dom,
        &mut revoked,
        &mut KernelReclaimers {
            cap: &mut cap_reclaimer,
            mem: &mut mem_rec,
            frames: Some(&alloc),
        },
    )
    .unwrap();
    assert_eq!(mem_rec.reclaimed_spaces, 4);

    // Clean up Faulted/Exited tombstones (0 extra spaces reclaimed).
    rt.destroy_process_with(
        pid(1),
        ep(1),
        &mut KernelReclaimers {
            cap: &mut cap_reclaimer,
            mem: &mut mem_rec,
            frames: Some(&alloc),
        },
    )
    .unwrap();
    rt.destroy_process_with(
        pid(2),
        ep(1),
        &mut KernelReclaimers {
            cap: &mut cap_reclaimer,
            mem: &mut mem_rec,
            frames: Some(&alloc),
        },
    )
    .unwrap();
    assert_eq!(mem_rec.reclaimed_spaces, 4);
    assert_eq!(
        alloc.free_frame_count(),
        initial_free,
        "100% of frames MUST be returned to FrameAllocator after single-root teardown"
    );
    assert_eq!(rt.verify_invariants(), Ok(()));
}

#[test]
fn bitmap_run_queue_steal_highest_priority_tail() {
    let mut rq = BitmapRunQueue::new();
    assert_eq!(rq.steal(), None);

    rq.enqueue(1, Priority::new(1).unwrap()).unwrap();
    rq.enqueue(2, Priority::new(1).unwrap()).unwrap();
    rq.enqueue(3, Priority::new(63).unwrap()).unwrap();
    rq.enqueue(4, Priority::new(10).unwrap()).unwrap();

    // steal() pulls from the highest-priority (lowest numeric index = 1) tail first
    // so Priority(1) is always stolen before Priority(10) and Priority(63) (`Audit A-1.2`).
    assert_eq!(
        rq.steal(),
        Some(RunEntry {
            slot: 2,
            epoch: Epoch::INITIAL,
            priority: Priority::new(1).unwrap()
        })
    );
    // dequeue() pulls the head of highest-priority level 1!
    assert_eq!(
        rq.dequeue(),
        Some(RunEntry {
            slot: 1,
            epoch: Epoch::INITIAL,
            priority: Priority::new(1).unwrap()
        })
    );
    // Next highest priority is 10, stolen BEFORE 63!
    assert_eq!(
        rq.steal(),
        Some(RunEntry {
            slot: 4,
            epoch: Epoch::INITIAL,
            priority: Priority::new(10).unwrap()
        })
    );
    // Final remaining lowest-priority slot stolen at priority 63.
    assert_eq!(
        rq.steal(),
        Some(RunEntry {
            slot: 3,
            epoch: Epoch::INITIAL,
            priority: Priority::new(63).unwrap()
        })
    );
    assert_eq!(rq.steal(), None);
    assert_eq!(rq.verify_invariants(), Ok(()));
}

#[test]
fn endpoint_table_cross_id_closed_slot_recycle_prevents_aba_forgery() {
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> =
        std::sync::Mutex::new(KernelRuntime::new());
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = CountingReclaimer::default();
    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    // Fill all 32 endpoint slots with EndpointId(1..=32) at Epoch(1).
    let mut handle_10 = None;
    for i in 1..=halos_ipc::MAX_ENDPOINTS as u64 {
        let h = rt.create_endpoint(ep_id(i), root_dom, ep(1)).unwrap();
        if i == 10 {
            handle_10 = Some(h);
        }
    }
    let stale_handle_10 = handle_10.unwrap();
    let slot_10 = stale_handle_10.slot_index();

    // Spawn a stackful holder carrying a KernelCap::Endpoint for EndpointId(10) @ Epoch(1).
    let holder_muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep_id(10),
            rights: EpRights::SendRecv,
        }),
    }];
    spawn_simple_stackful(
        &mut rt,
        (pid(1), ep(1)),
        root_dom,
        (ep_id(10), Priority::DEFAULT),
        &holder_muts,
        |_, _| {
            Ok(CSpaceSlotEntry::new(
                root_dom,
                KernelCap::Endpoint {
                    ep: stale_handle_10,
                    rights: EpRights::SendRecv,
                },
            ))
        },
        &mut reclaimer,
    );
    let (p_h, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_h, pid(1));

    // Close EndpointId(10) at Epoch(1) -> slot's monotonic next_epoch advances to Epoch(2).
    let _ = rt.close_endpoint(ep_id(10), &mut reclaimer).unwrap();

    // Attempting to recycle that closed slot for EndpointId(99) at stale Epoch(1) MUST fail!
    assert_eq!(
        rt.create_endpoint(ep_id(99), root_dom, ep(1)),
        Err(IpcError::StaleEpoch)
    );

    // Creating EndpointId(99) at Epoch(2) recycles slot_10 with a strictly higher epoch!
    let new_handle_99 = rt.create_endpoint(ep_id(99), root_dom, ep(2)).unwrap();
    assert_eq!(new_handle_99.slot_index(), slot_10);
    assert_ne!(new_handle_99, stale_handle_10);

    // Stale KernelCap::Endpoint for EndpointId(10) MUST fail validate_endpoint_cap (StaleEpoch)!
    let holder_cs = rt.cspace(pid(1), ep(1)).unwrap();
    assert_eq!(
        rt.endpoints().validate_endpoint_cap(
            rt.domains(),
            holder_cs,
            root_dom,
            CapSlot(1),
            EpRights::Recv,
        ),
        Err(IpcError::StaleEpoch)
    );

    // And endpoint_wait with that stale cap MUST report immediate PeerClosed readiness!
    assert_eq!(
        rt.endpoint_wait(pid(1), ep(1), 1u64 << 1, WaitTimeout::Infinite),
        Ok(EndpointWaitOutcome::Ready(1u64 << 1))
    );

    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}

#[test]
fn commit_constructed_with_reclaims_mem_on_every_error_branch() {
    const TOTAL_FRAMES: usize = 32;
    const MAPS: usize = 16;
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; TOTAL_FRAMES] =
        [const { FrameMeta::new(FrameState::Free) }; TOTAL_FRAMES];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    static MAPPER: std::sync::Mutex<SoftwarePageMapper<TOTAL_FRAMES, MAPS>> =
        std::sync::Mutex::new(SoftwarePageMapper::new());
    static RT: std::sync::Mutex<KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>> =
        std::sync::Mutex::new(KernelRuntime::new());

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper = MAPPER.lock().unwrap();
    let mut rt = RT.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();
    let initial_free = alloc.free_frame_count();

    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let child_dom = rt
        .create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: (2 * FRAME_SIZE) as u64,
        max_regions: 16,
        poll_quota_tsc: 0,
    };
    let image = [0x90u8; 64];

    let stage_and_publish = |rt: &mut KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>,
                             mapper: &mut SoftwarePageMapper<TOTAL_FRAMES, MAPS>,
                             p: ProcessId,
                             dom: DomainHandle| {
        let manifest = stackful_manifest(p, ep(1), 1);
        let empty_cs = CSpace::new();
        let req = ConstructRequest {
            pid: p,
            epoch: ep(1),
            target_domain: dom,
            grant_domain: dom,
            manifest: &manifest,
            budget,
            image_bytes: &image,
            install_mutations: &[],
            allow_systemv_amd64: true,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        let staged = stage_address_space_standalone(
            &req,
            None,
            (mapper, &alloc, rt.domains_mut()),
            (&empty_cs, None),
        )
        .unwrap();
        staged
            .publish_into_memory(mapper, &alloc, rt.domains_mut())
            .unwrap()
    };

    // Case 1: SchemaMismatch on commit -> MUST reclaim mem (0 frames / 0 domain quota leaked)!
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: pid(1),
            epoch: ep(1),
            domain: root_dom,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &[],
        },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut cap_reclaimer,
    )
    .unwrap();
    let mem1 = stage_and_publish(&mut rt, &mut mapper, pid(1), root_dom);
    assert!(alloc.free_frame_count() < initial_free);
    assert!(rt.domains().used_memory_frames(root_dom).unwrap() > 0);
    {
        let mut mem_rec = PublishedMemReclaimer {
            mapper: &mut *mapper,
            alloc: &alloc,
            reclaimed_spaces: 0,
        };
        let exec1 = mem1.exec;
        let arena1 = mem1.arena_capacity() as u32;
        let strict_layout = CSpaceLayout::from_validated_slice(&[
            halos_abi::CSpaceSlotSpec::SELF_HEAP,
            halos_abi::CSpaceSlotSpec::new(1, halos_abi::ExpectedCapKind::EndpointRecv, 0, 0),
        ])
        .unwrap();
        assert_eq!(
            rt.commit_constructed_with(
                CommitConstructedSpec {
                    pid: pid(1),
                    epoch: ep(1),
                    exec: exec1,
                    heap_region: Some(RegionId(1)),
                    arena_capacity: arena1,
                    is_rehydrated: false,
                    cspace_layout: Some(strict_layout),
                    caller: None,
                    mutations: &[],
                    mem: mem1,
                    ctx: (),
                },
                |_, _| Err(CapError::InvalidGrantSpec),
                &mut KernelReclaimers {
                    cap: &mut cap_reclaimer,
                    mem: &mut mem_rec,
                    frames: Some(&alloc),
                },
            ),
            Err(IpcError::Cap(CapError::SchemaMismatch))
        );
        assert_eq!(mem_rec.reclaimed_spaces, 1);
    }
    assert_eq!(alloc.free_frame_count(), initial_free);
    assert_eq!(rt.domains().used_memory_frames(root_dom).unwrap(), 0);

    // Case 2: SlotOccupied (CapSlot(0) already occupied) -> MUST reclaim mem!
    let mem2 = stage_and_publish(&mut rt, &mut mapper, pid(1), root_dom);
    {
        let (doms, dh, cs) = rt.domains_and_cspace_mut(pid(1), ep(1)).unwrap();
        cs.install_self_heap(doms, dh, dh, pid(1), RegionId(0), ep(1))
            .unwrap();
    }
    {
        let mut mem_rec = PublishedMemReclaimer {
            mapper: &mut *mapper,
            alloc: &alloc,
            reclaimed_spaces: 0,
        };
        let exec = mem2.exec;
        let arena2 = mem2.arena_capacity() as u32;
        assert_eq!(
            rt.commit_constructed_with(
                CommitConstructedSpec {
                    pid: pid(1),
                    epoch: ep(1),
                    exec,
                    heap_region: Some(RegionId(1)),
                    arena_capacity: arena2,
                    is_rehydrated: false,
                    cspace_layout: None,
                    caller: None,
                    mutations: &[],
                    mem: mem2,
                    ctx: (),
                },
                |_, _| Err(CapError::InvalidGrantSpec),
                &mut KernelReclaimers {
                    cap: &mut cap_reclaimer,
                    mem: &mut mem_rec,
                    frames: Some(&alloc),
                },
            ),
            Err(IpcError::Cap(CapError::SlotOccupied))
        );
        assert_eq!(mem_rec.reclaimed_spaces, 1);
    }
    assert_eq!(alloc.free_frame_count(), initial_free);
    assert_eq!(rt.domains().used_memory_frames(root_dom).unwrap(), 0);

    // Case 3: DomainRevoked -> MUST reclaim mem!
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: pid(2),
            epoch: ep(1),
            domain: child_dom,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &[],
        },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut cap_reclaimer,
    )
    .unwrap();
    let mem3 = stage_and_publish(&mut rt, &mut mapper, pid(2), child_dom);
    // Revoke child_dom in DomainTable directly so pid(2)'s shell still sits in table with dead domain.
    let mut rev = [None; MAX_DOMAINS];
    rt.domains_mut().revoke_subtree(child_dom, &mut rev).unwrap();
    {
        let mut mem_rec = PublishedMemReclaimer {
            mapper: &mut *mapper,
            alloc: &alloc,
            reclaimed_spaces: 0,
        };
        let exec = mem3.exec;
        let arena3 = mem3.arena_capacity() as u32;
        assert_eq!(
            rt.commit_constructed_with(
                CommitConstructedSpec {
                    pid: pid(2),
                    epoch: ep(1),
                    exec,
                    heap_region: Some(RegionId(1)),
                    arena_capacity: arena3,
                    is_rehydrated: false,
                    cspace_layout: None,
                    caller: None,
                    mutations: &[],
                    mem: mem3,
                    ctx: (),
                },
                |_, _| Err(CapError::InvalidGrantSpec),
                &mut KernelReclaimers {
                    cap: &mut cap_reclaimer,
                    mem: &mut mem_rec,
                    frames: Some(&alloc),
                },
            ),
            Err(IpcError::Cap(CapError::DomainRevoked))
        );
        assert_eq!(mem_rec.reclaimed_spaces, 1);
    }
    assert_eq!(alloc.free_frame_count(), initial_free);
    assert_eq!(rt.domains().used_memory_frames(root_dom).unwrap(), 0);

    let mut mem_rec = PublishedMemReclaimer {
        mapper: &mut *mapper,
        alloc: &alloc,
        reclaimed_spaces: 0,
    };
    rt.drain_all_for_teardown_with(&mut KernelReclaimers {
        cap: &mut cap_reclaimer,
        mem: &mut mem_rec,
        frames: Some(&alloc),
    });
    assert_eq!(alloc.free_frame_count(), initial_free);
}

#[test]
fn send_owned_reclaims_overwritten_bulk_and_rejects_user_slice_waiter() {
    const TOTAL_FRAMES: usize = 32;
    const MAPS: usize = 16;
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; TOTAL_FRAMES] =
        [const { FrameMeta::new(FrameState::Free) }; TOTAL_FRAMES];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    static MAPPER: std::sync::Mutex<SoftwarePageMapper<TOTAL_FRAMES, MAPS>> =
        std::sync::Mutex::new(SoftwarePageMapper::new());
    static RT: std::sync::Mutex<KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>> =
        std::sync::Mutex::new(KernelRuntime::new());

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper = MAPPER.lock().unwrap();
    let mut rt = RT.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();
    let initial_free = alloc.free_frame_count();

    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let e1 = ep_id(1);
    let eh1 = rt.create_endpoint(e1, root_dom, ep(1)).unwrap();

    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: (2 * FRAME_SIZE) as u64,
        max_regions: 16,
        poll_quota_tsc: 0,
    };
    let image = [0x90u8; 64];

    let mut heap_bases = [VirtAddr(0); 2];
    for (idx, p) in [pid(1), pid(2)].into_iter().enumerate() {
        let muts = [SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e1,
                rights: EpRights::SendRecv,
            }),
        }];
        rt.create_process_shell(
            CreateProcessShellSpec {
                pid: p,
                epoch: ep(1),
                domain: root_dom,
                priority: Priority::DEFAULT,
                caller: None,
                initial_mutations: &muts,
            },
            |_, _| {
                Ok(CSpaceSlotEntry::new(
                    root_dom,
                    KernelCap::Endpoint {
                        ep: eh1,
                        rights: EpRights::SendRecv,
                    },
                ))
            },
            &mut cap_reclaimer,
        )
        .unwrap();
        let manifest = stackful_manifest(p, ep(1), 1);
        let empty_cs = CSpace::new();
        let req = ConstructRequest {
            pid: p,
            epoch: ep(1),
            target_domain: root_dom,
            grant_domain: root_dom,
            manifest: &manifest,
            budget,
            image_bytes: &image,
            install_mutations: &[],
            allow_systemv_amd64: true,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        let staged = stage_address_space_standalone(
            &req,
            None,
            (&mut *mapper, &alloc, rt.domains_mut()),
            (&empty_cs, None),
        )
        .unwrap();
        let published = staged
            .publish_into_memory(&mut *mapper, &alloc, rt.domains_mut())
            .unwrap();
        heap_bases[idx] = published.heap_range.start;
        let exec = published.exec;
        let arena_cap = published.arena_capacity() as u32;
        let mut mem_rec = PublishedMemReclaimer {
            mapper: &mut *mapper,
            alloc: &alloc,
            reclaimed_spaces: 0,
        };
        rt.commit_constructed_with(
            CommitConstructedSpec {
                pid: p,
                epoch: ep(1),
                exec,
                heap_region: Some(RegionId(1)),
                arena_capacity: arena_cap,
                is_rehydrated: false,
                cspace_layout: None,
                caller: None,
                mutations: &[],
                mem: published,
                ctx: (),
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut KernelReclaimers {
                cap: &mut cap_reclaimer,
                mem: &mut mem_rec,
                frames: Some(&alloc),
            },
        )
        .unwrap();
        rt.activate_process_with_priority(p, ep(1), e1, Priority::DEFAULT)
            .unwrap();
    }

    // 1. park_on_recv_with rejects undersized dst_payload / dst_meta upfront!
    let (p_rx, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_rx, pid(1));
    let (short_payload, short_meta, ok_payload, ok_meta) = {
        let pm = rt.proc_mem(pid(1), ep(1)).unwrap();
        let sp = pm
            .validate_user_write(&*mapper, heap_bases[0], 64)
            .unwrap()
            .try_into_parked()
            .unwrap();
        let sm = pm
            .validate_user_write(&*mapper, VirtAddr(heap_bases[0].as_usize() + 128), 16)
            .unwrap()
            .try_into_parked()
            .unwrap();
        let op = pm
            .validate_user_write(&*mapper, heap_bases[0], 1024)
            .unwrap()
            .try_into_parked()
            .unwrap();
        let om = pm
            .validate_user_write(
                &*mapper,
                VirtAddr(heap_bases[0].as_usize() + FRAME_SIZE),
                RECV_META_WIRE_SIZE,
            )
            .unwrap()
            .try_into_parked()
            .unwrap();
        (sp, sm, op, om)
    };
    assert_eq!(
        rt.park_on_recv_with(
            pid(1),
            ep(1),
            ParkRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::Blocking,
                dst_cap: 128,
                dst_payload: Some(short_payload),
                dst_meta: Some(ok_meta),
            },
            &mut cap_reclaimer,
            Some(&alloc),
        ),
        Err(IpcError::InvalidArgument)
    );
    assert_eq!(
        rt.park_on_recv_with(
            pid(1),
            ep(1),
            ParkRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::Blocking,
                dst_cap: 1024,
                dst_payload: Some(ok_payload),
                dst_meta: Some(short_meta),
            },
            &mut cap_reclaimer,
            Some(&alloc),
        ),
        Err(IpcError::InvalidArgument)
    );

    // 2. Park pid(1) with valid user slices; send_owned_message MUST reject upfront & reclaim bulk!
    assert_eq!(
        rt.park_on_recv_with(
            pid(1),
            ep(1),
            ParkRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::Blocking,
                dst_cap: 1024,
                dst_payload: Some(ok_payload),
                dst_meta: Some(ok_meta),
            },
            &mut cap_reclaimer,
            Some(&alloc),
        ),
        Ok(RecvOutcome::Parked)
    );
    let (p_tx, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_tx, pid(2));
    let free_before_bulk = alloc.free_frame_count();
    let bulk1 = OwnedIpcPayload::stage_bulk_from_bytes(&alloc, 0, &mut *mapper, &[0xAAu8; 600])
        .unwrap();
    assert_eq!(alloc.free_frame_count(), free_before_bulk - 1);
    assert_eq!(
        rt.send_owned_message(
            pid(2),
            ep(1),
            OwnedSendRequest {
                slot: CapSlot(1),
                tag: 1,
                payload: bulk1,
                cap_transfer: None,
            },
            &mut cap_reclaimer,
            Some(&alloc),
        ),
        Err(IpcError::InvalidStateTransition)
    );
    assert_eq!(
        alloc.free_frame_count(),
        free_before_bulk,
        "Rejected send_owned_message MUST reclaim TierBBulk payload"
    );

    // 3. Overwriting an unconsumed TierBBulk delivered_msg on direct send_owned_message
    //    MUST reclaim the previous bulk message cleanly without armed-Drop panic!
    rt.suspend_process(pid(1), ep(1)).unwrap();
    rt.activate_process(pid(1), ep(1), e1).unwrap();
    rt.yield_running(pid(2), ep(1)).unwrap();

    // Round 1: park pid(1) without user slices, deliver bulk #1 (unconsumed).
    let (p1, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p1, pid(1));
    assert_eq!(
        rt.park_on_recv(pid(1), ep(1), CapSlot(1), RecvMode::Blocking, &mut cap_reclaimer),
        Ok(RecvOutcome::Parked)
    );
    let (p2, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p2, pid(2));
    let b1 = OwnedIpcPayload::stage_bulk_from_bytes(&alloc, 0, &mut *mapper, &[0x11u8; 600])
        .unwrap();
    let _ = rt.send_owned_message(
        pid(2),
        ep(1),
        OwnedSendRequest {
            slot: CapSlot(1),
            tag: 0x11,
            payload: b1,
            cap_transfer: None,
        },
        &mut cap_reclaimer,
        Some(&alloc),
    )
    .unwrap();
    assert_eq!(alloc.free_frame_count(), free_before_bulk - 1);

    // Round 2: pid(1) runs and parks again WITHOUT taking delivered_msg; send bulk #2!
    rt.yield_running(pid(2), ep(1)).unwrap();
    let (p1_b, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p1_b, pid(1));
    assert_eq!(
        rt.park_on_recv(pid(1), ep(1), CapSlot(1), RecvMode::Blocking, &mut cap_reclaimer),
        Ok(RecvOutcome::Parked)
    );
    let (p2_b, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p2_b, pid(2));
    let b2 = OwnedIpcPayload::stage_bulk_from_bytes(&alloc, 0, &mut *mapper, &[0x22u8; 600])
        .unwrap();
    let _ = rt.send_owned_message(
        pid(2),
        ep(1),
        OwnedSendRequest {
            slot: CapSlot(1),
            tag: 0x22,
            payload: b2,
            cap_transfer: None,
        },
        &mut cap_reclaimer,
        Some(&alloc),
    )
    .unwrap();
    // Bulk #1 was cleanly reclaimed (1 frame freed), only bulk #2 (1 frame) remains held!
    assert_eq!(alloc.free_frame_count(), free_before_bulk - 1);
    let msg2 = rt.take_delivered_message(pid(1), ep(1)).unwrap().unwrap();
    assert_eq!(msg2.tag(), 0x22);
    assert_eq!(msg2.reclaim(Some(&alloc)), 1);
    assert_eq!(alloc.free_frame_count(), free_before_bulk);

    let mut mem_rec = PublishedMemReclaimer {
        mapper: &mut *mapper,
        alloc: &alloc,
        reclaimed_spaces: 0,
    };
    rt.drain_all_for_teardown_with(&mut KernelReclaimers {
        cap: &mut cap_reclaimer,
        mem: &mut mem_rec,
        frames: Some(&alloc),
    });
    assert_eq!(alloc.free_frame_count(), initial_free);
}

#[test]
fn revoke_domain_subtree_evicts_and_wakes_surviving_cross_domain_waiters() {
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> =
        std::sync::Mutex::new(KernelRuntime::new());
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = CountingReclaimer::default();

    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let delegating_dom = rt
        .create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    // Both endpoints live in root_dom (so they SURVIVE when delegating_dom is revoked!).
    let e_live_a = ep_id(1);
    let e_live_b = ep_id(2);
    let eh_a = rt.create_endpoint(e_live_a, root_dom, ep(1)).unwrap();
    let eh_b = rt.create_endpoint(e_live_b, root_dom, ep(1)).unwrap();

    // Process 1 (survives in root_dom): parks in ParkedRecv on slot 1 (grant_domain = delegating_dom).
    spawn_simple_stackful(
        &mut rt,
        (pid(1), ep(1)),
        root_dom,
        (e_live_a, Priority::new(5).unwrap()),
        &[SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e_live_a,
                rights: EpRights::Recv,
            }),
        }],
        |_, _| {
            Ok(CSpaceSlotEntry::new(
                delegating_dom,
                KernelCap::Endpoint {
                    ep: eh_a,
                    rights: EpRights::Recv,
                },
            ))
        },
        &mut reclaimer,
    );

    // Process 2 (survives in root_dom): parks in ParkedWaitSet on slots 1 (grant = root_dom) and 2 (grant = delegating_dom).
    let mut p2_call = 0usize;
    spawn_simple_stackful(
        &mut rt,
        (pid(2), ep(1)),
        root_dom,
        (e_live_a, Priority::new(6).unwrap()),
        &[
            SlotMutation {
                target_slot: CapSlot(1),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: e_live_a,
                    rights: EpRights::Recv,
                }),
            },
            SlotMutation {
                target_slot: CapSlot(2),
                op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                    endpoint: e_live_b,
                    rights: EpRights::Recv,
                }),
            },
        ],
        |_, _| {
            p2_call += 1;
            if p2_call == 1 {
                Ok(CSpaceSlotEntry::new(
                    root_dom,
                    KernelCap::Endpoint {
                        ep: eh_a,
                        rights: EpRights::Recv,
                    },
                ))
            } else {
                Ok(CSpaceSlotEntry::new(
                    delegating_dom,
                    KernelCap::Endpoint {
                        ep: eh_b,
                        rights: EpRights::Recv,
                    },
                ))
            }
        },
        &mut reclaimer,
    );

    // Park pid(1) in ParkedRecv on slot 1.
    let (p1, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p1, pid(1));
    assert_eq!(
        rt.park_on_recv(pid(1), ep(1), CapSlot(1), RecvMode::Blocking, &mut reclaimer),
        Ok(RecvOutcome::Parked)
    );
    assert_eq!(rt.endpoints().active_waiter_count(), 1);

    // Park pid(2) in ParkedWaitSet on slots 1 | 2.
    let (p2, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p2, pid(2));
    assert_eq!(
        rt.endpoint_wait(
            pid(2),
            ep(1),
            (1u64 << 1) | (1u64 << 2),
            WaitTimeout::Infinite
        ),
        Ok(EndpointWaitOutcome::Parked)
    );

    // Revoke delegating_dom: BOTH surviving cross-domain waiters MUST be evicted/woken!
    let mut revoked = [None; MAX_DOMAINS];
    let (rev_count, woken) = rt
        .revoke_domain_subtree(delegating_dom, &mut revoked, &mut reclaimer)
        .unwrap();
    assert_eq!(rev_count, 1);
    assert_eq!(rt.endpoints().active_waiter_count(), 0);
    assert_eq!(woken.len(), 2);

    let w1 = woken.iter().find(|w| w.pid == pid(1)).expect("pid 1 woken");
    assert_eq!(w1.reason, WakeReason::RecvDomainRevoked);
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::Runnable
    );

    let w2 = woken.iter().find(|w| w.pid == pid(2)).expect("pid 2 woken");
    assert_eq!(
        w2.reason,
        WakeReason::EndpointWaitReady {
            ready_mask: 1u64 << 2
        }
    );
    assert_eq!(
        rt.processes().get(pid(2)).unwrap().summary_state(),
        ProcessState::Runnable
    );

    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}

#[test]
fn activate_process_resumes_suspended_preserving_proactive_state0() {
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> =
        std::sync::Mutex::new(KernelRuntime::new());
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = CountingReclaimer::default();
    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let e1 = ep_id(1);
    let e2 = ep_id(2);
    let eh1 = rt.create_endpoint(e1, root_dom, ep(1)).unwrap();
    let _ = rt.create_endpoint(e2, root_dom, ep(1)).unwrap();

    // 1. Stackless process: Activated -> Suspended BEFORE first dispatch -> ActivateProcess
    //    MUST preserve proactive_state0_pending == true and update entry_endpoint!
    let sl_exec = ExecState::Stackless(ExecFrameMeta {
        schema_hash: [0x42; 32],
        frame_bytes: 128,
        resume_state: 0,
        arena_bump_off: 0,
        poll_entry: VirtAddr(0x401000),
        frame_va: VirtAddr(0x4000_00A0),
    });
    let ep_mut = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: e1,
            rights: EpRights::Recv,
        }),
    }];
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: pid(1),
            epoch: ep(1),
            domain: root_dom,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &ep_mut,
        },
        |_, _| {
            Ok(CSpaceSlotEntry::new(
                root_dom,
                KernelCap::Endpoint {
                    ep: eh1,
                    rights: EpRights::Recv,
                },
            ))
        },
        &mut reclaimer,
    )
    .unwrap();
    rt.commit_constructed(
        CommitConstructedSpec {
            pid: pid(1),
            epoch: ep(1),
            exec: sl_exec,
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
    rt.activate_process(pid(1), ep(1), e1).unwrap();
    rt.suspend_process(pid(1), ep(1)).unwrap();
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::Suspended
    );

    // Resume via ActivateProcess with new entry_endpoint e2.
    rt.activate_process(pid(1), ep(1), e2).unwrap();
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::Runnable
    );
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().entry_endpoint(),
        Some(e2)
    );
    assert_eq!(
        rt.audit().latest().unwrap().event_id,
        halos_ipc::trace_event::PROCESS_RESUMED
    );

    // First dispatch sees proactive_state0_pending == true (preserved across suspend/resume).
    let (p_first, _, _, is_state0_first) = rt.dispatch_next().unwrap();
    assert_eq!(p_first, pid(1));
    assert!(is_state0_first);

    // Deferred suspend during StacklessPolling: stays Running until PollPark parks it into Suspended!
    rt.suspend_process(pid(1), ep(1)).unwrap();
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::Running
    );
    assert_eq!(
        rt.poll_park_mask(pid(1), ep(1), 1u64 << 1),
        Ok(PollParkOutcome::Suspended)
    );
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::Suspended
    );
    rt.activate_process(pid(1), ep(1), e1).unwrap();
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::Runnable
    );
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().entry_endpoint(),
        Some(e1)
    );
    let (p_second, _, _, is_state0_second) = rt.dispatch_next().unwrap();
    assert_eq!(p_second, pid(1));
    assert!(!is_state0_second);

    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}

#[test]
fn pending_teardown_park_wake_and_pop_never_orphans_runnable_slot() {
    static RT_TD: std::sync::Mutex<KernelRuntime> =
        std::sync::Mutex::new(KernelRuntime::new_per_cpu());
    let mut rt = RT_TD.lock().unwrap();
    let mut ext_rq = BitmapRunQueue::new();
    let mut reclaimer = CountingReclaimer::default();

    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let e1 = ep_id(1);
    let eh1 = rt.create_endpoint(e1, root_dom, ep(1)).unwrap();

    let ep_muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: e1,
            rights: EpRights::SendRecv,
        }),
    }];
    let make_grant = |_: &CapGrantSpec, _: &mut CountingReclaimer| {
        Ok(CSpaceSlotEntry::new(
            root_dom,
            KernelCap::Endpoint {
                ep: eh1,
                rights: EpRights::SendRecv,
            },
        ))
    };

    // Spawn 3 stackful workers (pids 1, 2, 3) and 1 stackless worker (pid 4).
    for p in [pid(1), pid(2), pid(3)] {
        spawn_simple_stackful(
            &mut rt,
            (p, ep(1)),
            root_dom,
            (e1, Priority::DEFAULT),
            &ep_muts,
            make_grant,
            &mut reclaimer,
        );
        ext_rq
            .enqueue_with_epoch(p.slot_index(), ep(1), Priority::DEFAULT)
            .unwrap();
        rt.set_enqueued_core(p.slot_index(), Some(0));
    }

    let sl_exec = ExecState::Stackless(ExecFrameMeta {
        schema_hash: [0x42; 32],
        frame_bytes: 128,
        resume_state: 0,
        arena_bump_off: 0,
        poll_entry: VirtAddr(0x401000),
        frame_va: VirtAddr(0x4000_00A0),
    });
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: pid(4),
            epoch: ep(1),
            domain: root_dom,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &ep_muts,
        },
        make_grant,
        &mut reclaimer,
    )
    .unwrap();
    rt.commit_constructed(
        CommitConstructedSpec {
            pid: pid(4),
            epoch: ep(1),
            exec: sl_exec,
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
    rt.activate_process(pid(4), ep(1), e1).unwrap();
    ext_rq
        .enqueue_with_epoch(pid(4).slot_index(), ep(1), Priority::DEFAULT)
        .unwrap();
    rt.set_enqueued_core(pid(4).slot_index(), Some(0));

    let verify_ext = |rt: &KernelRuntime, rq: &BitmapRunQueue| {
        assert_eq!(
            rt.verify_invariants_with_runq(|s| rq.entry_meta(s), rq.len()),
            Ok(())
        );
        for (idx, slot) in rt.processes().slots().iter().enumerate() {
            if let Some(body) = slot.body() {
                assert_eq!(
                    body.enqueued_core.is_some(),
                    rq.contains_slot(idx),
                    "enqueued_core bijection broken at slot {}",
                    idx
                );
            }
        }
    };
    verify_ext(&rt, &ext_rq);

    // Case 1: Running pid(1) has pending_teardown set, then attempts blocking EndpointRecv ->
    // MUST transition directly to Suspended (NOT ParkedRecv) with 0 waiters left in endpoint!
    let e = ext_rq.dequeue().unwrap();
    assert_eq!(e.slot, pid(1).slot_index());
    assert!(rt.dispatch_slot_on_core(e.slot, e.epoch, 1, 0).is_some());
    assert_eq!(rt.mark_pending_teardown(pid(1), ep(1)), Ok(Some(1)));
    assert_eq!(
        rt.park_on_recv(pid(1), ep(1), CapSlot(1), RecvMode::Blocking, &mut reclaimer),
        Ok(RecvOutcome::Parked)
    );
    assert_eq!(
        rt.processes().get(pid(1)).unwrap().summary_state(),
        ProcessState::Suspended
    );
    assert_eq!(rt.endpoints().active_waiter_count(), 0);
    verify_ext(&rt, &ext_rq);

    // Case 2: Running pid(2) has pending_teardown set, then attempts blocking EndpointWait ->
    // MUST transition directly to Suspended (NOT ParkedWaitSet)!
    let e = ext_rq.dequeue().unwrap();
    assert_eq!(e.slot, pid(2).slot_index());
    assert!(rt.dispatch_slot_on_core(e.slot, e.epoch, 2, 0).is_some());
    assert_eq!(rt.mark_pending_teardown(pid(2), ep(1)), Ok(Some(2)));
    assert_eq!(
        rt.endpoint_wait(pid(2), ep(1), 1u64 << 1, WaitTimeout::Infinite),
        Ok(EndpointWaitOutcome::Parked)
    );
    assert_eq!(
        rt.processes().get(pid(2)).unwrap().summary_state(),
        ProcessState::Suspended
    );
    verify_ext(&rt, &ext_rq);

    // Case 3: Running stackless pid(4) has pending_teardown set, then calls poll_park_mask ->
    // MUST transition directly to Suspended (NOT QuiescentAwait)!
    let e3 = ext_rq.dequeue().unwrap();
    assert_eq!(e3.slot, pid(3).slot_index());
    let e4 = ext_rq.dequeue().unwrap();
    assert_eq!(e4.slot, pid(4).slot_index());
    assert!(rt.dispatch_slot_on_core(e4.slot, e4.epoch, 3, 0).is_some());
    assert_eq!(rt.mark_pending_teardown(pid(4), ep(1)), Ok(Some(3)));
    assert_eq!(
        rt.poll_park_mask(pid(4), ep(1), 1u64 << 1),
        Ok(PollParkOutcome::Suspended)
    );
    assert_eq!(
        rt.processes().get(pid(4)).unwrap().summary_state(),
        ProcessState::Suspended
    );
    // Re-enqueue pid(3) and mark pending_teardown while Runnable in ext_rq to reproduce
    // the park+wake+pop race directly (`Audit A-1.3`):
    ext_rq
        .enqueue_with_epoch(e3.slot, e3.epoch, e3.priority)
        .unwrap();
    rt.set_enqueued_core(e3.slot, Some(0));
    rt.processes_mut()
        .get_live_mut(pid(3), ep(1))
        .unwrap()
        .body_mut()
        .unwrap()
        .pending_teardown = true;
    verify_ext(&rt, &ext_rq);

    // Case 4: Pop Runnable pid(3) whose pending_teardown == true -> dispatch_slot_on_core
    // returns None AND transitions pid(3) directly to Suspended with enqueued_core == None
    // (zero orphaned Runnable slots outside ext_rq!).
    let popped3 = ext_rq.dequeue().unwrap();
    assert_eq!(popped3.slot, pid(3).slot_index());
    assert!(
        rt.dispatch_slot_on_core(popped3.slot, popped3.epoch, 1, 0)
            .is_none()
    );
    assert_eq!(
        rt.processes().get(pid(3)).unwrap().summary_state(),
        ProcessState::Suspended
    );
    assert_eq!(
        rt.processes().get(pid(3)).unwrap().body().unwrap().enqueued_core,
        None
    );
    verify_ext(&rt, &ext_rq);

    rt.drain_all_for_teardown(&mut reclaimer);
}


#[test]
fn quiescent_await_only_capture_frame_and_atomic_poll_park_matrix() {
    const TOTAL_FRAMES: usize = 32;
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; TOTAL_FRAMES] =
        [const { FrameMeta::new(FrameState::Free) }; TOTAL_FRAMES];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];

    static MAPPER_M3: std::sync::Mutex<SoftwarePageMapper<TOTAL_FRAMES, 32>> =
        std::sync::Mutex::new(SoftwarePageMapper::new());
    static RT_M3: std::sync::Mutex<KernelRuntime<ProcessMemory<SoftwarePublishedRoot<32>>, ()>> =
        std::sync::Mutex::new(KernelRuntime::new());

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper_guard = MAPPER_M3.lock().unwrap();
    let mapper = &mut *mapper_guard;
    let mut rt = RT_M3.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();

    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let e_req = ep_id(10);
    let e_closed = ep_id(11);
    let eh_req = rt.create_endpoint(e_req, root_dom, ep(1)).unwrap();
    let eh_closed = rt.create_endpoint(e_closed, root_dom, ep(1)).unwrap();

    // Build a stackless process with ProcessMemory<SoftwarePublishedRoot<32>>.
    let p = pid(1);
    let mut manifest = stackless_manifest(p, ep(1));
    let layout = CSpaceLayout::from_validated_slice(&[
        halos_abi::CSpaceSlotSpec::SELF_HEAP,
        halos_abi::CSpaceSlotSpec::new(1, halos_abi::ExpectedCapKind::EndpointRecv, 0, 0),
        halos_abi::CSpaceSlotSpec::new(2, halos_abi::ExpectedCapKind::EndpointSend, 0, 0),
        halos_abi::CSpaceSlotSpec::new(3, halos_abi::ExpectedCapKind::EndpointRecv, 0, 0),
    ])
    .unwrap();
    manifest.set_cspace_layout(&layout);

    let init_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e_req,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e_req,
                rights: EpRights::Send,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(3),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e_closed,
                rights: EpRights::Recv,
            }),
        },
    ];
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: p,
            epoch: ep(1),
            domain: root_dom,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &init_muts,
        },
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { endpoint, rights } => {
                let h = if *endpoint == e_req { eh_req } else { eh_closed };
                Ok(CSpaceSlotEntry::new(
                    root_dom,
                    KernelCap::Endpoint {
                        ep: h,
                        rights: *rights,
                    },
                ))
            }
            _ => Err(CapError::InvalidGrantSpec),
        },
        &mut cap_reclaimer,
    )
    .unwrap();

    let image = [0x90u8; 64];
    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: 8,
        poll_quota_tsc: 0,
    };
    let req = ConstructRequest {
        pid: p,
        epoch: ep(1),
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let empty_cs = CSpace::new();
    let staged = stage_address_space_standalone(
        &req,
        None,
        (&mut *mapper, &alloc, rt.domains_mut()),
        (&empty_cs, None),
    )
    .unwrap();
    let published = staged
        .publish_into_memory(&mut *mapper, &alloc, rt.domains_mut())
        .unwrap();
    let exec = published.exec;
    let arena_cap = published.arena_capacity() as u32;
    let frame_va = published.frame_meta().unwrap().frame_va;

    {
        let mut mem_rec = PublishedMemReclaimer {
            mapper: &mut *mapper,
            alloc: &alloc,
            reclaimed_spaces: 0,
        };
        rt.commit_constructed_with(
            CommitConstructedSpec {
                pid: p,
                epoch: ep(1),
                exec,
                heap_region: Some(RegionId(1)),
                arena_capacity: arena_cap,
                is_rehydrated: false,
                cspace_layout: Some(layout),
                caller: None,
                mutations: &[],
                mem: published,
                ctx: (),
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut KernelReclaimers {
                cap: &mut cap_reclaimer,
                mem: &mut mem_rec,
                frames: Some(&alloc),
            },
        )
        .unwrap();
    }

    let mut cap_buf = [0u8; CAPTURED_FRAME_HEADER_SIZE + 128];

    // 1. capture_frame MUST fail with InvalidStateTransition in Constructed, Runnable, Running!
    assert_eq!(
        rt.capture_frame(p, ep(1), mapper, &mut cap_buf),
        Err(IpcError::InvalidStateTransition)
    );
    rt.activate_process(p, ep(1), e_req).unwrap();
    assert_eq!(
        rt.capture_frame(p, ep(1), mapper, &mut cap_buf),
        Err(IpcError::InvalidStateTransition)
    );

    let (dp, de, _, proactive) = rt.dispatch_next().unwrap();
    assert_eq!((dp, de, proactive), (p, ep(1), true));
    let dispatch0 = rt
        .processes()
        .get(p)
        .unwrap()
        .body()
        .unwrap()
        .last_poll_dispatch()
        .unwrap();
    assert_eq!(dispatch0.poll_kind, PollKind::Initial);
    assert_eq!(dispatch0.resume_state, 0);
    assert_eq!(dispatch0.ready_ep_mask, 0);

    // Running -> capture_frame MUST fail!
    assert_eq!(
        rt.capture_frame(p, ep(1), mapper, &mut cap_buf),
        Err(IpcError::InvalidStateTransition)
    );

    // 2. PollPark validation failures leave process Running:
    //    - wait_ep_mask == 0 -> InvalidArgument
    assert_eq!(
        rt.poll_park_atomic(
            p,
            ep(1),
            PollParkRequest {
                next_state: 1,
                wait_ep_mask: 0,
                arena_bump_off: 0,
            }
        ),
        Err(IpcError::InvalidArgument)
    );
    //    - arena_bump_off > arena_cap -> InvalidArgument
    assert_eq!(
        rt.poll_park_atomic(
            p,
            ep(1),
            PollParkRequest {
                next_state: 1,
                wait_ep_mask: 1u64 << 1,
                arena_bump_off: arena_cap + 1,
            }
        ),
        Err(IpcError::InvalidArgument)
    );
    //    - Send-only slot 2 -> InvalidRights
    assert_eq!(
        rt.poll_park_atomic(
            p,
            ep(1),
            PollParkRequest {
                next_state: 1,
                wait_ep_mask: 1u64 << 2,
                arena_bump_off: 0,
            }
        ),
        Err(IpcError::Cap(CapError::InvalidRights))
    );

    // 3. Write payload to frame_va, commit PollPark(next_state=7, mask=slot 1, bump=64) -> Parked!
    {
        let pm = &rt.processes().get(p).unwrap().body().unwrap().mem;
        write_virt_bytes(mapper, &pm.space.root, frame_va.as_usize() as u64, b"POD-STATE-7").unwrap();
    }
    assert_eq!(
        rt.poll_park_atomic(
            p,
            ep(1),
            PollParkRequest {
                next_state: 7,
                wait_ep_mask: 1u64 << 1,
                arena_bump_off: 64,
            }
        ),
        Ok(PollParkOutcome::Parked)
    );
    assert_eq!(
        rt.processes().get(p).unwrap().summary_state(),
        ProcessState::QuiescentAwait
    );
    // MUST-FIX-1 SSOT check: body.exec is the sole runtime authority; even if
    // body.mem.exec still holds initial resume_state == 0, capture_frame MUST
    // emit body.exec's committed resume_state == 7 and exact mutated frame_bytes!
    assert_eq!(
        rt.processes()
            .get(p)
            .unwrap()
            .body()
            .unwrap()
            .mem
            .frame_meta()
            .unwrap()
            .resume_state,
        0
    );
    assert_eq!(
        rt.processes()
            .get(p)
            .unwrap()
            .body()
            .unwrap()
            .exec
            .frame_meta()
            .unwrap()
            .resume_state,
        7
    );

    // 4. capture_frame SUCCEEDS ONLY in QuiescentAwait!
    let n = rt
        .capture_frame(p, ep(1), mapper, &mut cap_buf)
        .expect("capture_frame succeeds in QuiescentAwait");
    assert_eq!(n, CAPTURED_FRAME_HEADER_SIZE + 128);
    let hdr = CapturedFrameHeader::from_le_bytes(
        cap_buf[..CAPTURED_FRAME_HEADER_SIZE].try_into().unwrap(),
    )
    .expect("valid header");
    assert_eq!(hdr.prior_epoch, ep(1));
    assert_eq!(hdr.resume_state, 7);
    assert_eq!(hdr.frame_bytes, 128);
    assert_eq!(hdr.schema_hash, [0x42; 32]);
    assert_eq!(&cap_buf[CAPTURED_FRAME_HEADER_SIZE..CAPTURED_FRAME_HEADER_SIZE + 11], b"POD-STATE-7");

    // 5. Suspending from QuiescentAwait -> Suspended { was_quiescent: true } -> capture_frame MUST FAIL!
    rt.suspend_process(p, ep(1)).unwrap();
    assert_eq!(
        rt.processes().get(p).unwrap().summary_state(),
        ProcessState::Suspended
    );
    let err_susp = rt.capture_frame(p, ep(1), mapper, &mut cap_buf).unwrap_err();
    assert_eq!(err_susp, IpcError::InvalidStateTransition);
    assert_eq!(err_susp.to_syscall_status(), SyscallStatus::InvalidState);

    // 6. Resume -> dispatch -> send message onto e_req -> atomic check-then-park returns ReadyImmediate!
    rt.resume_suspended(p, ep(1)).unwrap();
    rt.dispatch_next().unwrap();
    let _ = rt
        .send_message(
            p,
            ep(1),
            SendRequest {
                slot: CapSlot(2),
                tag: 1,
                payload: b"ping",
                cap_transfer: None,
            },
            &mut cap_reclaimer,
        )
        .unwrap();
    assert_eq!(
        rt.poll_park_atomic(
            p,
            ep(1),
            PollParkRequest {
                next_state: 8,
                wait_ep_mask: 1u64 << 1,
                arena_bump_off: 128,
            }
        ),
        Ok(PollParkOutcome::ReadyImmediate {
            ready_mask: 1u64 << 1
        })
    );
    assert_eq!(
        rt.processes().get(p).unwrap().summary_state(),
        ProcessState::Runnable
    );

    // Dispatch observes PollKind::Ready, resume_state == 8, ready_ep_mask == 1 << 1!
    rt.dispatch_next().unwrap();
    let dispatch1 = rt
        .processes()
        .get(p)
        .unwrap()
        .body()
        .unwrap()
        .last_poll_dispatch()
        .unwrap();
    assert_eq!(dispatch1.poll_kind, PollKind::Ready);
    assert_eq!(dispatch1.resume_state, 8);
    assert_eq!(dispatch1.ready_ep_mask, 1u64 << 1);

    // 7. Closed endpoint in wait_ep_mask -> immediate ReadyImmediate (PeerClosed)!
    let _ = rt.close_endpoint_with(e_closed, &mut cap_reclaimer, Some(&alloc));
    assert_eq!(
        rt.poll_park_atomic(
            p,
            ep(1),
            PollParkRequest {
                next_state: 9,
                wait_ep_mask: 1u64 << 3,
                arena_bump_off: 128,
            }
        ),
        Ok(PollParkOutcome::ReadyImmediate {
            ready_mask: 1u64 << 3
        })
    );

    // 8. QA-019 §2: POLL_PARK_SELF_WAKE_MASK (`1u64 << 0`, cooperative `await yield_state()`):
    //    - Mixed mask `(POLL_PARK_SELF_WAKE_MASK | (1 << ep_slot))` MUST fail fail-closed.
    //    - Pure `POLL_PARK_SELF_WAKE_MASK` re-enqueues immediately as `Runnable` with `ready_mask == 1`.
    rt.dispatch_next().unwrap();
    assert_eq!(
        rt.poll_park_atomic(
            p,
            ep(1),
            PollParkRequest {
                next_state: 10,
                wait_ep_mask: halos_abi::POLL_PARK_SELF_WAKE_MASK | (1u64 << 1),
                arena_bump_off: 128,
            }
        ),
        Err(IpcError::Cap(CapError::KindMismatch))
    );
    assert_eq!(
        rt.poll_park_atomic(
            p,
            ep(1),
            PollParkRequest {
                next_state: 10,
                wait_ep_mask: halos_abi::POLL_PARK_SELF_WAKE_MASK,
                arena_bump_off: 128,
            }
        ),
        Ok(PollParkOutcome::ReadyImmediate {
            ready_mask: halos_abi::POLL_PARK_SELF_WAKE_MASK
        })
    );
    assert_eq!(
        rt.processes().get(p).unwrap().summary_state(),
        ProcessState::Runnable
    );
    rt.dispatch_next().unwrap();
    let dispatch2 = rt
        .processes()
        .get(p)
        .unwrap()
        .body()
        .unwrap()
        .last_poll_dispatch()
        .unwrap();
    assert_eq!(dispatch2.poll_kind, PollKind::Ready);
    assert_eq!(dispatch2.resume_state, 10);
    assert_eq!(dispatch2.ready_ep_mask, halos_abi::POLL_PARK_SELF_WAKE_MASK);

    // Cleanup all frames cleanly.
    let mut mem_rec = PublishedMemReclaimer {
        mapper: &mut *mapper,
        alloc: &alloc,
        reclaimed_spaces: 0,
    };
    rt.drain_all_for_teardown_with(&mut KernelReclaimers {
        cap: &mut cap_reclaimer,
        mem: &mut mem_rec,
        frames: Some(&alloc),
    });
    assert_eq!(alloc.free_frame_count(), TOTAL_FRAMES);
}

#[test]
fn stackless_user_va_ipc_with_active_poll_stack_and_fail_closed_park() {
    const TOTAL_FRAMES: usize = 48;
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; TOTAL_FRAMES] =
        [const { FrameMeta::new(FrameState::Free) }; TOTAL_FRAMES];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];

    static MAPPER_PS: std::sync::Mutex<SoftwarePageMapper<TOTAL_FRAMES, 32>> =
        std::sync::Mutex::new(SoftwarePageMapper::new());
    static RT_PS: std::sync::Mutex<KernelRuntime<ProcessMemory<SoftwarePublishedRoot<32>>, ()>> =
        std::sync::Mutex::new(KernelRuntime::new());

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper_guard = MAPPER_PS.lock().unwrap();
    let mapper = &mut *mapper_guard;
    let mut rt = RT_PS.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();

    let root_dom = rt
        .create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let e_ch = ep_id(20);
    let eh_ch = rt.create_endpoint(e_ch, root_dom, ep(1)).unwrap();

    // Allocate 4 physical frames for core 0's active Option B CorePollStack.
    assert_eq!(CORE_POLL_STACK_PAGES, 4);
    let owned_ps = [
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
    ];
    let ps_frames = [
        owned_ps[0].id(),
        owned_ps[1].id(),
        owned_ps[2].id(),
        owned_ps[3].id(),
    ];
    let active_ps = ActivePollStackFrames { frames: ps_frames };

    // Construct a stackless process with Recv on slot 1 and Send on slot 2.
    let p = pid(1);
    let mut manifest = stackless_manifest(p, ep(1));
    let layout = CSpaceLayout::from_validated_slice(&[
        halos_abi::CSpaceSlotSpec::SELF_HEAP,
        halos_abi::CSpaceSlotSpec::new(1, halos_abi::ExpectedCapKind::EndpointRecv, 0, 0),
        halos_abi::CSpaceSlotSpec::new(2, halos_abi::ExpectedCapKind::EndpointSend, 0, 0),
    ])
    .unwrap();
    manifest.set_cspace_layout(&layout);
    let init_muts = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e_ch,
                rights: EpRights::Recv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: e_ch,
                rights: EpRights::Send,
            }),
        },
    ];
    rt.create_process_shell(
        CreateProcessShellSpec {
            pid: p,
            epoch: ep(1),
            domain: root_dom,
            priority: Priority::DEFAULT,
            caller: None,
            initial_mutations: &init_muts,
        },
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(
                root_dom,
                KernelCap::Endpoint {
                    ep: eh_ch,
                    rights: *rights,
                },
            )),
            _ => Err(CapError::InvalidGrantSpec),
        },
        &mut cap_reclaimer,
    )
    .unwrap();

    let image = [0x90u8; 64];
    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: 8,
        poll_quota_tsc: 0,
    };
    let req = ConstructRequest {
        pid: p,
        epoch: ep(1),
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let empty_cs = CSpace::new();
    let staged = stage_address_space_standalone(
        &req,
        None,
        (&mut *mapper, &alloc, rt.domains_mut()),
        (&empty_cs, None),
    )
    .unwrap();
    let published = staged
        .publish_into_memory(&mut *mapper, &alloc, rt.domains_mut())
        .unwrap();
    let exec = published.exec;
    let arena_cap = published.arena_capacity() as u32;
    {
        let mut mem_rec = PublishedMemReclaimer {
            mapper: &mut *mapper,
            alloc: &alloc,
            reclaimed_spaces: 0,
        };
        rt.commit_constructed_with(
            CommitConstructedSpec {
                pid: p,
                epoch: ep(1),
                exec,
                heap_region: Some(RegionId(1)),
                arena_capacity: arena_cap,
                is_rehydrated: false,
                cspace_layout: Some(layout),
                caller: None,
                mutations: &[],
                mem: published,
                ctx: (),
            },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut KernelReclaimers {
                cap: &mut cap_reclaimer,
                mem: &mut mem_rec,
                frames: Some(&alloc),
            },
        )
        .unwrap();
    }
    rt.activate_process(p, ep(1), e_ch).unwrap();
    let (dp, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(dp, p);

    // 1. Stackless EndpointSend reading directly from CorePollStack (straddling
    //    pages 0 and 1 of CorePollStack) succeeds cleanly when poll_stack is Some!
    let tx_va = VirtAddr(CORE_POLL_STACK_VA + FRAME_SIZE - 16);
    let tx_msg = b"HALOS-V06-POLL-STACK-STRADDLE-PAYLOAD!!";
    mapper
        .write_frame(ps_frames[0], FRAME_SIZE - 16, &tx_msg[..16])
        .unwrap();
    mapper
        .write_frame(ps_frames[1], 0, &tx_msg[16..])
        .unwrap();

    // Without poll_stack, CorePollStack VA MUST fail with InvalidVirtualAddress -> InvalidArgument.
    let err_no_ps = rt
        .send_user_va_message(
            p,
            ep(1),
            UserVaSendRequest {
                slot: CapSlot(2),
                tag: 0xAA,
                src_va: tx_va,
                src_len: tx_msg.len(),
                cap_transfer: None,
                core: 0,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: None,
            },
        )
        .unwrap_err();
    assert_eq!(err_no_ps.to_syscall_status(), SyscallStatus::InvalidArgument);

    // With active_ps, EndpointSend succeeds cleanly!
    let (send_out, _) = rt
        .send_user_va_message(
            p,
            ep(1),
            UserVaSendRequest {
                slot: CapSlot(2),
                tag: 0xAB,
                src_va: tx_va,
                src_len: tx_msg.len(),
                cap_transfer: None,
                core: 0,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: Some(&active_ps),
            },
        )
        .unwrap();
    assert_eq!(send_out, SendOutcome::Enqueued { queued_len: 1 });

    // Guard pages (lower, upper, and straddling top) MUST fail with InvalidArgument!
    for bad_va in [
        VirtAddr(CORE_POLL_GUARD_LOWER_VA + 0x100),
        VirtAddr(CORE_POLL_STACK_TOP_VA),
        VirtAddr(CORE_POLL_STACK_TOP_VA - 4),
    ] {
        let err_send = rt
            .send_user_va_message(
                p,
                ep(1),
                UserVaSendRequest {
                    slot: CapSlot(2),
                    tag: 0xAD,
                    src_va: bad_va,
                    src_len: 16,
                    cap_transfer: None,
                    core: 0,
                },
                UserIpcServices {
                    mapper: &mut *mapper,
                    frame_alloc: &alloc,
                    reclaimer: &mut cap_reclaimer,
                    poll_stack: Some(&active_ps),
                },
            )
            .unwrap_err();
        assert_eq!(err_send.to_syscall_status(), SyscallStatus::InvalidArgument);
    }

    // 2. Stackless RecvMode::NonBlocking EndpointRecv into CorePollStack succeeds!
    let rx_va = VirtAddr(CORE_POLL_STACK_VA + 2 * FRAME_SIZE + 64);
    let meta_va = VirtAddr(CORE_POLL_STACK_VA + 3 * FRAME_SIZE + 128);
    let UserRecvOutcome::Delivered(meta) = rt
        .park_on_recv_user_va(
            p,
            ep(1),
            UserVaRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::NonBlocking,
                dst_va: rx_va,
                dst_cap: 128,
                meta_va,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: Some(&active_ps),
            },
        )
        .unwrap()
    else {
        panic!("expected Delivered into CorePollStack");
    };
    assert_eq!(meta.tag, 0xAB);
    assert_eq!(meta.len as usize, tx_msg.len());
    let mut got_payload = [0u8; 64];
    mapper
        .read_frame(ps_frames[2], 64, &mut got_payload[..tx_msg.len()])
        .unwrap();
    assert_eq!(&got_payload[..tx_msg.len()], tx_msg);
    let mut got_meta_wire = [0u8; RECV_META_WIRE_SIZE];
    mapper
        .read_frame(ps_frames[3], 128, &mut got_meta_wire)
        .unwrap();
    let (decoded_meta, _) = RecvMeta::decode_from_slice(&got_meta_wire).unwrap();
    assert_eq!(decoded_meta.tag, 0xAB);
    assert_eq!(decoded_meta.len as usize, tx_msg.len());

    // Guard page on recv dst_va or meta_va fails with InvalidArgument.
    let err_rx_guard = rt
        .park_on_recv_user_va(
            p,
            ep(1),
            UserVaRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::NonBlocking,
                dst_va: VirtAddr(CORE_POLL_GUARD_LOWER_VA + 8),
                dst_cap: 16,
                meta_va,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: Some(&active_ps),
            },
        )
        .unwrap_err();
    assert_eq!(
        err_rx_guard.to_syscall_status(),
        SyscallStatus::InvalidArgument
    );

    // 3. Blocking EndpointRecv with a buffer inside CorePollStack MUST fail closed
    //    via try_into_parked() -> MemError::CorePollStackCannotPark -> InvalidArgument!
    let err_block_dst = rt
        .park_on_recv_user_va(
            p,
            ep(1),
            UserVaRecvRequest {
                slot: CapSlot(1),
                mode: RecvMode::Blocking,
                dst_va: rx_va,
                dst_cap: 128,
                meta_va,
            },
            UserIpcServices {
                mapper: &mut *mapper,
                frame_alloc: &alloc,
                reclaimer: &mut cap_reclaimer,
                poll_stack: Some(&active_ps),
            },
        )
        .unwrap_err();
    assert_eq!(err_block_dst, IpcError::Mem(MemError::CorePollStackCannotPark));
    assert_eq!(
        err_block_dst.to_syscall_status(),
        SyscallStatus::InvalidArgument
    );
    assert_eq!(rt.verify_invariants(), Ok(()));

    // Teardown all process + poll-stack frames cleanly.
    let mut mem_rec = PublishedMemReclaimer {
        mapper: &mut *mapper,
        alloc: &alloc,
        reclaimed_spaces: 0,
    };
    rt.drain_all_for_teardown_with(&mut KernelReclaimers {
        cap: &mut cap_reclaimer,
        mem: &mut mem_rec,
        frames: Some(&alloc),
    });
    for f in owned_ps {
        alloc.free_frame(f, FrameState::UserRam);
    }
    assert_eq!(alloc.free_frame_count(), TOTAL_FRAMES);
}
