//! Comprehensive HALOS v0.6-M2 tests for `halos-ipc` (`QA-013`, `QA-014`):
//! - Clean 512 B Tier-A inline + RAII 64 KiB Tier-B (`OwnedIpcPayload::TierBBulk`)
//!   with per-endpoint bulk frame quotas, `HoL` discard reclamation, `close_endpoint`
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
    devices: usize,
    io_queues: usize,
    traces: usize,
    mounts: usize,
    shutdowns: usize,
}

impl CapReclaimer for CountingReclaimer {
    fn reclaim_device_io(
        &mut self,
        _bdf: PciBdf,
        _iommu_domain: DomainId,
        _grant_epoch: Epoch,
        _rights: IoClass,
    ) {
        self.devices += 1;
    }
    fn reclaim_io_queue(
        &mut self,
        _bdf: PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        _grant_epoch: Epoch,
    ) {
        self.io_queues += 1;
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
        self.traces += 1;
    }
    fn reclaim_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _rights: MountRights,
    ) {
        self.mounts += 1;
    }
    fn reclaim_shutdown(&mut self) {
        self.shutdowns += 1;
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
    let Some(p) = ProcessId::new(n) else { panic!("pid"); };
    p
}
fn dom_id(n: u64) -> DomainId {
    let Some(d) = DomainId::new(n) else { panic!("dom_id"); };
    d
}
fn ep_id(n: u64) -> EndpointId {
    let Some(e) = EndpointId::new(n) else { panic!("ep_id"); };
    e
}
fn ep(n: u64) -> Epoch {
    let Some(e) = Epoch::new(n) else { panic!("ep"); };
    e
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
    assert!(m
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .is_ok());
    m.stack = StackRequest {
        size: u64::from(stack_pages) * (FRAME_SIZE as u64),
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
    assert!(m
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .is_ok());
    m
}

struct PublishedMemReclaimer<'a, const FRAMES: usize, const MAPS: usize> {
    mapper: &'a mut SoftwarePageMapper<FRAMES, MAPS>,
    alloc: &'a FrameAllocator,
    reclaimed_spaces: usize,
}

impl<const FRAMES: usize, const MAPS: usize>
    MemReclaimer<ProcessMemory<SoftwarePublishedRoot<MAPS>>>
    for PublishedMemReclaimer<'_, FRAMES, MAPS>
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
    assert!(rt
        .create_process_shell(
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
        .is_ok());
    assert!(rt
        .commit_constructed(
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
        .is_ok());
    assert!(rt
        .activate_process_with_priority(p, epoch, entry_ep, prio)
        .is_ok());
}

fn verify_tier_b_fifo_recv(
    rt: &mut KernelRuntime<(), ()>,
    mapper: &SoftwarePageMapper<48, 16>,
    alloc: &FrameAllocator,
    reclaimer: &mut CountingReclaimer,
    expected: (&[u8], &[u8], &[u8]),
    initial_free: usize,
) {
    let (inline_data, small_bulk, large_bulk) = expected;
    assert!(rt.yield_running(pid(1), ep(1)).is_ok());
    let Some((p_r, _, _, _)) = rt.dispatch_next() else { panic!("dispatch p2"); };
    assert_eq!(p_r, pid(2));

    let Ok(RecvOutcome::Message(msg_inline)) = rt.park_on_recv_with(
        pid(2),
        ep(1),
        ParkRecvRequest {
            slot: CapSlot(1),
            mode: RecvMode::NonBlocking,
            dst_cap: MAX_MSG_BYTES,
            dst_payload: None,
            dst_meta: None,
        },
        reclaimer,
        Some(alloc),
    ) else {
        panic!("expected 512B inline message");
    };
    assert_eq!(msg_inline.tag(), 0xA512);
    assert_eq!(msg_inline.payload(), inline_data);
    assert_eq!(msg_inline.payload.reclaim(Some(alloc)), 0);

    let Ok(RecvOutcome::Message(msg_small_bulk)) = rt.park_on_recv_with(
        pid(2),
        ep(1),
        ParkRecvRequest {
            slot: CapSlot(1),
            mode: RecvMode::NonBlocking,
            dst_cap: MAX_BULK_BYTES,
            dst_payload: None,
            dst_meta: None,
        },
        reclaimer,
        Some(alloc),
    ) else {
        panic!("expected 513B bulk message");
    };
    assert_eq!(msg_small_bulk.tag(), 0xB513);
    assert_eq!(msg_small_bulk.meta.flags, RecvFlags::TIER_B_BULK);
    let mut rx_small_buf = vec![0u8; 513];
    assert_eq!(msg_small_bulk.payload.copy_into_slice(mapper, &mut rx_small_buf), Ok(513));
    assert_eq!(rx_small_buf.as_slice(), small_bulk);
    assert_eq!(msg_small_bulk.payload.reclaim(Some(alloc)), 1);

    let Ok(RecvOutcome::Message(msg_large_bulk)) = rt.park_on_recv_with(
        pid(2),
        ep(1),
        ParkRecvRequest {
            slot: CapSlot(1),
            mode: RecvMode::NonBlocking,
            dst_cap: MAX_BULK_BYTES,
            dst_payload: None,
            dst_meta: None,
        },
        reclaimer,
        Some(alloc),
    ) else {
        panic!("expected 64KiB bulk message");
    };
    assert_eq!(msg_large_bulk.tag(), 0xB640);
    assert_eq!(msg_large_bulk.len(), MAX_BULK_BYTES);
    let mut rx_large_buf = vec![0u8; MAX_BULK_BYTES];
    assert_eq!(
        msg_large_bulk.payload.copy_into_slice(mapper, &mut rx_large_buf),
        Ok(MAX_BULK_BYTES)
    );
    assert_eq!(rx_large_buf.as_slice(), large_bulk);
    assert_eq!(msg_large_bulk.payload.reclaim(Some(alloc)), MAX_BULK_FRAMES);
    assert_eq!(alloc.free_frame_count(), initial_free);
}

fn verify_tier_b_poison_and_close_reclaim(
    rt: &mut KernelRuntime<(), ()>,
    mapper: &mut SoftwarePageMapper<48, 16>,
    alloc: &FrameAllocator,
    reclaimer: &mut CountingReclaimer,
    scope: (DomainHandle, EndpointId),
    payloads: (&[u8], &[u8]),
    initial_free: usize,
) {
    let (sub_dom, e1) = scope;
    let (small_bulk, large_bulk) = payloads;
    let Some(bdf) = PciBdf::new(0, 0, 1, 0) else { panic!("bdf"); };
    assert!(rt
        .rebind_capabilities(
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
            |_, _| Ok(CSpaceSlotEntry::new(
                sub_dom,
                KernelCap::DeviceIo {
                    grant: OwnedDeviceGrant::mint(bdf, dom_id(2), Epoch::INITIAL),
                    rights: IoClass::MMIO,
                },
            )),
            reclaimer,
        )
        .is_ok());
    let Ok(payload_poison) = OwnedIpcPayload::stage_bulk_from_bytes(alloc, 0, mapper, small_bulk)
    else {
        panic!("stage poison");
    };
    assert!(rt
        .send_owned_message(
            pid(2),
            ep(1),
            OwnedSendRequest {
                slot: CapSlot(1),
                tag: 0xDEAD,
                payload: payload_poison,
                cap_transfer: Some(CapTransfer {
                    src_slot: CapSlot(3),
                    mode: CapTransferMode::Move { dst_slot: CapSlot(4) },
                    attenuate_rights: RightsAttenuation::Keep,
                }),
            },
            reclaimer,
            Some(alloc),
        )
        .is_ok());
    assert_eq!(alloc.free_frame_count(), initial_free - 1);

    let mut revoked = [None; MAX_DOMAINS];
    let mut noop_mem = NoopMemReclaimer;
    assert!(rt
        .revoke_domain_subtree_with(
            sub_dom,
            &mut revoked,
            &mut KernelReclaimers {
                cap: reclaimer,
                mem: &mut noop_mem,
                frames: Some(alloc),
            },
        )
        .is_ok());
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
            reclaimer,
            Some(alloc),
        ),
        Err(IpcError::Cap(CapError::DomainRevoked))
    );
    assert_eq!(reclaimer.devices, 1);
    assert_eq!(alloc.free_frame_count(), initial_free);

    let Ok(payload_close) = OwnedIpcPayload::stage_bulk_from_bytes(alloc, 0, mapper, large_bulk)
    else {
        panic!("stage close");
    };
    let close_req = OwnedSendRequest { slot: CapSlot(1), tag: 0xC105, payload: payload_close, cap_transfer: None };
    assert!(rt.send_owned_message(pid(2), ep(1), close_req, reclaimer, Some(alloc)).is_ok());
    assert_eq!(alloc.free_frame_count(), initial_free - MAX_BULK_FRAMES);
    assert!(rt.close_endpoint_with(e1, reclaimer, Some(alloc)).is_ok());
    assert_eq!(alloc.free_frame_count(), initial_free);
}

fn stage_and_enqueue_tier_b_samples(
    rt: &mut KernelRuntime<(), ()>,
    mapper: &mut SoftwarePageMapper<48, 16>,
    alloc: &FrameAllocator,
    reclaimer: &mut CountingReclaimer,
    initial_free: usize,
) -> (Vec<u8>, Vec<u8>) {
    let small_bulk_data: Vec<u8> = (0usize..513)
        .map(|i| ((i * 13 + 5) & 0xFF).to_le_bytes()[0])
        .collect();
    let Ok(small_bulk_payload) =
        OwnedIpcPayload::stage_bulk_from_bytes(alloc, 0, mapper, &small_bulk_data)
    else {
        panic!("stage small bulk");
    };
    assert_eq!(small_bulk_payload.frame_count(), 1);
    assert_eq!(alloc.free_frame_count(), initial_free - 1);
    let Ok((small_bulk_out, _)) = rt.send_owned_message(
        pid(1),
        ep(1),
        OwnedSendRequest { slot: CapSlot(1), tag: 0xB513, payload: small_bulk_payload, cap_transfer: None },
        reclaimer,
        Some(alloc),
    ) else {
        panic!("send small bulk");
    };
    assert_eq!(small_bulk_out, SendOutcome::Enqueued { queued_len: 2 });

    let large_bulk_data: Vec<u8> = (0..MAX_BULK_BYTES)
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF).to_le_bytes()[0])
        .collect();
    let Ok(large_bulk_payload) =
        OwnedIpcPayload::stage_bulk_from_bytes(alloc, 0, mapper, &large_bulk_data)
    else {
        panic!("stage large bulk");
    };
    let Ok(max_frames_u32) = u32::try_from(MAX_BULK_FRAMES) else { panic!("max_frames"); };
    assert_eq!(large_bulk_payload.frame_count(), max_frames_u32);
    assert_eq!(alloc.free_frame_count(), initial_free - 1 - MAX_BULK_FRAMES);
    let Ok((large_bulk_out, _)) = rt.send_owned_message(
        pid(1),
        ep(1),
        OwnedSendRequest { slot: CapSlot(1), tag: 0xB640, payload: large_bulk_payload, cap_transfer: None },
        reclaimer,
        Some(alloc),
    ) else {
        panic!("send large bulk");
    };
    assert_eq!(large_bulk_out, SendOutcome::Enqueued { queued_len: 3 });

    assert_eq!(DEFAULT_ENDPOINT_BULK_QUOTA, 32);
    let Ok(payload_over) =
        OwnedIpcPayload::stage_bulk_from_bytes(alloc, 0, mapper, &large_bulk_data)
    else {
        panic!("stage over");
    };
    assert_eq!(
        rt.send_owned_message(
            pid(1),
            ep(1),
            OwnedSendRequest { slot: CapSlot(1), tag: 0xBAD0, payload: payload_over, cap_transfer: None },
            reclaimer,
            Some(alloc),
        ),
        Err(IpcError::BulkQuotaExceeded)
    );
    assert_eq!(alloc.free_frame_count(), initial_free - 1 - MAX_BULK_FRAMES);
    (small_bulk_data, large_bulk_data)
}

#[test]
fn tier_a_full_512b_and_tier_b_64kib_raii_quota_and_reclaim() {
    const TOTAL_FRAMES: usize = 48;
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; TOTAL_FRAMES] =
        [const { FrameMeta::new(FrameState::Free) }; TOTAL_FRAMES];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> =
        std::sync::Mutex::new(KernelRuntime::EMPTY);

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper: Box<SoftwarePageMapper<TOTAL_FRAMES, 16>> = Box::new(SoftwarePageMapper::new());
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = CountingReclaimer::default();
    let initial_free = alloc.free_frame_count();
    assert_eq!(initial_free, TOTAL_FRAMES);

    let root_dom = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let sub_dom = rt.create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let e1 = ep_id(1);
    let eh1 = rt.create_endpoint(e1, root_dom, ep(1)).unwrap();

    let inline_512: Vec<u8> = (0..MAX_MSG_BYTES)
        .map(|i| ((i * 7 + 3) & 0xFF).to_le_bytes()[0])
        .collect();
    let p_inline = OwnedIpcPayload::new_inline(&inline_512).unwrap();
    assert_eq!(p_inline.len(), MAX_MSG_BYTES);
    assert_eq!(p_inline.tier_flag(), RecvFlags::TIER_A_INLINE);
    assert_eq!(p_inline.inline_bytes(), Some(inline_512.as_slice()));
    assert_eq!(OwnedIpcPayload::new_inline(&[0u8; MAX_MSG_BYTES + 1]), Err(IpcError::MessageTooLarge));

    let muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e1, rights: EpRights::SendRecv }),
    }];
    for p in [pid(1), pid(2)] {
        spawn_simple_stackful(
            &mut rt,
            (p, ep(1)),
            root_dom,
            (e1, Priority::DEFAULT),
            &muts,
            |_, _| Ok(CSpaceSlotEntry::new(root_dom, KernelCap::Endpoint { ep: eh1, rights: EpRights::SendRecv })),
            &mut reclaimer,
        );
    }

    let (p_s, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_s, pid(1));
    let (out_a, _) = rt
        .send_message(
            pid(1),
            ep(1),
            SendRequest { slot: CapSlot(1), tag: 0xA512, payload: &inline_512, cap_transfer: None },
            &mut reclaimer,
        )
        .unwrap();
    assert_eq!(out_a, SendOutcome::Enqueued { queued_len: 1 });
    assert_eq!(alloc.free_frame_count(), initial_free);

    let (small_bulk_data, large_bulk_data) =
        stage_and_enqueue_tier_b_samples(&mut rt, &mut mapper, &alloc, &mut reclaimer, initial_free);

    verify_tier_b_fifo_recv(
        &mut rt,
        &mapper,
        &alloc,
        &mut reclaimer,
        (&inline_512, &small_bulk_data, &large_bulk_data),
        initial_free,
    );
    verify_tier_b_poison_and_close_reclaim(
        &mut rt,
        &mut mapper,
        &alloc,
        &mut reclaimer,
        (sub_dom, e1),
        (&small_bulk_data, &large_bulk_data),
        initial_free,
    );

    let mut noop_mem = NoopMemReclaimer;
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

fn stage_publish_mem<const FRAMES: usize, const MAPS: usize>(
    rt: &mut KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>,
    mapper: &mut SoftwarePageMapper<FRAMES, MAPS>,
    alloc: &FrameAllocator,
    proc_spec: (ProcessId, DomainHandle, &ManifestBuf, ResourceBudget, &[u8], bool),
) -> ProcessMemory<SoftwarePublishedRoot<MAPS>> {
    let (p, dom, manifest, budget, image_bytes, allow_sysv) = proc_spec;
    let empty_cs = CSpace::new();
    let req = ConstructRequest {
        pid: p,
        epoch: ep(1),
        target_domain: dom,
        grant_domain: dom,
        manifest,
        budget,
        image_bytes,
        install_mutations: &[],
        allow_systemv_amd64: allow_sysv,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let Ok(staged) = stage_address_space_standalone(
        &req,
        None,
        (mapper, alloc, rt.domains_mut()),
        (&empty_cs, None),
    ) else {
        panic!("stage_address_space_standalone failed");
    };
    let Ok(published) = staged.publish_into_memory(mapper, alloc, rt.domains_mut()) else {
        panic!("publish_into_memory failed");
    };
    published
}

fn commit_published_proc<const FRAMES: usize, const MAPS: usize>(
    rt: &mut KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>,
    mapper: &mut SoftwarePageMapper<FRAMES, MAPS>,
    alloc: &FrameAllocator,
    cap_reclaimer: &mut CountingReclaimer,
    p: ProcessId,
    cspace_layout: Option<&CSpaceLayout>,
    published: ProcessMemory<SoftwarePublishedRoot<MAPS>>,
) -> Result<(), IpcError> {
    let exec = published.exec;
    let arena_capacity = u32::try_from(published.arena_capacity()).unwrap_or(u32::MAX);
    let mut mem_rec = PublishedMemReclaimer {
        mapper,
        alloc,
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
            cspace_layout: cspace_layout.copied(),
            caller: None,
            mutations: &[],
            mem: published,
            ctx: (),
        },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut KernelReclaimers {
            cap: cap_reclaimer,
            mem: &mut mem_rec,
            frames: Some(alloc),
        },
    )
}

fn verify_direct_rendezvous_phase_a<const FRAMES: usize, const MAPS: usize>(
    rt: &mut KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>,
    mapper: &mut SoftwarePageMapper<FRAMES, MAPS>,
    alloc: &FrameAllocator,
    cap_reclaimer: &mut CountingReclaimer,
    vas: (VirtAddr, VirtAddr, VirtAddr),
    pattern_64k: &[u8],
) {
    let (rx_buf_va, rx_meta_va, tx_buf_va) = vas;
    let Some((p_rx, _, _, _)) = rt.dispatch_next() else { panic!("dispatch rx"); };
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
            UserIpcServices { mapper, frame_alloc: alloc, reclaimer: cap_reclaimer, poll_stack: None },
        ),
        Ok(UserRecvOutcome::Parked)
    );

    let Some((p_tx, _, _, _)) = rt.dispatch_next() else { panic!("dispatch tx"); };
    assert_eq!(p_tx, pid(2));
    let free_before_rv = alloc.free_frame_count();
    let Ok((rv_out, rv_woken)) = rt.send_user_va_message(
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
        &mut UserIpcServices { mapper, frame_alloc: alloc, reclaimer: cap_reclaimer, poll_stack: None },
    ) else {
        panic!("direct rendezvous send");
    };
    let bulk_len_u32 = u32::try_from(MAX_BULK_BYTES).unwrap_or(u32::MAX);
    assert_eq!(alloc.free_frame_count(), free_before_rv);
    assert_eq!(
        rv_out,
        SendOutcome::DeliveredToWaiter {
            woken_pid: pid(1),
            woken_epoch: ep(1),
            bytes_len: bulk_len_u32,
            msg: None,
        }
    );
    assert_eq!(rv_woken.len(), 1);
    assert_eq!(
        rv_woken.get(0).map(|w| w.reason),
        Some(WakeReason::RecvDelivered { bytes_len: bulk_len_u32 })
    );

    let Some(rx_mem) = rt.processes().get(pid(1)).and_then(|s| s.body()).map(|b| &b.mem) else {
        panic!("rx_mem");
    };
    let Ok(rx_read) = rx_mem.validate_user_read(mapper, rx_buf_va, MAX_BULK_BYTES) else {
        panic!("validate rx");
    };
    let mut got = vec![0u8; MAX_BULK_BYTES];
    assert!(rx_read.copy_to_slice(mapper, &mut got).is_ok());
    assert_eq!(got.as_slice(), pattern_64k);

    let Ok(meta_read) = rx_mem.validate_user_read(mapper, rx_meta_va, RECV_META_WIRE_SIZE) else {
        panic!("validate meta");
    };
    let mut wire = [0u8; RECV_META_WIRE_SIZE];
    assert!(meta_read.copy_to_slice(mapper, &mut wire).is_ok());
    let Ok((meta, _)) = RecvMeta::decode_from_slice(&wire) else { panic!("decode meta"); };
    assert_eq!(meta.sender_pid, pid(2));
    assert_eq!(meta.sender_domain, dom_id(1));
    assert_eq!(meta.sender_epoch, ep(1));
    assert_eq!(meta.tag, 0x6464);
    assert_eq!(meta.len, bulk_len_u32);
    assert_eq!(meta.flags, RecvFlags::TIER_B_BULK);
    assert_eq!(meta.leased_cap_slot, RECV_NO_LEASED_SLOT);
}

fn verify_undersized_parked_recv_phase_b<const FRAMES: usize, const MAPS: usize>(
    rt: &mut KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>,
    mapper: &mut SoftwarePageMapper<FRAMES, MAPS>,
    alloc: &FrameAllocator,
    cap_reclaimer: &mut CountingReclaimer,
    vas: (VirtAddr, VirtAddr, VirtAddr),
    pattern_64k: &[u8],
) {
    let (rx_buf_va, rx_meta_va, tx_buf_va) = vas;
    let free_before_rv = alloc.free_frame_count();
    assert!(rt.yield_running(pid(2), ep(1)).is_ok());
    let Some((p_rx2, _, _, _)) = rt.dispatch_next() else { panic!("dispatch rx2"); };
    assert_eq!(p_rx2, pid(1));

    assert_eq!(
        rt.park_on_recv_user_va(
            pid(1),
            ep(1),
            UserVaRecvRequest { slot: CapSlot(1), mode: RecvMode::Blocking, dst_va: rx_buf_va, dst_cap: 256, meta_va: rx_meta_va },
            UserIpcServices { mapper, frame_alloc: alloc, reclaimer: cap_reclaimer, poll_stack: None },
        ),
        Ok(UserRecvOutcome::Parked)
    );

    let Some((sender_pid, _, _, _)) = rt.dispatch_next() else { panic!("dispatch tx2"); };
    assert_eq!(sender_pid, pid(2));
    let Ok((under_out, under_woken)) = rt.send_user_va_message(
        pid(2),
        ep(1),
        UserVaSendRequest {
            slot: CapSlot(1),
            tag: 0x0600,
            src_va: tx_buf_va,
            src_len: 600,
            cap_transfer: Some(CapTransfer {
                src_slot: CapSlot(3),
                mode: CapTransferMode::Move { dst_slot: CapSlot(5) },
                attenuate_rights: RightsAttenuation::Keep,
            }),
            core: 0,
        },
        &mut UserIpcServices { mapper, frame_alloc: alloc, reclaimer: cap_reclaimer, poll_stack: None },
    ) else {
        panic!("undersized send");
    };
    assert_eq!(under_out, SendOutcome::Enqueued { queued_len: 1 });
    assert_eq!(alloc.free_frame_count(), free_before_rv - 1);
    assert_eq!(under_woken.len(), 1);
    assert_eq!(
        under_woken.get(0).map(|w| w.reason),
        Some(WakeReason::RecvCapacityExceeded { required_len: 600 })
    );

    let Some(rx_mem) = rt.processes().get(pid(1)).and_then(|s| s.body()).map(|b| &b.mem) else {
        panic!("rx_mem");
    };
    let Ok(meta_read) = rx_mem.validate_user_read(mapper, rx_meta_va, RECV_META_WIRE_SIZE) else {
        panic!("meta_read");
    };
    let mut wire = [0u8; RECV_META_WIRE_SIZE];
    assert!(meta_read.copy_to_slice(mapper, &mut wire).is_ok());
    let Ok((meta, _)) = RecvMeta::decode_from_slice(&wire) else { panic!("decode"); };
    assert_eq!(meta.len, 600);
    assert_eq!(meta.leased_cap_slot, RECV_NO_LEASED_SLOT);
    assert!(!meta.flags.contains(RecvFlags::LEASE_ATTACHED));

    assert!(rt.yield_running(pid(2), ep(1)).is_ok());
    let Some((p_rx3, _, _, _)) = rt.dispatch_next() else { panic!("dispatch rx3"); };
    assert_eq!(p_rx3, pid(1));
    let Ok(UserRecvOutcome::CapacityExceeded(cap_meta)) = rt.park_on_recv_user_va(
        pid(1),
        ep(1),
        UserVaRecvRequest { slot: CapSlot(1), mode: RecvMode::NonBlocking, dst_va: rx_buf_va, dst_cap: 300, meta_va: rx_meta_va },
        UserIpcServices { mapper, frame_alloc: alloc, reclaimer: cap_reclaimer, poll_stack: None },
    ) else {
        panic!("expected CapacityExceeded on 300B retry");
    };
    assert_eq!(cap_meta.len, 600);
    assert_eq!(cap_meta.leased_cap_slot, RECV_NO_LEASED_SLOT);
    assert_eq!(alloc.free_frame_count(), free_before_rv - 1);

    let Ok(UserRecvOutcome::Delivered(ok_meta)) = rt.park_on_recv_user_va(
        pid(1),
        ep(1),
        UserVaRecvRequest { slot: CapSlot(1), mode: RecvMode::NonBlocking, dst_va: rx_buf_va, dst_cap: 1024, meta_va: rx_meta_va },
        UserIpcServices { mapper, frame_alloc: alloc, reclaimer: cap_reclaimer, poll_stack: None },
    ) else {
        panic!("expected Delivered on 1024B retry");
    };
    assert_eq!(ok_meta.len, 600);
    assert_eq!(ok_meta.leased_cap_slot, 5);
    assert_eq!(alloc.free_frame_count(), free_before_rv);
    assert!(rt.cspace(pid(1), ep(1)).and_then(|c| c.get_raw(CapSlot(5)).map_err(IpcError::Cap)).is_ok());

    let Some(rx_mem) = rt.processes().get(pid(1)).and_then(|s| s.body()).map(|b| &b.mem) else {
        panic!("rx_mem");
    };
    let Ok(rx_read) = rx_mem.validate_user_read(mapper, rx_buf_va, 600) else { panic!("rx_read"); };
    let mut got = [0u8; 600];
    assert!(rx_read.copy_to_slice(mapper, &mut got).is_ok());
    assert_eq!(&got[..], &pattern_64k[..600]);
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
        std::sync::Mutex::new(KernelRuntime::EMPTY);

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper = MAPPER.lock().unwrap();
    let mut rt = RT.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();
    let initial_free = alloc.free_frame_count();
    let root_dom = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let chan_ep = ep_id(10);
    let chan_handle = rt.create_endpoint(chan_ep, root_dom, ep(1)).unwrap();

    let budget = ResourceBudget {
        arena_bytes: (20 * FRAME_SIZE) as u64,
        stack_bytes: (4 * FRAME_SIZE) as u64,
        max_regions: 16,
        poll_quota_tsc: 0,
    };
    let image = [0x90u8; 64];

    let mut build_proc = |p: ProcessId, rights: EpRights, extra_dev: Option<PciBdf>| -> VirtAddr {
        let mut muts = [
            SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: chan_ep, rights }) },
            SlotMutation { target_slot: CapSlot(3), op: SlotOp::Revoke },
        ];
        let mut_len = if let Some(bdf) = extra_dev {
            muts[1] = SlotMutation {
                target_slot: CapSlot(3),
                op: SlotOp::Replace(CapGrantSpec::MintDeviceIo { bdf, iommu_domain: dom_id(1), rights: IoClass::MMIO }),
            };
            2
        } else {
            1
        };
        rt.create_process_shell(
            CreateProcessShellSpec { pid: p, epoch: ep(1), domain: root_dom, priority: Priority::DEFAULT, caller: None, initial_mutations: &muts[..mut_len] },
            |spec, _| match spec {
                CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(root_dom, KernelCap::Endpoint { ep: chan_handle, rights: *rights })),
                CapGrantSpec::MintDeviceIo { bdf, iommu_domain, rights } => Ok(CSpaceSlotEntry::new(
                    root_dom,
                    KernelCap::DeviceIo { grant: OwnedDeviceGrant::mint(*bdf, *iommu_domain, Epoch::INITIAL), rights: *rights },
                )),
                _ => Err(CapError::InvalidGrantSpec),
            },
            &mut cap_reclaimer,
        )
        .unwrap();
        let manifest = stackful_manifest(p, ep(1), 2);
        let published_mem = stage_publish_mem(&mut rt, &mut mapper, &alloc, (p, root_dom, &manifest, budget, &image, true));
        assert_eq!(mapper.staging_shootdowns(), 0);
        assert_eq!(mapper.published_shootdowns(), 0);
        let heap_base = published_mem.heap_range.start;
        commit_published_proc(&mut rt, &mut mapper, &alloc, &mut cap_reclaimer, p, None, published_mem).unwrap();
        rt.activate_process_with_priority(p, ep(1), chan_ep, Priority::DEFAULT).unwrap();
        heap_base
    };

    let rx_heap = build_proc(pid(1), EpRights::Recv, None);
    let tx_heap = build_proc(pid(2), EpRights::Send, Some(PciBdf::new(0, 0, 4, 0).unwrap()));
    let rx_buf_va = VirtAddr(rx_heap.as_usize() + 0x1217);
    let rx_meta_va = VirtAddr(rx_heap.as_usize() + 19 * FRAME_SIZE);
    let tx_buf_va = VirtAddr(tx_heap.as_usize() + 0x13A9);

    let pattern_64k: Vec<u8> = (0..MAX_BULK_BYTES)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5) ^ 0x5A) & 0xFF).to_le_bytes()[0])
        .collect();
    {
        let tx_mem = &rt.processes().get(pid(2)).unwrap().body().unwrap().mem;
        let tx_mut = tx_mem.validate_user_write(&*mapper, tx_buf_va, MAX_BULK_BYTES).unwrap();
        assert_eq!(tx_mut.chunk_count(), 17);
        tx_mut.copy_from_slice(&mut *mapper, &pattern_64k).unwrap();
    }

    verify_direct_rendezvous_phase_a(&mut rt, &mut mapper, &alloc, &mut cap_reclaimer, (rx_buf_va, rx_meta_va, tx_buf_va), &pattern_64k);
    verify_undersized_parked_recv_phase_b(&mut rt, &mut mapper, &alloc, &mut cap_reclaimer, (rx_buf_va, rx_meta_va, tx_buf_va), &pattern_64k);

    assert_eq!(rt.verify_invariants(), Ok(()));
    let mut mem_rec = PublishedMemReclaimer { mapper: &mut *mapper, alloc: &alloc, reclaimed_spaces: 0 };
    rt.drain_all_for_teardown_with(&mut KernelReclaimers { cap: &mut cap_reclaimer, mem: &mut mem_rec, frames: Some(&alloc) });
    assert_eq!(mem_rec.reclaimed_spaces, 2);
    assert_eq!(cap_reclaimer.devices, 1);
    assert_eq!(alloc.free_frame_count(), initial_free);
}

fn setup_endpoint_wait_fixture(
    rt: &mut KernelRuntime<(), ()>,
    reclaimer: &mut CountingReclaimer,
) -> (DomainHandle, EndpointId, EndpointId) {
    let Ok(root_dom) = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT) else { panic!("root"); };
    let Ok(sub_dom) = rt.create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT) else { panic!("sub"); };
    let Ok(other_dom) = rt.create_child_domain(root_dom, dom_id(3), DomainPolicy::SENTINEL_CORE_ROOT) else { panic!("other"); };
    let (e1, e2, closed_ep, other_ep) = (ep_id(1), ep_id(2), ep_id(3), ep_id(4));
    let Ok(eh1) = rt.create_endpoint(e1, root_dom, ep(1)) else { panic!("e1"); };
    let Ok(eh2) = rt.create_endpoint(e2, root_dom, ep(1)) else { panic!("e2"); };
    let Ok(closed_handle) = rt.create_endpoint(closed_ep, root_dom, ep(1)) else { panic!("e_closed"); };
    let Ok(other_handle) = rt.create_endpoint(other_ep, other_dom, ep(1)) else { panic!("e_other"); };

    let waiter_muts = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e1, rights: EpRights::Recv }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e2, rights: EpRights::Recv }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: closed_ep, rights: EpRights::Recv }) },
        SlotMutation { target_slot: CapSlot(4), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e1, rights: EpRights::Send }) },
        SlotMutation { target_slot: CapSlot(5), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e1, rights: EpRights::Recv }) },
        SlotMutation { target_slot: CapSlot(6), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: other_ep, rights: EpRights::Recv }) },
    ];
    let mut slot_idx = 0usize;
    let (Some(p5), Some(p10), Some(p2)) = (Priority::new(5), Priority::new(10), Priority::new(2)) else { panic!("prios"); };
    spawn_simple_stackful(
        rt,
        (pid(1), ep(1)),
        root_dom,
        (e1, p5),
        &waiter_muts,
        |spec, _| {
            slot_idx += 1;
            let CapGrantSpec::MintEndpoint { endpoint, rights } = *spec else { return Err(CapError::InvalidGrantSpec); };
            let (eh, grant_dom) = if slot_idx == 5 { (eh1, sub_dom) }
                else if endpoint == e1 { (eh1, root_dom) }
                else if endpoint == e2 { (eh2, root_dom) }
                else if endpoint == closed_ep { (closed_handle, root_dom) }
                else { (other_handle, root_dom) };
            Ok(CSpaceSlotEntry::new(grant_dom, KernelCap::Endpoint { ep: eh, rights }))
        },
        reclaimer,
    );

    let sender_muts = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e1, rights: EpRights::Send }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e2, rights: EpRights::Send }) },
    ];
    spawn_simple_stackful(
        rt,
        (pid(2), ep(1)),
        root_dom,
        (e1, p10),
        &sender_muts,
        |spec, _| {
            let CapGrantSpec::MintEndpoint { endpoint, rights } = *spec else { return Err(CapError::InvalidGrantSpec); };
            let eh = if endpoint == e1 { eh1 } else { eh2 };
            Ok(CSpaceSlotEntry::new(root_dom, KernelCap::Endpoint { ep: eh, rights }))
        },
        reclaimer,
    );

    let sl_exec = ExecState::Stackless(ExecFrameMeta {
        schema_hash: [0x42; 32],
        frame_bytes: 128,
        resume_state: 0,
        arena_bump_off: 0,
        poll_entry: VirtAddr(0x0040_1000),
        frame_va: VirtAddr(0x4000_00A0),
    });
    assert!(rt.create_process_shell(
        CreateProcessShellSpec {
            pid: pid(3), epoch: ep(1), domain: root_dom, priority: Priority::DEFAULT, caller: None,
            initial_mutations: &[SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e1, rights: EpRights::Recv }) }],
        },
        |_, _| Ok(CSpaceSlotEntry::new(root_dom, KernelCap::Endpoint { ep: eh1, rights: EpRights::Recv })),
        reclaimer,
    ).is_ok());
    assert!(rt.commit_constructed(
        CommitConstructedSpec {
            pid: pid(3), epoch: ep(1), exec: sl_exec, heap_region: Some(RegionId(0)), arena_capacity: 4096,
            is_rehydrated: false, cspace_layout: None, caller: None, mutations: &[], mem: (), ctx: (),
        },
        |_, _| Err(CapError::InvalidGrantSpec),
        reclaimer,
    ).is_ok());
    assert!(rt.activate_process_with_priority(pid(3), ep(1), e1, p2).is_ok());
    (sub_dom, e1, closed_ep)
}

fn verify_endpoint_wait_errors(
    rt: &mut KernelRuntime<(), ()>,
    sub_dom: DomainHandle,
    reclaimer: &mut CountingReclaimer,
) {
    let Some((p_sl, _, _, _)) = rt.dispatch_next() else { panic!("p3"); };
    assert_eq!(p_sl, pid(3));
    assert_eq!(rt.endpoint_wait(pid(3), ep(1), 1u64 << 1, WaitTimeout::Finite { deadline_tsc: 100 }), Err(IpcError::InvalidStateTransition));
    assert_eq!(rt.endpoint_wait(pid(3), ep(1), 1u64 << 1, WaitTimeout::Infinite), Err(IpcError::InvalidStateTransition));
    assert_eq!(rt.endpoint_wait(pid(3), ep(1), 1u64 << 1, WaitTimeout::NonBlockingProbe), Ok(EndpointWaitOutcome::WouldBlock));
    assert_eq!(rt.poll_park_mask(pid(3), ep(1), 1u64 << 1), Ok(PollParkOutcome::Parked));
    assert!(rt.suspend_process(pid(3), ep(1)).is_ok());

    let Some((p_w, _, _, _)) = rt.dispatch_next() else { panic!("p1"); };
    assert_eq!(p_w, pid(1));
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), 0, WaitTimeout::NonBlockingProbe).map_err(|e| (e, e.to_syscall_status())), Err((IpcError::InvalidArgument, SyscallStatus::InvalidArgument)));
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), 1u64 << 10, WaitTimeout::NonBlockingProbe).map_err(|e| (e, e.to_syscall_status())), Err((IpcError::Cap(CapError::SlotEmpty), SyscallStatus::InvalidCapability)));
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), 1u64 << CAP_SLOT_HEAP.0, WaitTimeout::NonBlockingProbe).map_err(|e| (e, e.to_syscall_status())), Err((IpcError::Cap(CapError::KindMismatch), SyscallStatus::InvalidCapability)));
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), 1u64 << 4, WaitTimeout::NonBlockingProbe).map_err(|e| (e, e.to_syscall_status())), Err((IpcError::Cap(CapError::InvalidRights), SyscallStatus::InvalidCapability)));

    let mut revoked = [None; MAX_DOMAINS];
    assert!(rt.revoke_domain_subtree(sub_dom, &mut revoked, reclaimer).is_ok());
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), 1u64 << 5, WaitTimeout::NonBlockingProbe).map_err(|e| (e, e.to_syscall_status())), Err((IpcError::StaleEpoch, SyscallStatus::StaleEpoch)));
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), 1u64 << 6, WaitTimeout::NonBlockingProbe).map_err(|e| (e, e.to_syscall_status())), Err((IpcError::CrossDomainDenied, SyscallStatus::PermissionDenied)));
}

#[test]
fn endpoint_wait_full_qa014_contract() {
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> = std::sync::Mutex::new(KernelRuntime::EMPTY);
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = CountingReclaimer::default();
    let (sub_dom, e1, e_closed) = setup_endpoint_wait_fixture(&mut rt, &mut reclaimer);
    verify_endpoint_wait_errors(&mut rt, sub_dom, &mut reclaimer);

    let _closed_res = rt.close_endpoint(e_closed, &mut reclaimer).unwrap();
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), (1u64 << 1) | (1u64 << 3), WaitTimeout::Infinite), Ok(EndpointWaitOutcome::Ready(1u64 << 3)));
    let closed_recv_err = rt.park_on_recv(pid(1), ep(1), CapSlot(3), RecvMode::NonBlocking, &mut reclaimer).unwrap_err();
    assert_eq!((closed_recv_err, closed_recv_err.to_syscall_status()), (IpcError::EndpointClosed, SyscallStatus::NotFound));

    assert_eq!(rt.endpoint_wait(pid(1), ep(1), (1u64 << 1) | (1u64 << 2), WaitTimeout::NonBlockingProbe), Ok(EndpointWaitOutcome::WouldBlock));
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), (1u64 << 1) | (1u64 << 2), WaitTimeout::Infinite), Ok(EndpointWaitOutcome::Parked));
    assert_eq!(rt.processes().get(pid(1)).unwrap().summary_state(), ProcessState::ParkedWaitSet);

    let (p_s, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_s, pid(2));
    let (send_out, woken_send) = rt.send_message(
        pid(2), ep(1), SendRequest { slot: CapSlot(2), tag: 1, payload: b"ping-e2", cap_transfer: None }, &mut reclaimer,
    ).unwrap();
    assert_eq!(send_out, SendOutcome::Enqueued { queued_len: 1 });
    assert_eq!(woken_send.len(), 1);
    assert_eq!(woken_send.get(0).unwrap().pid, pid(1));
    assert_eq!(woken_send.get(0).unwrap().reason, WakeReason::EndpointWaitReady { ready_mask: 1u64 << 2 });

    rt.yield_running(pid(2), ep(1)).unwrap();
    let (p_w2, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_w2, pid(1));
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), (1u64 << 1) | (1u64 << 2), WaitTimeout::Infinite), Ok(EndpointWaitOutcome::Ready(1u64 << 2)));
    let RecvOutcome::Message(_) = rt.park_on_recv(pid(1), ep(1), CapSlot(2), RecvMode::NonBlocking, &mut reclaimer).unwrap() else {
        panic!("expected queued msg on slot 2");
    };

    assert_eq!(rt.endpoint_wait(pid(1), ep(1), (1u64 << 1) | (1u64 << 2), WaitTimeout::Finite { deadline_tsc: 1000 }), Ok(EndpointWaitOutcome::Parked));
    assert_eq!(rt.tick_deadlines(999).len(), 0);
    let timed = rt.tick_deadlines(1000);
    assert_eq!(timed.len(), 1);
    assert_eq!(timed.get(0).unwrap().pid, pid(1));
    assert_eq!(timed.get(0).unwrap().reason, WakeReason::EndpointWaitTimedOut);

    let (p_w3, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_w3, pid(1));
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), (1u64 << 1) | (1u64 << 2), WaitTimeout::Infinite), Ok(EndpointWaitOutcome::Parked));
    let (_, woken_close) = rt.close_endpoint(e1, &mut reclaimer).unwrap();
    assert_eq!(woken_close.len(), 1);
    assert_eq!(woken_close.get(0).unwrap().reason, WakeReason::EndpointWaitReady { ready_mask: 1u64 << 1 });

    let (p_w4, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_w4, pid(1));
    assert_eq!(rt.endpoint_wait(pid(1), ep(1), 1u64 << 2, WaitTimeout::Infinite), Ok(EndpointWaitOutcome::Parked));
    let (_, woken_rebind) = rt.rebind_capabilities(
        pid(1), ep(1), None, &[SlotMutation { target_slot: CapSlot(2), op: SlotOp::Revoke }], |_, _| Err(CapError::InvalidGrantSpec), &mut reclaimer,
    ).unwrap();
    assert_eq!(woken_rebind.len(), 1);
    assert_eq!(woken_rebind.get(0).unwrap().reason, WakeReason::EndpointWaitReady { ready_mask: 1u64 << 2 });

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
        std::sync::Mutex::new(KernelRuntime::EMPTY);

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper = MAPPER.lock().unwrap();
    let mut rt = RT.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();
    let initial_free = alloc.free_frame_count();
    let root_dom = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let child_dom = rt.create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let e = ep_id(1);
    let _ep_h = rt.create_endpoint(e, root_dom, ep(1)).unwrap();
    let image = [0xC3u8; 64];

    for (p_num, dom, stackless) in [(1u64, root_dom, true), (2u64, root_dom, false), (3u64, root_dom, false), (4u64, child_dom, false)] {
        let budget = ResourceBudget { arena_bytes: 16 * 1024, stack_bytes: if stackless { 0 } else { 8 * 1024 }, max_regions: 16, poll_quota_tsc: 0 };
        let p = pid(p_num);
        rt.create_process_shell(
            CreateProcessShellSpec { pid: p, epoch: ep(1), domain: dom, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
            |_, _| Err(CapError::InvalidGrantSpec),
            &mut cap_reclaimer,
        ).unwrap();
        let manifest = if stackless { stackless_manifest(p, ep(1)) } else { stackful_manifest(p, ep(1), 2) };
        let published_mem = stage_publish_mem(&mut rt, &mut mapper, &alloc, (p, dom, &manifest, budget, &image, true));
        if stackless {
            assert!(published_mem.is_stackless());
            assert!(published_mem.stack_region().is_none());
        }
        commit_published_proc(&mut rt, &mut mapper, &alloc, &mut cap_reclaimer, p, None, published_mem).unwrap();
        rt.activate_process_with_priority(p, ep(1), e, Priority::DEFAULT).unwrap();
    }
    assert!(alloc.free_frame_count() < initial_free);

    let mut mem_rec = PublishedMemReclaimer { mapper: &mut *mapper, alloc: &alloc, reclaimed_spaces: 0 };
    rt.dispatch_next().unwrap();
    let _f = rt.report_fault_with(
        FaultReport { pid: pid(1), epoch: ep(1), fault_kind: FaultKind::PageFault, ip: 0x0040_1000, timestamp: 10 },
        &mut KernelReclaimers { cap: &mut cap_reclaimer, mem: &mut mem_rec, frames: Some(&alloc) },
    ).unwrap();
    assert_eq!(mem_rec.reclaimed_spaces, 1);

    rt.dispatch_next().unwrap();
    let _ex = rt.exit_process_with(
        pid(2), ep(1), 0,
        &mut KernelReclaimers { cap: &mut cap_reclaimer, mem: &mut mem_rec, frames: Some(&alloc) },
    ).unwrap();
    assert_eq!(mem_rec.reclaimed_spaces, 2);

    rt.destroy_process_with(
        pid(3), ep(1),
        &mut KernelReclaimers { cap: &mut cap_reclaimer, mem: &mut mem_rec, frames: Some(&alloc) },
    ).unwrap();
    assert_eq!(mem_rec.reclaimed_spaces, 3);

    let mut revoked = [None; MAX_DOMAINS];
    let _rev = rt.revoke_domain_subtree_with(
        child_dom, &mut revoked,
        &mut KernelReclaimers { cap: &mut cap_reclaimer, mem: &mut mem_rec, frames: Some(&alloc) },
    ).unwrap();
    assert_eq!(mem_rec.reclaimed_spaces, 4);

    for p in [pid(1), pid(2)] {
        rt.destroy_process_with(
            p, ep(1),
            &mut KernelReclaimers { cap: &mut cap_reclaimer, mem: &mut mem_rec, frames: Some(&alloc) },
        ).unwrap();
    }
    assert_eq!(mem_rec.reclaimed_spaces, 4);
    assert_eq!(alloc.free_frame_count(), initial_free);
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
        std::sync::Mutex::new(KernelRuntime::EMPTY);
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
    let _closed_ep = rt.close_endpoint(ep_id(10), &mut reclaimer).unwrap();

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
        std::sync::Mutex::new(KernelRuntime::EMPTY);

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper = MAPPER.lock().unwrap();
    let mut rt = RT.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();
    let initial_free = alloc.free_frame_count();
    let root_dom = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let child_dom = rt.create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let budget = ResourceBudget { arena_bytes: (2 * FRAME_SIZE) as u64, stack_bytes: (2 * FRAME_SIZE) as u64, max_regions: 16, poll_quota_tsc: 0 };
    let image = [0x90u8; 64];

    rt.create_process_shell(
        CreateProcessShellSpec { pid: pid(1), epoch: ep(1), domain: root_dom, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut cap_reclaimer,
    ).unwrap();

    // Case 1: SchemaMismatch -> MUST reclaim mem!
    let mf1 = stackful_manifest(pid(1), ep(1), 1);
    let mem1 = stage_publish_mem(&mut rt, &mut mapper, &alloc, (pid(1), root_dom, &mf1, budget, &image, true));
    assert!(alloc.free_frame_count() < initial_free);
    assert!(rt.domains().used_memory_frames(root_dom).unwrap() > 0);
    let strict_layout = CSpaceLayout::from_validated_slice(&[
        halos_abi::CSpaceSlotSpec::SELF_HEAP,
        halos_abi::CSpaceSlotSpec::new(1, halos_abi::ExpectedCapKind::EndpointRecv, 0, 0),
    ]).unwrap();
    assert_eq!(
        commit_published_proc(&mut rt, &mut mapper, &alloc, &mut cap_reclaimer, pid(1), Some(&strict_layout), mem1),
        Err(IpcError::Cap(CapError::SchemaMismatch))
    );
    assert_eq!(alloc.free_frame_count(), initial_free);
    assert_eq!(rt.domains().used_memory_frames(root_dom).unwrap(), 0);

    // Case 2: SlotOccupied (CapSlot(0) already occupied) -> MUST reclaim mem!
    let mem2 = stage_publish_mem(&mut rt, &mut mapper, &alloc, (pid(1), root_dom, &mf1, budget, &image, true));
    {
        let (doms, dh, cs) = rt.domains_and_cspace_mut(pid(1), ep(1)).unwrap();
        cs.install_self_heap(doms, dh, dh, pid(1), RegionId(0), ep(1)).unwrap();
    }
    assert_eq!(
        commit_published_proc(&mut rt, &mut mapper, &alloc, &mut cap_reclaimer, pid(1), None, mem2),
        Err(IpcError::Cap(CapError::SlotOccupied))
    );
    assert_eq!(alloc.free_frame_count(), initial_free);
    assert_eq!(rt.domains().used_memory_frames(root_dom).unwrap(), 0);

    // Case 3: DomainRevoked -> MUST reclaim mem!
    rt.create_process_shell(
        CreateProcessShellSpec { pid: pid(2), epoch: ep(1), domain: child_dom, priority: Priority::DEFAULT, caller: None, initial_mutations: &[] },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut cap_reclaimer,
    ).unwrap();
    let mf2 = stackful_manifest(pid(2), ep(1), 1);
    let mem3 = stage_publish_mem(&mut rt, &mut mapper, &alloc, (pid(2), child_dom, &mf2, budget, &image, true));
    let mut rev = [None; MAX_DOMAINS];
    rt.domains_mut().revoke_subtree(child_dom, &mut rev).unwrap();
    assert_eq!(
        commit_published_proc(&mut rt, &mut mapper, &alloc, &mut cap_reclaimer, pid(2), None, mem3),
        Err(IpcError::Cap(CapError::DomainRevoked))
    );
    assert_eq!(alloc.free_frame_count(), initial_free);
    assert_eq!(rt.domains().used_memory_frames(root_dom).unwrap(), 0);

    let mut mem_rec = PublishedMemReclaimer { mapper: &mut *mapper, alloc: &alloc, reclaimed_spaces: 0 };
    rt.drain_all_for_teardown_with(&mut KernelReclaimers { cap: &mut cap_reclaimer, mem: &mut mem_rec, frames: Some(&alloc) });
    assert_eq!(alloc.free_frame_count(), initial_free);
}

fn verify_overwrite_unconsumed_bulk<const FRAMES: usize, const MAPS: usize>(
    rt: &mut KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>,
    mapper: &mut SoftwarePageMapper<FRAMES, MAPS>,
    alloc: &FrameAllocator,
    cap_reclaimer: &mut CountingReclaimer,
    e1: EndpointId,
    free_before_bulk: usize,
) {
    assert!(rt.suspend_process(pid(1), ep(1)).is_ok());
    assert!(rt.activate_process(pid(1), ep(1), e1).is_ok());
    assert!(rt.yield_running(pid(2), ep(1)).is_ok());

    for (tag, byte) in [(0x11u32, 0x11u8), (0x22u32, 0x22u8)] {
        let Some((p1, _, _, _)) = rt.dispatch_next() else { panic!("p1"); };
        assert_eq!(p1, pid(1));
        assert_eq!(rt.park_on_recv(pid(1), ep(1), CapSlot(1), RecvMode::Blocking, cap_reclaimer), Ok(RecvOutcome::Parked));
        let Some((p2, _, _, _)) = rt.dispatch_next() else { panic!("p2"); };
        assert_eq!(p2, pid(2));
        let Ok(bulk) = OwnedIpcPayload::stage_bulk_from_bytes(alloc, 0, mapper, &[byte; 600]) else { panic!("stage"); };
        assert!(rt.send_owned_message(
            pid(2), ep(1), OwnedSendRequest { slot: CapSlot(1), tag, payload: bulk, cap_transfer: None }, cap_reclaimer, Some(alloc),
        ).is_ok());
        assert_eq!(alloc.free_frame_count(), free_before_bulk - 1);
        if tag == 0x11 {
            assert!(rt.yield_running(pid(2), ep(1)).is_ok());
        }
    }
    let Ok(Some(msg2)) = rt.take_delivered_message(pid(1), ep(1)) else { panic!("msg2"); };
    assert_eq!(msg2.tag(), 0x22);
    assert_eq!(msg2.reclaim(Some(alloc)), 1);
    assert_eq!(alloc.free_frame_count(), free_before_bulk);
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
        std::sync::Mutex::new(KernelRuntime::EMPTY);

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper = MAPPER.lock().unwrap();
    let mut rt = RT.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();
    let initial_free = alloc.free_frame_count();

    let root_dom = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let e1 = ep_id(1);
    let eh1 = rt.create_endpoint(e1, root_dom, ep(1)).unwrap();
    let budget = ResourceBudget { arena_bytes: (2 * FRAME_SIZE) as u64, stack_bytes: (2 * FRAME_SIZE) as u64, max_regions: 16, poll_quota_tsc: 0 };
    let image = [0x90u8; 64];

    let mut heap_bases = [VirtAddr(0); 2];
    for (idx, p) in [pid(1), pid(2)].into_iter().enumerate() {
        let muts = [SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e1, rights: EpRights::SendRecv }) }];
        rt.create_process_shell(
            CreateProcessShellSpec { pid: p, epoch: ep(1), domain: root_dom, priority: Priority::DEFAULT, caller: None, initial_mutations: &muts },
            |_, _| Ok(CSpaceSlotEntry::new(root_dom, KernelCap::Endpoint { ep: eh1, rights: EpRights::SendRecv })),
            &mut cap_reclaimer,
        ).unwrap();
        let manifest = stackful_manifest(p, ep(1), 1);
        let published = stage_publish_mem(&mut rt, &mut mapper, &alloc, (p, root_dom, &manifest, budget, &image, true));
        heap_bases[idx] = published.heap_range.start;
        commit_published_proc(&mut rt, &mut mapper, &alloc, &mut cap_reclaimer, p, None, published).unwrap();
        rt.activate_process_with_priority(p, ep(1), e1, Priority::DEFAULT).unwrap();
    }

    let (p_rx, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_rx, pid(1));
    let (short_payload, short_meta, ok_payload, ok_meta) = {
        let pm = rt.proc_mem(pid(1), ep(1)).unwrap();
        (
            pm.validate_user_write(&*mapper, heap_bases[0], 64).unwrap().try_into_parked().unwrap(),
            pm.validate_user_write(&*mapper, VirtAddr(heap_bases[0].as_usize() + 128), 16).unwrap().try_into_parked().unwrap(),
            pm.validate_user_write(&*mapper, heap_bases[0], 1024).unwrap().try_into_parked().unwrap(),
            pm.validate_user_write(&*mapper, VirtAddr(heap_bases[0].as_usize() + FRAME_SIZE), RECV_META_WIRE_SIZE).unwrap().try_into_parked().unwrap(),
        )
    };
    assert_eq!(
        rt.park_on_recv_with(pid(1), ep(1), ParkRecvRequest { slot: CapSlot(1), mode: RecvMode::Blocking, dst_cap: 128, dst_payload: Some(short_payload), dst_meta: Some(ok_meta) }, &mut cap_reclaimer, Some(&alloc)),
        Err(IpcError::InvalidArgument)
    );
    assert_eq!(
        rt.park_on_recv_with(pid(1), ep(1), ParkRecvRequest { slot: CapSlot(1), mode: RecvMode::Blocking, dst_cap: 1024, dst_payload: Some(ok_payload), dst_meta: Some(short_meta) }, &mut cap_reclaimer, Some(&alloc)),
        Err(IpcError::InvalidArgument)
    );
    assert_eq!(
        rt.park_on_recv_with(pid(1), ep(1), ParkRecvRequest { slot: CapSlot(1), mode: RecvMode::Blocking, dst_cap: 1024, dst_payload: Some(ok_payload), dst_meta: Some(ok_meta) }, &mut cap_reclaimer, Some(&alloc)),
        Ok(RecvOutcome::Parked)
    );

    let (p_tx, _, _, _) = rt.dispatch_next().unwrap();
    assert_eq!(p_tx, pid(2));
    let free_before_bulk = alloc.free_frame_count();
    let bulk1 = OwnedIpcPayload::stage_bulk_from_bytes(&alloc, 0, &mut *mapper, &[0xAAu8; 600]).unwrap();
    assert_eq!(alloc.free_frame_count(), free_before_bulk - 1);
    assert_eq!(
        rt.send_owned_message(pid(2), ep(1), OwnedSendRequest { slot: CapSlot(1), tag: 1, payload: bulk1, cap_transfer: None }, &mut cap_reclaimer, Some(&alloc)),
        Err(IpcError::InvalidStateTransition)
    );
    assert_eq!(alloc.free_frame_count(), free_before_bulk);

    verify_overwrite_unconsumed_bulk(&mut rt, &mut mapper, &alloc, &mut cap_reclaimer, e1, free_before_bulk);

    let mut mem_rec = PublishedMemReclaimer { mapper: &mut *mapper, alloc: &alloc, reclaimed_spaces: 0 };
    rt.drain_all_for_teardown_with(&mut KernelReclaimers { cap: &mut cap_reclaimer, mem: &mut mem_rec, frames: Some(&alloc) });
    assert_eq!(alloc.free_frame_count(), initial_free);
}

#[test]
fn revoke_domain_subtree_evicts_and_wakes_surviving_cross_domain_waiters() {
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> = std::sync::Mutex::new(KernelRuntime::EMPTY);
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = CountingReclaimer::default();
    let root_dom = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let delegating_dom = rt.create_child_domain(root_dom, dom_id(2), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let (e_live_a, e_live_b) = (ep_id(1), ep_id(2));
    let eh_a = rt.create_endpoint(e_live_a, root_dom, ep(1)).unwrap();
    let eh_b = rt.create_endpoint(e_live_b, root_dom, ep(1)).unwrap();

    spawn_simple_stackful(
        &mut rt, (pid(1), ep(1)), root_dom, (e_live_a, Priority::new(5).unwrap()),
        &[SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e_live_a, rights: EpRights::Recv }) }],
        |_, _| Ok(CSpaceSlotEntry::new(delegating_dom, KernelCap::Endpoint { ep: eh_a, rights: EpRights::Recv })),
        &mut reclaimer,
    );
    let mut p2_call = 0usize;
    spawn_simple_stackful(
        &mut rt, (pid(2), ep(1)), root_dom, (e_live_a, Priority::new(6).unwrap()),
        &[
            SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e_live_a, rights: EpRights::Recv }) },
            SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e_live_b, rights: EpRights::Recv }) },
        ],
        |_, _| {
            p2_call += 1;
            let (dom, ep_h) = if p2_call == 1 { (root_dom, eh_a) } else { (delegating_dom, eh_b) };
            Ok(CSpaceSlotEntry::new(dom, KernelCap::Endpoint { ep: ep_h, rights: EpRights::Recv }))
        },
        &mut reclaimer,
    );

    assert_eq!(rt.dispatch_next().unwrap().0, pid(1));
    assert_eq!(rt.park_on_recv(pid(1), ep(1), CapSlot(1), RecvMode::Blocking, &mut reclaimer), Ok(RecvOutcome::Parked));
    assert_eq!(rt.endpoints().active_waiter_count(), 1);
    assert_eq!(rt.dispatch_next().unwrap().0, pid(2));
    assert_eq!(rt.endpoint_wait(pid(2), ep(1), (1u64 << 1) | (1u64 << 2), WaitTimeout::Infinite), Ok(EndpointWaitOutcome::Parked));

    let mut revoked = [None; MAX_DOMAINS];
    let (rev_count, woken) = rt.revoke_domain_subtree(delegating_dom, &mut revoked, &mut reclaimer).unwrap();
    assert_eq!((rev_count, rt.endpoints().active_waiter_count(), woken.len()), (1, 0, 2));
    assert_eq!(woken.iter().find(|w| w.pid == pid(1)).expect("p1").reason, WakeReason::RecvDomainRevoked);
    assert_eq!(woken.iter().find(|w| w.pid == pid(2)).expect("p2").reason, WakeReason::EndpointWaitReady { ready_mask: 1u64 << 2 });
    assert_eq!(rt.processes().get(pid(1)).unwrap().summary_state(), ProcessState::Runnable);
    assert_eq!(rt.processes().get(pid(2)).unwrap().summary_state(), ProcessState::Runnable);
    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}

#[test]
fn activate_process_resumes_suspended_preserving_proactive_state0() {
    static RT: std::sync::Mutex<KernelRuntime<(), ()>> = std::sync::Mutex::new(KernelRuntime::EMPTY);
    let mut rt = RT.lock().unwrap();
    let mut reclaimer = CountingReclaimer::default();
    let root_dom = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let (e1, e2) = (ep_id(1), ep_id(2));
    let eh1 = rt.create_endpoint(e1, root_dom, ep(1)).unwrap();
    let _eh2 = rt.create_endpoint(e2, root_dom, ep(1)).unwrap();

    let sl_exec = ExecState::Stackless(ExecFrameMeta {
        schema_hash: [0x42; 32], frame_bytes: 128, resume_state: 0, arena_bump_off: 0,
        poll_entry: VirtAddr(0x0040_1000), frame_va: VirtAddr(0x4000_00A0),
    });
    let ep_mut = [SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e1, rights: EpRights::Recv }) }];
    rt.create_process_shell(
        CreateProcessShellSpec { pid: pid(1), epoch: ep(1), domain: root_dom, priority: Priority::DEFAULT, caller: None, initial_mutations: &ep_mut },
        |_, _| Ok(CSpaceSlotEntry::new(root_dom, KernelCap::Endpoint { ep: eh1, rights: EpRights::Recv })),
        &mut reclaimer,
    ).unwrap();
    rt.commit_constructed(
        CommitConstructedSpec { pid: pid(1), epoch: ep(1), exec: sl_exec, heap_region: Some(RegionId(0)), arena_capacity: 4096, is_rehydrated: false, cspace_layout: None, caller: None, mutations: &[], mem: (), ctx: () },
        |_, _| Err(CapError::InvalidGrantSpec),
        &mut reclaimer,
    ).unwrap();
    rt.activate_process(pid(1), ep(1), e1).unwrap();
    rt.suspend_process(pid(1), ep(1)).unwrap();
    assert_eq!(rt.processes().get(pid(1)).unwrap().summary_state(), ProcessState::Suspended);

    rt.activate_process(pid(1), ep(1), e2).unwrap();
    assert_eq!(rt.processes().get(pid(1)).unwrap().summary_state(), ProcessState::Runnable);
    assert_eq!(rt.processes().get(pid(1)).unwrap().entry_endpoint(), Some(e2));
    assert_eq!(rt.audit().latest().unwrap().event_id, halos_ipc::trace_event::PROCESS_RESUMED);

    let (p_first, _, _, is_state0_first) = rt.dispatch_next().unwrap();
    assert_eq!((p_first, is_state0_first), (pid(1), true));

    rt.suspend_process(pid(1), ep(1)).unwrap();
    assert_eq!(rt.processes().get(pid(1)).unwrap().summary_state(), ProcessState::Running);
    assert_eq!(rt.poll_park_mask(pid(1), ep(1), 1u64 << 1), Ok(PollParkOutcome::Suspended));
    assert_eq!(rt.processes().get(pid(1)).unwrap().summary_state(), ProcessState::Suspended);
    rt.activate_process(pid(1), ep(1), e1).unwrap();
    assert_eq!(rt.processes().get(pid(1)).unwrap().summary_state(), ProcessState::Runnable);
    assert_eq!(rt.processes().get(pid(1)).unwrap().entry_endpoint(), Some(e1));
    let (p_second, _, _, is_state0_second) = rt.dispatch_next().unwrap();
    assert_eq!((p_second, is_state0_second), (pid(1), false));
    assert_eq!(rt.verify_invariants(), Ok(()));
    rt.drain_all_for_teardown(&mut reclaimer);
}

fn setup_pending_teardown_fixture(
    rt: &mut KernelRuntime,
    ext_rq: &mut BitmapRunQueue,
    reclaimer: &mut CountingReclaimer,
) {
    let Ok(root_dom) = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT) else { panic!("root"); };
    let e1 = ep_id(1);
    let Ok(eh1) = rt.create_endpoint(e1, root_dom, ep(1)) else { panic!("e1"); };
    let ep_muts = [SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: e1, rights: EpRights::SendRecv }) }];
    let make_grant = |_: &CapGrantSpec, _: &mut CountingReclaimer| {
        Ok(CSpaceSlotEntry::new(root_dom, KernelCap::Endpoint { ep: eh1, rights: EpRights::SendRecv }))
    };
    for p in [pid(1), pid(2), pid(3)] {
        spawn_simple_stackful(rt, (p, ep(1)), root_dom, (e1, Priority::DEFAULT), &ep_muts, make_grant, reclaimer);
        assert!(ext_rq.enqueue_with_epoch(p.slot_index(), ep(1), Priority::DEFAULT).is_ok());
        rt.set_enqueued_core(p.slot_index(), Some(0));
    }
    let sl_exec = ExecState::Stackless(ExecFrameMeta {
        schema_hash: [0x42; 32], frame_bytes: 128, resume_state: 0, arena_bump_off: 0,
        poll_entry: VirtAddr(0x0040_1000), frame_va: VirtAddr(0x4000_00A0),
    });
    assert!(rt.create_process_shell(
        CreateProcessShellSpec { pid: pid(4), epoch: ep(1), domain: root_dom, priority: Priority::DEFAULT, caller: None, initial_mutations: &ep_muts },
        make_grant, reclaimer,
    ).is_ok());
    assert!(rt.commit_constructed(
        CommitConstructedSpec { pid: pid(4), epoch: ep(1), exec: sl_exec, heap_region: Some(RegionId(0)), arena_capacity: 4096, is_rehydrated: false, cspace_layout: None, caller: None, mutations: &[], mem: (), ctx: () },
        |_, _| Err(CapError::InvalidGrantSpec), reclaimer,
    ).is_ok());
    assert!(rt.activate_process(pid(4), ep(1), e1).is_ok());
    assert!(ext_rq.enqueue_with_epoch(pid(4).slot_index(), ep(1), Priority::DEFAULT).is_ok());
    rt.set_enqueued_core(pid(4).slot_index(), Some(0));
}

#[test]
fn pending_teardown_park_wake_and_pop_never_orphans_runnable_slot() {
    static RT_TD: std::sync::Mutex<KernelRuntime> = std::sync::Mutex::new(KernelRuntime::EMPTY_PER_CPU);
    let mut rt = RT_TD.lock().unwrap();
    let mut ext_rq = BitmapRunQueue::new();
    let mut reclaimer = CountingReclaimer::default();
    setup_pending_teardown_fixture(&mut rt, &mut ext_rq, &mut reclaimer);

    let verify_ext = |rt: &KernelRuntime, rq: &BitmapRunQueue| {
        assert_eq!(rt.verify_invariants_with_runq(|s| rq.entry_meta(s), rq.len()), Ok(()));
        for (idx, slot) in rt.processes().slots().iter().enumerate() {
            if let Some(body) = slot.body() {
                assert_eq!(body.enqueued_core.is_some(), rq.contains_slot(idx), "enqueued_core bijection broken at slot {idx}");
            }
        }
    };
    verify_ext(&rt, &ext_rq);

    let e = ext_rq.dequeue().unwrap();
    assert_eq!(e.slot, pid(1).slot_index());
    assert!(rt.dispatch_slot_on_core(e.slot, e.epoch, 1, 0).is_some());
    assert_eq!(rt.mark_pending_teardown(pid(1), ep(1)), Ok(Some(1)));
    assert_eq!(rt.park_on_recv(pid(1), ep(1), CapSlot(1), RecvMode::Blocking, &mut reclaimer), Ok(RecvOutcome::Parked));
    assert_eq!(rt.processes().get(pid(1)).unwrap().summary_state(), ProcessState::Suspended);
    assert_eq!(rt.endpoints().active_waiter_count(), 0);
    verify_ext(&rt, &ext_rq);

    let e = ext_rq.dequeue().unwrap();
    assert_eq!(e.slot, pid(2).slot_index());
    assert!(rt.dispatch_slot_on_core(e.slot, e.epoch, 2, 0).is_some());
    assert_eq!(rt.mark_pending_teardown(pid(2), ep(1)), Ok(Some(2)));
    assert_eq!(rt.endpoint_wait(pid(2), ep(1), 1u64 << 1, WaitTimeout::Infinite), Ok(EndpointWaitOutcome::Parked));
    assert_eq!(rt.processes().get(pid(2)).unwrap().summary_state(), ProcessState::Suspended);
    verify_ext(&rt, &ext_rq);

    let e3 = ext_rq.dequeue().unwrap();
    let e4 = ext_rq.dequeue().unwrap();
    assert_eq!((e3.slot, e4.slot), (pid(3).slot_index(), pid(4).slot_index()));
    assert!(rt.dispatch_slot_on_core(e4.slot, e4.epoch, 3, 0).is_some());
    assert_eq!(rt.mark_pending_teardown(pid(4), ep(1)), Ok(Some(3)));
    assert_eq!(rt.poll_park_mask(pid(4), ep(1), 1u64 << 1), Ok(PollParkOutcome::Suspended));
    assert_eq!(rt.processes().get(pid(4)).unwrap().summary_state(), ProcessState::Suspended);

    ext_rq.enqueue_with_epoch(e3.slot, e3.epoch, e3.priority).unwrap();
    rt.set_enqueued_core(e3.slot, Some(0));
    rt.processes_mut().get_live_mut(pid(3), ep(1)).unwrap().body_mut().unwrap().pending_teardown = true;
    verify_ext(&rt, &ext_rq);

    let popped3 = ext_rq.dequeue().unwrap();
    assert_eq!(popped3.slot, pid(3).slot_index());
    assert!(rt.dispatch_slot_on_core(popped3.slot, popped3.epoch, 1, 0).is_none());
    assert_eq!(rt.processes().get(pid(3)).unwrap().summary_state(), ProcessState::Suspended);
    assert_eq!(rt.processes().get(pid(3)).unwrap().body().unwrap().enqueued_core, None);
    verify_ext(&rt, &ext_rq);
    rt.drain_all_for_teardown(&mut reclaimer);
}

fn spawn_stackless_m3_proc<const FRAMES: usize, const MAPS: usize>(
    rt: &mut KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>,
    mapper: &mut SoftwarePageMapper<FRAMES, MAPS>,
    alloc: &FrameAllocator,
    cap_reclaimer: &mut CountingReclaimer,
    root_dom: DomainHandle,
    eps: (EndpointId, halos_cap::EndpointHandle, EndpointId, halos_cap::EndpointHandle),
) -> (u32, VirtAddr) {
    let (req_ep, req_handle, closed_ep, closed_handle) = eps;
    let p = pid(1);
    let mut manifest = stackless_manifest(p, ep(1));
    let Some(layout) = CSpaceLayout::from_validated_slice(&[
        halos_abi::CSpaceSlotSpec::SELF_HEAP,
        halos_abi::CSpaceSlotSpec::new(1, halos_abi::ExpectedCapKind::EndpointRecv, 0, 0),
        halos_abi::CSpaceSlotSpec::new(2, halos_abi::ExpectedCapKind::EndpointSend, 0, 0),
        halos_abi::CSpaceSlotSpec::new(3, halos_abi::ExpectedCapKind::EndpointRecv, 0, 0),
    ]) else { panic!("layout"); };
    manifest.set_cspace_layout(&layout);
    let init_muts = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: req_ep, rights: EpRights::Recv }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: req_ep, rights: EpRights::Send }) },
        SlotMutation { target_slot: CapSlot(3), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: closed_ep, rights: EpRights::Recv }) },
    ];
    assert!(rt.create_process_shell(
        CreateProcessShellSpec { pid: p, epoch: ep(1), domain: root_dom, priority: Priority::DEFAULT, caller: None, initial_mutations: &init_muts },
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { endpoint, rights } => {
                let h = if *endpoint == req_ep { req_handle } else { closed_handle };
                Ok(CSpaceSlotEntry::new(root_dom, KernelCap::Endpoint { ep: h, rights: *rights }))
            }
            _ => Err(CapError::InvalidGrantSpec),
        },
        cap_reclaimer,
    ).is_ok());
    let image = [0x90u8; 64];
    let budget = ResourceBudget { arena_bytes: (2 * FRAME_SIZE) as u64, stack_bytes: 0, max_regions: 8, poll_quota_tsc: 0 };
    let published = stage_publish_mem(rt, mapper, alloc, (p, root_dom, &manifest, budget, &image, false));
    let arena_cap = u32::try_from(published.arena_capacity()).unwrap_or(u32::MAX);
    let Some(fm) = published.frame_meta() else { panic!("frame_meta"); };
    let frame_va = fm.frame_va;
    assert!(commit_published_proc(rt, mapper, alloc, cap_reclaimer, p, Some(&layout), published).is_ok());
    (arena_cap, frame_va)
}

fn verify_poll_park_ready_and_self_wake<const MAPS: usize>(
    rt: &mut KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>,
    alloc: &FrameAllocator,
    cap_reclaimer: &mut CountingReclaimer,
    e_closed: EndpointId,
) {
    let p = pid(1);
    assert!(rt.resume_suspended(p, ep(1)).is_ok());
    assert!(rt.dispatch_next().is_some());
    assert!(rt.send_message(p, ep(1), SendRequest { slot: CapSlot(2), tag: 1, payload: b"ping", cap_transfer: None }, cap_reclaimer).is_ok());
    assert_eq!(
        rt.poll_park_atomic(p, ep(1), PollParkRequest { next_state: 8, wait_ep_mask: 1u64 << 1, arena_bump_off: 128 }),
        Ok(PollParkOutcome::ReadyImmediate { ready_mask: 1u64 << 1 })
    );
    assert_eq!(rt.processes().get(p).map(halos_ipc::ProcessSlotState::summary_state), Some(ProcessState::Runnable));
    assert!(rt.dispatch_next().is_some());
    let Some(d1) = rt.processes().get(p).and_then(|s| s.body()).and_then(halos_ipc::LiveProcBody::last_poll_dispatch) else { panic!("d1"); };
    assert_eq!((d1.poll_kind, d1.resume_state, d1.ready_ep_mask), (PollKind::Ready, 8, 1u64 << 1));

    let _cl = rt.close_endpoint_with(e_closed, cap_reclaimer, Some(alloc));
    assert_eq!(
        rt.poll_park_atomic(p, ep(1), PollParkRequest { next_state: 9, wait_ep_mask: 1u64 << 3, arena_bump_off: 128 }),
        Ok(PollParkOutcome::ReadyImmediate { ready_mask: 1u64 << 3 })
    );
    assert!(rt.dispatch_next().is_some());
    assert_eq!(
        rt.poll_park_atomic(p, ep(1), PollParkRequest { next_state: 10, wait_ep_mask: halos_abi::POLL_PARK_SELF_WAKE_MASK | (1u64 << 1), arena_bump_off: 128 }),
        Err(IpcError::Cap(CapError::KindMismatch))
    );
    assert_eq!(
        rt.poll_park_atomic(p, ep(1), PollParkRequest { next_state: 10, wait_ep_mask: halos_abi::POLL_PARK_SELF_WAKE_MASK, arena_bump_off: 128 }),
        Ok(PollParkOutcome::ReadyImmediate { ready_mask: halos_abi::POLL_PARK_SELF_WAKE_MASK })
    );
    assert_eq!(rt.processes().get(p).map(halos_ipc::ProcessSlotState::summary_state), Some(ProcessState::Runnable));
    assert!(rt.dispatch_next().is_some());
    let Some(d2) = rt.processes().get(p).and_then(|s| s.body()).and_then(halos_ipc::LiveProcBody::last_poll_dispatch) else { panic!("d2"); };
    assert_eq!((d2.poll_kind, d2.resume_state, d2.ready_ep_mask), (PollKind::Ready, 10, halos_abi::POLL_PARK_SELF_WAKE_MASK));
}

#[test]
fn quiescent_await_only_capture_frame_and_atomic_poll_park_matrix() {
    const TOTAL_FRAMES: usize = 32;
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; TOTAL_FRAMES] = [const { FrameMeta::new(FrameState::Free) }; TOTAL_FRAMES];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    static MAPPER_M3: std::sync::Mutex<SoftwarePageMapper<TOTAL_FRAMES, 32>> = std::sync::Mutex::new(SoftwarePageMapper::new());
    static RT_M3: std::sync::Mutex<KernelRuntime<ProcessMemory<SoftwarePublishedRoot<32>>, ()>> = std::sync::Mutex::new(KernelRuntime::EMPTY);

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper_guard = MAPPER_M3.lock().unwrap();
    let mapper = &mut *mapper_guard;
    let mut rt = RT_M3.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();
    let root_dom = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let (req_ep, closed_ep) = (ep_id(10), ep_id(11));
    let req_handle = rt.create_endpoint(req_ep, root_dom, ep(1)).unwrap();
    let closed_handle = rt.create_endpoint(closed_ep, root_dom, ep(1)).unwrap();

    let p = pid(1);
    let (arena_cap, frame_va) = spawn_stackless_m3_proc(
        &mut rt, mapper, &alloc, &mut cap_reclaimer, root_dom, (req_ep, req_handle, closed_ep, closed_handle),
    );
    let mut cap_buf = [0u8; CAPTURED_FRAME_HEADER_SIZE + 128];

    assert_eq!(rt.capture_frame(p, ep(1), mapper, &mut cap_buf), Err(IpcError::InvalidStateTransition));
    rt.activate_process(p, ep(1), req_ep).unwrap();
    assert_eq!(rt.capture_frame(p, ep(1), mapper, &mut cap_buf), Err(IpcError::InvalidStateTransition));

    let (dp, de, _, proactive) = rt.dispatch_next().unwrap();
    assert_eq!((dp, de, proactive), (p, ep(1), true));
    let d0 = rt.processes().get(p).unwrap().body().unwrap().last_poll_dispatch().unwrap();
    assert_eq!((d0.poll_kind, d0.resume_state, d0.ready_ep_mask), (PollKind::Initial, 0, 0));
    assert_eq!(rt.capture_frame(p, ep(1), mapper, &mut cap_buf), Err(IpcError::InvalidStateTransition));

    assert_eq!(rt.poll_park_atomic(p, ep(1), PollParkRequest { next_state: 1, wait_ep_mask: 0, arena_bump_off: 0 }), Err(IpcError::InvalidArgument));
    assert_eq!(rt.poll_park_atomic(p, ep(1), PollParkRequest { next_state: 1, wait_ep_mask: 1u64 << 1, arena_bump_off: arena_cap + 1 }), Err(IpcError::InvalidArgument));
    assert_eq!(rt.poll_park_atomic(p, ep(1), PollParkRequest { next_state: 1, wait_ep_mask: 1u64 << 2, arena_bump_off: 0 }), Err(IpcError::Cap(CapError::InvalidRights)));

    {
        let pm = &rt.processes().get(p).unwrap().body().unwrap().mem;
        write_virt_bytes(mapper, &pm.space.root, frame_va.as_usize() as u64, b"POD-STATE-7").unwrap();
    }
    assert_eq!(rt.poll_park_atomic(p, ep(1), PollParkRequest { next_state: 7, wait_ep_mask: 1u64 << 1, arena_bump_off: 64 }), Ok(PollParkOutcome::Parked));
    assert_eq!(rt.processes().get(p).unwrap().summary_state(), ProcessState::QuiescentAwait);
    assert_eq!(rt.processes().get(p).unwrap().body().unwrap().mem.frame_meta().unwrap().resume_state, 0);
    assert_eq!(rt.processes().get(p).unwrap().body().unwrap().exec.frame_meta().unwrap().resume_state, 7);

    let n = rt.capture_frame(p, ep(1), mapper, &mut cap_buf).expect("capture_frame in QuiescentAwait");
    assert_eq!(n, CAPTURED_FRAME_HEADER_SIZE + 128);
    let hdr = CapturedFrameHeader::from_le_bytes(cap_buf[..CAPTURED_FRAME_HEADER_SIZE].try_into().unwrap()).expect("hdr");
    assert_eq!((hdr.prior_epoch, hdr.resume_state, hdr.frame_bytes, hdr.schema_hash), (ep(1), 7, 128, [0x42; 32]));
    assert_eq!(&cap_buf[CAPTURED_FRAME_HEADER_SIZE..CAPTURED_FRAME_HEADER_SIZE + 11], b"POD-STATE-7");

    rt.suspend_process(p, ep(1)).unwrap();
    assert_eq!(rt.processes().get(p).unwrap().summary_state(), ProcessState::Suspended);
    let err_susp = rt.capture_frame(p, ep(1), mapper, &mut cap_buf).unwrap_err();
    assert_eq!((err_susp, err_susp.to_syscall_status()), (IpcError::InvalidStateTransition, SyscallStatus::InvalidState));

    verify_poll_park_ready_and_self_wake(&mut rt, &alloc, &mut cap_reclaimer, closed_ep);
    let mut mem_rec = PublishedMemReclaimer { mapper: &mut *mapper, alloc: &alloc, reclaimed_spaces: 0 };
    rt.drain_all_for_teardown_with(&mut KernelReclaimers { cap: &mut cap_reclaimer, mem: &mut mem_rec, frames: Some(&alloc) });
    assert_eq!(alloc.free_frame_count(), TOTAL_FRAMES);
}

fn verify_poll_stack_recv_and_fail_closed_park<const FRAMES: usize, const MAPS: usize>(
    rt: &mut KernelRuntime<ProcessMemory<SoftwarePublishedRoot<MAPS>>, ()>,
    mapper: &mut SoftwarePageMapper<FRAMES, MAPS>,
    alloc: &FrameAllocator,
    cap_reclaimer: &mut CountingReclaimer,
    active_ps: &ActivePollStackFrames,
    tx_msg: &[u8],
) {
    let p = pid(1);
    let rx_va = VirtAddr(CORE_POLL_STACK_VA + 2 * FRAME_SIZE + 64);
    let meta_va = VirtAddr(CORE_POLL_STACK_VA + 3 * FRAME_SIZE + 128);
    let Ok(UserRecvOutcome::Delivered(meta)) = rt.park_on_recv_user_va(
        p, ep(1),
        UserVaRecvRequest { slot: CapSlot(1), mode: RecvMode::NonBlocking, dst_va: rx_va, dst_cap: 128, meta_va },
        UserIpcServices { mapper, frame_alloc: alloc, reclaimer: cap_reclaimer, poll_stack: Some(active_ps) },
    ) else {
        panic!("expected Delivered into CorePollStack");
    };
    assert_eq!(meta.tag, 0xAB);
    assert_eq!(meta.len as usize, tx_msg.len());
    let mut got_payload = [0u8; 64];
    assert!(mapper.read_frame(active_ps.frames[2], 64, &mut got_payload[..tx_msg.len()]).is_ok());
    assert_eq!(&got_payload[..tx_msg.len()], tx_msg);
    let mut got_meta_wire = [0u8; RECV_META_WIRE_SIZE];
    assert!(mapper.read_frame(active_ps.frames[3], 128, &mut got_meta_wire).is_ok());
    let Ok((decoded_meta, _)) = RecvMeta::decode_from_slice(&got_meta_wire) else { panic!("decode"); };
    assert_eq!(decoded_meta.tag, 0xAB);
    assert_eq!(decoded_meta.len as usize, tx_msg.len());

    let Err(err_rx_guard) = rt.park_on_recv_user_va(
        p, ep(1),
        UserVaRecvRequest { slot: CapSlot(1), mode: RecvMode::NonBlocking, dst_va: VirtAddr(CORE_POLL_GUARD_LOWER_VA + 8), dst_cap: 16, meta_va },
        UserIpcServices { mapper, frame_alloc: alloc, reclaimer: cap_reclaimer, poll_stack: Some(active_ps) },
    ) else { panic!("guard recv must fail"); };
    assert_eq!(err_rx_guard.to_syscall_status(), SyscallStatus::InvalidArgument);

    let Err(err_block_dst) = rt.park_on_recv_user_va(
        p, ep(1),
        UserVaRecvRequest { slot: CapSlot(1), mode: RecvMode::Blocking, dst_va: rx_va, dst_cap: 128, meta_va },
        UserIpcServices { mapper, frame_alloc: alloc, reclaimer: cap_reclaimer, poll_stack: Some(active_ps) },
    ) else { panic!("blocking recv on poll stack must fail"); };
    assert_eq!(err_block_dst, IpcError::Mem(MemError::CorePollStackCannotPark));
    assert_eq!(err_block_dst.to_syscall_status(), SyscallStatus::InvalidArgument);
}

#[test]
fn stackless_user_va_ipc_with_active_poll_stack_and_fail_closed_park() {
    const TOTAL_FRAMES: usize = 48;
    static BM: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; TOTAL_FRAMES] = [const { FrameMeta::new(FrameState::Free) }; TOTAL_FRAMES];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    static MAPPER_PS: std::sync::Mutex<SoftwarePageMapper<TOTAL_FRAMES, 32>> = std::sync::Mutex::new(SoftwarePageMapper::new());
    static RT_PS: std::sync::Mutex<KernelRuntime<ProcessMemory<SoftwarePublishedRoot<32>>, ()>> = std::sync::Mutex::new(KernelRuntime::EMPTY);

    let alloc = make_frame_pool(&BM, &META, &HINTS, TOTAL_FRAMES);
    let mut mapper_guard = MAPPER_PS.lock().unwrap();
    let mapper = &mut *mapper_guard;
    let mut rt = RT_PS.lock().unwrap();
    let mut cap_reclaimer = CountingReclaimer::default();
    let root_dom = rt.create_root_domain(dom_id(1), DomainPolicy::SENTINEL_CORE_ROOT).unwrap();
    let chan_ep = ep_id(20);
    let chan_handle = rt.create_endpoint(chan_ep, root_dom, ep(1)).unwrap();

    assert_eq!(CORE_POLL_STACK_PAGES, 4);
    let owned_ps = [
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
    ];
    let ps_frames = [owned_ps[0].id(), owned_ps[1].id(), owned_ps[2].id(), owned_ps[3].id()];
    let active_ps = ActivePollStackFrames { frames: ps_frames };

    let p = pid(1);
    let mut manifest = stackless_manifest(p, ep(1));
    let layout = CSpaceLayout::from_validated_slice(&[
        halos_abi::CSpaceSlotSpec::SELF_HEAP,
        halos_abi::CSpaceSlotSpec::new(1, halos_abi::ExpectedCapKind::EndpointRecv, 0, 0),
        halos_abi::CSpaceSlotSpec::new(2, halos_abi::ExpectedCapKind::EndpointSend, 0, 0),
    ]).unwrap();
    manifest.set_cspace_layout(&layout);
    let init_muts = [
        SlotMutation { target_slot: CapSlot(1), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: chan_ep, rights: EpRights::Recv }) },
        SlotMutation { target_slot: CapSlot(2), op: SlotOp::Replace(CapGrantSpec::MintEndpoint { endpoint: chan_ep, rights: EpRights::Send }) },
    ];
    rt.create_process_shell(
        CreateProcessShellSpec { pid: p, epoch: ep(1), domain: root_dom, priority: Priority::DEFAULT, caller: None, initial_mutations: &init_muts },
        |spec, _| match spec {
            CapGrantSpec::MintEndpoint { rights, .. } => Ok(CSpaceSlotEntry::new(root_dom, KernelCap::Endpoint { ep: chan_handle, rights: *rights })),
            _ => Err(CapError::InvalidGrantSpec),
        },
        &mut cap_reclaimer,
    ).unwrap();

    let image = [0x90u8; 64];
    let budget = ResourceBudget { arena_bytes: (2 * FRAME_SIZE) as u64, stack_bytes: 0, max_regions: 8, poll_quota_tsc: 0 };
    let published = stage_publish_mem(&mut rt, mapper, &alloc, (p, root_dom, &manifest, budget, &image, false));
    commit_published_proc(&mut rt, mapper, &alloc, &mut cap_reclaimer, p, Some(&layout), published).unwrap();
    rt.activate_process(p, ep(1), chan_ep).unwrap();
    assert_eq!(rt.dispatch_next().unwrap().0, p);

    let tx_va = VirtAddr(CORE_POLL_STACK_VA + FRAME_SIZE - 16);
    let tx_msg = b"HALOS-V06-POLL-STACK-STRADDLE-PAYLOAD!!";
    mapper.write_frame(ps_frames[0], FRAME_SIZE - 16, &tx_msg[..16]).unwrap();
    mapper.write_frame(ps_frames[1], 0, &tx_msg[16..]).unwrap();

    let err_no_ps = rt.send_user_va_message(
        p, ep(1),
        UserVaSendRequest { slot: CapSlot(2), tag: 0xAA, src_va: tx_va, src_len: tx_msg.len(), cap_transfer: None, core: 0 },
        &mut UserIpcServices { mapper: &mut *mapper, frame_alloc: &alloc, reclaimer: &mut cap_reclaimer, poll_stack: None },
    ).unwrap_err();
    assert_eq!(err_no_ps.to_syscall_status(), SyscallStatus::InvalidArgument);

    let (send_out, _) = rt.send_user_va_message(
        p, ep(1),
        UserVaSendRequest { slot: CapSlot(2), tag: 0xAB, src_va: tx_va, src_len: tx_msg.len(), cap_transfer: None, core: 0 },
        &mut UserIpcServices { mapper: &mut *mapper, frame_alloc: &alloc, reclaimer: &mut cap_reclaimer, poll_stack: Some(&active_ps) },
    ).unwrap();
    assert_eq!(send_out, SendOutcome::Enqueued { queued_len: 1 });

    for bad_va in [VirtAddr(CORE_POLL_GUARD_LOWER_VA + 0x100), VirtAddr(CORE_POLL_STACK_TOP_VA), VirtAddr(CORE_POLL_STACK_TOP_VA - 4)] {
        let err_send = rt.send_user_va_message(
            p, ep(1),
            UserVaSendRequest { slot: CapSlot(2), tag: 0xAD, src_va: bad_va, src_len: 16, cap_transfer: None, core: 0 },
            &mut UserIpcServices { mapper: &mut *mapper, frame_alloc: &alloc, reclaimer: &mut cap_reclaimer, poll_stack: Some(&active_ps) },
        ).unwrap_err();
        assert_eq!(err_send.to_syscall_status(), SyscallStatus::InvalidArgument);
    }

    verify_poll_stack_recv_and_fail_closed_park(&mut rt, mapper, &alloc, &mut cap_reclaimer, &active_ps, tx_msg);
    assert_eq!(rt.verify_invariants(), Ok(()));

    let mut mem_rec = PublishedMemReclaimer { mapper: &mut *mapper, alloc: &alloc, reclaimed_spaces: 0 };
    rt.drain_all_for_teardown_with(&mut KernelReclaimers { cap: &mut cap_reclaimer, mem: &mut mem_rec, frames: Some(&alloc) });
    for f in owned_ps {
        alloc.free_frame(f, FrameState::UserRam);
    }
    assert_eq!(alloc.free_frame_count(), TOTAL_FRAMES);
}
