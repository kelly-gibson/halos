//! Integration and Miri strict-provenance tests for `#[derive(PodContinuation)]`,
//! `EpochRuntime` stackless poll dispatch, `.note.halos` v2 (`HalosAbiNoteV2`,
//! `CSpaceSchemaNote`), and `TypedSlot<R>` (`EXEC-MODEL-SPEC §2.2, §4.1–§4.3`,
//! `SENTINEL-SPEC §3.4`, `ARCH-QA-LOG QA-018`).

use core::alloc::Layout;
use core::mem::{align_of, offset_of, size_of};

use halos_rt::{
    CSpaceLayout, CSpaceSchemaNote, CSpaceSlotSpec, CapClass, CapSlot, DeviceIoRole,
    EndpointRecvRole, EndpointSendRecvRole, EndpointSendRole, Epoch, EpochRuntime,
    ExpectedCapKind, HALOS_ABI_DESC_V2_SIZE, HALOS_NOTE_TYPE_ABI_V2,
    HALOS_NOTE_TYPE_CSPACE_SCHEMA, HalosAbiDescV2, HalosAbiNoteV2, HandleKind, HeapGrantRole,
    ImageLeaseTargetRole, ImageReadRole, IoClass, IoQueueRole, MountRights,
    POD_SCHEMA_HASH_CONTEXT, PodContinuation, PollDispatchError, PollDisposition, PollInput,
    PollKind, Protection, RuntimeSubstrate, SLOT_FLAG_LEASE_TARGET, SLOT_FLAG_OPTIONAL,
    StartContext, StartHandle, StartRecord, SupervisorCoreRole, SystemShutdownRole,
    TYPED_SLOT_HEAP, TraceClass, TraceSessionRole, TypedSlot, VfsMountRole,
};

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, PodContinuation)]
struct NestedHeader {
    pub counter: u32,
    pub flags: [bool; 2],
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, PodContinuation)]
struct EchoFrame {
    pub seq: u64,
    pub hdr: NestedHeader,
    pub active: bool,
    pub _pad: [u8; 3],
    pub buckets: [u16; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, PodContinuation)]
struct EchoFrameRenamedField {
    pub seq_v2: u64,
    pub hdr: NestedHeader,
    pub active: bool,
    pub _pad: [u8; 3],
    pub buckets: [u16; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, PodContinuation)]
struct EchoFrameReordered {
    pub hdr: NestedHeader,
    pub seq: u64,
    pub active: bool,
    pub _pad: [u8; 3],
    pub buckets: [u16; 2],
}

#[repr(C, align(16))]
#[derive(Copy, Clone, Eq, PartialEq, Debug, PodContinuation)]
struct AlignedPod {
    pub a: u64,
    pub _tail_pad: [u8; 8],
}

#[test]
fn pod_continuation_schema_hash_is_deterministic_and_layout_sensitive() {
    assert_eq!(size_of::<NestedHeader>(), 8);
    assert_eq!(size_of::<EchoFrame>(), 24);
    assert_eq!(size_of::<EchoFrame>() % 8, 0);
    assert_eq!(size_of::<AlignedPod>(), 16);
    assert_eq!(align_of::<AlignedPod>(), 16);

    // Schema hash must be non-zero and sensitive to field names, struct names, and field order.
    assert_ne!(EchoFrame::SCHEMA_HASH, [0u8; 32]);
    assert_ne!(EchoFrame::SCHEMA_HASH, EchoFrameRenamedField::SCHEMA_HASH);
    assert_ne!(EchoFrame::SCHEMA_HASH, EchoFrameReordered::SCHEMA_HASH);
    assert_ne!(NestedHeader::SCHEMA_HASH, EchoFrame::SCHEMA_HASH);
    assert_ne!(<[u8; 4] as PodContinuation>::SCHEMA_HASH, <[u8; 8] as PodContinuation>::SCHEMA_HASH);
    assert_ne!(<u32 as PodContinuation>::SCHEMA_HASH, <i32 as PodContinuation>::SCHEMA_HASH);
    assert_ne!(<bool as PodContinuation>::SCHEMA_HASH, <u8 as PodContinuation>::SCHEMA_HASH);

    // Independently recompute `NestedHeader::SCHEMA_HASH` per QA-018 §1 normative formula.
    let mut h = halos_rt::__private::Hasher::new_derive_key(POD_SCHEMA_HASH_CONTEXT);
    h.update(b"struct:");
    h.update(&(12u32).to_le_bytes());
    h.update(b"NestedHeader");
    h.update(&(size_of::<NestedHeader>() as u32).to_le_bytes());
    h.update(&(align_of::<NestedHeader>() as u32).to_le_bytes());
    h.update(&(3u32).to_le_bytes());
    // field 0: counter: u32
    h.update(&(7u32).to_le_bytes());
    h.update(b"counter");
    h.update(&(offset_of!(NestedHeader, counter) as u32).to_le_bytes());
    h.update(&(size_of::<u32>() as u32).to_le_bytes());
    h.update(&<u32 as PodContinuation>::SCHEMA_HASH);
    // field 1: flags: [bool; 2]
    h.update(&(5u32).to_le_bytes());
    h.update(b"flags");
    h.update(&(offset_of!(NestedHeader, flags) as u32).to_le_bytes());
    h.update(&(size_of::<[bool; 2]>() as u32).to_le_bytes());
    h.update(&<[bool; 2] as PodContinuation>::SCHEMA_HASH);
    // field 2: _pad: [u8; 2]
    h.update(&(4u32).to_le_bytes());
    h.update(b"_pad");
    h.update(&(offset_of!(NestedHeader, _pad) as u32).to_le_bytes());
    h.update(&(size_of::<[u8; 2]>() as u32).to_le_bytes());
    h.update(&<[u8; 2] as PodContinuation>::SCHEMA_HASH);
    assert_eq!(NestedHeader::SCHEMA_HASH, h.finalize());
}

#[test]
fn pod_continuation_validate_bytes_rejects_uninhabited_bool_in_struct_nested_and_array() {
    let mut raw = [0u8; size_of::<EchoFrame>()];
    assert!(EchoFrame::validate_bytes(&raw));
    assert!(!EchoFrame::validate_bytes(&raw[..size_of::<EchoFrame>() - 1]));

    // Valid bool == 1 in top-level and nested array.
    let active_off = offset_of!(EchoFrame, active);
    let nested_flag_off = offset_of!(EchoFrame, hdr) + offset_of!(NestedHeader, flags) + 1;
    raw[active_off] = 1;
    raw[nested_flag_off] = 1;
    assert!(EchoFrame::validate_bytes(&raw));

    // Uninhabited bool == 2 in top-level field must fail.
    raw[active_off] = 2;
    assert!(!EchoFrame::validate_bytes(&raw));
    raw[active_off] = 1;

    // Uninhabited bool == 0xFF in nested array field must fail.
    raw[nested_flag_off] = 0xFF;
    assert!(!EchoFrame::validate_bytes(&raw));
}

#[test]
fn epoch_runtime_persists_intra_epoch_arena_and_resets_cleanly_on_rehydration() {
    fn step(ctx: &StartContext, state: &mut EchoFrame, input: PollInput) -> PollDisposition {
        match input {
            PollInput::Initial => {
                assert_eq!(ctx.first_endpoint(), Some(CapSlot(1)));
                assert_eq!(ctx.rehydrated_from_epoch(), None);
                state.seq = 1;
                state.hdr.counter = 10;
                state.active = true;
                PollDisposition::WaitEndpoints {
                    mask: 1u64 << 1,
                    next_state: 1,
                }
            }
            PollInput::Ready {
                resume_state,
                ready_ep_mask,
            } => {
                assert_eq!(resume_state, 1);
                assert_eq!(ready_ep_mask, 1u64 << 1);
                state.seq += 1;
                state.hdr.counter += 5;
                if state.seq >= 3 {
                    PollDisposition::Exit(0)
                } else {
                    PollDisposition::WaitEndpoints {
                        mask: 1u64 << 1,
                        next_state: 1,
                    }
                }
            }
            PollInput::Rehydrated {
                resume_state,
                prior_epoch,
                ready_ep_mask,
            } => {
                assert_eq!(resume_state, 1);
                assert_eq!(prior_epoch, Epoch::new(7).unwrap());
                assert_eq!(ready_ep_mask, 0);
                assert_eq!(ctx.rehydrated_from_epoch(), Epoch::new(7));
                state.seq += 100;
                PollDisposition::WaitEndpoints {
                    mask: 1u64 << 1,
                    next_state: 2,
                }
            }
        }
    }

    // Epoch 7 (cold start): allocate intra-epoch scratch in ProcessArena between polls.
    let mut rec = StartRecord::new(0x0000_2000_0000, 1024);
    rec.push_handle(StartHandle {
        slot: 0,
        kind: HandleKind::RegionGrant,
    })
    .unwrap();
    rec.push_handle(StartHandle {
        slot: 1,
        kind: HandleKind::Endpoint,
    })
    .unwrap();

    let mut arena_backing = vec![0u8; 1024];
    let mut frame_storage = [0u8; size_of::<EchoFrame>()];
    // Align frame storage explicitly to 8 bytes via a typed aligned buffer.
    #[repr(align(8))]
    struct AlignedFrame([u8; size_of::<EchoFrame>()]);
    let mut frame_buf = AlignedFrame(frame_storage);

    let rt = EpochRuntime::new();

    // Poll 1: Initial (parses StartRecord once, initializes ProcessArena).
    let (disp1, bump1) = unsafe {
        rt.dispatch_with_arena_ptr::<EchoFrame>(
            &rec,
            arena_backing.as_mut_ptr(),
            frame_buf.0.as_mut_ptr(),
            PollKind::pack_rdx(PollKind::Initial, 0),
            0,
            step,
        )
    }
    .expect("initial poll succeeds");
    assert_eq!(
        disp1,
        PollDisposition::WaitEndpoints {
            mask: 1u64 << 1,
            next_state: 1,
        }
    );
    assert_eq!(bump1, 0);

    // Simulate intra-epoch arena allocation (e.g., lookup table cached in ProcessArena).
    let p = rt
        .arena()
        .expect("arena initialized")
        .alloc_raw(Layout::from_size_align(64, 16).unwrap());
    assert!(!p.is_null());
    let expected_bump = rt.arena_bump_off();
    assert!(expected_bump >= 64);

    // Poll 2: Ready within SAME epoch — pass NULL start_record and NULL arena_base
    // to prove StartRecord is NEVER re-read and ProcessArena is NEVER reset!
    let (disp2, bump2) = unsafe {
        rt.dispatch_with_arena_ptr::<EchoFrame>(
            core::ptr::null(),
            core::ptr::null_mut(),
            frame_buf.0.as_mut_ptr(),
            PollKind::pack_rdx(PollKind::Ready, 1),
            1u64 << 1,
            step,
        )
    }
    .expect("ready poll 2 succeeds");
    assert_eq!(
        disp2,
        PollDisposition::WaitEndpoints {
            mask: 1u64 << 1,
            next_state: 1,
        }
    );
    assert_eq!(bump2, expected_bump);

    // Copy flat continuation bytes as if captured by Ring 0 in QuiescentAwait.
    frame_storage.copy_from_slice(&frame_buf.0);

    // Poll 3: Ready -> Exit(0) in epoch 7.
    let (disp3, bump3) = unsafe {
        rt.dispatch_with_arena_ptr::<EchoFrame>(
            core::ptr::null(),
            core::ptr::null_mut(),
            frame_buf.0.as_mut_ptr(),
            PollKind::pack_rdx(PollKind::Ready, 1),
            1u64 << 1,
            step,
        )
    }
    .expect("ready poll 3 succeeds");
    assert_eq!(disp3, PollDisposition::Exit(0));
    assert_eq!(bump3, expected_bump);

    // Epoch 8 (rehydrated): fresh EpochRuntime + fresh arena (bump_off == 0) + captured flat bytes.
    let mut rec_rehyd = StartRecord::new(0x0000_3000_0000, 1024);
    rec_rehyd.rehydrated_from_epoch = 7;
    rec_rehyd
        .push_handle(StartHandle {
            slot: 1,
            kind: HandleKind::Endpoint,
        })
        .unwrap();
    let mut arena_backing_e8 = vec![0u8; 1024];
    let mut frame_buf_e8 = AlignedFrame(frame_storage);
    let rt_e8 = EpochRuntime::new();

    let (disp_r, bump_r) = unsafe {
        rt_e8.dispatch_with_arena_ptr::<EchoFrame>(
            &rec_rehyd,
            arena_backing_e8.as_mut_ptr(),
            frame_buf_e8.0.as_mut_ptr(),
            PollKind::pack_rdx(PollKind::Rehydrated, 1),
            0,
            step,
        )
    }
    .expect("rehydrated poll succeeds");
    assert_eq!(
        disp_r,
        PollDisposition::WaitEndpoints {
            mask: 1u64 << 1,
            next_state: 2,
        }
    );
    assert_eq!(bump_r, 0, "fresh rehydrated epoch starts at arena_bump_off == 0");

    // Verify flat state carried `seq == 2` from epoch 7 and incremented to `102`.
    assert!(EchoFrame::validate_bytes(&frame_buf_e8.0));
    let final_state: EchoFrame = unsafe { core::ptr::read(frame_buf_e8.0.as_ptr().cast()) };
    assert_eq!(final_state.seq, 102);
    assert_eq!(final_state.hdr.counter, 15);
    assert!(final_state.active);
}

#[test]
fn epoch_runtime_rejects_corrupt_bool_bytes_and_invalid_poll_kind_without_ub() {
    fn never_called(_ctx: &StartContext, _state: &mut EchoFrame, _input: PollInput) -> PollDisposition {
        panic!("poll_step must never be entered on invalid frame bytes or PollKind")
    }

    #[repr(align(8))]
    struct AlignedFrame([u8; size_of::<EchoFrame>()]);

    let rec = StartRecord::new(0x0000_2000_0000, 512);
    let mut arena_backing = vec![0u8; 512];
    let rt = EpochRuntime::new();

    // 1. Corrupt bool byte == 2 MUST fail with InvalidFrameBytes BEFORE `&mut EchoFrame` is formed!
    let mut bad_frame = AlignedFrame([0u8; size_of::<EchoFrame>()]);
    bad_frame.0[offset_of!(EchoFrame, active)] = 2;
    let err = unsafe {
        rt.dispatch_with_arena_ptr::<EchoFrame>(
            &rec,
            arena_backing.as_mut_ptr(),
            bad_frame.0.as_mut_ptr(),
            PollKind::pack_rdx(PollKind::Initial, 0),
            0,
            never_called,
        )
    };
    assert_eq!(err, Err(PollDispatchError::InvalidFrameBytes));

    // 2. Corrupt PollKind (3 in high 32 bits of RDX) MUST fail with InvalidPollKind.
    let mut good_frame = AlignedFrame([0u8; size_of::<EchoFrame>()]);
    let err_kind = unsafe {
        rt.dispatch_with_arena_ptr::<EchoFrame>(
            core::ptr::null(),
            core::ptr::null_mut(),
            good_frame.0.as_mut_ptr(),
            3u64 << 32,
            0,
            never_called,
        )
    };
    assert_eq!(err_kind, Err(PollDispatchError::InvalidPollKind));

    // 3. PollKind::Rehydrated on cold-start StartRecord (rehydrated_from_epoch == 0) fails closed.
    let err_rehyd = unsafe {
        rt.dispatch_with_arena_ptr::<EchoFrame>(
            core::ptr::null(),
            core::ptr::null_mut(),
            good_frame.0.as_mut_ptr(),
            PollKind::pack_rdx(PollKind::Rehydrated, 1),
            0,
            never_called,
        )
    };
    assert_eq!(err_rehyd, Err(PollDispatchError::MissingRehydratedEpoch));

    // 4. Null and misaligned frame pointers fail closed.
    assert_eq!(
        unsafe {
            rt.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                PollKind::pack_rdx(PollKind::Initial, 0),
                0,
                never_called,
            )
        },
        Err(PollDispatchError::InvalidFramePointer)
    );
    let misaligned = unsafe { good_frame.0.as_mut_ptr().add(1) };
    assert_eq!(
        unsafe {
            rt.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                misaligned,
                PollKind::pack_rdx(PollKind::Initial, 0),
                0,
                never_called,
            )
        },
        Err(PollDispatchError::InvalidFramePointer)
    );
}

#[test]
fn typed_slot_and_halos_note_v2_enforce_roles_and_layouts() {
    let ep_recv: TypedSlot<EndpointRecvRole> = TypedSlot::new(CapSlot(1));
    let ep_send: TypedSlot<EndpointSendRole> = TypedSlot::new(CapSlot(2));
    let ep_bi: TypedSlot<EndpointSendRecvRole> = TypedSlot::new(CapSlot(3));
    let img_static: TypedSlot<ImageReadRole> = TypedSlot::new(CapSlot(4));
    let img_lease: TypedSlot<ImageLeaseTargetRole> = TypedSlot::new(CapSlot(5));
    let sup_core: TypedSlot<SupervisorCoreRole> = TypedSlot::new(CapSlot(6));
    let dev_io: TypedSlot<DeviceIoRole> = TypedSlot::new(CapSlot(7));
    let io_q: TypedSlot<IoQueueRole> = TypedSlot::new(CapSlot(8));
    let trace_s: TypedSlot<TraceSessionRole> = TypedSlot::new(CapSlot(9));
    let shutdown: TypedSlot<SystemShutdownRole> = TypedSlot::new(CapSlot(10));
    let vfs: TypedSlot<VfsMountRole> = TypedSlot::new(CapSlot(11));

    let schema_note = CSpaceSchemaNote::new([
        TYPED_SLOT_HEAP.default_spec(),
        ep_recv.default_spec(),
        ep_send.default_spec(),
        ep_bi.default_spec(),
        img_static.default_spec(),
        img_lease.default_spec(),
        sup_core.spec(CapClass::OBSERVE.bits(), 0),
        dev_io.spec(IoClass::IRQ.bits(), 0),
        io_q.default_spec(),
        trace_s.spec(TraceClass::READ_RING.bits(), 0),
        shutdown.default_spec(),
        vfs.spec(MountRights::ReadOnly as u8, 0),
    ]);

    assert_eq!(schema_note.note_type, HALOS_NOTE_TYPE_CSPACE_SCHEMA);
    assert_eq!(schema_note.descsz, 12 * 4);
    let layout: CSpaceLayout = schema_note.to_layout();
    assert!(layout.is_valid());

    // Exact positive role resolution.
    assert_eq!(
        TypedSlot::<HeapGrantRole>::from_layout(&layout, CapSlot(0)),
        Some(TYPED_SLOT_HEAP)
    );
    assert_eq!(
        TypedSlot::<EndpointRecvRole>::from_layout(&layout, CapSlot(1)),
        Some(ep_recv)
    );
    assert_eq!(ep_recv.slot_bit(), 1u64 << 1);
    assert_eq!(
        TypedSlot::<ImageReadRole>::from_layout(&layout, CapSlot(4)),
        Some(img_static)
    );
    assert_eq!(
        TypedSlot::<ImageLeaseTargetRole>::from_layout(&layout, CapSlot(5)),
        Some(img_lease)
    );

    // Negative role rejections (kind mismatch + lease-target flag mismatch).
    assert_eq!(
        TypedSlot::<EndpointSendRole>::from_layout(&layout, CapSlot(1)),
        None
    );
    assert_eq!(
        TypedSlot::<ImageLeaseTargetRole>::from_layout(&layout, CapSlot(4)),
        None,
        "static ImageRead slot must not bind as ImageLeaseTargetRole"
    );
    assert_eq!(
        TypedSlot::<ImageReadRole>::from_layout(&layout, CapSlot(5)),
        None,
        "lease-target ImageRead slot must not bind as static ImageReadRole"
    );
    assert_eq!(
        TypedSlot::<EndpointRecvRole>::from_layout(&layout, CapSlot(63)),
        None
    );

    // Verify HalosAbiNoteV2::stackless_pod::<EchoFrame>() matches spec byte layout.
    let abi_note = HalosAbiNoteV2::stackless_pod::<EchoFrame>();
    assert_eq!(abi_note.note_type, HALOS_NOTE_TYPE_ABI_V2);
    assert_eq!(abi_note.descsz, HALOS_ABI_DESC_V2_SIZE as u32);
    assert_eq!(abi_note.desc.substrate, RuntimeSubstrate::HalosNative as u8);
    assert_eq!(abi_note.desc.flavour, HalosAbiDescV2::FLAVOUR_STACKLESS);
    assert_eq!(abi_note.desc.size_param, size_of::<EchoFrame>() as u32);
    assert_eq!(abi_note.desc.initial_state, 0);
    assert_eq!(abi_note.desc.schema_hash, EchoFrame::SCHEMA_HASH);
    assert_eq!(
        schema_note.specs[0],
        CSpaceSlotSpec {
            slot: 0,
            expected_kind: ExpectedCapKind::HeapGrant,
            rights_mask: Protection::ReadWrite as u8,
            flags: 0,
        }
    );
    assert_eq!(
        schema_note.specs[5].flags,
        SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET
    );
}

mod sub {
    use halos_rt::PodContinuation;

    #[repr(C)]
    #[derive(Copy, Clone, Eq, PartialEq, Debug, PodContinuation)]
    pub struct InnerPod {
        pub count: core::primitive::u32,
        pub flag: core::primitive::bool,
        pub _pad: [core::primitive::u8; 3],
    }
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, PodContinuation)]
struct QualifiedPathPod {
    pub prim: core::primitive::u64,
    pub inner: sub::InnerPod,
    pub pair: [sub::InnerPod; 2],
}

#[test]
fn pod_continuation_supports_joint_path_types_and_nested_module_structs() {
    assert_eq!(size_of::<sub::InnerPod>(), 8);
    assert_eq!(size_of::<QualifiedPathPod>(), 8 + 8 + 16);
    assert_ne!(QualifiedPathPod::SCHEMA_HASH, [0u8; 32]);

    let mut raw = [0u8; size_of::<QualifiedPathPod>()];
    assert!(QualifiedPathPod::validate_bytes(&raw));

    // Uninhabited bool inside nested module-qualified array element must fail.
    let bad_off = offset_of!(QualifiedPathPod, pair)
        + size_of::<sub::InnerPod>()
        + offset_of!(sub::InnerPod, flag);
    raw[bad_off] = 2;
    assert!(!QualifiedPathPod::validate_bytes(&raw));
    raw[bad_off] = 1;
    assert!(QualifiedPathPod::validate_bytes(&raw));
}

#[test]
fn epoch_runtime_enforces_first_poll_vs_subsequent_poll_kind_sequencing() {
    fn ok_step(_ctx: &StartContext, state: &mut EchoFrame, _input: PollInput) -> PollDisposition {
        state.seq += 1;
        PollDisposition::WaitEndpoints {
            mask: 1u64 << 1,
            next_state: 1,
        }
    }

    #[repr(align(8))]
    struct AlignedFrame([u8; size_of::<EchoFrame>()]);

    // 1. Cold-start epoch (`rehydrated_from_epoch == None`):
    let rec_cold = StartRecord::new(0x0000_2000_0000, 512);
    let mut arena_cold = vec![0u8; 512];
    let mut frame_cold = AlignedFrame([0u8; size_of::<EchoFrame>()]);
    let rt_cold = EpochRuntime::new();

    // Poll 1: Ready MUST be rejected with InvalidPollKind.
    assert_eq!(
        unsafe {
            rt_cold.dispatch_with_arena_ptr::<EchoFrame>(
                &rec_cold,
                arena_cold.as_mut_ptr(),
                frame_cold.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Ready, 0),
                1u64 << 1,
                ok_step,
            )
        },
        Err(PollDispatchError::InvalidPollKind)
    );
    // Poll 1: Rehydrated MUST be rejected with MissingRehydratedEpoch.
    assert_eq!(
        unsafe {
            rt_cold.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                frame_cold.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Rehydrated, 0),
                0,
                ok_step,
            )
        },
        Err(PollDispatchError::MissingRehydratedEpoch)
    );
    // Poll 1: Initial succeeds and flips `first_poll_completed`.
    assert!(
        unsafe {
            rt_cold.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                frame_cold.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Initial, 0),
                0,
                ok_step,
            )
        }
        .is_ok()
    );
    // Poll 2+: Initial MUST be rejected with InvalidPollKind.
    assert_eq!(
        unsafe {
            rt_cold.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                frame_cold.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Initial, 0),
                0,
                ok_step,
            )
        },
        Err(PollDispatchError::InvalidPollKind)
    );
    // Poll 2+: Rehydrated MUST be rejected with InvalidPollKind.
    assert_eq!(
        unsafe {
            rt_cold.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                frame_cold.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Rehydrated, 1),
                0,
                ok_step,
            )
        },
        Err(PollDispatchError::InvalidPollKind)
    );
    // Poll 2+: Ready succeeds.
    assert!(
        unsafe {
            rt_cold.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                frame_cold.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Ready, 1),
                1u64 << 1,
                ok_step,
            )
        }
        .is_ok()
    );

    // 2. Rehydrated epoch (`rehydrated_from_epoch == Some(Epoch(7))`):
    let mut rec_rehyd = StartRecord::new(0x0000_3000_0000, 512);
    rec_rehyd.rehydrated_from_epoch = 7;
    let mut arena_rehyd = vec![0u8; 512];
    let mut frame_rehyd = AlignedFrame([0u8; size_of::<EchoFrame>()]);
    let rt_rehyd = EpochRuntime::new();

    // Poll 1: Initial MUST be rejected with InvalidPollKind.
    assert_eq!(
        unsafe {
            rt_rehyd.dispatch_with_arena_ptr::<EchoFrame>(
                &rec_rehyd,
                arena_rehyd.as_mut_ptr(),
                frame_rehyd.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Initial, 0),
                0,
                ok_step,
            )
        },
        Err(PollDispatchError::InvalidPollKind)
    );
    // Poll 1: Ready MUST be rejected with InvalidPollKind.
    assert_eq!(
        unsafe {
            rt_rehyd.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                frame_rehyd.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Ready, 1),
                1u64 << 1,
                ok_step,
            )
        },
        Err(PollDispatchError::InvalidPollKind)
    );
    // Poll 1: Rehydrated succeeds and flips `first_poll_completed`.
    assert!(
        unsafe {
            rt_rehyd.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                frame_rehyd.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Rehydrated, 1),
                0,
                ok_step,
            )
        }
        .is_ok()
    );
    // Poll 2+: Rehydrated MUST be rejected with InvalidPollKind.
    assert_eq!(
        unsafe {
            rt_rehyd.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                frame_rehyd.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Rehydrated, 1),
                0,
                ok_step,
            )
        },
        Err(PollDispatchError::InvalidPollKind)
    );
    // Poll 2+: Initial MUST be rejected with InvalidPollKind.
    assert_eq!(
        unsafe {
            rt_rehyd.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                frame_rehyd.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Initial, 0),
                0,
                ok_step,
            )
        },
        Err(PollDispatchError::InvalidPollKind)
    );
    // Poll 2+: Ready succeeds.
    assert!(
        unsafe {
            rt_rehyd.dispatch_with_arena_ptr::<EchoFrame>(
                core::ptr::null(),
                core::ptr::null_mut(),
                frame_rehyd.0.as_mut_ptr(),
                PollKind::pack_rdx(PollKind::Ready, 1),
                1u64 << 1,
                ok_step,
            )
        }
        .is_ok()
    );
}

#[test]
fn poll_scoped_static_borrows_across_polls_and_rejects_reentrancy() {
    use halos_rt::PollScopedStatic;

    static CELL: PollScopedStatic<u64> = PollScopedStatic::new(10);

    {
        let mut g1 = CELL.try_borrow().expect("first poll borrow succeeds");
        assert_eq!(*g1, 10);
        // Re-entrant borrow while held MUST fail closed with None.
        assert!(CELL.try_borrow().is_none());
        *g1 = 42;
    }

    // After Drop releases `in_use` with Release ordering, the next poll succeeds.
    {
        let mut g2 = CELL.try_borrow().expect("second poll borrow succeeds");
        assert_eq!(*g2, 42);
        *g2 += 1;
    }

    let g3 = CELL.try_borrow().expect("third poll borrow succeeds");
    assert_eq!(*g3, 43);
}
