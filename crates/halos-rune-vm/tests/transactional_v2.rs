//! Comprehensive HRNEUNIT v2 format, capability-matrix, static verifier, and
//! transactional `StepEffects` rollback tests across all 4 `UnitKind`s
//! (`SENTINELPROC-CONTRACT-v0_6_0.md`, `EXEC-MODEL-SPEC §5`, `HTRACE-SPEC §5`, `QA-019`).

use halos_abi::{
    CSpaceSlotSpec, DomainId, EndpointId, EpRights, Epoch, ExpectedCapKind, GroupId,
    POLL_PARK_SELF_WAKE_MASK, PolicyEvent, PolicyEventKind, ProcessId, RestartMode, SlotMutation,
    SlotOp, TopologyAction, CapGrantSpec, CapSlot,
};
use halos_hash::Hasher;
use halos_rune_vm::{
    CapInvokeHost, Opcode, POLICY_FIELD_GROUP_LEN, POLICY_FIELD_PID,
    PROBE_FIELD_ARG0, PROBE_FIELD_PID, PROBE_FIELD_TSC, ProbeOutcome, REBIND_SUB_ENDPOINT,
    REBIND_SUB_REVOKE_SLOT, RESTART_MODE_REHYDRATE, SCALAR_OP_STATS, SentinelProcOutcome,
    StagedIpcMsg, UNIT_HASH_DOMAIN, UNIT_HEADER_SIZE, Unit, UnitBuilder, UnitError, UnitKind, Vm,
    VmError,
};
use halos_trace::{
    AggKey, AggregationTableV2, DEFAULT_SCRATCH_MAP_CAP, NUM_SCRATCH_MAPS, ProbeEvent,
    ProbeProvider, ScratchMap,
};

struct MockCapHost {
    ret_val: i64,
    status: u32,
    calls: usize,
}

impl CapInvokeHost for MockCapHost {
    fn cap_invoke(&mut self, slot: u16, selector: u32, args: &[u64]) -> (i64, u32) {
        self.calls += 1;
        let sum = args.iter().copied().fold(0u64, u64::wrapping_add);
        if self.status != 0 {
            (self.ret_val, self.status)
        } else {
            (
                self.ret_val.wrapping_add(slot as i64).wrapping_add(selector as i64).wrapping_add(sum as i64),
                0,
            )
        }
    }
}

fn reseal_v2(buf: &mut [u8]) {
    let mut h = Hasher::new_derive_key(UNIT_HASH_DOMAIN);
    h.update(&buf[0..64]);
    h.update(&buf[UNIT_HEADER_SIZE..]);
    let digest = h.finalize();
    buf[64..96].copy_from_slice(&digest);
}

fn sample_policy_event() -> PolicyEvent {
    PolicyEvent::new(
        PolicyEventKind::Fault,
        ProcessId::new(10).unwrap(),
        Epoch::new(2).unwrap(),
        DomainId::new(3).unwrap(),
        Some(GroupId::new(1).unwrap()),
        4,
        99_000,
    )
    .with_group_members(&[
        ProcessId::new(8).unwrap(),
        ProcessId::new(10).unwrap(),
        ProcessId::new(12).unwrap(),
    ])
    .unwrap()
}

fn sample_probe_event() -> ProbeEvent {
    let mut ev = ProbeEvent::new(
        ProbeProvider::SYSCALL,
        0x0101,
        ProcessId::new(7).unwrap(),
        DomainId::new(2).unwrap(),
        [0x02, 10, 20, 30],
    );
    ev.timestamp_tsc = 50_000;
    ev.cpu_id = 1;
    ev.flags = 3;
    ev
}

#[test]
fn hrneunit_v2_header_padding_version_and_digest_fail_closed() {
    let mut b = UnitBuilder::new(UnitKind::Stackful);
    b.set_init_globals(&[42, -7]).unwrap();
    b.add_cspace_slot(CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0))
        .unwrap();
    b.emit(Opcode::LoadGlobal(0)).unwrap();
    b.emit(Opcode::LoadGlobal(1)).unwrap();
    b.emit(Opcode::Add).unwrap();
    b.emit(Opcode::Halt).unwrap();

    let mut raw = [0u8; 512];
    let n = b.encode(&mut raw).unwrap();
    let view = Unit::parse(&raw[..n]).expect("valid v2 unit");
    assert_eq!(view.init_global(0), Some(42));
    assert_eq!(view.init_global(1), Some(-7));
    assert_eq!(view.cspace_slot_count(), 1);
    assert_eq!(
        view.find_cspace_slot(2),
        Some(CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0))
    );

    // Reject legacy version 1 even with valid v2 digest!
    let mut v1 = raw;
    v1[8..10].copy_from_slice(&1u16.to_le_bytes());
    reseal_v2(&mut v1[..n]);
    assert_eq!(Unit::parse(&v1[..n]), Err(UnitError::UnsupportedVersion));

    // Reject non-zero trailing alignment padding after odd cspace_slot_count (1 slot = 4B + 4B pad).
    let mut bad_pad = raw;
    let pad_off = UNIT_HEADER_SIZE + 2 * 8 + 4;
    bad_pad[pad_off] = 0xAA;
    reseal_v2(&mut bad_pad[..n]);
    assert_eq!(Unit::parse(&bad_pad[..n]), Err(UnitError::NonZeroPadding));

    // Reject bad digest (1-bit flip without reseal).
    let mut bad_sig = raw;
    bad_sig[n - 1] ^= 1;
    assert_eq!(Unit::parse(&bad_sig[..n]), Err(UnitError::DigestMismatch));

    // Reject trailing bytes.
    assert_eq!(Unit::parse(&raw[..n + 1]), Err(UnitError::TrailingBytes));
}

#[test]
fn capability_matrix_undeclared_slots_and_static_acyclicity_enforced_at_parse() {
    // 1. Policy cannot execute NativeCapInvoke -> ModeIllegalOpcode.
    {
        let mut b = UnitBuilder::new(UnitKind::Policy);
        b.emit(Opcode::NativeCapInvoke {
            argc: 0,
            cap_slot: 1,
        })
        .unwrap();
        let mut raw = [0u8; 256];
        let n = b.encode(&mut raw).unwrap();
        assert!(matches!(
            Unit::parse(&raw[..n]),
            Err(UnitError::ModeIllegalOpcode {
                pc: 0,
                kind: UnitKind::Policy,
                ..
            })
        ));
    }

    // 2. TraceProbe cannot execute EmitPolicyRestart -> ModeIllegalOpcode.
    {
        let mut b = UnitBuilder::new(UnitKind::TraceProbe);
        b.emit(Opcode::EmitPolicyRestart(0)).unwrap();
        let mut raw = [0u8; 256];
        let n = b.encode(&mut raw).unwrap();
        assert!(matches!(
            Unit::parse(&raw[..n]),
            Err(UnitError::ModeIllegalOpcode {
                pc: 0,
                kind: UnitKind::TraceProbe,
                ..
            })
        ));
    }

    // 3. Stackful cannot use undeclared cap_slot in NativeCapInvoke -> UndeclaredCSpaceSlot.
    {
        let mut b = UnitBuilder::new(UnitKind::Stackful);
        b.add_cspace_slot(CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0))
            .unwrap();
        b.emit(Opcode::PushInt(1)).unwrap();
        b.emit(Opcode::NativeCapInvoke {
            argc: 0,
            cap_slot: 5,
        })
        .unwrap();
        b.emit(Opcode::Halt).unwrap();
        let mut raw = [0u8; 256];
        let n = b.encode(&mut raw).unwrap();
        assert_eq!(
            Unit::parse(&raw[..n]),
            Err(UnitError::UndeclaredCSpaceSlot { pc: 1, slot: 5 })
        );
    }

    // 4. Stackless TryRecvEndpoint on EndpointSend slot -> IncompatibleCSpaceSlotKind.
    {
        let mut b = UnitBuilder::new(UnitKind::SentinelProcStackless);
        b.set_frame_layout(1, [0x42; 32]);
        b.add_cspace_slot(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSend, 0, 0))
            .unwrap();
        b.emit(Opcode::TryRecvEndpoint(1)).unwrap();
        b.emit(Opcode::Halt).unwrap();
        let mut raw = [0u8; 256];
        let n = b.encode(&mut raw).unwrap();
        assert_eq!(
            Unit::parse(&raw[..n]),
            Err(UnitError::IncompatibleCSpaceSlotKind { pc: 0, slot: 1 })
        );
    }

    // 5. Static call cycle in TraceProbe -> RecursionForbidden.
    {
        let mut b = UnitBuilder::new(UnitKind::TraceProbe);
        b.emit(Opcode::Call { target: 0, argc: 0 }).unwrap();
        b.emit(Opcode::Halt).unwrap();
        let mut raw = [0u8; 256];
        let n = b.encode(&mut raw).unwrap();
        assert_eq!(
            Unit::parse(&raw[..n]),
            Err(UnitError::RecursionForbidden { pc: 0 })
        );
    }
}

#[test]
fn policy_transactional_commit_and_rollback_on_all_error_classes() {
    // 1. Happy path: rest_for_one + rebind + revoke + non-zero init_globals.
    let mut b = UnitBuilder::new(UnitKind::Policy);
    b.set_init_globals(&[100]).unwrap();
    // globals[0] += ev.group_len()
    b.emit(Opcode::LoadGlobal(0)).unwrap();
    b.emit(Opcode::LoadPolicyField(POLICY_FIELD_GROUP_LEN))
        .unwrap();
    b.emit(Opcode::Add).unwrap();
    b.emit(Opcode::StoreGlobal(0)).unwrap();
    // emit_restart(ev.group_member(2), RehydrateIfAvailable, 0x3002)
    b.emit(Opcode::PushInt(2)).unwrap();
    b.emit(Opcode::LoadPolicyGroupMember).unwrap();
    b.emit(Opcode::PushInt(0x3002)).unwrap();
    b.emit(Opcode::EmitPolicyRestart(RESTART_MODE_REHYDRATE))
        .unwrap();
    // emit_rebind_endpoint(ev.pid, 2, 99, SendRecv=3)
    b.emit(Opcode::LoadPolicyField(POLICY_FIELD_PID)).unwrap();
    b.emit(Opcode::PushInt(2)).unwrap();
    b.emit(Opcode::PushInt(99)).unwrap();
    b.emit(Opcode::PushInt(3)).unwrap();
    b.emit(Opcode::EmitPolicyRebind(REBIND_SUB_ENDPOINT))
        .unwrap();
    // emit_revoke_slot(ev.pid, 3)
    b.emit(Opcode::LoadPolicyField(POLICY_FIELD_PID)).unwrap();
    b.emit(Opcode::PushInt(3)).unwrap();
    b.emit(Opcode::EmitPolicyRebind(REBIND_SUB_REVOKE_SLOT))
        .unwrap();
    b.emit(Opcode::Halt).unwrap();

    let mut raw = [0u8; 512];
    let n = b.encode(&mut raw).unwrap();
    let unit = Unit::parse(&raw[..n]).unwrap();
    let mut vm = Vm::new();
    vm.load_unit_globals(&unit);
    assert_eq!(vm.global(0), Some(100));

    let ev = sample_policy_event();
    let effects = vm.eval_policy_step(&unit, &ev, 500).unwrap();
    assert_eq!(vm.global(0), Some(100), "uncommitted before commit_globals");
    vm.commit_globals(&effects);
    assert_eq!(vm.global(0), Some(103));
    assert_eq!(effects.actions.len(), 3);
    assert_eq!(
        effects.actions.actions()[0],
        Some(TopologyAction::RestartProcess {
            target: ProcessId::new(12).unwrap(),
            mode: RestartMode::RehydrateIfAvailable,
            reason_hint: 0x3002,
        })
    );
    let mut expected_m1 = [SlotMutation::EMPTY; 8];
    expected_m1[0] = SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: EndpointId::new(99).unwrap(),
            rights: EpRights::SendRecv,
        }),
    };
    assert_eq!(
        effects.actions.actions()[1],
        Some(TopologyAction::RebindSlots {
            target: ProcessId::new(10).unwrap(),
            mutation_count: 1,
            mutations: expected_m1,
        })
    );

    // 2. Rollback on GroupIndexOutOfBounds after mutating globals + staging action.
    let mut b_oob = UnitBuilder::new(UnitKind::Policy);
    b_oob.set_init_globals(&[55]).unwrap();
    b_oob.emit(Opcode::PushInt(999)).unwrap();
    b_oob.emit(Opcode::StoreGlobal(0)).unwrap();
    b_oob.emit(Opcode::LoadPolicyField(POLICY_FIELD_PID)).unwrap();
    b_oob.emit(Opcode::PushInt(1)).unwrap();
    b_oob.emit(Opcode::EmitPolicyTeardown).unwrap();
    b_oob.emit(Opcode::PushInt(99)).unwrap();
    b_oob.emit(Opcode::LoadPolicyGroupMember).unwrap(); // traps!
    b_oob.emit(Opcode::Halt).unwrap();
    let n = b_oob.encode(&mut raw).unwrap();
    let u_oob = Unit::parse(&raw[..n]).unwrap();
    vm.load_unit_globals(&u_oob);
    let before = *vm.globals();
    assert_eq!(
        vm.eval_policy_step(&u_oob, &ev, 500),
        Err(VmError::GroupIndexOutOfBounds)
    );
    assert_eq!(*vm.globals(), before);

    // 3. Rollback on EffectsOverflow (> 16 actions).
    let mut b_ovf = UnitBuilder::new(UnitKind::Policy);
    b_ovf.set_init_globals(&[77]).unwrap();
    b_ovf.emit(Opcode::PushInt(888)).unwrap();
    b_ovf.emit(Opcode::StoreGlobal(0)).unwrap();
    let loop_pc = b_ovf.current_pc();
    b_ovf.emit(Opcode::LoadPolicyField(POLICY_FIELD_PID)).unwrap();
    b_ovf.emit(Opcode::PushInt(1)).unwrap();
    b_ovf.emit(Opcode::EmitPolicyTeardown).unwrap();
    b_ovf.emit(Opcode::Jump(loop_pc)).unwrap();
    let n = b_ovf.encode(&mut raw).unwrap();
    let u_ovf = Unit::parse(&raw[..n]).unwrap();
    vm.load_unit_globals(&u_ovf);
    let before = *vm.globals();
    assert_eq!(
        vm.eval_policy_step(&u_ovf, &ev, 500),
        Err(VmError::EffectsOverflow)
    );
    assert_eq!(*vm.globals(), before);

    // 4. Rollback on DivisionByZero & FuelExhausted.
    let mut b_div = UnitBuilder::new(UnitKind::Policy);
    b_div.set_init_globals(&[12]).unwrap();
    b_div.emit(Opcode::PushInt(99)).unwrap();
    b_div.emit(Opcode::StoreGlobal(0)).unwrap();
    b_div.emit(Opcode::PushInt(1)).unwrap();
    b_div.emit(Opcode::PushInt(0)).unwrap();
    b_div.emit(Opcode::Div).unwrap();
    b_div.emit(Opcode::Halt).unwrap();
    let n = b_div.encode(&mut raw).unwrap();
    let u_div = Unit::parse(&raw[..n]).unwrap();
    vm.load_unit_globals(&u_div);
    let before = *vm.globals();
    assert_eq!(
        vm.eval_policy_step(&u_div, &ev, 500),
        Err(VmError::DivisionByZero)
    );
    assert_eq!(*vm.globals(), before);
    assert_eq!(
        vm.eval_policy_step(&u_div, &ev, 2),
        Err(VmError::FuelExhausted)
    );
    assert_eq!(*vm.globals(), before);
}

#[test]
fn stackless_transactional_frame_rollback_and_ipc_park_await() {
    let mut b = UnitBuilder::new(UnitKind::SentinelProcStackless);
    b.set_frame_layout(2, [0x77; 32]);
    b.set_init_globals(&[10]).unwrap();
    b.add_cspace_slot(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0))
        .unwrap();

    // Mutate frame[0] = 55, global[0] = 20, then TryRecvEndpoint(1).
    // If ready -> frame[1] = w0 + frame[0]; Halt(frame[1]).
    // Else -> ParkAwait { ep_slot: 1, next_state: 1 }.
    b.emit(Opcode::PushInt(55)).unwrap();
    b.emit(Opcode::StoreFrameSlot(0)).unwrap();
    b.emit(Opcode::PushInt(20)).unwrap();
    b.emit(Opcode::StoreGlobal(0)).unwrap();
    b.emit(Opcode::TryRecvEndpoint(1)).unwrap();
    let j_park = b.emit(Opcode::JumpIfFalse(0)).unwrap();
    // Ready stack: [sender_pid, msg_tag, w0, w1, w2, w3]
    b.emit(Opcode::Pop).unwrap(); // w3
    b.emit(Opcode::Pop).unwrap(); // w2
    b.emit(Opcode::Pop).unwrap(); // w1
    b.emit(Opcode::LoadFrameSlot(0)).unwrap(); // reads staged 55!
    b.emit(Opcode::Add).unwrap(); // w0 + 55
    b.emit(Opcode::StoreFrameSlot(1)).unwrap();
    b.emit(Opcode::Pop).unwrap(); // msg_tag
    b.emit(Opcode::Pop).unwrap(); // sender_pid
    b.emit(Opcode::LoadFrameSlot(1)).unwrap();
    b.emit(Opcode::Halt).unwrap();
    let park_pc = b.current_pc();
    b.patch(j_park, Opcode::JumpIfFalse(park_pc)).unwrap();
    b.emit(Opcode::ParkAwait {
        ep_slot: 1,
        next_state: 1,
    })
    .unwrap();

    let mut raw = [0u8; 512];
    let n = b.encode(&mut raw).unwrap();
    let unit = Unit::parse(&raw[..n]).unwrap();
    let mut vm = Vm::new();
    vm.load_unit_globals(&unit);
    let mut host = MockCapHost {
        ret_val: 0,
        status: 0,
        calls: 0,
    };

    // Frame starts zeroed; Park without message commits frame[0]=55 and parks on bit 1.
    let mut frame = [0u8; 16];
    let (out, eff) = vm
        .poll_sentinelproc_step(&unit, &mut host, &frame, 0, None, 500)
        .unwrap();
    assert_eq!(
        out,
        SentinelProcOutcome::Park {
            next_state: 1,
            wait_ep_mask: 1u64 << 1,
            msg_consumed: false,
        }
    );
    // Before commit, frame is untouched!
    assert_eq!(frame, [0u8; 16]);
    vm.commit_globals(&eff);
    eff.commit_frame_writes(&mut frame, unit.frame_slots());
    assert_eq!(i64::from_le_bytes(frame[0..8].try_into().unwrap()), 55);

    // FuelExhausted rollback leaves frame & globals bit-for-bit untouched!
    let saved_frame = frame;
    let saved_globals = *vm.globals();
    assert_eq!(
        vm.poll_sentinelproc_step(&unit, &mut host, &frame, 0, None, 3),
        Err(VmError::FuelExhausted)
    );
    assert_eq!(frame, saved_frame);
    assert_eq!(*vm.globals(), saved_globals);

    // Deliver staged message on slot 1 -> consumes message and exits with 55 + 100 = 155!
    let msg = StagedIpcMsg {
        ep_slot: 1,
        sender_pid: 42,
        msg_tag: 0x1234,
        words: [100, 0, 0, 0],
    };
    let (out2, eff2) = vm
        .poll_sentinelproc_step(&unit, &mut host, &frame, 1, Some(msg), 500)
        .unwrap();
    assert_eq!(
        out2,
        SentinelProcOutcome::Exit {
            code: 155,
            msg_consumed: true,
        }
    );
    eff2.commit_frame_writes(&mut frame, unit.frame_slots());
    assert_eq!(i64::from_le_bytes(frame[8..16].try_into().unwrap()), 155);

    // YieldCoop returns POLL_PARK_SELF_WAKE_MASK (`1u64 << 0`).
    let mut by = UnitBuilder::new(UnitKind::SentinelProcStackless);
    by.set_frame_layout(1, [0x11; 32]);
    by.emit(Opcode::YieldCoop(3)).unwrap();
    let ny = by.encode(&mut raw).unwrap();
    let uy = Unit::parse(&raw[..ny]).unwrap();
    let (out_y, _) = vm
        .poll_sentinelproc_step(&uy, &mut host, &frame[..8], 0, None, 50)
        .unwrap();
    assert_eq!(
        out_y,
        SentinelProcOutcome::Park {
            next_state: 3,
            wait_ep_mask: POLL_PARK_SELF_WAKE_MASK,
            msg_consumed: false,
        }
    );
}

#[test]
fn trace_probe_ryow_scratch_all_aggs_and_full_rollback_on_trap() {
    let mut b = UnitBuilder::new(UnitKind::TraceProbe);
    b.set_init_globals(&[5]).unwrap();
    // scratch_set(0, probe_pid(), probe_tsc())
    b.emit(Opcode::LoadProbeField(PROBE_FIELD_PID)).unwrap();
    b.emit(Opcode::LoadProbeField(PROBE_FIELD_TSC)).unwrap();
    b.emit(Opcode::ScratchSet(0)).unwrap();
    b.emit(Opcode::Pop).unwrap();
    // scratch_take(0, probe_pid()) -> reads staged value (read-your-own-writes!) + stages Delete
    b.emit(Opcode::LoadProbeField(PROBE_FIELD_PID)).unwrap();
    b.emit(Opcode::ScratchGet {
        map_id: 0,
        take: true,
    })
    .unwrap();
    b.emit(Opcode::Pop).unwrap(); // ok == 1
    // agg_quantize(0, pid, arg0, val_from_scratch)
    b.emit(Opcode::StoreLocal(0)).unwrap();
    b.emit(Opcode::LoadProbeField(PROBE_FIELD_PID)).unwrap();
    b.emit(Opcode::LoadProbeField(PROBE_FIELD_ARG0)).unwrap();
    b.emit(Opcode::LoadLocal(0)).unwrap();
    b.emit(Opcode::EmitProbeQuantize(0)).unwrap();
    // agg_lquantize(1, pid, arg0, 1200, base=0, step=500, steps=10)
    b.emit(Opcode::LoadProbeField(PROBE_FIELD_PID)).unwrap();
    b.emit(Opcode::LoadProbeField(PROBE_FIELD_ARG0)).unwrap();
    b.emit(Opcode::PushInt(1200)).unwrap();
    b.emit(Opcode::PushInt(0)).unwrap();
    b.emit(Opcode::EmitProbeLQuantize {
        steps: 10,
        agg_id: 1,
        step: 500,
    })
    .unwrap();
    // agg_count(2, pid, 0, 3) & agg_scalar(3, pid, 0, 99)
    b.emit(Opcode::LoadProbeField(PROBE_FIELD_PID)).unwrap();
    b.emit(Opcode::PushInt(0)).unwrap();
    b.emit(Opcode::PushInt(3)).unwrap();
    b.emit(Opcode::EmitProbeCount(2)).unwrap();
    b.emit(Opcode::LoadProbeField(PROBE_FIELD_PID)).unwrap();
    b.emit(Opcode::PushInt(0)).unwrap();
    b.emit(Opcode::PushInt(99)).unwrap();
    b.emit(Opcode::EmitProbeScalar {
        scalar_op: SCALAR_OP_STATS,
        agg_id: 3,
    })
    .unwrap();
    b.emit(Opcode::PushInt(1)).unwrap(); // ProbeOutcome::RecordRawEvent
    b.emit(Opcode::Halt).unwrap();

    let mut raw = [0u8; 512];
    let n = b.encode(&mut raw).unwrap();
    let unit = Unit::parse(&raw[..n]).unwrap();
    let mut vm = Vm::new();
    vm.load_unit_globals(&unit);

    let mut scratch: [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS] =
        core::array::from_fn(|_| ScratchMap::new());
    let mut agg = AggregationTableV2::new();
    let ev = sample_probe_event();

    let (outcome, eff) = vm.eval_probe_step(&unit, &ev, &scratch, 500).unwrap();
    assert_eq!(outcome, ProbeOutcome::RecordRawEvent);
    assert!(agg.is_empty(), "agg must remain untouched prior to commit");
    vm.commit_globals(&eff);
    eff.commit_scratch_ops(&mut scratch);
    eff.commit_probe_emissions(&mut agg);

    assert!(scratch[0].is_empty(), "set + take left map 0 empty");
    assert_eq!(
        agg.get(0, AggKey::new(7, 2)).unwrap().sum,
        50_000,
        "quantize received RYOW scratch value"
    );
    assert_eq!(agg.get(1, AggKey::new(7, 2)).unwrap().buckets[3], 1);
    assert_eq!(agg.get(2, AggKey::one_d(7)).unwrap().count, 3);
    assert_eq!(agg.get(3, AggKey::one_d(7)).unwrap().max, 99);

    // Trap on DivisionByZero after staging scratch + agg -> 100% rollback!
    let mut b_trap = UnitBuilder::new(UnitKind::TraceProbe);
    b_trap.set_init_globals(&[1]).unwrap();
    b_trap.emit(Opcode::PushInt(77)).unwrap();
    b_trap.emit(Opcode::StoreGlobal(0)).unwrap();
    b_trap.emit(Opcode::PushInt(99)).unwrap();
    b_trap.emit(Opcode::PushInt(1234)).unwrap();
    b_trap.emit(Opcode::ScratchSet(0)).unwrap();
    b_trap.emit(Opcode::Pop).unwrap();
    b_trap.emit(Opcode::PushInt(7)).unwrap();
    b_trap.emit(Opcode::PushInt(0)).unwrap();
    b_trap.emit(Opcode::PushInt(1)).unwrap();
    b_trap.emit(Opcode::EmitProbeCount(2)).unwrap();
    b_trap.emit(Opcode::PushInt(1)).unwrap();
    b_trap.emit(Opcode::PushInt(0)).unwrap();
    b_trap.emit(Opcode::Div).unwrap();
    b_trap.emit(Opcode::PushInt(1)).unwrap();
    b_trap.emit(Opcode::Halt).unwrap();
    let nt = b_trap.encode(&mut raw).unwrap();
    let ut = Unit::parse(&raw[..nt]).unwrap();
    vm.load_unit_globals(&ut);
    let saved_globals = *vm.globals();
    let saved_scratch = scratch.clone();
    let saved_agg = agg.clone();
    assert_eq!(
        vm.eval_probe_step(&ut, &ev, &scratch, 500),
        Err(VmError::DivisionByZero)
    );
    assert_eq!(*vm.globals(), saved_globals);
    assert_eq!(scratch, saved_scratch);
    assert_eq!(agg, saved_agg);

    // Trap on EffectsOverflow (> 16 probe emissions) -> 100% rollback!
    let mut b_ovf = UnitBuilder::new(UnitKind::TraceProbe);
    let lp = b_ovf.current_pc();
    b_ovf.emit(Opcode::PushInt(1)).unwrap();
    b_ovf.emit(Opcode::PushInt(0)).unwrap();
    b_ovf.emit(Opcode::PushInt(1)).unwrap();
    b_ovf.emit(Opcode::EmitProbeCount(0)).unwrap();
    b_ovf.emit(Opcode::Jump(lp)).unwrap();
    let no = b_ovf.encode(&mut raw).unwrap();
    let uo = Unit::parse(&raw[..no]).unwrap();
    assert_eq!(
        vm.eval_probe_step(&uo, &ev, &scratch, 500),
        Err(VmError::EffectsOverflow)
    );
    assert_eq!(scratch, saved_scratch);
    assert_eq!(agg, saved_agg);
}

#[test]
fn trace_probe_full_scratch_set_eliminates_phantom_ryow_and_accounts_drops_cleanly() {
    let mut scratch: [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS] =
        core::array::from_fn(|_| ScratchMap::new());
    // Fill map 0 to exact capacity (256 keys: 1..=256).
    for k in 1..=(DEFAULT_SCRATCH_MAP_CAP as u64) {
        assert!(scratch[0].set(k, k * 10));
    }
    assert_eq!(scratch[0].len(), DEFAULT_SCRATCH_MAP_CAP);
    assert_eq!(scratch[0].drops(), 0);

    // Program:
    // 1. g[0] = scratch_set(0, 999, 7777)  -> must return 0 (full)
    // 2. (val, ok) = scratch_get(0, 999)   -> must return (0, 0), NOT phantom (7777, 1)!
    //    g[1] = ok, g[2] = val
    // 3. scratch_delete(0, 1)              -> frees 1 slot in the same step
    // 4. g[3] = scratch_set(0, 1000, 8888) -> must now succeed (1) into the freed slot!
    // 5. Return RecordRawEvent (1).
    let mut b = UnitBuilder::new(UnitKind::TraceProbe);
    b.set_init_globals(&[-1, -1, -1, -1]).unwrap();
    // 1. ScratchSet(0) with key=999, val=7777
    b.emit(Opcode::PushInt(999)).unwrap();
    b.emit(Opcode::PushInt(7777)).unwrap();
    b.emit(Opcode::ScratchSet(0)).unwrap();
    b.emit(Opcode::StoreGlobal(0)).unwrap();
    // 2. ScratchGet(0, take=false) with key=999 -> stack: [val, ok]
    b.emit(Opcode::PushInt(999)).unwrap();
    b.emit(Opcode::ScratchGet {
        map_id: 0,
        take: false,
    })
    .unwrap();
    b.emit(Opcode::StoreGlobal(1)).unwrap(); // ok
    b.emit(Opcode::StoreGlobal(2)).unwrap(); // val
    // 3. ScratchDelete(0) with key=1
    b.emit(Opcode::PushInt(1)).unwrap();
    b.emit(Opcode::ScratchDelete(0)).unwrap();
    // 4. ScratchSet(0) with key=1000, val=8888
    b.emit(Opcode::PushInt(1000)).unwrap();
    b.emit(Opcode::PushInt(8888)).unwrap();
    b.emit(Opcode::ScratchSet(0)).unwrap();
    b.emit(Opcode::StoreGlobal(3)).unwrap();
    b.emit(Opcode::PushInt(1)).unwrap();
    b.emit(Opcode::Halt).unwrap();

    let mut raw = [0u8; 512];
    let n = b.encode(&mut raw).unwrap();
    let unit = Unit::parse(&raw[..n]).unwrap();
    let mut vm = Vm::new();
    vm.load_unit_globals(&unit);

    let ev = sample_probe_event();
    let (outcome, eff) = vm.eval_probe_step(&unit, &ev, &scratch, 500).unwrap();
    assert_eq!(outcome, ProbeOutcome::RecordRawEvent);
    vm.commit_globals(&eff);
    eff.commit_scratch_ops(&mut scratch);

    assert_eq!(vm.globals()[0], 0, "full-map ScratchSet must return 0");
    assert_eq!(vm.globals()[1], 0, "subsequent ScratchGet ok must be 0 (no phantom RYOW)");
    assert_eq!(vm.globals()[2], 0, "subsequent ScratchGet val must be 0 (no phantom RYOW)");
    assert_eq!(vm.globals()[3], 1, "post-delete ScratchSet must succeed");
    assert_eq!(
        scratch[0].get(999),
        None,
        "rejected key 999 must NOT be inserted on commit"
    );
    assert_eq!(scratch[0].get(1), None, "deleted key 1 must be removed");
    assert_eq!(
        scratch[0].get(1000),
        Some(8888),
        "post-delete key 1000 must be committed"
    );
    assert_eq!(scratch[0].len(), DEFAULT_SCRATCH_MAP_CAP);
    assert_eq!(scratch[0].drops(), 1, "drops must increment cleanly by 1");
}
