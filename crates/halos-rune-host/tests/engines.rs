//! End-to-end tests for the four mandatory `halos-rune-host` choke-point engines:
//! `PolicyEngine`, `StacklessProcEngine`, `StackfulEngine`, and `TraceProbeEngine`
//! (`SENTINELPROC-CONTRACT §5`, `QA-018 §3`, `QA-019`).

use halos_abi::{
    CSpaceLayout, CSpaceSlotSpec, DomainId, Epoch, ExpectedCapKind, GroupId, LogicVmStatus,
    PolicyEvent, PolicyEventKind, PollDisposition, PollInput, ProcessId, RestartMode,
    TopologyAction,
};
use halos_rune_host::{
    AggKey, HostLoadError, NoopTraceSink, PolicyEngine, RecordingTraceSink, StackfulEngine,
    StacklessHostBridge, StacklessProcEngine, TraceProbeEngine, TraceSink,
};
use halos_rune_vm::{
    CapInvokeHost, Opcode, POLICY_FIELD_PID, PROBE_FIELD_ARG0, PROBE_FIELD_PID, PROBE_FIELD_TSC,
    ProbeOutcome, RESTART_MODE_COLD, StagedIpcMsg, UnitBuilder, UnitError, UnitKind, VmError,
};
use halos_trace::{
    AggregationTableV2, DEFAULT_SCRATCH_MAP_CAP, NUM_SCRATCH_MAPS, ProbeEvent, ProbeProvider,
    ScratchMap,
};

struct TestBridge {
    ret_val: i64,
    status: u32,
    pending_msg: Option<StagedIpcMsg>,
    traces: RecordingTraceSink<16>,
    cap_calls: usize,
}

impl TestBridge {
    fn new(ret_val: i64, status: u32) -> Self {
        Self {
            ret_val,
            status,
            pending_msg: None,
            traces: RecordingTraceSink::new(),
            cap_calls: 0,
        }
    }
}

impl CapInvokeHost for TestBridge {
    fn cap_invoke(&mut self, _slot: u16, _selector: u32, _args: &[u64]) -> (i64, u32) {
        self.cap_calls += 1;
        (self.ret_val, self.status)
    }
}

impl TraceSink for TestBridge {
    fn emit_trace(&mut self, record: &halos_abi::TraceRecord) {
        self.traces.emit_trace(record);
    }
}

impl StacklessHostBridge for TestBridge {
    fn try_recv_nonblocking(&mut self, ep_slot: u16) -> Option<StagedIpcMsg> {
        if let Some(m) = self.pending_msg
            && m.ep_slot == ep_slot
        {
            self.pending_msg = None;
            return Some(m);
        }
        None
    }
}

fn encode_unit(b: &UnitBuilder) -> Vec<u8> {
    let mut out = vec![0u8; b.encoded_len()];
    let n = b.encode(&mut out).unwrap();
    out.truncate(n);
    out
}

#[test]
fn engines_reject_wrong_unit_kind_and_enforce_cspace_schema_with_qa018_endpoint_rule() {
    // Build a Policy unit and verify other 3 engines reject it fail-closed.
    let mut bp = UnitBuilder::new(UnitKind::Policy);
    bp.emit(Opcode::Halt).unwrap();
    let policy_bytes = encode_unit(&bp);

    let host_layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        // Host declares EndpointSendRecv at slot 1 -> satisfies unit EndpointRecv (QA-018 §3)!
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0),
    ])
    .unwrap();

    let mut sl_eng: StacklessProcEngine<1024> = StacklessProcEngine::new();
    assert_eq!(
        sl_eng.load_unit(&policy_bytes, &host_layout),
        Err(HostLoadError::Unit(UnitError::InvalidKind))
    );

    let mut sf_eng: StackfulEngine<1024> = StackfulEngine::new();
    assert_eq!(
        sf_eng.load_unit(&policy_bytes, &host_layout),
        Err(HostLoadError::Unit(UnitError::InvalidKind))
    );

    let mut tp_eng: TraceProbeEngine<1024> = TraceProbeEngine::new();
    assert_eq!(
        tp_eng.load_unit(&policy_bytes),
        Err(HostLoadError::Unit(UnitError::InvalidKind))
    );

    // Stackless unit requesting EndpointRecv at slot 1 succeeds against host EndpointSendRecv!
    let mut bsl = UnitBuilder::new(UnitKind::SentinelProcStackless);
    bsl.set_frame_layout(1, [0x99; 32]);
    bsl.add_cspace_slot(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0))
        .unwrap();
    bsl.emit(Opcode::PushInt(0)).unwrap();
    bsl.emit(Opcode::Halt).unwrap();
    let sl_bytes = encode_unit(&bsl);
    assert!(sl_eng.load_unit(&sl_bytes, &host_layout).is_ok());

    // Host with EndpointSend at slot 1 MUST reject unit requesting EndpointRecv!
    let bad_host_layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSend, 0, 0),
    ])
    .unwrap();
    assert_eq!(
        sl_eng.load_unit(&sl_bytes, &bad_host_layout),
        Err(HostLoadError::CSpaceSchemaMismatch { slot: 1 })
    );

    // PolicyEngine rejects Stackless unit.
    let mut pol_eng: PolicyEngine<1024> = PolicyEngine::new();
    assert_eq!(
        pol_eng.load_unit(&sl_bytes),
        Err(HostLoadError::Unit(UnitError::InvalidKind))
    );
}

#[test]
fn all_four_engines_execute_and_roll_back_atomically() {
    // 1. PolicyEngine: commit vs trap rollback.
    let mut bp = UnitBuilder::new(UnitKind::Policy);
    bp.set_init_globals(&[10]).unwrap();
    bp.emit(Opcode::LoadGlobal(0)).unwrap();
    bp.emit(Opcode::PushInt(1)).unwrap();
    bp.emit(Opcode::Add).unwrap();
    bp.emit(Opcode::StoreGlobal(0)).unwrap();
    bp.emit(Opcode::LoadPolicyField(POLICY_FIELD_PID)).unwrap();
    bp.emit(Opcode::PushInt(0x1001)).unwrap();
    bp.emit(Opcode::EmitPolicyRestart(RESTART_MODE_COLD))
        .unwrap();
    // Emit trace (id=0x44, level=2, a0=1, a1=2, a2=3, a3=4)
    for v in [0x44, 2, 1, 2, 3, 4] {
        bp.emit(Opcode::PushInt(v)).unwrap();
    }
    bp.emit(Opcode::NativeTrace).unwrap();
    bp.emit(Opcode::Halt).unwrap();

    let mut pol: PolicyEngine<1024> = PolicyEngine::new();
    let ev = PolicyEvent::new(
        PolicyEventKind::Fault,
        ProcessId::new(5).unwrap(),
        Epoch::INITIAL,
        DomainId::new(1).unwrap(),
        Some(GroupId::new(1).unwrap()),
        0,
        100,
    );
    let mut traces = RecordingTraceSink::<8>::new();
    // Unloaded -> NoUnit.
    assert_eq!(
        pol.eval_event(&ev, 500, &mut traces).vm_status,
        LogicVmStatus::NoUnit
    );
    pol.load_unit(&encode_unit(&bp)).unwrap();
    assert_eq!(pol.global(0), Some(10));

    // FuelExhausted aborts cleanly: globals stay 10, zero traces, empty batch.
    let exhausted = pol.eval_event(&ev, 4, &mut traces);
    assert_eq!(exhausted.vm_status, LogicVmStatus::FuelExhausted);
    assert!(exhausted.batch.is_empty());
    assert_eq!(pol.global(0), Some(10));
    assert!(traces.records().is_empty());

    // Sufficient fuel commits globals (11), trace, and RestartProcess action.
    let ok = pol.eval_event(&ev, 500, &mut traces);
    assert_eq!(ok.vm_status, LogicVmStatus::Ok);
    assert_eq!(pol.global(0), Some(11));
    assert_eq!(traces.records().len(), 1);
    assert_eq!(
        ok.batch.actions()[0],
        Some(TopologyAction::RestartProcess {
            target: ProcessId::new(5).unwrap(),
            mode: RestartMode::Cold,
            reason_hint: 0x1001,
        })
    );

    // 2. StacklessProcEngine: ParkAwait -> Ready wakeup -> Exit + rollback on FuelExhausted.
    let host_layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0),
    ])
    .unwrap();
    let mut bsl = UnitBuilder::new(UnitKind::SentinelProcStackless);
    bsl.set_frame_layout(1, [0x33; 32]);
    bsl.add_cspace_slot(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0))
        .unwrap();
    bsl.emit(Opcode::GetResumeState).unwrap();
    let j_state0 = bsl.emit(Opcode::JumpIfFalse(0)).unwrap();
    // State 1: recv on slot 1 and exit with w0 + frame[0]
    let l_s1 = bsl.current_pc();
    bsl.emit(Opcode::TryRecvEndpoint(1)).unwrap();
    let j_park1 = bsl.emit(Opcode::JumpIfFalse(0)).unwrap();
    bsl.emit(Opcode::Pop).unwrap(); // w3
    bsl.emit(Opcode::Pop).unwrap(); // w2
    bsl.emit(Opcode::Pop).unwrap(); // w1
    bsl.emit(Opcode::LoadFrameSlot(0)).unwrap();
    bsl.emit(Opcode::Add).unwrap(); // w0 + frame[0]
    bsl.emit(Opcode::StoreFrameSlot(0)).unwrap();
    bsl.emit(Opcode::Pop).unwrap(); // msg_tag
    bsl.emit(Opcode::Pop).unwrap(); // sender_pid
    bsl.emit(Opcode::LoadFrameSlot(0)).unwrap();
    bsl.emit(Opcode::Halt).unwrap();
    let l_park = bsl.current_pc();
    bsl.patch(j_park1, Opcode::JumpIfFalse(l_park)).unwrap();
    bsl.emit(Opcode::ParkAwait {
        ep_slot: 1,
        next_state: 1,
    })
    .unwrap();
    // State 0: frame[0] = 7, jump to l_s1
    let l_s0 = bsl.current_pc();
    bsl.patch(j_state0, Opcode::JumpIfFalse(l_s0)).unwrap();
    bsl.emit(Opcode::PushInt(7)).unwrap();
    bsl.emit(Opcode::StoreFrameSlot(0)).unwrap();
    bsl.emit(Opcode::Jump(l_s1)).unwrap();

    let mut sl: StacklessProcEngine<1024> = StacklessProcEngine::new();
    sl.load_unit(&encode_unit(&bsl), &host_layout).unwrap();
    let mut frame = [0u8; 8];
    let mut bridge = TestBridge::new(-42, 0);

    // FuelExhausted leaves frame unchanged!
    assert_eq!(
        sl.poll_step(&mut frame, PollInput::Initial, 3, &mut bridge),
        Err(VmError::FuelExhausted)
    );
    assert_eq!(frame, [0u8; 8]);

    // Initial poll writes frame[0]=7 and parks on endpoint slot 1!
    assert_eq!(
        sl.poll_step(&mut frame, PollInput::Initial, 200, &mut bridge),
        Ok(PollDisposition::WaitEndpoints {
            mask: 1u64 << 1,
            next_state: 1,
        })
    );
    assert_eq!(i64::from_le_bytes(frame), 7);

    // Wakeup delivers staged IPC message (w0 = 35) -> exits with 7 + 35 = 42!
    bridge.pending_msg = Some(StagedIpcMsg {
        ep_slot: 1,
        sender_pid: 9,
        msg_tag: 0xAA,
        words: [35, 0, 0, 0],
    });
    assert_eq!(
        sl.poll_step(
            &mut frame,
            PollInput::Ready {
                resume_state: 1,
                ready_ep_mask: 1u64 << 1,
            },
            200,
            &mut bridge
        ),
        Ok(PollDisposition::Exit(42))
    );

    // 3. StackfulEngine: receives negative i64 (-42) with status=0 cleanly (zero -1 sentinel ambiguity!).
    let mut bsf = UnitBuilder::new(UnitKind::Stackful);
    bsf.add_cspace_slot(CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0))
        .unwrap();
    bsf.emit(Opcode::PushInt(1)).unwrap(); // selector = IMAGE_READ_LEN
    bsf.emit(Opcode::NativeCapInvoke {
        argc: 0,
        cap_slot: 2,
    })
    .unwrap();
    // TOS = status (0), next = ret_val (-42); pop status and return ret_val.
    bsf.emit(Opcode::Pop).unwrap();
    bsf.emit(Opcode::Halt).unwrap();

    let mut sf: StackfulEngine<1024> = StackfulEngine::new();
    sf.load_unit(&encode_unit(&bsf), &host_layout).unwrap();
    assert_eq!(sf.run_main(200, &mut bridge), Ok(-42));
    assert_eq!(bridge.cap_calls, 1);

    // 4. TraceProbeEngine: lossless ProbeEvent + ScratchMap + AggregationTableV2 + rollback.
    let mut btp = UnitBuilder::new(UnitKind::TraceProbe);
    btp.emit(Opcode::LoadProbeField(PROBE_FIELD_PID)).unwrap();
    btp.emit(Opcode::LoadProbeField(PROBE_FIELD_ARG0)).unwrap();
    btp.emit(Opcode::LoadProbeField(PROBE_FIELD_TSC)).unwrap();
    btp.emit(Opcode::EmitProbeQuantize(0)).unwrap();
    btp.emit(Opcode::PushInt(1)).unwrap();
    btp.emit(Opcode::Halt).unwrap();

    let mut tp: TraceProbeEngine<1024> = TraceProbeEngine::new();
    tp.load_unit(&encode_unit(&btp)).unwrap();
    let mut scratch: [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS] =
        core::array::from_fn(|_| ScratchMap::new());
    let mut agg = AggregationTableV2::new();
    let mut pev = ProbeEvent::new(
        ProbeProvider::SYSCALL,
        0x0101,
        ProcessId::new(11).unwrap(),
        DomainId::new(2).unwrap(),
        [0x05, 0, 0, 0],
    );
    pev.timestamp_tsc = 4096;

    assert_eq!(
        tp.eval_probe(&pev, &mut scratch, &mut agg, 2, &mut NoopTraceSink),
        Err(VmError::FuelExhausted)
    );
    assert!(agg.is_empty());

    assert_eq!(
        tp.eval_probe(&pev, &mut scratch, &mut agg, 200, &mut NoopTraceSink),
        Ok(ProbeOutcome::RecordRawEvent)
    );
    assert_eq!(agg.get(0, AggKey::new(11, 5)).unwrap().sum, 4096);
}

struct MultiSlotBridge {
    slots: [Option<StagedIpcMsg>; 4],
    recv_calls: [usize; 4],
    traces: RecordingTraceSink<16>,
}

impl MultiSlotBridge {
    fn new() -> Self {
        Self {
            slots: [None; 4],
            recv_calls: [0; 4],
            traces: RecordingTraceSink::new(),
        }
    }
}

impl CapInvokeHost for MultiSlotBridge {
    fn cap_invoke(&mut self, _slot: u16, _selector: u32, _args: &[u64]) -> (i64, u32) {
        (0, 0)
    }
}

impl TraceSink for MultiSlotBridge {
    fn emit_trace(&mut self, record: &halos_abi::TraceRecord) {
        self.traces.emit_trace(record);
    }
}

impl StacklessHostBridge for MultiSlotBridge {
    fn try_recv_nonblocking(&mut self, ep_slot: u16) -> Option<StagedIpcMsg> {
        let idx = ep_slot as usize;
        if idx < self.slots.len() {
            self.recv_calls[idx] += 1;
            self.slots[idx].take()
        } else {
            None
        }
    }
}

#[test]
fn stackless_proc_engine_preserves_message_on_trap_delivers_multibit_mask_and_pulls_on_initial() {
    let host_layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointRecv, 0, 0),
    ])
    .unwrap();

    // Build a stackless unit that:
    // - State 0: TryRecvEndpoint(2) -> if ready, do 5 instructions before storing frame[0] = w0 + 10 and Halt(w0 + 10);
    //            else ParkAwait { ep_slot: 2, next_state: 1 }.
    // - State 1: same TryRecvEndpoint(2) block.
    let mut b = UnitBuilder::new(UnitKind::SentinelProcStackless);
    b.set_frame_layout(1, [0x44; 32]);
    b.add_cspace_slot(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0))
        .unwrap();
    b.add_cspace_slot(CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointRecv, 0, 0))
        .unwrap();

    // PC 0: TryRecvEndpoint(2)
    b.emit(Opcode::TryRecvEndpoint(2)).unwrap();
    // PC 1: JumpIfFalse(park)
    let j_park = b.emit(Opcode::JumpIfFalse(0)).unwrap();
    // Ready stack: [sender_pid, msg_tag, w0, w1, w2, w3]
    b.emit(Opcode::Pop).unwrap(); // w3 (fuel 3)
    b.emit(Opcode::Pop).unwrap(); // w2 (fuel 4)
    b.emit(Opcode::Pop).unwrap(); // w1 (fuel 5)
    b.emit(Opcode::PushInt(10)).unwrap(); // (fuel 6)
    b.emit(Opcode::Add).unwrap(); // w0 + 10 (fuel 7)
    b.emit(Opcode::StoreFrameSlot(0)).unwrap(); // (fuel 8)
    b.emit(Opcode::Pop).unwrap(); // msg_tag (fuel 9)
    b.emit(Opcode::Pop).unwrap(); // sender_pid (fuel 10)
    b.emit(Opcode::LoadFrameSlot(0)).unwrap(); // (fuel 11)
    b.emit(Opcode::Halt).unwrap(); // (fuel 12)
    let l_park = b.current_pc();
    b.patch(j_park, Opcode::JumpIfFalse(l_park)).unwrap();
    b.emit(Opcode::ParkAwait {
        ep_slot: 2,
        next_state: 1,
    })
    .unwrap();

    let unit_bytes = encode_unit(&b);

    // 1. PollInput::Initial with message ALREADY queued on slot 2 -> immediately consumes
    //    without forcing a redundant Park/Ready round-trip!
    {
        let mut eng: StacklessProcEngine<1024> = StacklessProcEngine::new();
        eng.load_unit(&unit_bytes, &host_layout).unwrap();
        let mut frame = [0u8; 8];
        let mut bridge = MultiSlotBridge::new();
        bridge.slots[2] = Some(StagedIpcMsg {
            ep_slot: 2,
            sender_pid: 5,
            msg_tag: 1,
            words: [32, 0, 0, 0],
        });
        assert_eq!(
            eng.poll_step(&mut frame, PollInput::Initial, 200, &mut bridge),
            Ok(PollDisposition::Exit(42))
        );
        assert_eq!(i64::from_le_bytes(frame), 42);
        assert!(eng.pending_msg().is_none());
        assert_eq!(bridge.recv_calls[2], 1);
    }

    // 2. Multi-bit `ready_ep_mask = (1 << 1) | (1 << 2)` + trapped poll after TryRecvEndpoint(2):
    //    - Slot 1 has a message that MUST NOT be pulled or dropped when awaiting slot 2!
    //    - Slot 2's message IS pulled on TryRecvEndpoint(2), then FuelExhausted traps BEFORE commit!
    //    - Engine MUST preserve slot 2's message in `pending_msg`, leave `frame` untouched,
    //      and deliver the exact preserved message on the next retry without re-calling bridge!
    {
        let mut eng: StacklessProcEngine<1024> = StacklessProcEngine::new();
        eng.load_unit(&unit_bytes, &host_layout).unwrap();
        let mut frame = [0u8; 8];
        let mut bridge = MultiSlotBridge::new();

        // Initial poll with empty slot 2 parks on bit 2.
        assert_eq!(
            eng.poll_step(&mut frame, PollInput::Initial, 200, &mut bridge),
            Ok(PollDisposition::WaitEndpoints {
                mask: 1u64 << 2,
                next_state: 1,
            })
        );

        let msg_slot1 = StagedIpcMsg {
            ep_slot: 1,
            sender_pid: 11,
            msg_tag: 0x11,
            words: [999, 0, 0, 0],
        };
        let msg_slot2 = StagedIpcMsg {
            ep_slot: 2,
            sender_pid: 22,
            msg_tag: 0x22,
            words: [77, 0, 0, 0],
        };
        bridge.slots[1] = Some(msg_slot1);
        bridge.slots[2] = Some(msg_slot2);
        bridge.recv_calls = [0; 4];

        // Fuel = 5: enough to execute TryRecvEndpoint(2) + JumpIfFalse + 3 Pops, then trap FuelExhausted!
        assert_eq!(
            eng.poll_step(
                &mut frame,
                PollInput::Ready {
                    resume_state: 1,
                    ready_ep_mask: (1u64 << 1) | (1u64 << 2),
                },
                5,
                &mut bridge,
            ),
            Err(VmError::FuelExhausted)
        );
        // Frame untouched, slot 1 STILL untouched in bridge, slot 2 buffered in engine!
        assert_eq!(frame, [0u8; 8]);
        assert_eq!(bridge.recv_calls[1], 0, "slot 1 must NEVER be drained while awaiting slot 2");
        assert_eq!(bridge.slots[1], Some(msg_slot1));
        assert_eq!(bridge.recv_calls[2], 1);
        assert!(bridge.slots[2].is_none());
        assert_eq!(
            eng.pending_msg(),
            Some((halos_abi::CapSlot(2), msg_slot2)),
            "trapped poll must preserve pulled message in engine.pending_msg"
        );

        // Retry with sufficient fuel -> consumes buffered msg_slot2 (zero extra bridge recv calls!),
        // exits with 77 + 10 = 87, clears pending_msg, and slot 1 remains intact!
        assert_eq!(
            eng.poll_step(
                &mut frame,
                PollInput::Ready {
                    resume_state: 1,
                    ready_ep_mask: (1u64 << 1) | (1u64 << 2),
                },
                200,
                &mut bridge,
            ),
            Ok(PollDisposition::Exit(87))
        );
        assert_eq!(i64::from_le_bytes(frame), 87);
        assert_eq!(bridge.recv_calls[2], 1, "retry must serve buffered message without re-draining");
        assert_eq!(bridge.slots[1], Some(msg_slot1));
        assert!(eng.pending_msg().is_none());
    }
}
