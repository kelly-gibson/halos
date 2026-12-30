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
    let Ok(n) = b.encode(&mut out) else {
        panic!("encode unit");
    };
    out.truncate(n);
    out
}

fn emit_all(b: &mut UnitBuilder, ops: &[Opcode]) {
    for &op in ops {
        assert!(b.emit(op).is_ok());
    }
}

fn verify_policy_engine_step_and_rollback() {
    let mut bp = UnitBuilder::new(UnitKind::Policy);
    assert!(bp.set_init_globals(&[10]).is_ok());
    emit_all(
        &mut bp,
        &[
            Opcode::LoadGlobal(0),
            Opcode::PushInt(1),
            Opcode::Add,
            Opcode::StoreGlobal(0),
            Opcode::LoadPolicyField(POLICY_FIELD_PID),
            Opcode::PushInt(0x1001),
            Opcode::EmitPolicyRestart(RESTART_MODE_COLD),
            Opcode::PushInt(0x44),
            Opcode::PushInt(2),
            Opcode::PushInt(1),
            Opcode::PushInt(2),
            Opcode::PushInt(3),
            Opcode::PushInt(4),
            Opcode::NativeTrace,
            Opcode::Halt,
        ],
    );

    let mut pol: PolicyEngine<1024> = PolicyEngine::new();
    let Some(pid5) = ProcessId::new(5) else {
        panic!("pid5");
    };
    let Some(dom1) = DomainId::new(1) else {
        panic!("dom1");
    };
    let Some(grp1) = GroupId::new(1) else {
        panic!("grp1");
    };
    let ev = PolicyEvent::new(
        PolicyEventKind::Fault,
        pid5,
        Epoch::INITIAL,
        dom1,
        Some(grp1),
        0,
        100,
    );
    let mut traces = RecordingTraceSink::<8>::new();
    assert_eq!(
        pol.eval_event(&ev, 500, &mut traces).vm_status,
        LogicVmStatus::NoUnit
    );
    assert!(pol.load_unit(&encode_unit(&bp)).is_ok());
    assert_eq!(pol.global(0), Some(10));

    let exhausted = pol.eval_event(&ev, 4, &mut traces);
    assert_eq!(exhausted.vm_status, LogicVmStatus::FuelExhausted);
    assert!(exhausted.batch.is_empty());
    assert_eq!(pol.global(0), Some(10));
    assert_eq!(traces.records().len(), 0);

    let ok = pol.eval_event(&ev, 500, &mut traces);
    assert_eq!(ok.vm_status, LogicVmStatus::Ok);
    assert_eq!(pol.global(0), Some(11));
    assert_eq!(traces.records().len(), 1);
    assert_eq!(
        ok.batch.actions()[0],
        Some(TopologyAction::RestartProcess {
            target: pid5,
            mode: RestartMode::Cold,
            reason_hint: 0x1001,
        })
    );
}

fn verify_stackless_engine_step_and_rollback(host_layout: &CSpaceLayout, bridge: &mut TestBridge) {
    let mut bsl = UnitBuilder::new(UnitKind::SentinelProcStackless);
    bsl.set_frame_layout(1, [0x33; 32]);
    assert!(
        bsl.add_cspace_slot(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0))
            .is_ok()
    );
    assert!(bsl.emit(Opcode::GetResumeState).is_ok());
    let Ok(j_state0) = bsl.emit(Opcode::JumpIfFalse(0)) else {
        panic!("j_state0");
    };
    let l_s1 = bsl.current_pc();
    assert!(bsl.emit(Opcode::TryRecvEndpoint(1)).is_ok());
    let Ok(j_park1) = bsl.emit(Opcode::JumpIfFalse(0)) else {
        panic!("j_park1");
    };
    emit_all(
        &mut bsl,
        &[
            Opcode::Pop,
            Opcode::Pop,
            Opcode::Pop,
            Opcode::LoadFrameSlot(0),
            Opcode::Add,
            Opcode::StoreFrameSlot(0),
            Opcode::Pop,
            Opcode::Pop,
            Opcode::LoadFrameSlot(0),
            Opcode::Halt,
        ],
    );
    let l_park = bsl.current_pc();
    assert!(bsl.patch(j_park1, Opcode::JumpIfFalse(l_park)).is_ok());
    assert!(
        bsl.emit(Opcode::ParkAwait {
            ep_slot: 1,
            next_state: 1,
        })
        .is_ok()
    );
    let l_s0 = bsl.current_pc();
    assert!(bsl.patch(j_state0, Opcode::JumpIfFalse(l_s0)).is_ok());
    emit_all(
        &mut bsl,
        &[
            Opcode::PushInt(7),
            Opcode::StoreFrameSlot(0),
            Opcode::Jump(l_s1),
        ],
    );

    let mut sl: StacklessProcEngine<1024> = StacklessProcEngine::new();
    assert!(sl.load_unit(&encode_unit(&bsl), host_layout).is_ok());
    let mut frame = [0u8; 8];

    assert_eq!(
        sl.poll_step(&mut frame, PollInput::Initial, 3, bridge),
        Err(VmError::FuelExhausted)
    );
    assert_eq!(frame, [0u8; 8]);

    assert_eq!(
        sl.poll_step(&mut frame, PollInput::Initial, 200, bridge),
        Ok(PollDisposition::WaitEndpoints {
            mask: 1u64 << 1,
            next_state: 1,
        })
    );
    assert_eq!(i64::from_le_bytes(frame), 7);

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
            bridge
        ),
        Ok(PollDisposition::Exit(42))
    );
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

    let mut stackful_eng: StackfulEngine<1024> = StackfulEngine::new();
    assert_eq!(
        stackful_eng.load_unit(&policy_bytes, &host_layout),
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
    verify_policy_engine_step_and_rollback();

    let host_layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0),
    ])
    .unwrap();
    let mut bridge = TestBridge::new(-42, 0);
    verify_stackless_engine_step_and_rollback(&host_layout, &mut bridge);

    // 3. StackfulEngine: receives negative i64 (-42) with status=0 cleanly (zero -1 sentinel ambiguity!).
    let mut bsf = UnitBuilder::new(UnitKind::Stackful);
    bsf.add_cspace_slot(CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0))
        .unwrap();
    emit_all(
        &mut bsf,
        &[
            Opcode::PushInt(1),
            Opcode::NativeCapInvoke {
                argc: 0,
                cap_slot: 2,
            },
            Opcode::Pop,
            Opcode::Halt,
        ],
    );

    let mut sf: StackfulEngine<1024> = StackfulEngine::new();
    sf.load_unit(&encode_unit(&bsf), &host_layout).unwrap();
    assert_eq!(sf.run_main(200, &mut bridge), Ok(-42));
    assert_eq!(bridge.cap_calls, 1);

    // 4. TraceProbeEngine: lossless ProbeEvent + ScratchMap + AggregationTableV2 + rollback.
    let mut btp = UnitBuilder::new(UnitKind::TraceProbe);
    emit_all(
        &mut btp,
        &[
            Opcode::LoadProbeField(PROBE_FIELD_PID),
            Opcode::LoadProbeField(PROBE_FIELD_ARG0),
            Opcode::LoadProbeField(PROBE_FIELD_TSC),
            Opcode::EmitProbeQuantize(0),
            Opcode::PushInt(1),
            Opcode::Halt,
        ],
    );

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

fn build_slot2_recv_unit() -> Vec<u8> {
    let mut b = UnitBuilder::new(UnitKind::SentinelProcStackless);
    b.set_frame_layout(1, [0x44; 32]);
    assert!(
        b.add_cspace_slot(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0))
            .is_ok()
    );
    assert!(
        b.add_cspace_slot(CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointRecv, 0, 0))
            .is_ok()
    );
    assert!(b.emit(Opcode::TryRecvEndpoint(2)).is_ok());
    let Ok(j_park) = b.emit(Opcode::JumpIfFalse(0)) else {
        panic!("j_park");
    };
    emit_all(
        &mut b,
        &[
            Opcode::Pop,
            Opcode::Pop,
            Opcode::Pop,
            Opcode::PushInt(10),
            Opcode::Add,
            Opcode::StoreFrameSlot(0),
            Opcode::Pop,
            Opcode::Pop,
            Opcode::LoadFrameSlot(0),
            Opcode::Halt,
        ],
    );
    let l_park = b.current_pc();
    assert!(b.patch(j_park, Opcode::JumpIfFalse(l_park)).is_ok());
    assert!(
        b.emit(Opcode::ParkAwait {
            ep_slot: 2,
            next_state: 1,
        })
        .is_ok()
    );
    encode_unit(&b)
}

#[test]
fn stackless_proc_engine_preserves_message_on_trap_delivers_multibit_mask_and_pulls_on_initial() {
    let host_layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
        CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointRecv, 0, 0),
    ])
    .unwrap();
    let unit_bytes = build_slot2_recv_unit();

    // 1. PollInput::Initial with message ALREADY queued on slot 2 -> immediately consumes.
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

    // 2. Multi-bit `ready_ep_mask = (1 << 1) | (1 << 2)` + trapped poll after TryRecvEndpoint(2).
    {
        let mut eng: StacklessProcEngine<1024> = StacklessProcEngine::new();
        eng.load_unit(&unit_bytes, &host_layout).unwrap();
        let mut frame = [0u8; 8];
        let mut bridge = MultiSlotBridge::new();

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
