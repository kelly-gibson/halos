//! HALOS v0.6.0 Ahead-of-Time Rune Compiler (`halos-runec`).
//!
//! Compiles `.rn` sources across all four v0.6.0 `UnitKind`s (`Policy`,
//! `SentinelProcStackless`, `Stackful`, `TraceProbe`) into canonical,
//! domain-separated BLAKE3-verified 96-byte `HRNEUNIT` v2 binaries.
//!
//! Zero external crates (depends solely on workspace crates `halos-abi`,
//! `halos-cap`, `halos-hash`, `halos-rune-vm`, and `halos-trace`).

#![forbid(unsafe_code)]

pub mod ast;
pub mod compiler;
pub mod lexer;
pub mod parser;

pub use crate::compiler::{CompileError, CompiledUnit, compile_source};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use halos_abi::{
        CSpaceLayout, CSpaceSlotSpec, DomainId, Epoch, ExpectedCapKind, GroupId, LogicVmStatus,
        PolicyEvent, PolicyEventKind, PollDisposition, PollInput, ProcessId, RestartMode,
        SyscallStatus, TopologyAction, TraceRecord,
    };
    use halos_rune_host::{
        HostLoadError, PolicyEngine, RecordingTraceSink, StackfulEngine, StacklessHostBridge,
        StacklessProcEngine, TraceProbeEngine, TraceSink,
    };
    use halos_rune_vm::{CapInvokeHost, StagedIpcMsg, Unit, UnitKind};
    use halos_trace::{AggKey, AggKind, AggregationTableV2, ProbeEvent, ProbeOutcome, ScratchMap};

    use super::*;

    fn repo_file(rel: &str) -> String {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.push("../..");
        p.push(rel);
        std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", p.display()))
    }

    fn pid(n: u64) -> ProcessId {
        ProcessId::new(n).unwrap()
    }
    fn ep(n: u64) -> Epoch {
        Epoch::new(n).unwrap()
    }
    fn dom(n: u64) -> DomainId {
        DomainId::new(n).unwrap()
    }
    fn grp(n: u64) -> GroupId {
        GroupId::new(n).unwrap()
    }

    fn make_policy_event(
        kind: PolicyEventKind,
        p: ProcessId,
        epoch: Epoch,
        group: Option<GroupId>,
        reason_code: u32,
        timestamp_tsc: u64,
        members: &[ProcessId],
    ) -> PolicyEvent {
        PolicyEvent::new(kind, p, epoch, dom(1), group, reason_code, timestamp_tsc)
            .with_group_members(members)
            .unwrap()
    }

    struct MockStackfulBridge {
        image_len: i64,
        status: SyscallStatus,
        calls: Vec<(u16, u32, Vec<u64>)>,
        traces: Vec<TraceRecord>,
    }

    impl CapInvokeHost for MockStackfulBridge {
        fn cap_invoke(&mut self, cap_slot: u16, selector: u32, args: &[u64]) -> (i64, u32) {
            self.calls.push((cap_slot, selector, args.to_vec()));
            if self.status != SyscallStatus::Ok {
                return (0, self.status as u32);
            }
            if selector == 1 && args.is_empty() {
                return (self.image_len, SyscallStatus::Ok as u32);
            }
            let sum = args.iter().copied().fold(0u64, u64::wrapping_add) as i64;
            (sum, SyscallStatus::Ok as u32)
        }
    }

    impl TraceSink for MockStackfulBridge {
        fn emit_trace(&mut self, record: &TraceRecord) {
            self.traces.push(*record);
        }
    }

    struct MockStacklessBridge {
        staged_ipc: Option<(u16, StagedIpcMsg)>,
        status: SyscallStatus,
        ret_val: i64,
        traces: Vec<TraceRecord>,
    }

    impl CapInvokeHost for MockStacklessBridge {
        fn cap_invoke(&mut self, _cap_slot: u16, _selector: u32, _args: &[u64]) -> (i64, u32) {
            (self.ret_val, self.status as u32)
        }
    }

    fn batch_vec(batch: &halos_abi::TopologyActionBatch) -> Vec<TopologyAction> {
        batch.actions().iter().flatten().copied().collect()
    }

    impl TraceSink for MockStacklessBridge {
        fn emit_trace(&mut self, record: &TraceRecord) {
            self.traces.push(*record);
        }
    }

    impl StacklessHostBridge for MockStacklessBridge {
        fn try_recv_nonblocking(&mut self, ep_slot: u16) -> Option<StagedIpcMsg> {
            match self.staged_ipc {
                Some((s, msg)) if s == ep_slot => {
                    self.staged_ipc = None;
                    Some(msg)
                }
                _ => None,
            }
        }
    }

    #[test]
    fn compile_and_execute_default_policy_all_three_otp_strategies() {
        let src = repo_file("policy/default_policy.rn");
        let compiled = compile_source(&src).expect("default_policy.rn must compile");
        assert_eq!(compiled.kind, UnitKind::Policy);
        assert_eq!(compiled.global_slots, 8);
        assert_eq!(compiled.cspace_slot_count, 0);

        let mut engine = PolicyEngine::<16384>::new();
        engine.load_unit(&compiled.bytes).expect("PolicyEngine load");
        let mut traces = RecordingTraceSink::<64>::new();

        // Non-fault event produces empty batch cleanly.
        let tick = make_policy_event(
            PolicyEventKind::Tick,
            pid(10),
            ep(1),
            Some(grp(1)),
            0,
            100,
            &[pid(10)],
        );
        let reply = engine.eval_event(&tick, 2_000, &mut traces);
        assert_eq!(reply.vm_status, LogicVmStatus::Ok);
        assert!(reply.batch.is_empty());

        // Group 1 (one_for_one): 2 restarts then teardown.
        for attempt in 1..=3u64 {
            let ev = make_policy_event(
                PolicyEventKind::Fault,
                pid(10),
                ep(attempt),
                Some(grp(1)),
                0xE1,
                attempt * 100,
                &[pid(10)],
            );
            let r = engine.eval_event(&ev, 2_000, &mut traces);
            assert_eq!(r.vm_status, LogicVmStatus::Ok);
            if attempt <= 2 {
                assert_eq!(
                    batch_vec(&r.batch),
                    vec![TopologyAction::RestartProcess {
                        target: pid(10),
                        mode: RestartMode::RehydrateIfAvailable,
                        reason_hint: 0x1001,
                    }]
                );
            } else {
                assert_eq!(
                    batch_vec(&r.batch),
                    vec![TopologyAction::TeardownProcess {
                        target: pid(10),
                        reason_hint: 0x10FF,
                    }]
                );
            }
        }

        // Group 2 (one_for_all): non-contiguous members [20, 27, 45]; restarts ALL 3, then tears down ALL 3.
        let g2_members = [pid(20), pid(27), pid(45)];
        for attempt in 1..=3u64 {
            let ev = make_policy_event(
                PolicyEventKind::Fault,
                pid(27),
                ep(attempt),
                Some(grp(2)),
                0xE2,
                attempt * 200,
                &g2_members,
            );
            let r = engine.eval_event(&ev, 4_000, &mut traces);
            assert_eq!(r.vm_status, LogicVmStatus::Ok);
            if attempt <= 2 {
                assert_eq!(
                    batch_vec(&r.batch),
                    vec![
                        TopologyAction::RestartProcess {
                            target: pid(20),
                            mode: RestartMode::RehydrateIfAvailable,
                            reason_hint: 0x2001,
                        },
                        TopologyAction::RestartProcess {
                            target: pid(27),
                            mode: RestartMode::RehydrateIfAvailable,
                            reason_hint: 0x2001,
                        },
                        TopologyAction::RestartProcess {
                            target: pid(45),
                            mode: RestartMode::RehydrateIfAvailable,
                            reason_hint: 0x2001,
                        },
                    ]
                );
            } else {
                assert_eq!(
                    batch_vec(&r.batch),
                    vec![
                        TopologyAction::TeardownProcess {
                            target: pid(20),
                            reason_hint: 0x20FF,
                        },
                        TopologyAction::TeardownProcess {
                            target: pid(27),
                            reason_hint: 0x20FF,
                        },
                        TopologyAction::TeardownProcess {
                            target: pid(45),
                            reason_hint: 0x20FF,
                        },
                    ]
                );
            }
        }

        // Group 3 (rest_for_one): non-contiguous members [10, 42, 99]; fault on pid(42) restarts ONLY 42 + 99
        // (sparing upstream pid(10) with ZERO `ev.pid + 1` arithmetic!).
        let g3_members = [pid(10), pid(42), pid(99)];
        for attempt in 1..=3u64 {
            let ev = make_policy_event(
                PolicyEventKind::Fault,
                pid(42),
                ep(attempt),
                Some(grp(3)),
                0xE3,
                attempt * 300,
                &g3_members,
            );
            let r = engine.eval_event(&ev, 4_000, &mut traces);
            assert_eq!(r.vm_status, LogicVmStatus::Ok);
            if attempt <= 2 {
                assert_eq!(
                    batch_vec(&r.batch),
                    vec![
                        TopologyAction::RestartProcess {
                            target: pid(42),
                            mode: RestartMode::RehydrateIfAvailable,
                            reason_hint: 0x3001,
                        },
                        TopologyAction::RestartProcess {
                            target: pid(99),
                            mode: RestartMode::RehydrateIfAvailable,
                            reason_hint: 0x3002,
                        },
                    ]
                );
            } else {
                assert_eq!(
                    batch_vec(&r.batch),
                    vec![
                        TopologyAction::TeardownProcess {
                            target: pid(42),
                            reason_hint: 0x30FF,
                        },
                        TopologyAction::TeardownProcess {
                            target: pid(99),
                            reason_hint: 0x30FF,
                        },
                    ]
                );
            }
        }

        // Time-windowed intensity reset (> 1000 ticks past g1_window_start = 100).
        let after_window = make_policy_event(
            PolicyEventKind::Fault,
            pid(10),
            ep(4),
            Some(grp(1)),
            0,
            1200,
            &[pid(10)],
        );
        let r = engine.eval_event(&after_window, 2_000, &mut traces);
        assert_eq!(
            batch_vec(&r.batch),
            vec![TopologyAction::RestartProcess {
                target: pid(10),
                mode: RestartMode::RehydrateIfAvailable,
                reason_hint: 0x1001,
            }]
        );
    }

    #[test]
    fn compile_and_execute_policy_v2_hot_swap() {
        let v1 = compile_source(&repo_file("policy/default_policy.rn")).unwrap();
        let v2 = compile_source(&repo_file("policy/policy_v2.rn")).unwrap();
        assert_ne!(v1.blake3, v2.blake3);
        assert_eq!(v2.kind, UnitKind::Policy);
        assert_eq!(v2.global_slots, 1);

        let mut engine = PolicyEngine::<16384>::new();
        engine.load_unit(&v1.bytes).unwrap();
        engine.load_unit(&v2.bytes).unwrap();
        let mut traces = RecordingTraceSink::<32>::new();

        for attempt in 1..=6u64 {
            let ev = make_policy_event(
                PolicyEventKind::Fault,
                pid(42),
                ep(attempt),
                Some(grp(1)),
                0,
                attempt * 50,
                &[pid(42)],
            );
            let r = engine.eval_event(&ev, 2_000, &mut traces);
            assert_eq!(r.vm_status, LogicVmStatus::Ok);
            if attempt <= 5 {
                assert_eq!(
                    batch_vec(&r.batch),
                    vec![TopologyAction::RestartProcess {
                        target: pid(42),
                        mode: RestartMode::RehydrateIfAvailable,
                        reason_hint: 0x5002,
                    }]
                );
            } else {
                assert_eq!(
                    batch_vec(&r.batch),
                    vec![TopologyAction::TeardownProcess {
                        target: pid(42),
                        reason_hint: 0x50FF,
                    }]
                );
            }
        }
        assert_eq!(traces.records()[0].event_id, 0x5002);
        assert_eq!(traces.records()[5].event_id, 0x50FF);
    }

    #[test]
    fn compile_and_execute_sentinelproc_counter_ipc_command_loop() {
        let src = repo_file("apps/rune-stackless/counter.rn");
        let compiled = compile_source(&src).expect("counter.rn must compile");
        assert_eq!(compiled.kind, UnitKind::SentinelProcStackless);
        assert_eq!(compiled.cspace_slot_count, 2);
        assert_eq!(compiled.suspend_points, 1);
        assert!(compiled.frame_slots >= 3);
        assert_eq!(compiled.frame_bytes, u32::from(compiled.frame_slots) * 8);
        assert_ne!(compiled.schema_hash, [0u8; 32]);

        let mut layout = CSpaceLayout::heap_only();
        layout
            .push(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0))
            .unwrap();
        layout
            .push(CSpaceSlotSpec::new(2, ExpectedCapKind::EndpointSend, 0, 0))
            .unwrap();

        let mut frame = vec![0u8; compiled.frame_bytes as usize];
        let mut bridge = MockStacklessBridge {
            staged_ipc: None,
            status: SyscallStatus::Ok,
            ret_val: 0,
            traces: Vec::new(),
        };

        // Poll 1: initializes counter=10, step=5, running=1, traces 0xA001, and
        // genuinely enters QuiescentAwait via Opcode::ParkAwait on CMD_RECV_EP (slot 1)!
        let mut eng1 = StacklessProcEngine::<16384>::new();
        eng1.load_unit(&compiled.bytes, &layout).unwrap();
        let d1 = eng1
            .poll_step(&mut frame, PollInput::Initial, 2_000, &mut bridge)
            .unwrap();
        assert_eq!(
            d1,
            PollDisposition::WaitEndpoints {
                mask: 1u64 << 1,
                next_state: 1,
            }
        );
        assert_eq!(i64::from_le_bytes(frame[0..8].try_into().unwrap()), 10);
        assert_eq!(i64::from_le_bytes(frame[8..16].try_into().unwrap()), 5);

        // Poll 2 (fresh engine proving zero-copy flat-frame migration!):
        // CMD_ADD(w0=0, w1=7) -> counter = 10 + 0 + 5 = 15, step = 12, trace 0xA002,
        // invokes REPLY_SEND_EP, loops back to ParkAwait on CMD_RECV_EP!
        let mut eng2 = StacklessProcEngine::<16384>::new();
        eng2.load_unit(&compiled.bytes, &layout).unwrap();
        bridge.staged_ipc = Some((
            1,
            StagedIpcMsg {
                ep_slot: 1,
                sender_pid: 42,
                msg_tag: 1, // CMD_ADD
                words: [0, 7, 0, 0],
            },
        ));
        let d2 = eng2
            .poll_step(
                &mut frame,
                PollInput::Ready {
                    resume_state: 1,
                    ready_ep_mask: 1u64 << 1,
                },
                2_000,
                &mut bridge,
            )
            .unwrap();
        assert_eq!(
            d2,
            PollDisposition::WaitEndpoints {
                mask: 1u64 << 1,
                next_state: 1,
            }
        );
        assert_eq!(i64::from_le_bytes(frame[0..8].try_into().unwrap()), 15);
        assert_eq!(i64::from_le_bytes(frame[8..16].try_into().unwrap()), 12);

        // Poll 3: CMD_ADD(w0=12, w1=0) -> counter = 15 + 12 + 12 = 39, step = 12, parks again!
        bridge.staged_ipc = Some((
            1,
            StagedIpcMsg {
                ep_slot: 1,
                sender_pid: 42,
                msg_tag: 1, // CMD_ADD
                words: [12, 0, 0, 0],
            },
        ));
        let d3 = eng2
            .poll_step(
                &mut frame,
                PollInput::Ready {
                    resume_state: 1,
                    ready_ep_mask: 1u64 << 1,
                },
                2_000,
                &mut bridge,
            )
            .unwrap();
        assert_eq!(
            d3,
            PollDisposition::WaitEndpoints {
                mask: 1u64 << 1,
                next_state: 1,
            }
        );
        assert_eq!(i64::from_le_bytes(frame[0..8].try_into().unwrap()), 39);

        // Poll 4 (fresh engine): CMD_STOP -> trace 0xA003, Exit(39)!
        let mut eng3 = StacklessProcEngine::<16384>::new();
        eng3.load_unit(&compiled.bytes, &layout).unwrap();
        bridge.staged_ipc = Some((
            1,
            StagedIpcMsg {
                ep_slot: 1,
                sender_pid: 42,
                msg_tag: 2, // CMD_STOP
                words: [0, 0, 0, 0],
            },
        ));
        let d4 = eng3
            .poll_step(
                &mut frame,
                PollInput::Ready {
                    resume_state: 1,
                    ready_ep_mask: 1u64 << 1,
                },
                2_000,
                &mut bridge,
            )
            .unwrap();
        assert_eq!(d4, PollDisposition::Exit(39));
        assert_eq!(bridge.traces.len(), 4);
        assert_eq!(bridge.traces[0].event_id, 0xA001);
        assert_eq!(bridge.traces[1].event_id, 0xA002);
        assert_eq!(bridge.traces[2].event_id, 0xA002);
        assert_eq!(bridge.traces[3].event_id, 0xA003);
    }

    #[test]
    fn compile_and_execute_sentinelproc_await_yield_state_coop() {
        let src = r#"
            #[sentinelproc]
            async fn run() -> i32 {
                let mut counter: i64 = 10;
                let mut step: i64 = 5;

                trace(0xA001, TraceLevel::Info, 0, counter, step, 0);
                await yield_state();

                counter += step;
                step += 7;
                trace(0xA002, TraceLevel::Info, 1, counter, step, 0);
                await yield_state();

                counter += step * 2;
                trace(0xA003, TraceLevel::Info, 2, counter, step, 0);
                return counter;
            }
        "#;
        let compiled = compile_source(src).expect("yield_state unit must compile");
        assert_eq!(compiled.kind, UnitKind::SentinelProcStackless);
        assert_eq!(compiled.frame_slots, 2);
        assert_eq!(compiled.frame_bytes, 16);
        assert_eq!(compiled.suspend_points, 2);

        let layout = CSpaceLayout::heap_only();
        let mut frame = vec![0u8; compiled.frame_bytes as usize];
        let mut bridge = MockStacklessBridge {
            staged_ipc: None,
            status: SyscallStatus::Ok,
            ret_val: 0,
            traces: Vec::new(),
        };

        let mut eng1 = StacklessProcEngine::<16384>::new();
        eng1.load_unit(&compiled.bytes, &layout).unwrap();
        assert_eq!(
            eng1.poll_step(&mut frame, PollInput::Initial, 2_000, &mut bridge)
                .unwrap(),
            PollDisposition::yield_coop(1)
        );
        assert_eq!(i64::from_le_bytes(frame[0..8].try_into().unwrap()), 10);
        assert_eq!(i64::from_le_bytes(frame[8..16].try_into().unwrap()), 5);

        let mut eng2 = StacklessProcEngine::<16384>::new();
        eng2.load_unit(&compiled.bytes, &layout).unwrap();
        assert_eq!(
            eng2.poll_step(
                &mut frame,
                PollInput::Ready {
                    resume_state: 1,
                    ready_ep_mask: 1,
                },
                2_000,
                &mut bridge,
            )
            .unwrap(),
            PollDisposition::yield_coop(2)
        );
        assert_eq!(i64::from_le_bytes(frame[0..8].try_into().unwrap()), 15);
        assert_eq!(i64::from_le_bytes(frame[8..16].try_into().unwrap()), 12);

        let mut eng3 = StacklessProcEngine::<16384>::new();
        eng3.load_unit(&compiled.bytes, &layout).unwrap();
        assert_eq!(
            eng3.poll_step(
                &mut frame,
                PollInput::Ready {
                    resume_state: 2,
                    ready_ep_mask: 1,
                },
                2_000,
                &mut bridge,
            )
            .unwrap(),
            PollDisposition::Exit(39)
        );
        assert_eq!(bridge.traces.len(), 3);
    }

    #[test]
    fn compile_and_execute_sentinelproc_await_ipc_recv_and_qa018_endpoint_compat() {
        let src = r#"
            cspace {
                slot CMD_RECV_EP: EndpointRecv = 1;
            }

            #[sentinelproc]
            async fn run() -> i32 {
                let mut acc: i64 = 100;
                let (sender_pid, msg_tag, w0, w1, _w2, _w3) = await ipc_recv(CMD_RECV_EP);
                acc += sender_pid + msg_tag + w0 + w1;
                return acc;
            }
        "#;
        let compiled = compile_source(src).expect("await ipc_recv unit must compile");
        assert_eq!(compiled.kind, UnitKind::SentinelProcStackless);
        assert_eq!(compiled.cspace_slot_count, 1);
        assert_eq!(compiled.suspend_points, 1);

        // QA-018 §3: host CSpaceLayout with `EndpointSendRecv` satisfies unit `EndpointRecv`!
        let mut layout = CSpaceLayout::heap_only();
        layout
            .push(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0))
            .unwrap();

        let mut engine = StacklessProcEngine::<16384>::new();
        engine.load_unit(&compiled.bytes, &layout).unwrap();
        let mut frame = vec![0u8; compiled.frame_bytes as usize];
        let mut bridge = MockStacklessBridge {
            staged_ipc: None,
            status: SyscallStatus::Ok,
            ret_val: 0,
            traces: Vec::new(),
        };

        // Poll 1: endpoint empty -> ParkAwait with mask = 1 << 1, next_state = 1.
        let d1 = engine
            .poll_step(&mut frame, PollInput::Initial, 2_000, &mut bridge)
            .unwrap();
        assert_eq!(
            d1,
            PollDisposition::WaitEndpoints {
                mask: 1u64 << 1,
                next_state: 1,
            }
        );

        // Poll 2: message arrives on slot 1 -> resumes at state 1, consumes message, returns 100 + 7 + 20 + 3 + 4 = 134!
        bridge.staged_ipc = Some((
            1,
            StagedIpcMsg {
                ep_slot: 1,
                sender_pid: 7,
                msg_tag: 20,
                words: [3, 4, 0, 0],
            },
        ));
        let d2 = engine
            .poll_step(
                &mut frame,
                PollInput::Ready {
                    resume_state: 1,
                    ready_ep_mask: 1u64 << 1,
                },
                2_000,
                &mut bridge,
            )
            .unwrap();
        assert_eq!(d2, PollDisposition::Exit(134));
    }

    #[test]
    fn compile_and_execute_stackful_worker_and_negative_ret_val_without_sentinel() {
        let src = repo_file("apps/rune-stackful/worker.rn");
        let compiled = compile_source(&src).expect("worker.rn must compile");
        assert_eq!(compiled.kind, UnitKind::Stackful);
        assert_eq!(compiled.cspace_slot_count, 1);

        let mut layout = CSpaceLayout::heap_only();
        layout
            .push(CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0))
            .unwrap();

        let mut engine = StackfulEngine::<16384>::new();
        engine.load_unit(&compiled.bytes, &layout).unwrap();
        let mut bridge = MockStackfulBridge {
            image_len: compiled.bytes.len() as i64,
            status: SyscallStatus::Ok,
            calls: Vec::new(),
            traces: Vec::new(),
        };

        // accumulate(5) = 55; invoke!(WORKER_IMG, 1) -> unit_len; returns 55 + unit_len.
        let expected = 55 + compiled.bytes.len() as i32;
        assert_eq!(engine.run_main(4_000, &mut bridge), Ok(expected));
        assert_eq!(bridge.calls, vec![(2, 1, vec![])]);
        assert_eq!(bridge.traces.len(), 1);
        assert_eq!(bridge.traces[0].event_id, 0xB001);

        // Returning `-1` with `SyscallStatus::Ok` is a valid payload (55 + (-1) = 54), NOT an error!
        bridge.image_len = -1;
        assert_eq!(engine.run_main(4_000, &mut bridge), Ok(54));

        // Actual `SyscallStatus::InvalidCapability` takes the error branch -> returns `-1` and logs `0xB0FF`.
        bridge.status = SyscallStatus::InvalidCapability;
        assert_eq!(engine.run_main(4_000, &mut bridge), Ok(-1));
        assert_eq!(bridge.traces.last().unwrap().event_id, 0xB0FF);

        // Missing slot 2 in host CSpaceLayout fails fail-closed at load_unit with CSpaceSchemaMismatch.
        let mut bad_engine = StackfulEngine::<16384>::new();
        let empty_layout = CSpaceLayout::heap_only();
        assert_eq!(
            bad_engine.load_unit(&compiled.bytes, &empty_layout),
            Err(HostLoadError::CSpaceSchemaMismatch { slot: 2 })
        );
    }

    #[test]
    fn compile_and_execute_match_invoke_and_match_scratch_take_opt() {
        let inv_src = r#"
            cspace {
                slot IMG: ImageRead = 3;
            }
            fn main() -> i32 {
                let mut out: i64 = 0;
                match invoke!(IMG, 1) {
                    Ok(v) => { out = v + 10; }
                    Err(st) => { out = -(st * 100); }
                }
                return out;
            }
        "#;
        let c = compile_source(inv_src).expect("match invoke! must compile");
        let mut layout = CSpaceLayout::heap_only();
        layout
            .push(CSpaceSlotSpec::new(3, ExpectedCapKind::ImageRead, 0, 0))
            .unwrap();
        let mut eng = StackfulEngine::<16384>::new();
        eng.load_unit(&c.bytes, &layout).unwrap();

        // Ok(-1) must take Ok arm -> -1 + 10 = 9!
        let mut b_ok = MockStackfulBridge {
            image_len: -1,
            status: SyscallStatus::Ok,
            calls: Vec::new(),
            traces: Vec::new(),
        };
        assert_eq!(eng.run_main(2_000, &mut b_ok), Ok(9));

        // Err(PermissionDenied = 6) must take Err arm -> -600!
        let mut b_err = MockStackfulBridge {
            image_len: 99,
            status: SyscallStatus::PermissionDenied,
            calls: Vec::new(),
            traces: Vec::new(),
        };
        assert_eq!(eng.run_main(2_000, &mut b_err), Ok(-600));

        // TraceProbe with `match scratch_take_opt(0, key) { Some(t0) => ..., None => ... }`.
        let probe_src = r#"
            #[trace_probe]
            pub fn on_probe(p: ProbeEvent) -> ProbeOutcome {
                if p.probe_id == 0x0100 {
                    let _ = scratch_set(0, p.pid, p.timestamp_tsc);
                    return ProbeOutcome::FilterOut;
                }
                match scratch_take_opt(0, p.pid) {
                    Some(t0) => {
                        agg_scalar(0, p.pid, 0, p.timestamp_tsc - t0);
                        return ProbeOutcome::RecordRawEvent;
                    }
                    None => {
                        return ProbeOutcome::FilterOut;
                    }
                }
            }
        "#;
        let cp = compile_source(probe_src).expect("match scratch_take_opt must compile");
        assert_eq!(cp.kind, UnitKind::TraceProbe);
        let mut peng = TraceProbeEngine::<16384>::new();
        peng.load_unit(&cp.bytes).unwrap();
        let mut scratch = [const { ScratchMap::<256>::new() }; 4];
        let mut aggs = AggregationTableV2::new();
        let mut traces = RecordingTraceSink::<8>::new();
        let entry = ProbeEvent {
            timestamp_tsc: 1_000,
            pid: 5,
            domain: 1,
            probe_id: 0x0100,
            provider: 1,
            cpu_id: 0,
            flags: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
        };
        let exit = ProbeEvent {
            timestamp_tsc: 1_450,
            probe_id: 0x0101,
            ..entry
        };
        assert_eq!(
            peng.eval_probe(&entry, &mut scratch, &mut aggs, 2_000, &mut traces),
            Ok(ProbeOutcome::FilterOut)
        );
        assert_eq!(
            peng.eval_probe(&exit, &mut scratch, &mut aggs, 2_000, &mut traces),
            Ok(ProbeOutcome::RecordRawEvent)
        );
        let e = aggs
            .get(0, AggKey::new(5, 0))
            .expect("scalar agg must be committed");
        assert_eq!(e.agg_kind, AggKind::ScalarStats);
        assert_eq!(e.sum, 450);
    }

    #[test]
    fn compile_and_execute_htrace_v1_and_v2_probe_scripts() {
        let v1 = compile_source(&repo_file("policy/trace_syscall_latency.rn"))
            .expect("trace_syscall_latency.rn must compile");
        let v2 = compile_source(&repo_file("policy/trace_ipc_audit.rn"))
            .expect("trace_ipc_audit.rn must compile");
        assert_eq!(v1.kind, UnitKind::TraceProbe);
        assert_eq!(v2.kind, UnitKind::TraceProbe);
        assert_ne!(v1.blake3, v2.blake3);

        let mut engine = TraceProbeEngine::<16384>::new();
        engine.load_unit(&v1.bytes).unwrap();
        let mut scratch = [const { ScratchMap::<256>::new() }; 4];
        let mut aggs = AggregationTableV2::new();
        let mut traces = RecordingTraceSink::<16>::new();

        // Paired syscall:entry (0x0100) + syscall:exit (0x0101) for pid=7, cpu=2, selector=0x10 -> delta=620.
        let sc_entry = ProbeEvent {
            timestamp_tsc: 10_000,
            pid: 7,
            domain: 1,
            probe_id: 0x0100,
            provider: 1,
            cpu_id: 2,
            flags: 0,
            arg0: 0x10,
            arg1: 0,
            arg2: 0,
            arg3: 0,
        };
        let sc_exit = ProbeEvent {
            timestamp_tsc: 10_620,
            probe_id: 0x0101,
            ..sc_entry
        };
        assert_eq!(
            engine.eval_probe(&sc_entry, &mut scratch, &mut aggs, 5_000, &mut traces),
            Ok(ProbeOutcome::RecordRawEvent)
        );
        assert_eq!(scratch[0].len(), 1);

        assert_eq!(
            engine.eval_probe(&sc_exit, &mut scratch, &mut aggs, 5_000, &mut traces),
            Ok(ProbeOutcome::RecordRawEvent)
        );
        assert_eq!(scratch[0].len(), 0);

        let q = aggs
            .get(0, AggKey::new(7, 0x10))
            .expect("quantize agg 0 recorded");
        assert_eq!(q.agg_kind, AggKind::QuantizeLog2);
        assert_eq!(q.count, 1);
        assert_eq!(q.sum, 620);

        let lq = aggs
            .get(1, AggKey::new(7, 0x10))
            .expect("lquantize agg 1 recorded");
        assert_eq!(lq.agg_kind, AggKind::LquantizeLinear);
        assert_eq!(lq.count, 1);
        assert_eq!(lq.sum, 620);
        // base=0, step=500, steps=50 -> 620 falls into [500, 1000) -> bucket 2.
        assert_eq!(lq.buckets[2], 1);

        // USDT event (provider 64, probe 0x0700) recorded in agg 2 (Count).
        let usdt = ProbeEvent {
            timestamp_tsc: 11_000,
            pid: 7,
            domain: 1,
            probe_id: 0x0700,
            provider: 64,
            cpu_id: 0,
            flags: 0,
            arg0: 0x3002,
            arg1: 42,
            arg2: 0,
            arg3: 0,
        };
        assert_eq!(
            engine.eval_probe(&usdt, &mut scratch, &mut aggs, 5_000, &mut traces),
            Ok(ProbeOutcome::RecordRawEvent)
        );
        let uc = aggs.get(2, AggKey::new(7, 0x3002)).unwrap();
        assert_eq!(uc.agg_kind, AggKind::Count);
        assert_eq!(uc.count, 1);

        // Unmatched IPC probe ignored by v1.
        let ipc_ev = ProbeEvent {
            timestamp_tsc: 12_000,
            pid: 3,
            domain: 1,
            probe_id: 0x0200,
            provider: 2,
            cpu_id: 0,
            flags: 0,
            arg0: 0,
            arg1: 128,
            arg2: 0xE001,
            arg3: 0,
        };
        assert_eq!(
            engine.eval_probe(&ipc_ev, &mut scratch, &mut aggs, 5_000, &mut traces),
            Ok(ProbeOutcome::FilterOut)
        );

        // Hot-swap LIVE to v2: ignores SYSCALL, aggregates IPC/CAP/LIFECYCLE/USDT!
        engine.load_unit(&v2.bytes).unwrap();
        aggs = AggregationTableV2::new();
        assert_eq!(
            engine.eval_probe(&sc_exit, &mut scratch, &mut aggs, 5_000, &mut traces),
            Ok(ProbeOutcome::FilterOut)
        );
        assert_eq!(
            engine.eval_probe(&usdt, &mut scratch, &mut aggs, 5_000, &mut traces),
            Ok(ProbeOutcome::RecordRawEvent)
        );
        assert_eq!(aggs.get(3, AggKey::new(7, 0x3002)).unwrap().count, 1);
        assert_eq!(
            engine.eval_probe(&ipc_ev, &mut scratch, &mut aggs, 5_000, &mut traces),
            Ok(ProbeOutcome::RecordRawEvent)
        );
        let ipc_q = aggs.get(0, AggKey::new(3, 0x0200)).unwrap();
        assert_eq!(ipc_q.agg_kind, AggKind::QuantizeLog2);
        assert_eq!(ipc_q.sum, 128);

        let cap_ev = ProbeEvent {
            timestamp_tsc: 12_500,
            pid: 1,
            domain: 1,
            probe_id: 0x0400,
            provider: 8,
            cpu_id: 0,
            flags: 0,
            arg0: 12,
            arg1: 3,
            arg2: 1,
            arg3: 0,
        };
        assert_eq!(
            engine.eval_probe(&cap_ev, &mut scratch, &mut aggs, 5_000, &mut traces),
            Ok(ProbeOutcome::RecordRawEvent)
        );
        assert_eq!(aggs.get(1, AggKey::new(1, 0x0400)).unwrap().count, 1);

        let lc_ev = ProbeEvent {
            timestamp_tsc: 13_000,
            pid: 5,
            domain: 1,
            probe_id: 0x0600,
            provider: 32,
            cpu_id: 0,
            flags: 0,
            arg0: 77,
            arg1: 1,
            arg2: 0,
            arg3: 0,
        };
        assert_eq!(
            engine.eval_probe(&lc_ev, &mut scratch, &mut aggs, 5_000, &mut traces),
            Ok(ProbeOutcome::RecordRawEvent)
        );
        let lc_s = aggs.get(2, AggKey::new(5, 0x0600)).unwrap();
        assert_eq!(lc_s.agg_kind, AggKind::ScalarStats);
        assert_eq!(lc_s.sum, 77);

        // Hot-swap LIVE to `trace_trap_rollback.rn`: verify transactional `StepEffects` rollback
        // on `VmError::DivisionByZero` (`0x81EE` with `arg1 == 0`; `QA-033 §2b`).
        let trap_unit = compile_source(&repo_file("policy/trace_trap_rollback.rn"))
            .expect("trace_trap_rollback.rn must compile");
        assert_eq!(trap_unit.kind, UnitKind::TraceProbe);
        engine.load_unit(&trap_unit.bytes).unwrap();
        for m in &mut scratch {
            m.reset();
        }
        aggs = AggregationTableV2::new();
        assert_eq!(
            engine.eval_probe(&usdt, &mut scratch, &mut aggs, 5_000, &mut traces),
            Ok(ProbeOutcome::RecordRawEvent)
        );
        assert_eq!(engine.global(0), Some(1));
        assert_eq!(aggs.get(0, AggKey::new(7, 0x3002)).unwrap().count, 1);

        let trap_ev = ProbeEvent {
            timestamp_tsc: 14_000,
            pid: 7,
            domain: 1,
            probe_id: 0x0700,
            provider: 64,
            cpu_id: 0,
            flags: 0,
            arg0: 0x81EE,
            arg1: 0,
            arg2: 0,
            arg3: 0,
        };
        assert_eq!(
            engine.eval_probe(&trap_ev, &mut scratch, &mut aggs, 5_000, &mut traces),
            Err(halos_rune_host::HostVmError::DivisionByZero)
        );
        // 100% rollback: global, scratch[0], and agg_id=9 are completely untouched!
        assert_eq!(engine.global(0), Some(1));
        assert_eq!(scratch[0].len(), 0);
        assert!(aggs.get(9, AggKey::new(7, 0x81EE)).is_none());
    }

    #[test]
    fn non_zero_init_globals_and_deterministic_compilation_across_all_repo_scripts() {
        let src = r#"
            state threshold: i64 = 42;
            state bias: i64 = -7;
            fn main() -> i32 {
                threshold += bias;
                return threshold;
            }
        "#;
        let compiled = compile_source(src).unwrap();
        // Zero hidden globals[0] flag slot! Exactly 2 global slots with init_globals = [42, -7].
        assert_eq!(compiled.global_slots, 2);
        let parsed = Unit::parse(&compiled.bytes).unwrap();
        assert_eq!(parsed.global_slots(), 2);
        assert_eq!(parsed.init_global(0), Some(42));
        assert_eq!(parsed.init_global(1), Some(-7));

        let mut eng = StackfulEngine::<16384>::new();
        eng.load_unit(&compiled.bytes, &CSpaceLayout::heap_only())
            .unwrap();
        let mut bridge = MockStackfulBridge {
            image_len: 0,
            status: SyscallStatus::Ok,
            calls: Vec::new(),
            traces: Vec::new(),
        };
        assert_eq!(eng.run_main(2_000, &mut bridge), Ok(35));

        // Determinism across all 7 repo `.rn` scripts.
        for rel in [
            "policy/default_policy.rn",
            "policy/policy_v2.rn",
            "policy/trace_syscall_latency.rn",
            "policy/trace_ipc_audit.rn",
            "policy/trace_trap_rollback.rn",
            "apps/rune-stackless/counter.rn",
            "apps/rune-stackful/worker.rn",
        ] {
            let text = repo_file(rel);
            let a = compile_source(&text).unwrap_or_else(|e| panic!("{rel} failed: {e}"));
            let b = compile_source(&text).unwrap();
            assert_eq!(a.bytes, b.bytes, "{rel} compilation must be deterministic");
            assert_eq!(a.blake3, b.blake3);
        }
    }

    #[test]
    fn negative_compile_v060_safety_invariants() {
        // 1. Legacy single-value `let r = invoke!(...)` rejected -> UnhandledInvokeStatus.
        let legacy_invoke = r#"
            cspace { slot IMG: ImageRead = 2; }
            fn main() -> i32 {
                let r = invoke!(IMG, 1);
                return r;
            }
        "#;
        assert!(matches!(
            compile_source(legacy_invoke),
            Err(CompileError::UnhandledInvokeStatus { .. })
        ));

        // 1b. Discarding status via wildcard `let (val, _) = invoke!(...)` rejected -> UnhandledInvokeStatus.
        let discard_status = r#"
            cspace { slot IMG: ImageRead = 2; }
            fn main() -> i32 {
                let (val, _) = invoke!(IMG, 1);
                return val;
            }
        "#;
        assert!(matches!(
            compile_source(discard_status),
            Err(CompileError::UnhandledInvokeStatus { .. })
        ));

        // 2. Slot 0 reserved for HeapGrant -> ReservedHeapSlot.
        let slot0 = r#"
            cspace { slot HEAP: ImageRead = 0; }
            fn main() -> i32 { return 0; }
        "#;
        assert!(matches!(
            compile_source(slot0),
            Err(CompileError::ReservedHeapSlot { .. })
        ));

        // 3. Slot 64 out of bounds -> CSpaceSlotOutOfBounds.
        let slot64 = r#"
            cspace { slot OOB: ImageRead = 64; }
            fn main() -> i32 { return 0; }
        "#;
        assert!(matches!(
            compile_source(slot64),
            Err(CompileError::CSpaceSlotOutOfBounds {
                slot: 64,
                max: 64,
                ..
            })
        ));

        // 4. Undeclared slot symbol -> UndeclaredCSpaceSlot.
        let undeclared = r#"
            fn main() -> i32 {
                let (v, _st) = invoke!(MYSTERY_SLOT, 1);
                return v;
            }
        "#;
        assert!(matches!(
            compile_source(undeclared),
            Err(CompileError::UndeclaredCSpaceSlot { .. })
        ));

        // 5. `await ipc_recv` on `EndpointSend` -> IncompatibleSlotKind.
        let wrong_ep = r#"
            cspace { slot TX: EndpointSend = 1; }
            #[sentinelproc]
            async fn run() -> i32 {
                let (s, _t, _a, _b, _c, _d) = await ipc_recv(TX);
                return s;
            }
        "#;
        assert!(matches!(
            compile_source(wrong_ep),
            Err(CompileError::IncompatibleSlotKind { .. })
        ));

        // 6. Cross-UnitKind forbidden features (`§2.1` capability matrix).
        let cspace_in_policy = r#"
            cspace { slot IMG: ImageRead = 2; }
            fn on_event(ev: PolicyEvent) { return; }
        "#;
        assert!(matches!(
            compile_source(cspace_in_policy),
            Err(CompileError::ForbiddenInUnitKind {
                kind: UnitKind::Policy,
                ..
            })
        ));

        let cspace_in_probe = r#"
            cspace { slot IMG: ImageRead = 2; }
            fn on_probe(p: ProbeEvent) -> ProbeOutcome { return ProbeOutcome::FilterOut; }
        "#;
        assert!(matches!(
            compile_source(cspace_in_probe),
            Err(CompileError::ForbiddenInUnitKind {
                kind: UnitKind::TraceProbe,
                ..
            })
        ));

        let emit_in_stackful = r#"
            fn main() -> i32 {
                emit_teardown(1, 0);
                return 0;
            }
        "#;
        assert!(matches!(
            compile_source(emit_in_stackful),
            Err(CompileError::ForbiddenInUnitKind {
                kind: UnitKind::Stackful,
                ..
            })
        ));

        let agg_in_policy = r#"
            fn on_event(ev: PolicyEvent) {
                agg_count(0, ev.pid, 0, 1);
                return;
            }
        "#;
        assert!(matches!(
            compile_source(agg_in_policy),
            Err(CompileError::ForbiddenInUnitKind {
                kind: UnitKind::Policy,
                ..
            })
        ));

        // 7. Invalid `agg_lquantize` bounds (`base < 0`, `step <= 0`, `steps > 62`).
        for bad_lq in [
            "fn on_probe(p: ProbeEvent) -> ProbeOutcome { agg_lquantize(0, 1, 0, 10, -1, 10, 5); return ProbeOutcome::FilterOut; }",
            "fn on_probe(p: ProbeEvent) -> ProbeOutcome { agg_lquantize(0, 1, 0, 10, 0, 0, 5); return ProbeOutcome::FilterOut; }",
            "fn on_probe(p: ProbeEvent) -> ProbeOutcome { agg_lquantize(0, 1, 0, 10, 0, 10, 63); return ProbeOutcome::FilterOut; }",
        ] {
            assert!(
                matches!(
                    compile_source(bad_lq),
                    Err(CompileError::InvalidLQuantizeBounds { .. })
                ),
                "expected InvalidLQuantizeBounds for: {bad_lq}"
            );
        }

        // 8. Recursion forbidden in BOTH `SentinelProcStackless` AND `TraceProbe`.
        let rec_stackless = r#"
            fn ping(x: i64) -> i64 { return pong(x); }
            fn pong(x: i64) -> i64 { return ping(x); }
            #[sentinelproc]
            async fn run() -> i32 {
                let v = ping(1);
                await yield_state();
                return v;
            }
        "#;
        assert!(matches!(
            compile_source(rec_stackless),
            Err(CompileError::RecursionForbidden { .. })
        ));

        let rec_probe = r#"
            fn loop_fn(x: i64) -> i64 { return loop_fn(x); }
            fn on_probe(p: ProbeEvent) -> ProbeOutcome {
                let _ = loop_fn(p.pid);
                return ProbeOutcome::FilterOut;
            }
        "#;
        assert!(matches!(
            compile_source(rec_probe),
            Err(CompileError::RecursionForbidden { .. })
        ));

        // 9. Unknown native function rejected.
        let bad_native = "fn main() -> i32 { open_file(1, 2); return 0; }";
        assert!(matches!(
            compile_source(bad_native),
            Err(CompileError::UnknownFunction { ref name, .. }) if name == "open_file"
        ));
    }

    #[test]
    fn short_circuit_scoping_immutability_and_64bit_literals() {
        // Short-circuit && / || avoids division by zero.
        let sc_src = r#"
            fn main() -> i32 {
                let mut ok: i64 = 0;
                if 0 != 0 && (10 / 0) > 1 {
                    ok += 100;
                } else {
                    ok += 1;
                }
                if true || (10 / 0) > 1 {
                    ok += 10;
                }
                return ok;
            }
        "#;
        let c = compile_source(sc_src).unwrap();
        let mut eng = StackfulEngine::<16384>::new();
        eng.load_unit(&c.bytes, &CSpaceLayout::heap_only()).unwrap();
        let mut bridge = MockStackfulBridge {
            image_len: 0,
            status: SyscallStatus::Ok,
            calls: Vec::new(),
            traces: Vec::new(),
        };
        assert_eq!(eng.run_main(2_000, &mut bridge), Ok(11));

        // Lexical shadowing preserves outer binding.
        let shadow_src = r#"
            fn main() -> i32 {
                let x: i64 = 10;
                if true {
                    let x: i64 = 99;
                    let _y = x;
                }
                return x;
            }
        "#;
        let cs = compile_source(shadow_src).unwrap();
        eng.load_unit(&cs.bytes, &CSpaceLayout::heap_only())
            .unwrap();
        assert_eq!(eng.run_main(2_000, &mut bridge), Ok(10));

        // 64-bit hex (including leading zeros) and i64::MIN literals.
        let lit_src = r#"
            const ALL_ONES: i64 = 0xFFFF_FFFF_FFFF_FFFF;
            const LEADING_ZEROS: i64 = 0x0000_0000_0000_0000_002A;
            const MIN_VAL: i64 = -9223372036854775808;
            fn main() -> i32 {
                if ALL_ONES == -1 && LEADING_ZEROS == 42 && MIN_VAL < 0 {
                    return 77;
                }
                return 0;
            }
        "#;
        let cl = compile_source(lit_src).unwrap();
        eng.load_unit(&cl.bytes, &CSpaceLayout::heap_only())
            .unwrap();
        assert_eq!(eng.run_main(2_000, &mut bridge), Ok(77));

        // Duplicate match arms (`Ok`/`Err` and `Some`/`None`) rejected with ParseError.
        assert!(matches!(
            compile_source(
                r#"
                cspace { slot IMG: ImageRead = 2; }
                fn main() -> i32 {
                    match invoke!(IMG, 1) {
                        Ok(a) => { return a; }
                        Ok(b) => { return b; }
                        Err(e) => { return e; }
                    }
                    return 0;
                }
                "#
            ),
            Err(CompileError::Parse(_))
        ));
        assert!(matches!(
            compile_source(
                r#"
                #[trace_probe]
                pub fn on_probe(ev: ProbeEvent) -> ProbeOutcome {
                    match scratch_get_opt(0, ev.pid) {
                        Some(a) => {}
                        None => {}
                        None => {}
                    }
                    return ProbeOutcome::FilterOut;
                }
                "#
            ),
            Err(CompileError::Parse(err)) if err.message.contains("duplicate `None`")
        ));

        // Uncalled recursive helper in TraceProbe / SentinelProcStackless rejected -> RecursionForbidden.
        assert!(matches!(
            compile_source(
                r#"
                fn dead_rec(n: i64) -> i64 {
                    return dead_rec(n);
                }
                #[trace_probe]
                pub fn on_probe(ev: ProbeEvent) -> ProbeOutcome {
                    return ProbeOutcome::FilterOut;
                }
                "#
            ),
            Err(CompileError::RecursionForbidden { .. })
        ));
        assert!(matches!(
            compile_source(
                r#"
                fn dead_a(n: i64) -> i64 { return dead_b(n); }
                fn dead_b(n: i64) -> i64 { return dead_a(n); }
                #[sentinelproc]
                async fn run() -> i32 {
                    return 0;
                }
                "#
            ),
            Err(CompileError::RecursionForbidden { .. })
        ));

        // Overflowing decimal, overflowing hex, deep nesting, immutability, async without #[sentinelproc].
        assert!(matches!(
            compile_source("fn main() -> i32 { return 9223372036854775808; }"),
            Err(CompileError::Parse(_))
        ));
        assert!(matches!(
            compile_source("fn main() -> i32 { return 0x1_0000_0000_0000_0000; }"),
            Err(CompileError::Lex(_))
        ));
        assert!(matches!(
            compile_source("fn main() -> i32 { let x = 1; x = 2; return x; }"),
            Err(CompileError::Semantic { .. })
        ));
        assert!(matches!(
            compile_source("async fn main() -> i32 { return 0; }"),
            Err(CompileError::Semantic { .. })
        ));
        let mut deep = String::from("fn main() -> i32 { return ");
        for _ in 0..80 {
            deep.push('(');
        }
        deep.push('1');
        for _ in 0..80 {
            deep.push(')');
        }
        deep.push_str("; }");
        assert!(matches!(compile_source(&deep), Err(CompileError::Parse(_))));
    }
}
