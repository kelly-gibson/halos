//! HALOS v0.5.0 Ahead-of-Time Rune Compiler (`halos-runec`).
//!
//! Zero external crates (depends solely on `halos-abi`, `halos-cap`,
//! `halos-hash`, and `halos-rune-vm`).

#![forbid(unsafe_code)]

pub mod ast;
pub mod compiler;
pub mod lexer;
pub mod parser;

pub use crate::compiler::{CompileError, CompiledUnit, compile_source};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use halos_abi::{Epoch, GroupId, ProcessId, TraceRecord};
    use halos_rune_vm::{
        BoundNativeHost, Decision, EVENT_KIND_FAULT, EVENT_KIND_TICK, FRAME_HEADER_BYTES,
        PolicyEvent, SentinelProcStatus, Unit, UnitKind, Vm,
    };

    use super::*;

    #[derive(Default)]
    struct HarnessHost {
        restarts: Vec<(ProcessId, u32)>,
        teardowns: Vec<(ProcessId, u32)>,
        cap_invokes: Vec<(u32, u32, Vec<u64>)>,
        traces: Vec<TraceRecord>,
        image_len: u64,
        fail_cap_status: u32,
    }

    impl BoundNativeHost for HarnessHost {
        fn propose_restart(&mut self, target: ProcessId, reason_hint: u32) {
            self.restarts.push((target, reason_hint));
        }

        fn propose_teardown(&mut self, target: ProcessId, reason_hint: u32) {
            self.teardowns.push((target, reason_hint));
        }

        fn cap_invoke(&mut self, slot: u32, selector: u32, args: &[u64]) -> (u64, u32) {
            self.cap_invokes.push((slot, selector, args.to_vec()));
            if self.fail_cap_status != 0 {
                return (0, self.fail_cap_status);
            }
            if selector == 1 && args.is_empty() {
                return (self.image_len, 0);
            }
            let sum = args.iter().copied().fold(0u64, u64::wrapping_add);
            (sum, 0)
        }

        fn trace(&mut self, record: &TraceRecord) {
            self.traces.push(*record);
        }
    }

    fn repo_file(rel: &str) -> String {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.push("../..");
        p.push(rel);
        std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", p.display()))
    }

    #[test]
    fn compile_and_execute_default_policy_all_three_otp_strategies() {
        let src = repo_file("policy/default_policy.rn");
        let compiled = compile_source(&src).expect("default_policy.rn must compile");
        assert_eq!(compiled.kind, UnitKind::Policy);
        assert_eq!(compiled.global_slots, 6);
        let unit = Unit::parse(&compiled.bytes).expect("HRNEUNIT must verify");

        let mut vm = Vm::new();
        let mut host = HarnessHost::default();

        fn pid(n: u64) -> ProcessId {
            ProcessId::new(n).unwrap()
        }
        fn ep(n: u64) -> Epoch {
            Epoch::new(n).unwrap()
        }
        fn grp(n: u64) -> GroupId {
            GroupId::new(n).unwrap()
        }

        // Non-fault event is ignored cleanly.
        let tick = PolicyEvent {
            kind: EVENT_KIND_TICK,
            pid: pid(10),
            epoch: ep(1),
            group_id: Some(grp(1)),
            fault_kind: 0,
            timestamp: 100,
        };
        assert_eq!(
            vm.call_on_event(&unit, &mut host, tick, 500),
            Ok(Decision::Ignore)
        );

        // Group 1 (one_for_one): 2 restarts then escalate.
        for attempt in 1..=3u64 {
            let ev = PolicyEvent {
                kind: EVENT_KIND_FAULT,
                pid: pid(10),
                epoch: ep(attempt),
                group_id: Some(grp(1)),
                fault_kind: 0,
                timestamp: attempt * 100,
            };
            let dec = vm.call_on_event(&unit, &mut host, ev, 500).unwrap();
            if attempt <= 2 {
                assert_eq!(
                    dec,
                    Decision::Restart {
                        pid: pid(10),
                        reason: 0x1001
                    }
                );
            } else {
                assert_eq!(
                    dec,
                    Decision::Escalate {
                        group_id: grp(1),
                        reason: 0x10FF
                    }
                );
            }
        }

        // Group 2 (one_for_all): 2 group restarts then escalate.
        for attempt in 1..=3u64 {
            let ev = PolicyEvent {
                kind: EVENT_KIND_FAULT,
                pid: pid(20),
                epoch: ep(attempt),
                group_id: Some(grp(2)),
                fault_kind: 1,
                timestamp: attempt * 200,
            };
            let dec = vm.call_on_event(&unit, &mut host, ev, 500).unwrap();
            if attempt <= 2 {
                assert_eq!(
                    dec,
                    Decision::RestartGroup {
                        group_id: grp(2),
                        reason: 0x2001
                    }
                );
            } else {
                assert_eq!(
                    dec,
                    Decision::Escalate {
                        group_id: grp(2),
                        reason: 0x20FF
                    }
                );
            }
        }

        // Group 3 (rest_for_one): restarts faulted worker + downstream peer (`pid + 1`)
        // via proposals while returning `Decision::Ignore` (sparing upstream peers!), then escalates.
        host.restarts.clear();
        for attempt in 1..=3u64 {
            let ev = PolicyEvent {
                kind: EVENT_KIND_FAULT,
                pid: pid(30),
                epoch: ep(attempt),
                group_id: Some(grp(3)),
                fault_kind: 2,
                timestamp: attempt * 300,
            };
            let dec = vm.call_on_event(&unit, &mut host, ev, 500).unwrap();
            if attempt <= 2 {
                assert_eq!(dec, Decision::Ignore);
            } else {
                assert_eq!(
                    dec,
                    Decision::Escalate {
                        group_id: grp(3),
                        reason: 0x30FF
                    }
                );
            }
        }
        // Two attempts × (pid 30 + downstream pid 31) = 4 propose_restart calls.
        assert_eq!(
            host.restarts,
            vec![
                (pid(30), 0x3001),
                (pid(31), 0x3002),
                (pid(30), 0x3001),
                (pid(31), 0x3002),
            ]
        );
        // 3 groups escalated once each -> 3 teardowns.
        assert_eq!(host.teardowns.len(), 3);

        // Time-windowed intensity reset: after > 1000 ticks past g1_window_start (100),
        // Group 1 counter resets and admits Restart again cleanly!
        let ev_after_window = PolicyEvent {
            kind: EVENT_KIND_FAULT,
            pid: pid(10),
            epoch: ep(4),
            group_id: Some(grp(1)),
            fault_kind: 0,
            timestamp: 1200,
        };
        assert_eq!(
            vm.call_on_event(&unit, &mut host, ev_after_window, 500),
            Ok(Decision::Restart {
                pid: pid(10),
                reason: 0x1001
            })
        );
    }

    #[test]
    fn compile_and_execute_policy_v2_hot_swap() {
        let v1 = compile_source(&repo_file("policy/default_policy.rn")).unwrap();
        let v2 = compile_source(&repo_file("policy/policy_v2.rn")).unwrap();
        assert_ne!(v1.blake3, v2.blake3);

        let unit_v2 = Unit::parse(&v2.bytes).unwrap();
        let mut vm = Vm::new();
        let mut host = HarnessHost::default();

        // v2 tolerates 5 restarts with distinct reason_hint and trace tag 0x5002.
        for attempt in 1..=6u64 {
            let ev = PolicyEvent {
                kind: EVENT_KIND_FAULT,
                pid: ProcessId::new(42).unwrap(),
                epoch: Epoch::new(attempt).unwrap(),
                group_id: GroupId::new(1),
                fault_kind: 0,
                timestamp: attempt * 50,
            };
            let dec = vm.call_on_event(&unit_v2, &mut host, ev, 500).unwrap();
            if attempt <= 5 {
                assert_eq!(
                    dec,
                    Decision::Restart {
                        pid: ProcessId::new(42).unwrap(),
                        reason: 0x5002
                    }
                );
            } else {
                assert_eq!(
                    dec,
                    Decision::Escalate {
                        group_id: GroupId::new(1).unwrap(),
                        reason: 0x50FF
                    }
                );
            }
        }
        assert_eq!(host.traces[0].event_id, 0x5002);
    }

    #[test]
    fn compile_and_execute_sentinelproc_counter_across_two_suspends() {
        let src = repo_file("apps/rune-stackless/counter.rn");
        let compiled = compile_source(&src).expect("counter.rn must compile");
        assert_eq!(compiled.kind, UnitKind::SentinelProcStackless);
        assert_eq!(compiled.frame_slots, 2);
        assert_eq!(compiled.root_frame_size, (FRAME_HEADER_BYTES + 16) as u32);
        assert_eq!(compiled.suspend_points, 2);

        let unit = Unit::parse(&compiled.bytes).unwrap();
        let mut frame = vec![0u8; compiled.root_frame_size as usize];
        frame[4..8].copy_from_slice(&compiled.root_frame_size.to_le_bytes());
        let mut host = HarnessHost::default();

        // Poll 1: counter = 10, step = 5, trace(0xA001), suspend -> state 1.
        let mut vm1 = Vm::new();
        assert_eq!(
            vm1.poll_sentinelproc(&unit, &mut host, &mut frame, 500),
            Ok(SentinelProcStatus::Pending { next_state: 1 })
        );
        assert_eq!(u32::from_le_bytes(frame[0..4].try_into().unwrap()), 1);
        assert_eq!(i64::from_le_bytes(frame[16..24].try_into().unwrap()), 10);
        assert_eq!(i64::from_le_bytes(frame[24..32].try_into().unwrap()), 5);

        // Poll 2 (fresh VM instance proving full flat-state migration!):
        // counter = 15, step = 12, trace(0xA002), suspend -> state 2.
        let mut vm2 = Vm::new();
        assert_eq!(
            vm2.poll_sentinelproc(&unit, &mut host, &mut frame, 500),
            Ok(SentinelProcStatus::Pending { next_state: 2 })
        );
        assert_eq!(i64::from_le_bytes(frame[16..24].try_into().unwrap()), 15);
        assert_eq!(i64::from_le_bytes(frame[24..32].try_into().unwrap()), 12);

        // Poll 3: counter = 15 + 12 * 2 = 39, trace(0xA003), Completed(39).
        let mut vm3 = Vm::new();
        assert_eq!(
            vm3.poll_sentinelproc(&unit, &mut host, &mut frame, 500),
            Ok(SentinelProcStatus::Completed(39))
        );
        assert_eq!(host.traces.len(), 3);
        assert_eq!(host.traces[0].event_id, 0xA001);
        assert_eq!(host.traces[1].event_id, 0xA002);
        assert_eq!(host.traces[2].event_id, 0xA003);
    }

    #[test]
    fn compile_and_execute_stackful_worker() {
        let src = repo_file("apps/rune-stackful/worker.rn");
        let compiled = compile_source(&src).expect("worker.rn must compile");
        assert_eq!(compiled.kind, UnitKind::Stackful);

        let unit = Unit::parse(&compiled.bytes).unwrap();
        let mut vm = Vm::new();
        let mut host = HarnessHost {
            image_len: compiled.bytes.len() as u64,
            ..HarnessHost::default()
        };

        // accumulate(5) = 55; invoke!(2, CAP_OP_IMAGE_READ_LEN=1) -> unit_len; returns 55 + unit_len.
        let expected = 55 + compiled.bytes.len() as i64;
        assert_eq!(vm.run_stackful(&unit, &mut host, 1000), Ok(expected));
        assert_eq!(host.cap_invokes, vec![(2, 1, vec![])]);
        assert_eq!(host.traces.len(), 1);
        assert_eq!(host.traces[0].event_id, 0xB001);

        // When capability syscall fails (status != 0), `invoke!` returns `-1` sentinel -> 55 + (-1) = 54.
        host.fail_cap_status = 2; // InvalidCapability
        assert_eq!(vm.run_stackful(&unit, &mut host, 1000), Ok(54));
    }

    #[test]
    fn negative_compile_cspace_slot_out_of_bounds() {
        let bad_src = r#"
            fn main() {
                let r = invoke!(64, 1, 0, 0);
                return r;
            }
        "#;
        let err = compile_source(bad_src).expect_err("slot 64 must fail at compile time");
        assert!(matches!(
            err,
            CompileError::CSpaceSlotOutOfBounds {
                slot: 64,
                max: 64,
                ..
            }
        ));
    }

    #[test]
    fn negative_compile_recursive_sentinelproc_rejected() {
        let direct_rec = r#"
            #[sentinelproc]
            async fn run() {
                await yield_state();
                return run();
            }
        "#;
        let err1 = compile_source(direct_rec).expect_err("direct recursion must be rejected");
        assert!(matches!(err1, CompileError::RecursionForbidden { .. }));

        let mutual_rec = r#"
            fn ping(x: i64) {
                return pong(x);
            }
            fn pong(x: i64) {
                return ping(x);
            }
            #[sentinelproc]
            async fn run() {
                let v = ping(1);
                await yield_state();
                return v;
            }
        "#;
        let err2 = compile_source(mutual_rec).expect_err("mutual recursion must be rejected");
        assert!(matches!(err2, CompileError::RecursionForbidden { .. }));
    }

    #[test]
    fn negative_compile_disallowed_native_function_rejected() {
        let bad_native = r#"
            fn main() {
                open_file(1, 2);
                return 0;
            }
        "#;
        let err = compile_source(bad_native).expect_err("unknown native must fail compilation");
        assert!(matches!(
            err,
            CompileError::UnknownFunction { ref name, .. } if name == "open_file"
        ));
    }

    #[test]
    fn short_circuit_and_or_avoid_division_by_zero() {
        let src = r#"
            fn main() {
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
        let compiled = compile_source(src).expect("short-circuit program must compile");
        let unit = Unit::parse(&compiled.bytes).unwrap();
        let mut vm = Vm::new();
        let mut host = HarnessHost::default();
        assert_eq!(vm.run_stackful(&unit, &mut host, 500), Ok(11));
    }

    #[test]
    fn lexical_scoping_immutability_and_async_validation() {
        // 1. Inner `let x = 99` must NOT clobber outer `let x = 10` (both stackful & sentinelproc).
        let scoped_src = r#"
            fn main() {
                let x: i64 = 10;
                if true {
                    let x: i64 = 99;
                    let _y = x;
                }
                return x;
            }
        "#;
        let compiled = compile_source(scoped_src).expect("lexical shadowing must compile");
        let unit = Unit::parse(&compiled.bytes).unwrap();
        let mut vm = Vm::new();
        let mut host = HarnessHost::default();
        assert_eq!(vm.run_stackful(&unit, &mut host, 500), Ok(10));

        // 2. `await yield_state()` inside `while` AND `if/else` lowers and runs cleanly!
        let loop_await_src = r#"
            #[sentinelproc]
            async fn run() {
                let mut i: i64 = 0;
                let mut sum: i64 = 0;
                while i < 3 {
                    sum += i + 1;
                    i += 1;
                    await yield_state();
                }
                if sum == 6 {
                    let bonus: i64 = 40;
                    await yield_state();
                    sum += bonus;
                } else {
                    sum = -1;
                }
                return sum;
            }
        "#;
        let c_sl = compile_source(loop_await_src).expect("await inside while & if must compile");
        let u_sl = Unit::parse(&c_sl.bytes).unwrap();
        let mut frame = vec![0u8; c_sl.root_frame_size as usize];
        frame[4..8].copy_from_slice(&c_sl.root_frame_size.to_le_bytes());

        // 3 yields in while (all state 1) + 1 yield in if (state 2) + final completion (46)!
        let mut states = Vec::new();
        let mut result = None;
        for _ in 0..10 {
            let mut poll_vm = Vm::new();
            match poll_vm
                .poll_sentinelproc(&u_sl, &mut host, &mut frame, 500)
                .unwrap()
            {
                SentinelProcStatus::Pending { next_state } => states.push(next_state),
                SentinelProcStatus::Completed(v) => {
                    result = Some(v);
                    break;
                }
            }
        }
        assert_eq!(states, vec![1, 1, 1, 2]);
        assert_eq!(result, Some(46));

        // 3. Mutating an immutable `let x = 1; x = 2;` fails compilation.
        let immut_err = compile_source("fn main() { let x = 1; x = 2; return x; }")
            .expect_err("assigning to immutable let must fail");
        assert!(matches!(immut_err, CompileError::Semantic { .. }));

        // 4. Mutating `ev = 1;` fails compilation.
        let ev_err = compile_source("fn on_event(ev) { ev = 1; return Decision::Ignore; }")
            .expect_err("assigning to ev must fail");
        assert!(matches!(ev_err, CompileError::Semantic { .. }));

        // 5. `async fn main()` without `#[sentinelproc]` fails compilation.
        let async_err = compile_source("async fn main() { return 0; }")
            .expect_err("async fn without #[sentinelproc] must fail");
        assert!(matches!(async_err, CompileError::Semantic { .. }));
    }

    #[test]
    fn lexer_full_64bit_hex_i64_min_and_parser_depth_bound() {
        // 1. 0xFFFF_FFFF_FFFF_FFFF (-1i64) and -9223372036854775808 (i64::MIN).
        let src = r#"
            const ALL_ONES: i64 = 0xFFFF_FFFF_FFFF_FFFF;
            const MIN_VAL: i64 = -9223372036854775808;
            fn main() {
                if ALL_ONES == -1 && MIN_VAL < 0 {
                    return MIN_VAL;
                }
                return 0;
            }
        "#;
        let compiled = compile_source(src).expect("64-bit hex and i64::MIN must compile");
        let unit = Unit::parse(&compiled.bytes).unwrap();
        let mut vm = Vm::new();
        let mut host = HarnessHost::default();
        assert_eq!(vm.run_stackful(&unit, &mut host, 500), Ok(i64::MIN));

        // 2. Positive decimal 9223372036854775808 overflows i64 -> Parse error.
        let pos_overflow = compile_source("fn main() { return 9223372036854775808; }")
            .expect_err("positive 2^63 must fail");
        assert!(matches!(pos_overflow, CompileError::Parse(_)));

        // 3. > 16 hex digits rejected by lexer.
        let hex_overflow = compile_source("fn main() { return 0x1_0000_0000_0000_0000; }")
            .expect_err("> 16 hex digits must fail");
        assert!(matches!(hex_overflow, CompileError::Lex(_)));

        // 4. Deeply nested parentheses (> MAX_AST_DEPTH = 64) rejected cleanly without stack overflow.
        let mut deep = String::from("fn main() { return ");
        for _ in 0..80 {
            deep.push('(');
        }
        deep.push('1');
        for _ in 0..80 {
            deep.push(')');
        }
        deep.push_str("; }");
        let depth_err = compile_source(&deep).expect_err("deep nesting must be rejected");
        assert!(matches!(depth_err, CompileError::Parse(_)));
    }

    #[test]
    fn compile_and_execute_htrace_v1_and_v2_probe_scripts() {
        let v1 = compile_source(&repo_file("policy/trace_syscall_latency.rn"))
            .expect("trace_syscall_latency.rn must compile");
        let v2 = compile_source(&repo_file("policy/trace_ipc_audit.rn"))
            .expect("trace_ipc_audit.rn must compile");
        assert_eq!(v1.kind, UnitKind::Policy);
        assert_eq!(v2.kind, UnitKind::Policy);
        assert_ne!(v1.blake3, v2.blake3);

        let u1 = Unit::parse(&v1.bytes).expect("trace_v1.unit must verify");
        let u2 = Unit::parse(&v2.bytes).expect("trace_v2.unit must verify");

        let mut vm = Vm::new();
        let mut host = HarnessHost::default();

        // v1 matches SYSCALL (0x0101) with elapsed TSC in timestamp (arg2 = 512)
        let sc_ev = PolicyEvent {
            kind: 1,
            pid: ProcessId::new(3).unwrap(),
            epoch: Epoch::INITIAL,
            group_id: None,
            fault_kind: 0x0101,
            timestamp: 512,
        };
        assert_eq!(
            vm.call_on_event(&u1, &mut host, sc_ev, 5_000),
            Ok(Decision::Restart {
                pid: ProcessId::new(0x0101).unwrap(),
                reason: 1
            })
        );
        assert_eq!(host.traces.len(), 1);
        assert_eq!(host.traces[0].event_id, 0x9001);
        assert_eq!(host.traces[0].args[0], 0x0101);
        assert_eq!(host.traces[0].args[1], 512);

        // v1 matches non-internal USDT (0x0700, arg0=0x3002, arg1=42)
        let usdt_ev = PolicyEvent {
            kind: 64,
            pid: ProcessId::new(3).unwrap(),
            epoch: Epoch::new(0x3002).unwrap(),
            group_id: GroupId::new(42),
            fault_kind: 0x0700,
            timestamp: 0,
        };
        assert_eq!(
            vm.call_on_event(&u1, &mut host, usdt_ev, 5_000),
            Ok(Decision::Restart {
                pid: ProcessId::new(0x0700).unwrap(),
                reason: 1
            })
        );
        assert_eq!(host.traces.len(), 2);
        assert_eq!(host.traces[1].args[1], 42);

        // v1 ignores internal HTrace summary USDT (arg0 = 0x8101) and IPC (provider = 2)
        let internal_usdt = PolicyEvent {
            kind: 64,
            pid: ProcessId::new(12).unwrap(),
            epoch: Epoch::new(0x8101).unwrap(),
            group_id: GroupId::new(99),
            fault_kind: 0x0700,
            timestamp: 0,
        };
        assert_eq!(
            vm.call_on_event(&u1, &mut host, internal_usdt, 5_000),
            Ok(Decision::Ignore)
        );
        let ipc_ev = PolicyEvent {
            kind: 2,
            pid: ProcessId::new(3).unwrap(),
            epoch: Epoch::INITIAL,
            group_id: GroupId::new(128),
            fault_kind: 0x0200,
            timestamp: 0xE001,
        };
        assert_eq!(
            vm.call_on_event(&u1, &mut host, ipc_ev, 5_000),
            Ok(Decision::Ignore)
        );

        // Hot-swap to v2: resets globals, ignores SYSCALL & USDT, captures IPC/CAP/LIFECYCLE!
        vm.reset_globals();
        host.traces.clear();
        assert_eq!(
            vm.call_on_event(&u2, &mut host, sc_ev, 5_000),
            Ok(Decision::Ignore)
        );
        assert_eq!(
            vm.call_on_event(&u2, &mut host, usdt_ev, 5_000),
            Ok(Decision::Ignore)
        );
        assert_eq!(
            vm.call_on_event(&u2, &mut host, ipc_ev, 5_000),
            Ok(Decision::Restart {
                pid: ProcessId::new(0x0200).unwrap(),
                reason: 2
            })
        );
        assert_eq!(host.traces.len(), 1);
        assert_eq!(host.traces[0].event_id, 0x9002);
        assert_eq!(host.traces[0].args[0], 0x0200);
        assert_eq!(host.traces[0].args[1], 128);

        // IPC_RECV uses arg1 directly as bytes_copied (with high tag in arg2, never packed).
        let ipc_recv_ev = PolicyEvent {
            kind: 2,
            pid: ProcessId::new(3).unwrap(),
            epoch: Epoch::INITIAL,
            group_id: GroupId::new(1024),
            fault_kind: 0x0201,
            timestamp: 0xE002_FFFF,
        };
        assert_eq!(
            vm.call_on_event(&u2, &mut host, ipc_recv_ev, 5_000),
            Ok(Decision::Restart {
                pid: ProcessId::new(0x0201).unwrap(),
                reason: 2
            })
        );
        assert_eq!(host.traces.len(), 2);
        assert_eq!(host.traces[1].args[0], 0x0201);
        assert_eq!(host.traces[1].args[1], 1024);

        let cap_ev = PolicyEvent {
            kind: 8,
            pid: ProcessId::new(1).unwrap(),
            epoch: Epoch::new(12).unwrap(),
            group_id: GroupId::new(3),
            fault_kind: 0x0400,
            timestamp: 1,
        };
        assert_eq!(
            vm.call_on_event(&u2, &mut host, cap_ev, 5_000),
            Ok(Decision::Restart {
                pid: ProcessId::new(0x0400).unwrap(),
                reason: 2
            })
        );
        let lc_ev = PolicyEvent {
            kind: 32,
            pid: ProcessId::new(5).unwrap(),
            epoch: Epoch::INITIAL,
            group_id: GroupId::new(1),
            fault_kind: 0x0600,
            timestamp: 0,
        };
        assert_eq!(
            vm.call_on_event(&u2, &mut host, lc_ev, 5_000),
            Ok(Decision::Restart {
                pid: ProcessId::new(0x0600).unwrap(),
                reason: 2
            })
        );
        assert_eq!(host.traces.len(), 4);
    }
}
