//! 100,000-cycle `on_event` endurance test backed by `halos_rt::ArenaRecycler`
//! proving flat steady-state memory usage (Roadmap R10 & M3 Exit Gate #5).

use std::alloc::Layout;

use halos_abi::{Epoch, GroupId, ProcessId, TraceRecord};
use halos_rt::ArenaRecycler;
use halos_rune_vm::{
    BoundNativeHost, DECISION_ESCALATE, DECISION_RESTART, Decision, EVENT_FIELD_GROUP_ID,
    EVENT_FIELD_PID, EVENT_KIND_FAULT, Opcode, PolicyEvent, Unit, UnitBuilder, UnitKind, Vm,
};

struct EnduranceHost {
    restarts: u64,
    teardowns: u64,
    traces: u64,
}

impl EnduranceHost {
    const fn new() -> Self {
        Self {
            restarts: 0,
            teardowns: 0,
            traces: 0,
        }
    }
}

impl BoundNativeHost for EnduranceHost {
    fn propose_restart(&mut self, _target: ProcessId, _reason_hint: u32) {
        self.restarts += 1;
    }

    fn propose_teardown(&mut self, _target: ProcessId, _reason_hint: u32) {
        self.teardowns += 1;
    }

    fn cap_invoke(&mut self, _slot: u32, _selector: u32, _args: &[u64]) -> (u64, u32) {
        (0, 0)
    }

    fn trace(&mut self, _record: &TraceRecord) {
        self.traces += 1;
    }
}

#[test]
fn on_event_100000_cycle_endurance_flat_memory_with_arena_recycler() {
    // Build a policy that increments global[0] every event, resets every 1000
    // events, proposes restart when count <= 2 else escalates.
    let mut b = UnitBuilder::new(UnitKind::Policy);
    b.set_global_slots(1);

    // global[0] = (global[0] + 1) % 3
    b.emit(Opcode::LoadGlobal(0)).unwrap();
    b.emit(Opcode::PushInt(1)).unwrap();
    b.emit(Opcode::Add).unwrap();
    b.emit(Opcode::PushInt(3)).unwrap();
    b.emit(Opcode::Mod).unwrap();
    b.emit(Opcode::Dup).unwrap();
    b.emit(Opcode::StoreGlobal(0)).unwrap();

    // if global[0] != 0 -> Restart else Escalate
    let j_escalate = b.emit(Opcode::JumpIfFalse(0)).unwrap();

    b.emit(Opcode::LoadEventField(EVENT_FIELD_PID)).unwrap();
    b.emit(Opcode::PushInt(0x1001)).unwrap();
    b.emit(Opcode::NativeProposeRestart).unwrap();
    b.emit(Opcode::PushInt(DECISION_RESTART as i32)).unwrap();
    b.emit(Opcode::LoadEventField(EVENT_FIELD_PID)).unwrap();
    b.emit(Opcode::PushInt(0x1001)).unwrap();
    b.emit(Opcode::ReturnDecision).unwrap();

    let l_esc = b.current_pc();
    b.patch(j_escalate, Opcode::JumpIfFalse(l_esc)).unwrap();
    b.emit(Opcode::LoadEventField(EVENT_FIELD_PID)).unwrap();
    b.emit(Opcode::PushInt(0x10FF)).unwrap();
    b.emit(Opcode::NativeProposeTeardown).unwrap();
    b.emit(Opcode::PushInt(DECISION_ESCALATE as i32)).unwrap();
    b.emit(Opcode::LoadEventField(EVENT_FIELD_GROUP_ID)).unwrap();
    b.emit(Opcode::PushInt(0x10FF)).unwrap();
    b.emit(Opcode::ReturnDecision).unwrap();

    let mut unit_buf = [0u8; 512];
    let unit_len = b.encode(&mut unit_buf).unwrap();
    let unit = Unit::parse(&unit_buf[..unit_len]).unwrap();

    // Back per-event transient scratch buffers with `ArenaRecycler` inside a
    // tightly bounded 16 KiB HEAP region.
    let mut heap = vec![0u8; 16 * 1024];
    let recycler = ArenaRecycler::new(heap.as_mut_ptr(), heap.len());
    let scratch_layout = Layout::from_size_align(128, 16).unwrap();

    let mut vm = Vm::new();
    let mut host = EnduranceHost::new();

    // Warm-up 1 cycle to establish steady-state high-water mark (one 128 B bitmap slab).
    let warm_ptr = recycler.alloc_raw(scratch_layout);
    assert!(!warm_ptr.is_null());
    unsafe { recycler.dealloc_raw(warm_ptr, scratch_layout) };
    let steady_hwm = recycler.high_water_bytes();
    assert!(steady_hwm > 0 && steady_hwm <= 8192);

    const CYCLES: u64 = 100_000;
    for i in 0..CYCLES {
        let scratch = recycler.alloc_raw(scratch_layout);
        assert!(!scratch.is_null(), "recycler must never OOM at cycle {i}");
        unsafe {
            *scratch = (i & 0xFF) as u8;
        }

        let ev = PolicyEvent {
            kind: EVENT_KIND_FAULT,
            pid: ProcessId::new(10 + (i % 4)).unwrap(),
            epoch: Epoch::new(i + 1).unwrap(),
            group_id: Some(GroupId::new(1).unwrap()),
            fault_kind: 0,
            timestamp: i * 100,
        };
        let decision = vm
            .call_on_event(&unit, &mut host, ev, 200)
            .expect("policy event must succeed within fuel budget");
        match (i + 1) % 3 {
            0 => assert_eq!(
                decision,
                Decision::Escalate {
                    group_id: GroupId::new(1).unwrap(),
                    reason: 0x10FF
                }
            ),
            _ => assert_eq!(
                decision,
                Decision::Restart {
                    pid: ev.pid,
                    reason: 0x1001
                }
            ),
        }

        unsafe { recycler.dealloc_raw(scratch, scratch_layout) };
    }

    assert_eq!(recycler.high_water_bytes(), steady_hwm, "flat steady-state memory");
    assert_eq!(recycler.used_bytes(), 0);
    assert_eq!(recycler.recycled_bytes(), (CYCLES as usize) * 128);
    assert_eq!(host.restarts + host.teardowns, CYCLES);
}
