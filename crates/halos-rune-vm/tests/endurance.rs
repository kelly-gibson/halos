//! 100,000-cycle `eval_policy_step` endurance test backed by `halos_rt::ArenaRecycler`
//! proving flat steady-state memory usage and transactional `StepEffects` commit.

use std::alloc::Layout;

use halos_abi::{
    DomainId, Epoch, GroupId, PolicyEvent, PolicyEventKind, ProcessId, RestartMode, TopologyAction,
};
use halos_rt::ArenaRecycler;
use halos_rune_vm::{
    Opcode, POLICY_FIELD_PID, RESTART_MODE_REHYDRATE, Unit, UnitBuilder, UnitKind, Vm,
};

#[cfg(miri)]
const CYCLES: u64 = 128;
#[cfg(not(miri))]
const CYCLES: u64 = 100_000;

#[test]
fn on_event_100000_cycle_endurance_flat_memory_with_arena_recycler() {
    let mut b = UnitBuilder::new(UnitKind::Policy);
    b.set_init_globals(&[0]).unwrap();

    // global[0] = (global[0] + 1) % 3
    b.emit(Opcode::LoadGlobal(0)).unwrap();
    b.emit(Opcode::PushInt(1)).unwrap();
    b.emit(Opcode::Add).unwrap();
    b.emit(Opcode::PushInt(3)).unwrap();
    b.emit(Opcode::Mod).unwrap();
    b.emit(Opcode::Dup).unwrap();
    b.emit(Opcode::StoreGlobal(0)).unwrap();

    // if global[0] != 0 -> EmitPolicyRestart else EmitPolicyTeardown
    let j_teardown = b.emit(Opcode::JumpIfFalse(0)).unwrap();

    b.emit(Opcode::LoadPolicyField(POLICY_FIELD_PID)).unwrap();
    b.emit(Opcode::PushInt(0x1001)).unwrap();
    b.emit(Opcode::EmitPolicyRestart(RESTART_MODE_REHYDRATE))
        .unwrap();
    b.emit(Opcode::Halt).unwrap();

    let l_td = b.current_pc();
    b.patch(j_teardown, Opcode::JumpIfFalse(l_td)).unwrap();
    b.emit(Opcode::LoadPolicyField(POLICY_FIELD_PID)).unwrap();
    b.emit(Opcode::PushInt(0x10FF)).unwrap();
    b.emit(Opcode::EmitPolicyTeardown).unwrap();
    b.emit(Opcode::Halt).unwrap();

    let mut unit_buf = [0u8; 512];
    let unit_len = b.encode(&mut unit_buf).unwrap();
    let unit = Unit::parse(&unit_buf[..unit_len]).unwrap();

    let mut heap = vec![0u8; 16 * 1024];
    let recycler = ArenaRecycler::new(heap.as_mut_ptr(), heap.len());
    let scratch_layout = Layout::from_size_align(128, 16).unwrap();

    let mut vm = Vm::new();
    vm.load_unit_globals(&unit);

    let warm_ptr = recycler.alloc_raw(scratch_layout);
    assert!(!warm_ptr.is_null());
    // SAFETY: `warm_ptr` was just returned non-null by `recycler.alloc_raw(scratch_layout)`.
    unsafe { recycler.dealloc_raw(warm_ptr, scratch_layout) };
    let steady_hwm = recycler.high_water_bytes();
    assert!(steady_hwm > 0 && steady_hwm <= 8192);

    let mut restarts = 0u64;
    let mut teardowns = 0u64;

    for i in 0..CYCLES {
        let scratch = recycler.alloc_raw(scratch_layout);
        assert!(!scratch.is_null(), "recycler must never OOM at cycle {i}");
        // SAFETY: `scratch` is non-null and points to `scratch_layout` (128 bytes) inside `heap`.
        unsafe {
            *scratch = u8::try_from(i & 0xFF).unwrap();
        }

        let pid = ProcessId::new(10 + (i % 4)).unwrap();
        let ev = PolicyEvent::new(
            PolicyEventKind::Fault,
            pid,
            Epoch::new(i + 1).unwrap(),
            DomainId::new(1).unwrap(),
            Some(GroupId::new(1).unwrap()),
            0,
            i * 100,
        );
        let effects = vm
            .eval_policy_step(&unit, &ev, 200)
            .expect("policy event must succeed within fuel budget");
        vm.commit_globals(&effects);

        assert_eq!(effects.actions.len(), 1);
        if (i + 1).is_multiple_of(3) {
            assert_eq!(
                effects.actions.actions()[0],
                Some(TopologyAction::TeardownProcess {
                    target: pid,
                    reason_hint: 0x10FF,
                })
            );
            teardowns += 1;
        } else {
            assert_eq!(
                effects.actions.actions()[0],
                Some(TopologyAction::RestartProcess {
                    target: pid,
                    mode: RestartMode::RehydrateIfAvailable,
                    reason_hint: 0x1001,
                })
            );
            restarts += 1;
        }

        // SAFETY: `scratch` was allocated above with `scratch_layout` and is no longer referenced.
        unsafe { recycler.dealloc_raw(scratch, scratch_layout) };
    }

    assert_eq!(recycler.high_water_bytes(), steady_hwm, "flat steady-state memory");
    assert_eq!(recycler.used_bytes(), 0);
    assert_eq!(
        recycler.recycled_bytes(),
        usize::try_from(CYCLES).unwrap() * 128
    );
    assert_eq!(restarts + teardowns, CYCLES);
}
