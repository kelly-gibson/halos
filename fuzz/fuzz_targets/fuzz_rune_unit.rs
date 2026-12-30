#![no_main]

use halos_abi::{DomainId, Epoch, GroupId, PolicyEvent, PolicyEventKind, ProcessId};
use halos_hash::Hasher;
use halos_rune_vm::{
    CapInvokeHost, UNIT_HASH_DOMAIN, UNIT_HEADER_SIZE, Unit, UnitKind, Vm,
};
use halos_trace::{DEFAULT_SCRATCH_MAP_CAP, NUM_SCRATCH_MAPS, ProbeEvent, ProbeProvider, ScratchMap};
use libfuzzer_sys::fuzz_target;

const FUZZ_FUEL: u32 = 256;

#[derive(Default)]
struct NoopCapHost;

impl CapInvokeHost for NoopCapHost {
    fn cap_invoke(&mut self, _slot: u16, _selector: u32, _args: &[u64]) -> (i64, u32) {
        (0, 0)
    }
}

fn reseal_unit_blake3(bytes: &mut [u8]) {
    if bytes.len() < UNIT_HEADER_SIZE {
        return;
    }
    let mut h = Hasher::new_derive_key(UNIT_HASH_DOMAIN);
    h.update(&bytes[0..64]);
    h.update(&bytes[UNIT_HEADER_SIZE..]);
    let digest = h.finalize();
    bytes[64..96].copy_from_slice(&digest);
}

fn exercise_parsed_unit(bytes: &[u8]) {
    let Ok(unit) = Unit::parse(bytes) else {
        return;
    };

    let mut vm = Box::new(Vm::new());
    vm.load_unit_globals(&unit);
    let globals_before = *vm.globals();

    match unit.kind() {
        UnitKind::Policy => {
            let ev = PolicyEvent {
                kind: PolicyEventKind::Fault,
                pid: ProcessId::new(2).expect("pid"),
                epoch: Epoch::INITIAL,
                domain_id: DomainId::new(1).expect("domain"),
                group_id: Some(GroupId::new(1).expect("group")),
                reason_code: 1,
                timestamp_tsc: 1_000,
                group_member_count: 0,
                group_members: [None; 32],
            };
            let res = vm.eval_policy_step(&unit, &ev, FUZZ_FUEL);
            if res.is_err() {
                assert_eq!(*vm.globals(), globals_before, "Policy trap must roll back globals");
            }
        }
        UnitKind::SentinelProcStackless => {
            let frame_len = (unit.frame_bytes() as usize).min(1024);
            let frame = vec![0u8; frame_len];
            let mut host = NoopCapHost;
            let res = vm.poll_sentinelproc_step(&unit, &mut host, &frame, 0, None, FUZZ_FUEL);
            if res.is_err() {
                assert_eq!(
                    *vm.globals(),
                    globals_before,
                    "Stackless trap must roll back globals"
                );
            }
        }
        UnitKind::Stackful => {
            let mut host = NoopCapHost;
            let res = vm.run_stackful_step(&unit, &mut host, FUZZ_FUEL);
            if res.is_err() {
                assert_eq!(
                    *vm.globals(),
                    globals_before,
                    "Stackful trap must roll back globals"
                );
            }
        }
        UnitKind::TraceProbe => {
            let ev = ProbeEvent::new(
                ProbeProvider::SYSCALL,
                0x0100,
                ProcessId::new(2).expect("pid"),
                DomainId::new(1).expect("domain"),
                [1, 2, 3, 4],
            );
            let mut maps: Box<[ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS]> =
                Box::new([const { ScratchMap::new() }; NUM_SCRATCH_MAPS]);
            let res = vm.eval_probe_step(&unit, &ev, &mut maps, FUZZ_FUEL);
            if res.is_err() {
                assert_eq!(
                    *vm.globals(),
                    globals_before,
                    "TraceProbe trap must roll back globals"
                );
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // 1. Untrusted raw input (tests header/magic/length/BLAKE3 rejection)
    exercise_parsed_unit(data);

    // 2. Resealed BLAKE3 input (penetrates directly into opcode, CSpaceLayout,
    //    UnitKind 1..=4 legality matrix, acyclic call-graph verifier, and transactional VM)
    if data.len() >= UNIT_HEADER_SIZE && data.len() <= 8192 {
        let mut resealed = data.to_vec();
        reseal_unit_blake3(&mut resealed);
        exercise_parsed_unit(&resealed);
    }
});
