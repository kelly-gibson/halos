//! Zero-dependency deterministic adversarial fuzzer & fuel-containment suite
//! for `halos-rune-vm` (`HRNEUNIT` v2 + all 4 `UnitKind`s).

#[path = "../../fuzz_rng.rs"]
mod fuzz_rng;

use fuzz_rng::XorShift64;
use halos_abi::{
    CSpaceSlotSpec, DomainId, Epoch, ExpectedCapKind, GroupId, PolicyEvent, PolicyEventKind,
    ProcessId,
};
use halos_hash::Hasher;
use halos_rune_vm::{
    CapInvokeHost, INSN_BYTES, Opcode, UNIT_HASH_DOMAIN, UNIT_HEADER_SIZE, UNIT_VERSION, Unit,
    UnitBuilder, UnitKind, Vm, VmError,
};
use halos_trace::{DEFAULT_SCRATCH_MAP_CAP, NUM_SCRATCH_MAPS, ProbeEvent, ProbeProvider, ScratchMap};

#[derive(Default)]
struct CountingCapHost {
    cap_invokes: usize,
}

impl CapInvokeHost for CountingCapHost {
    fn cap_invoke(&mut self, _slot: u16, _selector: u32, _args: &[u64]) -> (i64, u32) {
        self.cap_invokes += 1;
        (0, 0)
    }
}

fn reseal_unit_blake3(bytes: &mut [u8]) {
    if bytes.len() < UNIT_HEADER_SIZE {
        return;
    }
    let mut hasher = Hasher::new_derive_key(UNIT_HASH_DOMAIN);
    hasher.update(&bytes[0..64]);
    hasher.update(&bytes[UNIT_HEADER_SIZE..]);
    let digest = hasher.finalize();
    bytes[64..96].copy_from_slice(&digest);
}

fn build_seed_unit(kind: UnitKind) -> Vec<u8> {
    let mut b = UnitBuilder::new(kind);
    let c0 = b.add_const(10).unwrap();
    let c1 = b.add_const(5).unwrap();
    match kind {
        UnitKind::Policy => {
            b.set_global_slots(4).unwrap();
            b.emit(Opcode::LoadPolicyField(0)).unwrap();
            b.emit(Opcode::PushConst(c0)).unwrap();
            b.emit(Opcode::Add).unwrap();
            b.emit(Opcode::StoreGlobal(0)).unwrap();
            b.emit(Opcode::Halt).unwrap();
        }
        UnitKind::SentinelProcStackless => {
            b.set_frame_layout(2, [0x5A; 32]);
            b.add_cspace_slot(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0))
                .unwrap();
            b.emit(Opcode::PushConst(c0)).unwrap();
            b.emit(Opcode::StoreFrameSlot(0)).unwrap();
            b.emit(Opcode::YieldCoop(1)).unwrap();
            b.emit(Opcode::LoadFrameSlot(0)).unwrap();
            b.emit(Opcode::PushConst(c1)).unwrap();
            b.emit(Opcode::Add).unwrap();
            b.emit(Opcode::Halt).unwrap();
        }
        UnitKind::Stackful => {
            b.add_cspace_slot(CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0))
                .unwrap();
            b.emit(Opcode::PushConst(c0)).unwrap();
            b.emit(Opcode::PushConst(c1)).unwrap();
            b.emit(Opcode::Mul).unwrap();
            b.emit(Opcode::Halt).unwrap();
        }
        UnitKind::TraceProbe => {
            b.set_global_slots(2).unwrap();
            b.emit(Opcode::LoadProbeField(1)).unwrap();
            b.emit(Opcode::PushInt(0)).unwrap();
            b.emit(Opcode::PushInt(1)).unwrap();
            b.emit(Opcode::EmitProbeCount(0)).unwrap();
            b.emit(Opcode::PushInt(1)).unwrap();
            b.emit(Opcode::Halt).unwrap();
        }
    }
    let mut out = [0u8; 512];
    let n = b.encode(&mut out).unwrap();
    out[..n].to_vec()
}

fn craft_random_opcode(
    rng: &mut XorShift64,
    kind: UnitKind,
    code_insns: u32,
    valid_bounds: bool,
) -> Opcode {
    let pc = if code_insns == 0 {
        0
    } else if valid_bounds {
        (rng.next_u64() as u32) % code_insns
    } else {
        (rng.next_u64() as u32) % (code_insns + 4)
    };
    let local_slot = (rng.next_u64() % 8) as u16;
    let global_slot = (rng.next_u64() % 4) as u16;
    let frame_slot = (rng.next_u64() % 2) as u16;

    match rng.next_usize(26) {
        0 => Opcode::PushInt((rng.next_u64() & 0xFF) as i32),
        1 => Opcode::PushConst((rng.next_u64() % 4) as u16),
        2 => Opcode::Pop,
        3 => Opcode::Dup,
        4 => Opcode::LoadLocal(local_slot),
        5 => Opcode::StoreLocal(local_slot),
        6 => Opcode::LoadGlobal(global_slot),
        7 => Opcode::StoreGlobal(global_slot),
        8 => Opcode::Add,
        9 => Opcode::Sub,
        10 => Opcode::Mul,
        11 => Opcode::Div,
        12 => Opcode::Mod,
        13 => Opcode::BitAnd,
        14 => Opcode::BitOr,
        15 => Opcode::Shl,
        16 => Opcode::Eq,
        17 => Opcode::Lt,
        18 => Opcode::Jump(pc),
        19 => Opcode::JumpIfFalse(pc),
        20 => Opcode::NativeTrace,
        21 if kind == UnitKind::Policy => Opcode::LoadPolicyField((rng.next_u64() % 8) as u8),
        22 if kind == UnitKind::Policy => Opcode::EmitPolicyRestart((rng.next_u64() & 1) as u8),
        23 if kind == UnitKind::SentinelProcStackless => Opcode::LoadFrameSlot(frame_slot),
        24 if kind == UnitKind::SentinelProcStackless => Opcode::StoreFrameSlot(frame_slot),
        _ => match kind {
            UnitKind::Policy => Opcode::EmitPolicyTeardown,
            UnitKind::SentinelProcStackless => Opcode::YieldCoop((rng.next_u64() % 3) as u32),
            UnitKind::Stackful => Opcode::NativeCapInvoke {
                argc: (rng.next_u64() % 3) as u8,
                cap_slot: 2,
            },
            UnitKind::TraceProbe => Opcode::LoadProbeField((rng.next_u64() % 11) as u8),
        },
    }
}

fn build_crafted_adversarial_unit(
    rng: &mut XorShift64,
    kind: UnitKind,
    valid_bounds: bool,
) -> Vec<u8> {
    let mut b = UnitBuilder::new(kind);
    let _ = b.add_const(0);
    let _ = b.add_const(1);
    let _ = b.add_const(i64::MIN);
    let _ = b.add_const(-1);
    let _ = b.set_global_slots(4);
    if kind == UnitKind::SentinelProcStackless {
        b.set_frame_layout(2, [0xAA; 32]);
        let _ = b.add_cspace_slot(CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0));
    } else if kind == UnitKind::Stackful {
        let _ = b.add_cspace_slot(CSpaceSlotSpec::new(2, ExpectedCapKind::ImageRead, 0, 0));
    }

    let preamble = if valid_bounds { 4 } else { 0 };
    for _ in 0..preamble {
        let _ = b.emit(Opcode::PushInt((rng.next_u64() & 0xF) as i32));
    }

    let insn_count = 1 + rng.next_usize(16);
    for _ in 0..insn_count {
        let op = craft_random_opcode(rng, kind, (preamble + insn_count) as u32, valid_bounds);
        let _ = b.emit(op);
    }
    let mut out = [0u8; 1024];
    let n = b.encode(&mut out).unwrap();
    out[..n].to_vec()
}

#[test]
fn fuzz_rune_vm_v2_hostile_units_all_four_kinds() {
    #[cfg(miri)]
    const ITERS: usize = 64;
    #[cfg(not(miri))]
    const ITERS: usize = 4_000;

    let seeds = [
        build_seed_unit(UnitKind::Policy),
        build_seed_unit(UnitKind::SentinelProcStackless),
        build_seed_unit(UnitKind::Stackful),
        build_seed_unit(UnitKind::TraceProbe),
    ];

    let mut rng = XorShift64(0xB07E_C0DE_0600_F022);
    let mut host = CountingCapHost::default();
    let policy_ev = PolicyEvent::new(
        PolicyEventKind::Fault,
        ProcessId::new(4).unwrap(),
        Epoch::INITIAL,
        DomainId::new(2).unwrap(),
        Some(GroupId::new(2).unwrap()),
        1,
        42,
    )
    .with_group_members(&[ProcessId::new(4).unwrap(), ProcessId::new(5).unwrap()])
    .unwrap();
    let probe_ev = ProbeEvent::new(
        ProbeProvider::SYSCALL,
        0x0101,
        ProcessId::new(4).unwrap(),
        DomainId::new(2).unwrap(),
        [1, 2, 3, 4],
    );
    let scratch: [ScratchMap<DEFAULT_SCRATCH_MAP_CAP>; NUM_SCRATCH_MAPS] =
        core::array::from_fn(|_| ScratchMap::new());

    let mut parsed_ok = 0usize;
    let mut fuel_exhausted = 0usize;

    for iter in 0..ITERS {
        let kind = match iter % 4 {
            0 => UnitKind::Policy,
            1 => UnitKind::SentinelProcStackless,
            2 => UnitKind::Stackful,
            _ => UnitKind::TraceProbe,
        };

        let bytes = match (iter / 4) % 4 {
            0 => build_crafted_adversarial_unit(&mut rng, kind, (iter & 16) == 0),
            1 => {
                let mut b = seeds[iter % 4].clone();
                rng.flip_bits(&mut b, 6);
                reseal_unit_blake3(&mut b);
                b
            }
            2 => {
                let mut b = seeds[iter % 4].clone();
                if (iter & 1) == 0 {
                    let cut = rng.next_usize(b.len());
                    b.truncate(cut);
                } else {
                    rng.flip_bits(&mut b, 1);
                }
                b
            }
            _ => {
                let mut b = rng.random_bytes(256);
                if b.len() >= UNIT_HEADER_SIZE && (iter & 1) == 0 {
                    b[0..8].copy_from_slice(b"HRNEUNIT");
                    b[8..10].copy_from_slice(&UNIT_VERSION.to_le_bytes());
                    b[10] = kind as u8;
                    b[11] = 0;
                    let code_bytes = ((b.len() - UNIT_HEADER_SIZE) / INSN_BYTES) * INSN_BYTES;
                    b[24..28].copy_from_slice(&(code_bytes as u32).to_le_bytes());
                    b[28..32].copy_from_slice(&0u32.to_le_bytes());
                    reseal_unit_blake3(&mut b);
                }
                b
            }
        };

        if let Ok(unit) = Unit::parse(&bytes) {
            parsed_ok += 1;
            let mut vm = Vm::new();
            vm.load_unit_globals(&unit);
            let frame = [0u8; 32];
            let saved_globals = *vm.globals();

            let res = match unit.kind() {
                UnitKind::Policy => vm.eval_policy_step(&unit, &policy_ev, 96).map(|_| ()),
                UnitKind::SentinelProcStackless => vm
                    .poll_sentinelproc_step(&unit, &mut host, &frame, 0, None, 96)
                    .map(|_| ()),
                UnitKind::Stackful => vm.run_stackful_step(&unit, &mut host, 96).map(|_| ()),
                UnitKind::TraceProbe => vm
                    .eval_probe_step(&unit, &probe_ev, &scratch, 96)
                    .map(|_| ()),
            };
            // VM-STEP-ATOMICITY: Vm::globals is NEVER mutated directly before commit_globals!
            assert_eq!(*vm.globals(), saved_globals);
            if res == Err(VmError::FuelExhausted) {
                fuel_exhausted += 1;
            }
        }
    }

    #[cfg(not(miri))]
    {
        assert!(parsed_ok >= 400, "expected >= 400 crafted units to reach VM, got {parsed_ok}");
        assert!(fuel_exhausted > 0, "expected random jumps to trigger FuelExhausted");
    }
    #[cfg(miri)]
    {
        assert!(parsed_ok > 0);
        let _ = fuel_exhausted;
    }
}
