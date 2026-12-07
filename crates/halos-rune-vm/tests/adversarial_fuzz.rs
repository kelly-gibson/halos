//! Zero-dependency deterministic adversarial fuzzer & fuel-containment suite
//! for `halos-rune-vm` (`Unit::parse` + `Vm::{call_on_event, poll_sentinelproc, run_stackful}`).
//!
//! Feeds 5,000 mutated and BLAKE3-resigned crafted `HRNEUNIT` bytecode streams
//! (covering `Opcode::Ret` and all 4 `BoundNativeHost` opcodes) into `Unit::parse`
//! and all 3 VM execution modes under strict fuel bounds, verifying zero panics
//! and clean `FuelExhausted` / `VmError` containment on hostile bytecode.

#[path = "../../fuzz_rng.rs"]
mod fuzz_rng;

use fuzz_rng::XorShift64;
use halos_abi::{Epoch, GroupId, ProcessId, TraceRecord};
use halos_hash::Hasher;
use halos_rune_vm::{
    BoundNativeHost, EVENT_KIND_FAULT, INSN_BYTES, Opcode, PolicyEvent, UNIT_HEADER_SIZE, Unit,
    UnitBuilder, UnitKind, Vm, VmError,
};

#[derive(Default)]
struct CountingHost {
    restarts: usize,
    teardowns: usize,
    cap_invokes: usize,
    traces: usize,
}

impl BoundNativeHost for CountingHost {
    fn propose_restart(&mut self, _target: ProcessId, _reason_hint: u32) {
        self.restarts += 1;
    }
    fn propose_teardown(&mut self, _target: ProcessId, _reason_hint: u32) {
        self.teardowns += 1;
    }
    fn cap_invoke(&mut self, _slot: u32, _selector: u32, _args: &[u64]) -> (u64, u32) {
        self.cap_invokes += 1;
        (0, 0)
    }
    fn trace(&mut self, _record: &TraceRecord) {
        self.traces += 1;
    }
}

/// Re-seal the canonical `HRNEUNIT` BLAKE3 digest in `bytes[32..64]` so that
/// structurally mutated bytecode reaches the VM interpreter loop!
fn reseal_unit_blake3(bytes: &mut [u8]) {
    if bytes.len() < UNIT_HEADER_SIZE {
        return;
    }
    let mut hasher = Hasher::new();
    hasher.update(&bytes[0..32]);
    hasher.update(&bytes[UNIT_HEADER_SIZE..]);
    let digest = hasher.finalize();
    bytes[32..64].copy_from_slice(&digest);
}

fn build_seed_unit(kind: UnitKind) -> Vec<u8> {
    let mut b = UnitBuilder::new(kind);
    let c0 = b.add_const(10).unwrap();
    let c1 = b.add_const(5).unwrap();
    match kind {
        UnitKind::Policy => {
            b.set_global_slots(4);
            b.emit(Opcode::LoadEventField(0)).unwrap();
            b.emit(Opcode::PushConst(c0)).unwrap();
            b.emit(Opcode::Add).unwrap();
            b.emit(Opcode::StoreGlobal(0)).unwrap();
            b.emit(Opcode::PushInt(0)).unwrap();
            b.emit(Opcode::PushInt(0)).unwrap();
            b.emit(Opcode::PushInt(0)).unwrap();
            b.emit(Opcode::ReturnDecision).unwrap();
        }
        UnitKind::SentinelProcStackless => {
            b.set_frame_layout(32, 2);
            b.emit(Opcode::PushConst(c0)).unwrap();
            b.emit(Opcode::StoreFrameSlot(0)).unwrap();
            b.emit(Opcode::YieldSuspend(1)).unwrap();
            b.emit(Opcode::LoadFrameSlot(0)).unwrap();
            b.emit(Opcode::PushConst(c1)).unwrap();
            b.emit(Opcode::Add).unwrap();
            b.emit(Opcode::Halt).unwrap();
        }
        UnitKind::Stackful => {
            b.emit(Opcode::PushConst(c0)).unwrap();
            b.emit(Opcode::PushConst(c1)).unwrap();
            b.emit(Opcode::Mul).unwrap();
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
    let local_slot = if valid_bounds {
        (rng.next_u64() % 8) as u16
    } else {
        (rng.next_u64() & 0x3F) as u16
    };
    let global_slot = if valid_bounds {
        (rng.next_u64() % 4) as u16
    } else {
        (rng.next_u64() & 0x1F) as u16
    };
    let frame_slot = if valid_bounds {
        (rng.next_u64() % 2) as u16
    } else {
        (rng.next_u64() & 0x1F) as u16
    };
    let ev_field = if valid_bounds {
        (rng.next_u64() % 6) as u8
    } else {
        (rng.next_u64() % 10) as u8
    };

    match rng.next_usize(29) {
        0 => Opcode::PushInt((rng.next_u64() & 0xFF) as i32),
        1 => Opcode::PushConst((rng.next_u64() % 4) as u16),
        2 => Opcode::Pop,
        3 => Opcode::Dup,
        4 => Opcode::LoadLocal(local_slot),
        5 => Opcode::StoreLocal(local_slot),
        6 if !valid_bounds || kind == UnitKind::Policy => Opcode::LoadGlobal(global_slot),
        7 if !valid_bounds || kind == UnitKind::Policy => Opcode::StoreGlobal(global_slot),
        8 if !valid_bounds || kind == UnitKind::SentinelProcStackless => {
            Opcode::LoadFrameSlot(frame_slot)
        }
        9 if !valid_bounds || kind == UnitKind::SentinelProcStackless => {
            Opcode::StoreFrameSlot(frame_slot)
        }
        10 if !valid_bounds || kind == UnitKind::SentinelProcStackless => Opcode::GetFrameState,
        11 if !valid_bounds || kind == UnitKind::SentinelProcStackless => {
            Opcode::SetFrameState((rng.next_u64() % 4) as u32)
        }
        12 if !valid_bounds || kind == UnitKind::Policy => Opcode::LoadEventField(ev_field),
        13 => Opcode::Add,
        14 => Opcode::Sub,
        15 => Opcode::Mul,
        16 => Opcode::Div,
        17 => Opcode::Mod,
        18 => Opcode::Eq,
        19 => Opcode::Lt,
        20 => Opcode::Jump(pc),
        21 => Opcode::JumpIfFalse(pc),
        22 => Opcode::Call(pc, (rng.next_u64() % 3) as u8),
        23 => Opcode::Ret,
        24 => Opcode::NativeProposeRestart,
        25 => Opcode::NativeProposeTeardown,
        26 => Opcode::NativeCapInvoke((rng.next_u64() % 5) as u8),
        27 => Opcode::NativeTrace,
        _ => match kind {
            UnitKind::Policy => Opcode::ReturnDecision,
            UnitKind::SentinelProcStackless => Opcode::YieldSuspend((rng.next_u64() % 3) as u32),
            UnitKind::Stackful => Opcode::Halt,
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
    if kind == UnitKind::Policy {
        b.set_global_slots(4);
    } else if kind == UnitKind::SentinelProcStackless {
        b.set_frame_layout(32, 2);
    }

    // Pre-seed stack with a few integers on half of crafted units so Ret & BoundNativeHost
    // opcodes (which pop 2..6 args) execute deeply rather than underflowing immediately.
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
fn fuzz_rune_vm_5000_hostile_units() {
    let seeds = [
        build_seed_unit(UnitKind::Policy),
        build_seed_unit(UnitKind::SentinelProcStackless),
        build_seed_unit(UnitKind::Stackful),
    ];

    let mut rng = XorShift64(0xB07E_C0DE_0500_F022);
    let mut host = CountingHost::default();
    let ev = PolicyEvent {
        kind: EVENT_KIND_FAULT,
        pid: ProcessId::new(4).unwrap(),
        epoch: Epoch::INITIAL,
        group_id: Some(GroupId::new(2).unwrap()),
        fault_kind: 1,
        timestamp: 42,
    };

    let mut parsed_ok = 0usize;
    let mut fuel_exhausted = 0usize;

    // 1. Explicit infinite loop fuel exhaustion check before fuzzing.
    {
        let mut inf = UnitBuilder::new(UnitKind::Stackful);
        inf.emit(Opcode::Jump(0)).unwrap();
        let mut raw = [0u8; 256];
        let n = inf.encode(&mut raw).unwrap();
        let unit = Unit::parse(&raw[..n]).unwrap();
        let mut vm = Vm::new();
        assert_eq!(
            vm.run_stackful(&unit, &mut host, 64),
            Err(VmError::FuelExhausted)
        );
    }

    for iter in 0..5_000usize {
        let kind = match iter % 3 {
            0 => UnitKind::Policy,
            1 => UnitKind::SentinelProcStackless,
            _ => UnitKind::Stackful,
        };

        let bytes = match iter % 4 {
            0 => build_crafted_adversarial_unit(&mut rng, kind, (iter & 4) == 0),
            1 => {
                // Mutated seed unit with re-sealed BLAKE3 digest (tests verifier + VM boundary)
                let mut b = seeds[iter % 3].clone();
                rng.flip_bits(&mut b, 6);
                reseal_unit_blake3(&mut b);
                b
            }
            2 => {
                // Unsealed bit-flipped / truncated seed unit (tests BLAKE3 digest + header validation)
                let mut b = seeds[iter % 3].clone();
                if (iter & 1) == 0 {
                    let cut = rng.next_usize(b.len());
                    b.truncate(cut);
                } else {
                    rng.flip_bits(&mut b, 1);
                }
                b
            }
            _ => {
                // Pure random hostile bytes (occasionally with valid magic + resealed digest)
                let mut b = rng.random_bytes(256);
                if b.len() >= UNIT_HEADER_SIZE && (iter & 1) == 0 {
                    b[0..8].copy_from_slice(b"HRNEUNIT");
                    b[8..10].copy_from_slice(&1u16.to_le_bytes());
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
            let mut frame = [0u8; 64];
            let fsize = unit.root_frame_size().max(32);
            frame[4..8].copy_from_slice(&fsize.to_le_bytes());

            let res = match unit.kind() {
                UnitKind::Policy => vm.call_on_event(&unit, &mut host, ev, 128).map(|_| ()),
                UnitKind::SentinelProcStackless => vm
                    .poll_sentinelproc(&unit, &mut host, &mut frame, 128)
                    .map(|_| ()),
                UnitKind::Stackful => vm.run_stackful(&unit, &mut host, 128).map(|_| ()),
            };
            if res == Err(VmError::FuelExhausted) {
                fuel_exhausted += 1;
            }
        }
    }

    assert!(parsed_ok >= 600, "expected >= 600 crafted units to reach VM");
    assert!(
        fuel_exhausted > 0,
        "expected random jumps to trigger FuelExhausted"
    );
    assert!(
        host.restarts + host.teardowns + host.cap_invokes + host.traces > 0,
        "expected crafted opcodes to invoke BoundNativeHost callbacks"
    );
}
