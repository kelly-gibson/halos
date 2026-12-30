//! Comprehensive round-trip, 1-bit flip integrity, sequence-gap, session-epoch,
//! and `AggEntryV2` histogram-invariant adversarial tests for `HTRACE02` framing.

#![no_std]
#![forbid(unsafe_code)]

use core::num::NonZeroU64;

use halos_abi::{DomainId, Epoch, HtraceSymbolRecord, ProcessId, TraceScope};
use halos_trace::{
    AGG_V2_FULL_WIRE_SIZE, AGG_V2_SUMMARY_WIRE_SIZE, AggEntryV2, AggKey, AggKind,
    AggregationTableV2, HTRACE02_AGG_BATCH_HEADER_SIZE, HTRACE02_HEADER_SIZE,
    HTRACE02_SESSION_START_SIZE, Htrace02AggBatchHeader, Htrace02AggEntryIter, Htrace02DropAudit,
    Htrace02Error, Htrace02FrameHeader, Htrace02FrameKind, Htrace02PayloadRef,
    Htrace02ProbeEventIter, Htrace02SessionStart, Htrace02StreamVerifier, Htrace02SymbolIter,
    Htrace02UnitHotSwap, ProbeEvent, ProbeProvider, decode_htrace02_frame,
    decode_htrace02_frame_exact, encode_agg_table_frame,
    encode_drop_audit_frame, encode_htrace02_frame, encode_probe_event_batch_frame,
    encode_session_start_frame, encode_topology_symbol_batch_frame, encode_unit_hot_swap_frame,
    probe_id,
};

#[test]
fn htrace02_all_six_frame_kinds_round_trip_and_stream_verify() {
    let ep = Epoch::new(0x0001_0000_0007).unwrap();
    let mut stream = [0u8; 8192];
    let mut pos = 0usize;

    // 0: SessionStart (56 B)
    let start = Htrace02SessionStart::from_scope(
        TraceScope::Domain(DomainId::new(4).unwrap()),
        ProbeProvider::ALL.bits(),
        4,
        1024,
        [0x11; 32],
    );
    let n0 = encode_session_start_frame(ep, 0, &start, &mut stream[pos..]).unwrap();
    assert_eq!(n0, HTRACE02_HEADER_SIZE + HTRACE02_SESSION_START_SIZE);
    pos += n0;

    // 1: ProbeEventBatch (2 x 64 B)
    let mut ev0 = ProbeEvent::new(
        ProbeProvider::SYSCALL,
        probe_id::SYSCALL_ENTRY,
        ProcessId::new(10).unwrap(),
        DomainId::new(4).unwrap(),
        [0x00, 1, 2, 3],
    );
    ev0.timestamp_tsc = 10_000;
    let mut ev1 = ProbeEvent::new(
        ProbeProvider::SYSCALL,
        probe_id::SYSCALL_EXIT,
        ProcessId::new(10).unwrap(),
        DomainId::new(4).unwrap(),
        [0x00, 0, 250, 64],
    );
    ev1.timestamp_tsc = 10_250;
    let n1 = encode_probe_event_batch_frame(ep, 1, &[ev0, ev1], &mut stream[pos..]).unwrap();
    assert_eq!(n1, HTRACE02_HEADER_SIZE + 128);
    pos += n1;

    // 2: AggSnapshotBatch mixing Count (80 B), ScalarStats (80 B), QuantizeLog2 (592 B), LquantizeLinear (592 B)
    let mut tbl = AggregationTableV2::new();
    assert!(tbl.record_count(0, AggKey::new(10, 0), 5));
    assert!(tbl.record_scalar(1, AggKey::new(10, 1), 100));
    assert!(tbl.record_scalar(1, AggKey::new(10, 1), 300));
    assert!(tbl.record_quantize(2, AggKey::new(10, 0), 250));
    assert!(tbl.record_quantize(2, AggKey::new(10, 0), 1000));
    assert!(tbl.record_lquantize(
        3,
        AggKey::new(10, 0),
        250,
        0,
        NonZeroU64::new(100).unwrap(),
        10,
    ));
    let agg_hdr = Htrace02AggBatchHeader {
        window_start_tsc: 10_000,
        window_end_tsc: 20_000,
        dropped_keys: 0,
        scratch_drops: 0,
    };
    let n2 = encode_agg_table_frame(ep, 2, &agg_hdr, &tbl, &mut stream[pos..]).unwrap();
    assert_eq!(
        n2,
        HTRACE02_HEADER_SIZE
            + HTRACE02_AGG_BATCH_HEADER_SIZE
            + 2 * AGG_V2_SUMMARY_WIRE_SIZE
            + 2 * AGG_V2_FULL_WIRE_SIZE
    );
    pos += n2;

    // 3: DropAudit (24 B)
    let audit = Htrace02DropAudit {
        ring_overwritten_missed: 12,
        agg_dropped_keys: 1,
        vm_trap_drops: 2,
    };
    let n3 = encode_drop_audit_frame(ep, 3, &audit, &mut stream[pos..]).unwrap();
    pos += n3;

    // 4: TopologySymbolBatch (2 x 96 B)
    let s0 = HtraceSymbolRecord::new(
        ProcessId::new(1).unwrap(),
        Epoch::INITIAL,
        DomainId::new(1).unwrap(),
        "sentinel-core",
        [0xAA; 32],
    )
    .unwrap();
    let s1 = HtraceSymbolRecord::new(
        ProcessId::new(10).unwrap(),
        Epoch::new(2).unwrap(),
        DomainId::new(4).unwrap(),
        "vfs-svc",
        [0xBB; 32],
    )
    .unwrap();
    let n4 = encode_topology_symbol_batch_frame(ep, 4, &[s0, s1], &mut stream[pos..]).unwrap();
    pos += n4;

    // 5: UnitHotSwap (72 B)
    let swap = Htrace02UnitHotSwap {
        old_unit_blake3: [0x11; 32],
        new_unit_blake3: [0x22; 32],
        swap_tsc: 25_000,
    };
    let n5 = encode_unit_hot_swap_frame(ep, 5, &swap, &mut stream[pos..]).unwrap();
    pos += n5;

    // Stream-verify the entire 6-frame capture.
    let mut verifier = Htrace02StreamVerifier::new();
    let mut seen_kinds = [0u8; 6];
    let mut idx = 0usize;
    let total_frames = verifier
        .verify_stream(&stream[..pos], |hdr, payload| {
            seen_kinds[idx] = hdr.frame_kind as u8;
            match payload {
                Htrace02PayloadRef::SessionStart(ss) => {
                    assert_eq!(*ss, start);
                    assert_eq!(ss.to_scope(), Some(TraceScope::Domain(DomainId::new(4).unwrap())));
                }
                Htrace02PayloadRef::ProbeEventBatch(raw) => {
                    let mut it = Htrace02ProbeEventIter::new(raw);
                    assert_eq!(it.next().unwrap().unwrap(), ev0);
                    assert_eq!(it.next().unwrap().unwrap(), ev1);
                    assert!(it.next().is_none());
                }
                Htrace02PayloadRef::AggSnapshotBatch {
                    header,
                    entries_wire,
                    entry_count,
                } => {
                    assert_eq!(*header, agg_hdr);
                    assert_eq!(*entry_count, 4);
                    let mut decoded_count = 0usize;
                    for item in Htrace02AggEntryIter::new(entries_wire) {
                        let e = item.unwrap();
                        assert_eq!(tbl.get(e.agg_id, e.key), Some(&e));
                        decoded_count += 1;
                    }
                    assert_eq!(decoded_count, 4);
                }
                Htrace02PayloadRef::DropAudit(a) => assert_eq!(*a, audit),
                Htrace02PayloadRef::TopologySymbolBatch(raw) => {
                    let mut it = Htrace02SymbolIter::new(raw);
                    assert_eq!(it.next().unwrap().unwrap(), s0);
                    assert_eq!(it.next().unwrap().unwrap(), s1);
                    assert!(it.next().is_none());
                }
                Htrace02PayloadRef::UnitHotSwap(sw) => assert_eq!(*sw, swap),
            }
            idx += 1;
        })
        .unwrap();

    assert_eq!(total_frames, 6);
    assert_eq!(seen_kinds, [1, 2, 3, 4, 5, 6]);
    assert!(verifier.saw_session_start());
    assert_eq!(verifier.frames_verified(), 6);
    assert_eq!(verifier.next_frame_seq(), 6);
    assert_eq!(verifier.session_epoch(), Some(ep));
}

#[test]
fn htrace02_rejects_every_single_bit_flip_in_header_and_payload() {
    let ep = Epoch::new(3).unwrap();
    let audit = Htrace02DropAudit {
        ring_overwritten_missed: 42,
        agg_dropped_keys: 7,
        vm_trap_drops: 1,
    };
    let mut frame = [0u8; HTRACE02_HEADER_SIZE + 24];
    let len = encode_drop_audit_frame(ep, 0, &audit, &mut frame).unwrap();

    // Flip every byte's LSB across the entire frame (magic, version, kind, flags, len, epoch, seq, blake3, payload).
    for byte_idx in 0..len {
        let mut mutated = frame;
        mutated[byte_idx] ^= 0x01;
        assert!(
            decode_htrace02_frame(&mutated[..len]).is_err(),
            "1-bit flip at byte {byte_idx}/{len} must fail closed"
        );
    }

    // Flip specifically inside the authenticated payload and verify IntegrityMismatch.
    let mut payload_flip = frame;
    payload_flip[HTRACE02_HEADER_SIZE + 3] ^= 0x80;
    assert_eq!(
        decode_htrace02_frame(&payload_flip[..len]),
        Err(Htrace02Error::IntegrityMismatch)
    );
}

#[test]
fn htrace02_rejects_sequence_gaps_epoch_mismatch_and_forged_agg_histograms() {
    let ep1 = Epoch::new(5).unwrap();
    let ep2 = Epoch::new(6).unwrap();
    let audit = Htrace02DropAudit::default();

    let mut f0 = [0u8; 128];
    let n0 = encode_drop_audit_frame(ep1, 0, &audit, &mut f0).unwrap();
    let mut f2 = [0u8; 128];
    let n2 = encode_drop_audit_frame(ep1, 2, &audit, &mut f2).unwrap();
    let mut f1_wrong_ep = [0u8; 128];
    let n1_bad = encode_drop_audit_frame(ep2, 1, &audit, &mut f1_wrong_ep).unwrap();

    let mut v = Htrace02StreamVerifier::new();
    assert!(v.verify_next_frame(&f0[..n0]).is_ok());

    // Sequence gap (expected 1, found 2) fails without advancing verifier state!
    assert_eq!(
        v.verify_next_frame(&f2[..n2]),
        Err(Htrace02Error::SequenceGap {
            expected: 1,
            found: 2,
        })
    );
    assert_eq!(v.next_frame_seq(), 1);

    // Mismatched session_epoch fails without advancing verifier state!
    assert_eq!(
        v.verify_next_frame(&f1_wrong_ep[..n1_bad]),
        Err(Htrace02Error::SessionEpochMismatch {
            expected: ep1,
            found: ep2,
        })
    );
    assert_eq!(v.next_frame_seq(), 1);

    // Forged AggSnapshotBatch with VALID BLAKE3 MAC but broken histogram invariants:
    // Case A: QuantizeLog2 with sum(buckets) != count.
    let mut entry = AggEntryV2::new(0, AggKind::QuantizeLog2, AggKey::new(1, 2));
    entry.record_quantize(100);
    entry.record_quantize(200);
    let mut raw_payload = [0u8; HTRACE02_AGG_BATCH_HEADER_SIZE + AGG_V2_FULL_WIRE_SIZE];
    Htrace02AggBatchHeader {
        window_start_tsc: 10,
        window_end_tsc: 20,
        dropped_keys: 0,
        scratch_drops: 0,
    }
    .encode_bytes(&mut raw_payload)
    .unwrap();
    entry
        .encode_full(&mut raw_payload[HTRACE02_AGG_BATCH_HEADER_SIZE..])
        .unwrap();
    // Corrupt bucket 0 from 0 -> 1 so sum(buckets) == 3 != count (2) AND violates min occupancy!
    let b0_off = HTRACE02_AGG_BATCH_HEADER_SIZE + AGG_V2_SUMMARY_WIRE_SIZE;
    raw_payload[b0_off..b0_off + 8].copy_from_slice(&1u64.to_le_bytes());

    let mut forged_frame = [0u8; HTRACE02_HEADER_SIZE + HTRACE02_AGG_BATCH_HEADER_SIZE + AGG_V2_FULL_WIRE_SIZE];
    let prefix = Htrace02FrameHeader::prefix_bytes(
        Htrace02FrameKind::AggSnapshotBatch,
        raw_payload.len() as u32,
        ep1,
        1,
    );
    let digest = Htrace02FrameHeader::compute_digest(&prefix, &raw_payload);
    forged_frame[0x00..0x20].copy_from_slice(&prefix);
    forged_frame[0x20..0x40].copy_from_slice(&digest);
    forged_frame[HTRACE02_HEADER_SIZE..].copy_from_slice(&raw_payload);

    assert_eq!(
        decode_htrace02_frame(&forged_frame),
        Err(Htrace02Error::InvalidPayload)
    );

    // Case B: Duplicate (agg_id, key) inside one AggSnapshotBatch (even with valid BLAKE3).
    let mut dup_payload = [0u8; HTRACE02_AGG_BATCH_HEADER_SIZE + 2 * AGG_V2_SUMMARY_WIRE_SIZE];
    Htrace02AggBatchHeader {
        window_start_tsc: 10,
        window_end_tsc: 20,
        dropped_keys: 0,
        scratch_drops: 0,
    }
    .encode_bytes(&mut dup_payload)
    .unwrap();
    let mut cnt = AggEntryV2::new(7, AggKind::Count, AggKey::new(42, 0));
    cnt.record_count(3);
    cnt.encode_summary(&mut dup_payload[HTRACE02_AGG_BATCH_HEADER_SIZE..])
        .unwrap();
    cnt.encode_summary(
        &mut dup_payload[HTRACE02_AGG_BATCH_HEADER_SIZE + AGG_V2_SUMMARY_WIRE_SIZE..],
    )
    .unwrap();
    let mut dup_frame = [0u8; 512];
    assert_eq!(
        encode_htrace02_frame(
            Htrace02FrameKind::AggSnapshotBatch,
            ep1,
            1,
            &dup_payload,
            &mut dup_frame,
        ),
        Err(Htrace02Error::DuplicateAggKey)
    );
}

#[test]
fn htrace02_decode_frame_exact_rejects_trailing_bytes() {
    let ep = Epoch::new(9).unwrap();
    let audit = Htrace02DropAudit {
        ring_overwritten_missed: 3,
        agg_dropped_keys: 2,
        vm_trap_drops: 1,
    };
    let mut buf = [0u8; HTRACE02_HEADER_SIZE + 24 + 4];
    let len = encode_drop_audit_frame(ep, 0, &audit, &mut buf).unwrap();

    let (hdr, payload) = decode_htrace02_frame_exact(&buf[..len]).unwrap();
    assert_eq!(hdr.frame_kind, Htrace02FrameKind::DropAudit);
    assert_eq!(payload, Htrace02PayloadRef::DropAudit(audit));

    buf[len] = 0xAA;
    assert_eq!(
        decode_htrace02_frame_exact(&buf[..len + 1]),
        Err(Htrace02Error::TrailingBytes(1))
    );
    assert_eq!(
        decode_htrace02_frame_exact(&buf[..len + 4]),
        Err(Htrace02Error::TrailingBytes(4))
    );
}
