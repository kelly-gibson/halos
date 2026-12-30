//! Comprehensive unit, wraparound, multi-consumer isolation, multi-threaded
//! SPMC seqlock concurrency (Miri-clean), and `DTrace` `quantize` boundary tests
//! for `halos-trace`.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use halos_abi::{DomainId, ProcessId};
use halos_trace::{
    PerCpuTraceRing, ProbeEvent, ProbeProvider, QUANTIZE_BUCKETS, TraceScope, probe_id,
    quantize_bucket, quantize_bucket_bounds,
};

fn make_event(seq: u64, pid: u64, domain: u64) -> ProbeEvent {
    let Some(pid_id) = ProcessId::new(pid) else {
        panic!("invalid pid {pid}");
    };
    let Some(dom_id) = DomainId::new(domain) else {
        panic!("invalid domain {domain}");
    };
    let mut evt = ProbeEvent::new(
        ProbeProvider::SYSCALL,
        probe_id::SYSCALL_EXIT,
        pid_id,
        dom_id,
        [seq, seq.wrapping_mul(3), seq ^ 0xA5A5_5A5A, pid + domain],
    );
    evt.timestamp_tsc = 1_000 + seq;
    evt.cpu_id = (seq % 4) as u16;
    evt.flags = (seq & 0xFFFF) as u16;
    evt
}

#[test]
fn multi_consumer_non_destructive_scope_isolation() {
    let ring = PerCpuTraceRing::<64>::new();

    // Emit 30 interleaved events across 3 PIDs and 2 domains.
    for i in 0..30u64 {
        let pid = match i % 3 {
            0 => 10,
            1 => 20,
            _ => 30,
        };
        let domain = if pid == 30 { 2 } else { 1 };
        ring.push(make_event(i, pid, domain));
    }

    let mut cur_sys = 0u64;
    let mut cur_pid10 = 0u64;
    let mut cur_pid20 = 0u64;
    let mut cur_dom1 = 0u64;
    let mut cur_dom2 = 0u64;

    let mut out = [ProbeEvent::default(); 64];

    // System consumer drains all 30 events.
    let st_sys = ring.drain_filtered(&mut cur_sys, TraceScope::System, &mut out);
    assert_eq!(st_sys.read, 30);
    assert_eq!(st_sys.overwritten_missed, 0);
    assert_eq!(cur_sys, 30);
    for (i, evt) in out[..30].iter().enumerate() {
        assert_eq!(evt.arg0, i as u64);
    }

    // Process(10) consumer independently drains its 10 events — System consumer did NOT steal them!
    let st_p10 = ring.drain_filtered(
        &mut cur_pid10,
        TraceScope::Process(ProcessId::new(10).unwrap()),
        &mut out,
    );
    assert_eq!(st_p10.read, 10);
    assert_eq!(st_p10.overwritten_missed, 0);
    for evt in &out[..st_p10.read] {
        assert_eq!(evt.pid, 10);
    }

    // Process(20) consumer independently drains its 10 events.
    let st_p20 = ring.drain_filtered(
        &mut cur_pid20,
        TraceScope::Process(ProcessId::new(20).unwrap()),
        &mut out,
    );
    assert_eq!(st_p20.read, 10);
    assert_eq!(st_p20.overwritten_missed, 0);
    for evt in &out[..st_p20.read] {
        assert_eq!(evt.pid, 20);
    }

    // Domain(1) sees PID 10 + PID 20 = 20 events; Domain(2) sees PID 30 = 10 events.
    let st_d1 = ring.drain_filtered(
        &mut cur_dom1,
        TraceScope::Domain(DomainId::new(1).unwrap()),
        &mut out,
    );
    assert_eq!(st_d1.read, 20);
    for evt in &out[..st_d1.read] {
        assert_eq!(evt.domain, 1);
    }
    let st_d2 = ring.drain_filtered(
        &mut cur_dom2,
        TraceScope::Domain(DomainId::new(2).unwrap()),
        &mut out,
    );
    assert_eq!(st_d2.read, 10);
    for evt in &out[..st_d2.read] {
        assert_eq!(evt.domain, 2);
        assert_eq!(evt.pid, 30);
    }

    // Subsequent drain with no new events returns 0 read, 0 missed.
    let st_empty = ring.drain_filtered(&mut cur_sys, TraceScope::System, &mut out);
    assert_eq!(st_empty.read, 0);
    assert_eq!(st_empty.overwritten_missed, 0);
}

#[test]
fn ring_wraparound_and_exact_overwrite_drop_accounting() {
    let ring = PerCpuTraceRing::<16>::new();

    // Push 50 events into a 16-slot ring -> 34 oldest events overwritten, 16 newest intact (34..50).
    for i in 0..50u64 {
        ring.push(make_event(i, 7, 1));
    }
    assert_eq!(ring.write_seq(), 50);

    let mut cursor = 0u64;
    let mut out = [ProbeEvent::default(); 32];
    let st = ring.drain_all(&mut cursor, &mut out);
    assert_eq!(st.overwritten_missed, 34);
    assert_eq!(st.read, 16);
    assert_eq!(cursor, 50);
    for (idx, evt) in out[..16].iter().enumerate() {
        assert_eq!(evt.arg0, 34 + idx as u64);
    }

    // Partial-capacity drain (out.len() = 5) does not lose remaining unread events.
    for i in 50..62u64 {
        ring.push(make_event(i, 7, 1));
    }
    let mut small = [ProbeEvent::default(); 5];
    let st1 = ring.drain_all(&mut cursor, &mut small);
    assert_eq!(st1.read, 5);
    assert_eq!(st1.overwritten_missed, 0);
    assert_eq!(small[0].arg0, 50);
    assert_eq!(small[4].arg0, 54);

    let st2 = ring.drain_all(&mut cursor, &mut small);
    assert_eq!(st2.read, 5);
    assert_eq!(st2.overwritten_missed, 0);
    assert_eq!(small[0].arg0, 55);

    let st3 = ring.drain_all(&mut cursor, &mut small);
    assert_eq!(st3.read, 2);
    assert_eq!(st3.overwritten_missed, 0);
    assert_eq!(small[1].arg0, 61);
    assert_eq!(cursor, 62);
}

#[test]
fn spmc_multithreaded_seqlock_consistency_under_wraparound() {
    // Runs cleanly under both native host test and Miri.
    #[cfg(miri)]
    const TOTAL_EVENTS: u64 = 160;
    #[cfg(not(miri))]
    const TOTAL_EVENTS: u64 = 4_000;

    let ring = Arc::new(PerCpuTraceRing::<32>::new());
    let done = Arc::new(AtomicBool::new(false));

    let r_sys = Arc::clone(&ring);
    let d_sys = Arc::clone(&done);
    let consumer_sys = thread::spawn(move || {
        let mut cursor = 0u64;
        let mut buf = [ProbeEvent::default(); 16];
        let mut total_read = 0u64;
        let mut total_missed = 0u64;
        let mut last_seq: Option<u64> = None;

        loop {
            let st = r_sys.drain_filtered(&mut cursor, TraceScope::System, &mut buf);
            total_missed += st.overwritten_missed;
            for evt in &buf[..st.read] {
                // Verify zero torn reads across all 8 words!
                let seq = evt.arg0;
                assert_eq!(evt.timestamp_tsc, 1_000 + seq);
                assert_eq!(evt.arg1, seq.wrapping_mul(3));
                assert_eq!(evt.arg2, seq ^ 0xA5A5_5A5A);
                assert_eq!(evt.arg3, evt.pid + evt.domain);
                assert_eq!(evt.cpu_id, (seq % 4) as u16);
                assert_eq!(evt.flags, (seq & 0xFFFF) as u16);
                if let Some(prev) = last_seq {
                    assert!(seq > prev, "sequences must be strictly monotonic");
                }
                last_seq = Some(seq);
                total_read += 1;
            }
            if d_sys.load(Ordering::Acquire) && cursor >= r_sys.write_seq() {
                break;
            }
            thread::yield_now();
        }
        (total_read, total_missed)
    });

    let r_pid = Arc::clone(&ring);
    let d_pid = Arc::clone(&done);
    let consumer_pid = thread::spawn(move || {
        let mut cursor = 0u64;
        let mut buf = [ProbeEvent::default(); 8];
        let mut total_read = 0u64;

        loop {
            let st = r_pid.drain_filtered(
                &mut cursor,
                TraceScope::Process(ProcessId::new(100).unwrap()),
                &mut buf,
            );
            for evt in &buf[..st.read] {
                assert_eq!(evt.pid, 100);
                let seq = evt.arg0;
                assert_eq!(evt.arg1, seq.wrapping_mul(3));
                assert_eq!(evt.arg2, seq ^ 0xA5A5_5A5A);
                total_read += 1;
            }
            if d_pid.load(Ordering::Acquire) && cursor >= r_pid.write_seq() {
                break;
            }
            thread::yield_now();
        }
        total_read
    });

    // Single producer thread pushing TOTAL_EVENTS across PIDs 100 and 200.
    for seq in 0..TOTAL_EVENTS {
        let pid = if seq % 2 == 0 { 100 } else { 200 };
        ring.push(make_event(seq, pid, 1));
        if seq % 16 == 0 {
            thread::yield_now();
        }
    }
    done.store(true, Ordering::Release);

    let (sys_read, sys_missed) = consumer_sys.join().expect("sys consumer panicked");
    let pid_read = consumer_pid.join().expect("pid consumer panicked");

    // Exact conservation law for System consumer: read + missed == TOTAL_EVENTS!
    assert_eq!(sys_read + sys_missed, TOTAL_EVENTS);
    assert!(sys_read > 0);
    assert!(pid_read > 0);
}

#[test]
fn dtrace_quantize_bucket_boundaries_exact() {
    // Verify exact DTrace quantize mapping:
    // bucket 0: 0
    // bucket 1: [1, 2)        -> 1
    // bucket 2: [2, 4)        -> 2, 3
    // bucket 3: [4, 8)        -> 4, 5, 6, 7
    // bucket 4: [8, 16)       -> 8..=15
    // bucket 62: [2^61, 2^62)
    // bucket 63: [2^62, u64::MAX]
    assert_eq!(quantize_bucket(0), 0);
    assert_eq!(quantize_bucket(1), 1);
    assert_eq!(quantize_bucket(2), 2);
    assert_eq!(quantize_bucket(3), 2);
    assert_eq!(quantize_bucket(4), 3);
    assert_eq!(quantize_bucket(7), 3);
    assert_eq!(quantize_bucket(8), 4);
    assert_eq!(quantize_bucket(15), 4);
    assert_eq!(quantize_bucket(16), 5);
    assert_eq!(quantize_bucket((1u64 << 61) - 1), 61);
    assert_eq!(quantize_bucket(1u64 << 61), 62);
    assert_eq!(quantize_bucket((1u64 << 62) - 1), 62);
    assert_eq!(quantize_bucket(1u64 << 62), 63);
    assert_eq!(quantize_bucket(1u64 << 63), 63);
    assert_eq!(quantize_bucket(u64::MAX), 63);

    // Every bucket bound round-trips back to its exact bucket index.
    for b in 0..QUANTIZE_BUCKETS {
        let (lo, hi) = quantize_bucket_bounds(b).expect("valid bucket");
        assert!(lo <= hi);
        assert_eq!(quantize_bucket(lo), b);
        assert_eq!(quantize_bucket(hi), b);
    }
    assert_eq!(quantize_bucket_bounds(QUANTIZE_BUCKETS), None);
}

#[test]
fn agg_v2_all_four_kinds_wire_roundtrip_and_conflict_rejection() {
    use core::num::NonZeroU64;
    use halos_trace::{
        AGG_V2_FULL_WIRE_SIZE, AGG_V2_SUMMARY_WIRE_SIZE, AggEntryV2, AggKey, AggKind,
        AggregationTableV2, MAX_AGG_ENTRIES, ProbeOutcome, lquantize_bucket,
    };

    assert_eq!(AGG_V2_SUMMARY_WIRE_SIZE, 80);
    assert_eq!(AGG_V2_FULL_WIRE_SIZE, 592);
    assert_eq!(ProbeOutcome::from_u8(0), Some(ProbeOutcome::FilterOut));
    assert_eq!(ProbeOutcome::from_u8(1), Some(ProbeOutcome::RecordRawEvent));
    assert_eq!(ProbeOutcome::KEEP, ProbeOutcome::RecordRawEvent);
    assert_eq!(ProbeOutcome::from_u8(2), None);

    // lquantize bucket math (underflow, interior, overflow, huge-base overflow-free).
    let step = NonZeroU64::new(500).unwrap();
    assert_eq!(lquantize_bucket(0, 100, step, 10), 0);
    assert_eq!(lquantize_bucket(99, 100, step, 10), 0);
    assert_eq!(lquantize_bucket(100, 100, step, 10), 1);
    assert_eq!(lquantize_bucket(599, 100, step, 10), 1);
    assert_eq!(lquantize_bucket(600, 100, step, 10), 2);
    assert_eq!(lquantize_bucket(5099, 100, step, 10), 10);
    assert_eq!(lquantize_bucket(5100, 100, step, 10), 11);
    assert_eq!(lquantize_bucket(u64::MAX, u64::MAX - 10, NonZeroU64::new(100).unwrap(), 62), 1);

    let mut tbl = AggregationTableV2::new();
    let k_count = AggKey::new(10, 1);
    let k_scalar = AggKey::new(10, 2);
    let k_log2 = AggKey::new(10, 3);
    let k_linear = AggKey::new(10, 4);

    assert!(tbl.record_count(0, k_count, 5));
    assert!(tbl.record_count(0, k_count, 3));
    let ec = *tbl.get(0, k_count).unwrap();
    assert_eq!(ec.agg_kind, AggKind::Count);
    assert_eq!((ec.count, ec.sum, ec.min, ec.max), (8, 8, 1, 8));

    assert!(tbl.record_scalar(1, k_scalar, 20));
    assert!(tbl.record_scalar(1, k_scalar, 40));
    let es = *tbl.get(1, k_scalar).unwrap();
    assert_eq!(es.agg_kind, AggKind::ScalarStats);
    assert_eq!((es.count, es.sum, es.min, es.max), (2, 60, 20, 40));

    assert!(tbl.record_quantize(2, k_log2, 0));
    assert!(tbl.record_quantize(2, k_log2, 15));
    assert!(tbl.record_quantize(2, k_log2, 1024));
    let eq = *tbl.get(2, k_log2).unwrap();
    assert_eq!(eq.agg_kind, AggKind::QuantizeLog2);
    assert_eq!((eq.count, eq.sum, eq.min, eq.max), (3, 1039, 0, 1024));
    assert_eq!(eq.buckets[0], 1);
    assert_eq!(eq.buckets[4], 1);
    assert_eq!(eq.buckets[11], 1);

    assert!(tbl.record_lquantize(3, k_linear, 50, 100, step, 10));
    assert!(tbl.record_lquantize(3, k_linear, 150, 100, step, 10));
    assert!(tbl.record_lquantize(3, k_linear, 9999, 100, step, 10));
    let el = *tbl.get(3, k_linear).unwrap();
    assert_eq!(el.agg_kind, AggKind::LquantizeLinear);
    assert_eq!(el.buckets[0], 1);
    assert_eq!(el.buckets[1], 1);
    assert_eq!(el.buckets[11], 1);

    // Kind and lquantize parameter conflicts increment dropped_keys without corrupting!
    assert!(!tbl.record_quantize(0, k_count, 99));
    assert!(!tbl.record_lquantize(3, k_linear, 150, 200, step, 10));
    assert_eq!(tbl.dropped_keys(), 2);
    assert_eq!(*tbl.get(0, k_count).unwrap(), ec);
    assert_eq!(*tbl.get(3, k_linear).unwrap(), el);

    // 80 B summary & 592 B full wire round-trips + fail-closed corruption checks.
    let mut full = [0u8; AGG_V2_FULL_WIRE_SIZE];
    for entry in [ec, es, eq, el] {
        assert_eq!(entry.encode_full(&mut full), Some(AGG_V2_FULL_WIRE_SIZE));
        assert_eq!(AggEntryV2::decode_full(&full), Some(entry));
        let sum_dec = AggEntryV2::decode_summary(&full[..AGG_V2_SUMMARY_WIRE_SIZE]).unwrap();
        assert_eq!(sum_dec.count, entry.count);
        assert_eq!(sum_dec.key, entry.key);
    }

    // Reject non-zero reserved byte or non-zero bucket on Count/ScalarStats or trailing lquantize bucket.
    assert_eq!(ec.encode_full(&mut full), Some(AGG_V2_FULL_WIRE_SIZE));
    full[0x03] = 1;
    assert_eq!(AggEntryV2::decode_summary(&full), None);
    assert_eq!(ec.encode_full(&mut full), Some(AGG_V2_FULL_WIRE_SIZE));
    full[AGG_V2_SUMMARY_WIRE_SIZE] = 1;
    assert_eq!(AggEntryV2::decode_full(&full), None);

    assert_eq!(el.encode_full(&mut full), Some(AGG_V2_FULL_WIRE_SIZE));
    let trailing_off = AGG_V2_SUMMARY_WIRE_SIZE + 12 * 8;
    full[trailing_off..trailing_off + 8].copy_from_slice(&1u64.to_le_bytes());
    assert_eq!(AggEntryV2::decode_full(&full), None);

    // Capacity bound MAX_AGG_ENTRIES (128).
    let mut cap_tbl = AggregationTableV2::new();
    for i in 0..MAX_AGG_ENTRIES as u64 {
        assert!(cap_tbl.record_count(0, AggKey::one_d(i), 1));
    }
    assert_eq!(cap_tbl.len(), MAX_AGG_ENTRIES);
    assert!(!cap_tbl.record_count(0, AggKey::one_d(9999), 1));
    assert_eq!(cap_tbl.dropped_keys(), 1);
}

#[test]
fn scratch_map_crud_and_capacity_drops() {
    use halos_trace::ScratchMap;

    let mut m: ScratchMap<4> = ScratchMap::new();
    assert!(m.is_empty());
    assert!(m.set(10, 100));
    assert!(m.set(20, 200));
    assert!(m.set(30, 300));
    assert!(m.set(40, 400));
    assert_eq!(m.len(), 4);

    // Updating an existing key succeeds even at capacity.
    assert!(m.set(20, 222));
    assert_eq!(m.get(20), Some(222));
    assert_eq!(m.drops(), 0);

    // Inserting a new key at capacity fails and increments drops.
    assert!(!m.set(50, 500));
    assert_eq!(m.drops(), 1);

    // Take frees a slot so a new key fits.
    assert_eq!(m.take(20), Some(222));
    assert_eq!(m.get(20), None);
    assert_eq!(m.len(), 3);
    assert!(m.set(50, 500));
    assert_eq!(m.get(50), Some(500));
    assert!(m.delete(10));
    assert!(!m.delete(10));
    assert_eq!(m.len(), 3);
}
