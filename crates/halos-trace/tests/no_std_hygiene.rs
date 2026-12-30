//! `#![no_std]` + `#![forbid(unsafe_code)]` hygiene, layout, and wire codec
//! tests for `halos-trace`.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};

use halos_abi::syscall::cap_invoke::{pack_trace_drain_rax, unpack_trace_drain_rax};
use halos_abi::{DomainId, ProcessId};
use halos_trace::{
    AGG_V2_FULL_WIRE_SIZE, AGG_V2_SUMMARY_WIRE_SIZE, AggEntryV2, AggKey, AggKind,
    AggregationTableV2, MAX_AGG_ENTRIES, PROBE_EVENT_WIRE_SIZE, PerCpuTraceRing, ProbeEvent,
    ProbeProvider, QUANTIZE_BUCKETS, TRACE_SESSION_STATUS_WIRE_SIZE, TraceScope,
    TraceSessionStatus, probe_id, quantize_bucket, quantize_bucket_bounds,
};

#[test]
fn layout_and_constants_match_spec() {
    assert_eq!(size_of::<ProbeEvent>(), 64);
    assert_eq!(align_of::<ProbeEvent>(), 64);
    assert_eq!(PROBE_EVENT_WIRE_SIZE, 64);
    assert_eq!(TRACE_SESSION_STATUS_WIRE_SIZE, 40);
    assert_eq!(MAX_AGG_ENTRIES, 128);
    assert_eq!(QUANTIZE_BUCKETS, 64);
    assert_eq!(AGG_V2_SUMMARY_WIRE_SIZE, 80);
    assert_eq!(AGG_V2_FULL_WIRE_SIZE, 592);
    assert_eq!(size_of::<ProbeProvider>(), size_of::<u32>());
}

#[test]
fn provider_bitflags_and_probe_id_mapping() {
    const ALL_INDIVIDUAL: [ProbeProvider; 8] = [
        ProbeProvider::SYSCALL,
        ProbeProvider::IPC,
        ProbeProvider::SCHED,
        ProbeProvider::CAP,
        ProbeProvider::FAULT,
        ProbeProvider::LIFECYCLE,
        ProbeProvider::USDT,
        ProbeProvider::IO,
    ];
    let mut combined = ProbeProvider::NONE;
    for p in ALL_INDIVIDUAL {
        assert!(!p.is_empty());
        assert_eq!(p.bits().count_ones(), 1);
        assert!(combined.intersection(p).is_empty());
        combined = combined.union(p);
    }
    assert_eq!(combined, ProbeProvider::ALL);
    assert_eq!(ProbeProvider::IO.bits(), 1 << 7);
    assert_eq!(ProbeProvider::IO.name(), "io");
    assert_eq!(ProbeProvider::from_bits(0xFF), Some(ProbeProvider::ALL));
    assert_eq!(ProbeProvider::from_bits(0x100), None);
    assert_eq!(ProbeProvider::from_bits(u32::MAX), None);

    assert_eq!(probe_id::provider_for(probe_id::SYSCALL_EXIT), ProbeProvider::SYSCALL);
    assert_eq!(probe_id::provider_for(probe_id::IPC_SEND), ProbeProvider::IPC);
    assert_eq!(probe_id::provider_for(probe_id::IPC_WAIT), ProbeProvider::IPC);
    assert_eq!(probe_id::provider_for(probe_id::SCHED_SWITCH), ProbeProvider::SCHED);
    assert_eq!(probe_id::provider_for(probe_id::SCHED_POLL_PARK), ProbeProvider::SCHED);
    assert_eq!(probe_id::provider_for(probe_id::CAP_SLOT_MUTATE), ProbeProvider::CAP);
    assert_eq!(probe_id::provider_for(probe_id::CAP_DENY), ProbeProvider::CAP);
    assert_eq!(probe_id::provider_for(probe_id::FAULT_RING3), ProbeProvider::FAULT);
    assert_eq!(probe_id::provider_for(probe_id::FAULT_IOMMU_DMA), ProbeProvider::FAULT);
    assert_eq!(probe_id::provider_for(probe_id::LIFECYCLE_CREATE), ProbeProvider::LIFECYCLE);
    assert_eq!(probe_id::provider_for(probe_id::USDT_USER), ProbeProvider::USDT);
    assert_eq!(probe_id::provider_for(probe_id::IO_DMA_MAP), ProbeProvider::IO);
    assert_eq!(probe_id::provider_for(probe_id::IO_DMA_UNMAP), ProbeProvider::IO);
    assert_eq!(probe_id::provider_for(probe_id::IO_IRQ_DELIVER), ProbeProvider::IO);
    assert_eq!(probe_id::name(probe_id::SYSCALL_EXIT), "syscall:exit");
    assert_eq!(probe_id::name(probe_id::IPC_WAIT), "ipc:wait");
    assert_eq!(probe_id::name(probe_id::SCHED_POLL_PARK), "sched:poll_park");
    assert_eq!(probe_id::name(probe_id::CAP_SLOT_MUTATE), "cap:slot_mutate");
    assert_eq!(probe_id::name(probe_id::FAULT_IOMMU_DMA), "fault:iommu_dma");
    assert_eq!(probe_id::name(probe_id::USDT_USER), "usdt:user");
    assert_eq!(probe_id::name(probe_id::IO_DMA_MAP), "io:dma_map");
    assert_eq!(probe_id::name(probe_id::IO_DMA_UNMAP), "io:dma_unmap");
    assert_eq!(probe_id::name(probe_id::IO_IRQ_DELIVER), "io:irq_deliver");
}

#[test]
fn probe_event_and_trace_status_wire_roundtrip() {
    let mut evt = ProbeEvent::new(
        ProbeProvider::IPC,
        probe_id::IPC_SEND,
        ProcessId::new(17).unwrap(),
        DomainId::new(3).unwrap(),
        [0x11, 0x22, 0x33, 0x44],
    );
    evt.timestamp_tsc = 0x1234_5678_9ABC_DEF0;
    evt.cpu_id = 3;
    evt.flags = 0xBEEF;

    let words = evt.to_words();
    assert_eq!(ProbeEvent::from_words(words), evt);

    let mut buf = [0u8; 64];
    assert_eq!(evt.encode_bytes(&mut buf[..63]), None);
    assert_eq!(evt.encode_bytes(&mut buf), Some(64));
    assert_eq!(ProbeEvent::decode_bytes(&buf[..63]), None);
    assert_eq!(ProbeEvent::decode_bytes(&buf), Some(evt));

    // Unknown provider bit (0x0100) in wire bytes is rejected.
    let mut bad = buf;
    bad[27] = 0x01;
    assert_eq!(ProbeEvent::decode_bytes(&bad), None);

    // Scope matching via unified TraceScope (including unscoped kernel events).
    assert!(evt.matches_scope(TraceScope::System));
    assert!(evt.matches_scope(TraceScope::Process(ProcessId::new(17).unwrap())));
    assert!(!evt.matches_scope(TraceScope::Process(ProcessId::new(18).unwrap())));
    assert!(evt.matches_scope(TraceScope::Domain(DomainId::new(3).unwrap())));
    assert!(!evt.matches_scope(TraceScope::Domain(DomainId::new(4).unwrap())));
    let zero_evt = ProbeEvent::new_optional(
        ProbeProvider::FAULT,
        probe_id::FAULT_RING3,
        None,
        None,
        [0; 4],
    );
    assert!(!zero_evt.matches_scope(TraceScope::Process(ProcessId::new(17).unwrap())));
    assert!(!zero_evt.matches_scope(TraceScope::Domain(DomainId::new(3).unwrap())));
    assert!(zero_evt.matches_scope(TraceScope::System));

    // TraceSessionStatus 40-byte wire roundtrip (`HTRACE-SPEC §4.2`, `QA-009`).
    let status = TraceSessionStatus {
        session_provider_mask: ProbeProvider::SYSCALL.union(ProbeProvider::USDT).bits(),
        online_cpus: 4,
        session_epoch: 7,
        ring_slots_per_cpu: 64,
        total_emitted_session: 12_345,
        total_missed_session: 3,
    };
    let mut sbuf = [0u8; 40];
    assert_eq!(status.encode_bytes(&mut sbuf[..39]), None);
    assert_eq!(status.encode_bytes(&mut sbuf), Some(40));
    assert_eq!(TraceSessionStatus::decode_bytes(&sbuf), Some(status));

    // RAX drain packing roundtrip.
    let packed = pack_trace_drain_rax(19, 42);
    assert_eq!(unpack_trace_drain_rax(packed), (19, 42));
}

#[test]
fn no_std_ring_and_agg_smoke() {
    let ring = PerCpuTraceRing::<16>::new();
    let e = ProbeEvent::new(
        ProbeProvider::SYSCALL,
        probe_id::SYSCALL_EXIT,
        ProcessId::new(1).unwrap(),
        DomainId::new(1).unwrap(),
        [1, 0, 500, 0],
    );
    ring.push(e);
    let mut cursor = 0u64;
    let mut out = [ProbeEvent::default(); 4];
    let st = ring.drain_all(&mut cursor, &mut out);
    assert_eq!(st.read, 1);
    assert_eq!(st.overwritten_missed, 0);
    assert_eq!(out[0], e);

    let mut agg = AggregationTableV2::new();
    let key = AggKey::new(1, 0);
    assert!(agg.record_quantize(0, key, 0));
    assert!(agg.record_quantize(0, key, 4));
    assert_eq!(quantize_bucket(0), 0);
    assert_eq!(quantize_bucket(4), 3);
    assert_eq!(quantize_bucket_bounds(0), Some((0, 0)));
    assert_eq!(quantize_bucket_bounds(3), Some((4, 7)));

    let entry = *agg.get(0, key).unwrap();
    assert_eq!(entry.agg_kind, AggKind::QuantizeLog2);
    let mut full = [0u8; AGG_V2_FULL_WIRE_SIZE];
    assert_eq!(entry.encode_full(&mut full), Some(AGG_V2_FULL_WIRE_SIZE));
    assert_eq!(AggEntryV2::decode_full(&full), Some(entry));
}
