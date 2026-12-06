//! `#![no_std]` hygiene, ABI layout, and core invariant tests for `halos-abi`.
//!
//! This test crate itself is `#![no_std]` to verify that every public type,
//! helper, and codec works without `std` items or heap allocation.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};

use halos_abi::{
    AT_HALOS_HANDLE_BASE, AT_HALOS_HANDLE_COUNT, AT_HALOS_HEAP_LEN, AT_HALOS_HEAP_START, AT_NULL,
    AT_PAGESZ, CapPair, CapSlot, Capability, CapacityError, DefineRestartScopeBuf, DomainId,
    EndpointId, Epoch, FRAME_SIZE, FrameHeader, FrameRef, GroupId, HALOS_ELF_OSABI,
    HALOS_NOTE_NAME, HALOS_NOTE_TYPE_ABI, HandleKind, MAX_CSPACE_SLOTS, MAX_REGIONS,
    MAX_SCOPE_MEMBERS, MAX_START_HANDLES, OpSelector, PageRange, PhysFrame, ProcessId, Protection,
    RecvMode, RegionAttrs, RegionId, START_RECORD_MAGIC, START_RECORD_VERSION, StartHandle,
    StartRecord, SyscallStatus, TraceLevel, TraceRecord, VirtAddr,
};

#[test]
fn transparent_newtypes_match_primitive_layout() {
    assert_eq!(size_of::<Epoch>(), size_of::<u64>());
    assert_eq!(align_of::<Epoch>(), align_of::<u64>());
    assert_eq!(size_of::<ProcessId>(), size_of::<u64>());
    assert_eq!(size_of::<Capability>(), size_of::<u128>());
    assert_eq!(align_of::<Capability>(), align_of::<u128>());
    assert_eq!(size_of::<EndpointId>(), size_of::<u64>());
    assert_eq!(size_of::<RegionId>(), size_of::<u64>());
    assert_eq!(size_of::<CapSlot>(), size_of::<u32>());
    assert_eq!(size_of::<PhysFrame>(), size_of::<u64>());
    assert_eq!(size_of::<VirtAddr>(), size_of::<usize>());
    assert_eq!(size_of::<DomainId>(), size_of::<u64>());
    assert_eq!(size_of::<GroupId>(), size_of::<u64>());
    assert_eq!(size_of::<RegionAttrs>(), size_of::<u32>());
}

#[test]
fn repr_c_handoff_structures_have_expected_sizes() {
    assert_eq!(size_of::<HandleKind>(), 4);
    assert_eq!(size_of::<StartHandle>(), 8);
    // 4 (magic) + 2 (version) + 2 (handle_count) + 8 (heap_start) + 8 (heap_len) + 16*8 (handles) = 152
    assert_eq!(size_of::<StartRecord>(), 24 + MAX_START_HANDLES * 8);
    // state(4) + size(4) + poll_entry(usize)
    assert_eq!(size_of::<FrameHeader>(), 8 + size_of::<usize>());
    assert_eq!(size_of::<CapPair>(), 16);
}

#[test]
fn normative_constants_match_v0_5_0_specs() {
    assert_eq!(FRAME_SIZE, 4096);
    assert_eq!(MAX_REGIONS, 32);
    assert_eq!(MAX_START_HANDLES, 16);
    assert_eq!(MAX_CSPACE_SLOTS, 64);
    assert_eq!(START_RECORD_MAGIC, 0x4841_4C53);
    assert_eq!(START_RECORD_VERSION, 1);
    assert_eq!(HALOS_ELF_OSABI, 0x53);
    assert_eq!(HALOS_NOTE_NAME, b"HALOS\0");
    assert_eq!(HALOS_NOTE_TYPE_ABI, 0x4841_0001);

    assert_eq!(AT_NULL, 0);
    assert_eq!(AT_PAGESZ, 6);
    assert_eq!(AT_HALOS_HEAP_START, 0x5800);
    assert_eq!(AT_HALOS_HEAP_LEN, 0x5801);
    assert_eq!(AT_HALOS_HANDLE_COUNT, 0x5802);
    assert_eq!(AT_HALOS_HANDLE_BASE, 0x5810);
}

#[test]
fn epoch_next_and_low32() {
    assert_eq!(Epoch::INITIAL.checked_next(), Some(Epoch(1)));
    assert_eq!(Epoch(u64::MAX).checked_next(), None);
    let e = Epoch(0xDEAD_BEEF_1234_5678);
    assert_eq!(e.low32(), 0x1234_5678);
}

#[test]
fn capability_reg_pair_round_trip() {
    let cap = Capability(0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210);
    let pair = cap.to_reg_pair();
    assert_eq!(pair.lo, 0xFEDC_BA98_7654_3210);
    assert_eq!(pair.hi, 0x0123_4567_89AB_CDEF);
    assert_eq!(Capability::from_reg_pair(pair), cap);
    assert_eq!(Capability::from(CapPair::from(cap)), cap);
}

#[test]
fn phys_frame_and_cap_slot_helpers() {
    let f = PhysFrame(10);
    assert_eq!(f.byte_addr(), 10 * 4096);
    assert_eq!(f.checked_byte_addr(), Some(40_960));
    assert_eq!(PhysFrame::from_byte_addr(40_960), Some(f));
    assert_eq!(PhysFrame::from_byte_addr(40_961), None);
    assert_eq!(PhysFrame(u64::MAX).checked_byte_addr(), None);

    assert!(CapSlot(0).is_valid());
    assert!(CapSlot((MAX_CSPACE_SLOTS - 1) as u32).is_valid());
    assert!(!CapSlot(MAX_CSPACE_SLOTS as u32).is_valid());
}

#[test]
fn protection_wx_invariants_and_subset_matrix() {
    assert_eq!(Protection::from_u8(0), Some(Protection::ReadOnly));
    assert_eq!(Protection::from_u8(1), Some(Protection::ReadWrite));
    assert_eq!(Protection::from_u8(2), Some(Protection::ReadExecute));
    assert_eq!(Protection::from_u8(3), None);
    assert_eq!(Protection::from_u8(u8::MAX), None);

    // Structural W^X: no variant permits both write and exec
    for p in [
        Protection::ReadOnly,
        Protection::ReadWrite,
        Protection::ReadExecute,
    ] {
        assert!(p.permits_read());
        assert!(!(p.permits_write() && p.permits_exec()));
    }

    assert!(Protection::ReadOnly.is_subset_of(Protection::ReadOnly));
    assert!(Protection::ReadOnly.is_subset_of(Protection::ReadWrite));
    assert!(Protection::ReadOnly.is_subset_of(Protection::ReadExecute));

    assert!(!Protection::ReadWrite.is_subset_of(Protection::ReadOnly));
    assert!(Protection::ReadWrite.is_subset_of(Protection::ReadWrite));
    assert!(!Protection::ReadWrite.is_subset_of(Protection::ReadExecute));

    assert!(!Protection::ReadExecute.is_subset_of(Protection::ReadOnly));
    assert!(!Protection::ReadExecute.is_subset_of(Protection::ReadWrite));
    assert!(Protection::ReadExecute.is_subset_of(Protection::ReadExecute));
}

#[test]
fn region_attrs_const_bitflags() {
    const COMBINED: RegionAttrs = RegionAttrs::STACK.union(RegionAttrs::GUARD);
    assert!(COMBINED.contains(RegionAttrs::STACK));
    assert!(COMBINED.contains(RegionAttrs::GUARD));
    assert!(!COMBINED.contains(RegionAttrs::HEAP));
    assert!(!COMBINED.is_empty());
    assert!(RegionAttrs::NONE.is_empty());
    assert_eq!(COMBINED.bits(), (1 << 1) | (1 << 3));

    let truncated = RegionAttrs::from_bits_truncate(0xFFFF_FFFF);
    assert!(truncated.contains(RegionAttrs::SHARED));
    assert!(truncated.contains(RegionAttrs::STACK));
    assert!(truncated.contains(RegionAttrs::IPC));
    assert!(truncated.contains(RegionAttrs::GUARD));
    assert!(truncated.contains(RegionAttrs::TLS));
    assert!(truncated.contains(RegionAttrs::HEAP));
    assert_eq!(truncated, RegionAttrs::ALL_KNOWN);
    assert_eq!(truncated.bits(), 0b11_1111);
    assert_eq!(RegionAttrs::from_bits(1 << 31), None);
    assert_eq!(RegionAttrs::from_bits(truncated.bits()), Some(truncated));
}

#[test]
fn page_range_validation_and_overlap() {
    assert_eq!(PageRange::new(VirtAddr(1), FRAME_SIZE), None);
    assert_eq!(PageRange::new(VirtAddr(FRAME_SIZE), 123), None);
    assert_eq!(
        PageRange::new(VirtAddr(usize::MAX - FRAME_SIZE + 1), FRAME_SIZE),
        None
    );

    let a = PageRange::new(VirtAddr(0x1000), 2 * FRAME_SIZE).expect("aligned");
    let b = PageRange::new(VirtAddr(0x3000), FRAME_SIZE).expect("adjacent");
    let c = PageRange::new(VirtAddr(0x2000), 2 * FRAME_SIZE).expect("overlapping");
    let empty_inside = PageRange::new(VirtAddr(0x2000), 0).expect("empty");

    assert_eq!(a.end(), VirtAddr(0x3000));
    assert_eq!(a.page_count(), 2);
    assert!(!a.overlaps(b));
    assert!(!b.overlaps(a));
    assert!(a.overlaps(c));
    assert!(c.overlaps(a));
    assert!(!a.overlaps(empty_inside));
    assert!(!empty_inside.overlaps(a));
}

#[test]
fn start_record_and_scope_buf_capacity() {
    let mut rec = StartRecord::new(0x10_0000, 0x4_0000);
    assert!(rec.is_valid_header());
    assert_eq!(rec.handles().len(), 0);
    for i in 0..MAX_START_HANDLES {
        rec.push_handle(StartHandle {
            slot: i as u32,
            kind: if i % 2 == 0 {
                HandleKind::RegionGrant
            } else {
                HandleKind::Endpoint
            },
        })
        .expect("within capacity");
    }
    assert_eq!(rec.push_handle(StartHandle::EMPTY), Err(CapacityError));
    assert_eq!(rec.try_handles().map(<[_]>::len), Some(MAX_START_HANDLES));

    let mut scope = DefineRestartScopeBuf::new(42);
    for i in 0..MAX_SCOPE_MEMBERS {
        scope.push_member(ProcessId(i as u64)).expect("fits");
    }
    assert_eq!(scope.push_member(ProcessId(999)), Err(CapacityError));
    assert_eq!(scope.members().len(), MAX_SCOPE_MEMBERS);
}

#[test]
fn syscall_selectors_and_trace_record() {
    assert!(!OpSelector::EndpointSend.is_privileged());
    assert!(!OpSelector::EndpointRecv.is_privileged());
    assert!(!OpSelector::CapInvoke.is_privileged());
    assert!(!OpSelector::Trace.is_privileged());
    assert!(!OpSelector::Yield.is_privileged());

    assert!(OpSelector::CreateProcess.is_privileged());
    assert!(OpSelector::ConstructAddressSpace.is_privileged());
    assert!(OpSelector::ActivateProcess.is_privileged());
    assert!(OpSelector::SuspendProcess.is_privileged());
    assert!(OpSelector::DestroyProcess.is_privileged());
    assert!(OpSelector::RebindCapabilities.is_privileged());
    assert!(OpSelector::QueryProcessTable.is_privileged());
    assert!(OpSelector::CaptureFrame.is_privileged());

    assert_eq!(OpSelector::from_u64(0x101), Some(OpSelector::ConstructAddressSpace));
    assert_eq!(OpSelector::from_u64(0x106), Some(OpSelector::QueryProcessTable));
    assert_eq!(OpSelector::from_u64(0x107), Some(OpSelector::CaptureFrame));
    assert_eq!(OpSelector::from_u64(0x999), None);
    assert_eq!(RecvMode::from_u64(0), Some(RecvMode::NonBlocking));
    assert_eq!(RecvMode::from_u64(1), Some(RecvMode::Blocking));
    assert_eq!(RecvMode::from_u64(2), None);
    assert_eq!(SyscallStatus::from_u64(0), Some(SyscallStatus::Ok));
    assert_eq!(SyscallStatus::from_u64(999), None);

    let tr = TraceRecord::new(7, TraceLevel::Warn, 12345, &[1, 2, 3, 4, 5]);
    assert_eq!(tr.args(), &[1, 2, 3, 4]);

    let fref = FrameRef {
        region: RegionId(3),
        offset: 64,
    };
    assert_eq!(fref.region, RegionId(3));
}

#[cfg(feature = "manifest")]
#[test]
fn privileged_surface_helpers_and_conversions() {
    use core::convert::TryFrom;
    use halos_abi::privileged::{
        MAX_RELOCATIONS, MAX_SEGMENTS, ManifestBuf, ProgramAbi, Relocation, RelocationKind,
        RuneMode, Segment, SegmentPerms,
    };

    const { assert!(MAX_SEGMENTS + 4 <= MAX_REGIONS) };

    let native = ProgramAbi::HalosNative {
        root_frame_size: 256,
        initial_state: 0,
    };
    let rune_stackless = ProgramAbi::HalosRune(RuneMode::Stackless {
        root_frame_size: 512,
        initial_state: 1,
    });
    let rune_stackful = ProgramAbi::HalosRune(RuneMode::Stackful);
    let sysv = ProgramAbi::SystemVAmd64;

    assert!(native.is_stackless());
    assert_eq!(native.root_frame_descriptor(), Some((256, 0)));
    assert!(rune_stackless.is_stackless());
    assert_eq!(rune_stackless.root_frame_descriptor(), Some((512, 1)));
    assert!(!rune_stackful.is_stackless());
    assert_eq!(rune_stackful.root_frame_descriptor(), None);
    assert!(!sysv.is_stackless());
    assert_eq!(sysv.root_frame_descriptor(), None);

    fn assert_try_from_prot<T: TryFrom<Protection> + PartialEq + core::fmt::Debug>(
        p: Protection,
        expected: T,
    ) where
        T::Error: core::fmt::Debug,
    {
        assert_eq!(T::try_from(p).expect("infallible conversion"), expected);
    }

    assert_eq!(Protection::from(SegmentPerms::ReadOnly), Protection::ReadOnly);
    assert_eq!(Protection::from(SegmentPerms::ReadWrite), Protection::ReadWrite);
    assert_eq!(Protection::from(SegmentPerms::ReadExecute), Protection::ReadExecute);
    assert_eq!(SegmentPerms::from(Protection::ReadOnly), SegmentPerms::ReadOnly);
    assert_eq!(SegmentPerms::from(Protection::ReadWrite), SegmentPerms::ReadWrite);
    assert_eq!(SegmentPerms::from(Protection::ReadExecute), SegmentPerms::ReadExecute);
    assert_try_from_prot(Protection::ReadOnly, SegmentPerms::ReadOnly);
    assert_try_from_prot(Protection::ReadWrite, SegmentPerms::ReadWrite);
    assert_try_from_prot(Protection::ReadExecute, SegmentPerms::ReadExecute);

    let mut m = ManifestBuf::new(ProcessId(1), Epoch(2), native, 0x40_0000);
    for i in 0..MAX_SEGMENTS {
        m.push_segment(Segment {
            virt_addr: 0x40_0000 + (i as u64) * 0x1000,
            file_size: 0x1000,
            mem_size: 0x1000,
            source_offset: (i as u64) * 0x1000,
            perms: SegmentPerms::ReadOnly,
        })
        .expect("segment fits");
    }
    assert_eq!(m.push_segment(Segment::EMPTY), Err(CapacityError));
    assert_eq!(m.segments().len(), MAX_SEGMENTS);

    for i in 0..MAX_RELOCATIONS {
        m.push_relocation(Relocation {
            at_virt_addr: 0x50_0000 + (i as u64) * 8,
            kind: RelocationKind::Relative64,
            addend: -(i as i64),
        })
        .expect("reloc fits");
    }
    assert_eq!(m.push_relocation(Relocation::EMPTY), Err(CapacityError));
    assert_eq!(m.relocations().len(), MAX_RELOCATIONS);
}
