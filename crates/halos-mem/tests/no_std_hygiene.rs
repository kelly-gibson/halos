//! `#![no_std]` + `#![forbid(unsafe_code)]` hygiene, layout, mapper,
//! address-space reservation, and structural pre-check tests for `halos-mem`.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU64, AtomicUsize};

use halos_abi::privileged::{ManifestBuf, ProgramAbi, RuneMode, Segment, SegmentPerms, StackRequest, TlsTemplate};
use halos_abi::{
    EndpointId, Epoch, FRAME_SIZE, FrameHeader, HandleKind, MAX_REGIONS, MAX_START_HANDLES,
    PageRange, PhysFrame, ProcessId, Protection, RegionAttrs, RegionId, ResourceBudget,
    START_RECORD_MAGIC, START_RECORD_VERSION, StartHandle, StartRecord, SyscallStatus, VirtAddr,
};
use halos_cap::{CSpace, CapAuthority, CapSecret};
use halos_mem::{
    AddressSpace, ConstructRequest, DEFAULT_STAGING_FRAMES, DEFAULT_SYNTH_VA_BASE,
    FRAME_HEADER_BYTES, MemError, PageMapper, ProcessMemoryTable, Region, START_RECORD_BYTES,
    SoftwarePageMapper, USER_VA_LIMIT, USER_VA_MIN, construct_address_space, decode_auxv_handle,
    decode_frame_header_bytes, decode_start_record_bytes, encode_auxv_handle,
    encode_frame_header_bytes, encode_start_record_bytes, read_virt_bytes,
    synthesized_region_count, write_virt_bytes,
};
use halos_rt::FrameAllocator;

const TEST_SECRET: CapSecret = CapSecret::new([0x5Au8; 32]);

#[test]
fn no_std_layout_and_constants_hygiene() {
    assert_eq!(DEFAULT_STAGING_FRAMES, 512);
    assert_eq!(USER_VA_LIMIT, halos_abi::USER_VA_LIMIT as usize);
    assert_eq!(START_RECORD_BYTES, size_of::<StartRecord>());
    assert_eq!(START_RECORD_BYTES, 24 + MAX_START_HANDLES * 8);
    assert_eq!(align_of::<StartRecord>(), 8);
    assert_eq!(FRAME_HEADER_BYTES, size_of::<FrameHeader>());
    assert_eq!(USER_VA_MIN, FRAME_SIZE);
    const {
        assert!(DEFAULT_SYNTH_VA_BASE >= USER_VA_MIN);
        assert!(DEFAULT_SYNTH_VA_BASE < USER_VA_LIMIT);
    }

    assert_eq!(
        synthesized_region_count(
            ProgramAbi::HalosNative {
                root_frame_size: 64,
                initial_state: 0,
            },
            false
        ),
        1
    );
    assert_eq!(
        synthesized_region_count(
            ProgramAbi::HalosRune(RuneMode::Stackless {
                root_frame_size: 64,
                initial_state: 0,
            }),
            false
        ),
        1
    );
    assert_eq!(
        synthesized_region_count(ProgramAbi::HalosRune(RuneMode::Stackful), false),
        3
    );
    assert_eq!(
        synthesized_region_count(ProgramAbi::SystemVAmd64, true),
        4
    );
}

#[test]
fn start_record_frame_header_and_auxv_handle_roundtrip() {
    let mut rec = StartRecord::new(0x4000_00E0, 3872);
    rec.push_handle(StartHandle {
        slot: 0,
        kind: HandleKind::RegionGrant,
    })
    .unwrap();
    rec.push_handle(StartHandle {
        slot: 5,
        kind: HandleKind::Endpoint,
    })
    .unwrap();

    let encoded = encode_start_record_bytes(&rec);
    let decoded = decode_start_record_bytes(&encoded).expect("decode StartRecord");
    assert_eq!(decoded, rec);
    assert_eq!(decoded.magic, START_RECORD_MAGIC);
    assert_eq!(decoded.version, START_RECORD_VERSION);

    let hdr = FrameHeader {
        state: 7,
        size: 128,
        poll_entry: 0x0040_1234,
    };
    let hdr_bytes = encode_frame_header_bytes(&hdr);
    assert_eq!(decode_frame_header_bytes(&hdr_bytes), hdr);

    let h = StartHandle {
        slot: 19,
        kind: HandleKind::Endpoint,
    };
    let raw = encode_auxv_handle(h);
    assert_eq!(decode_auxv_handle(raw), Some(h));
    // Invalid HandleKind discriminant must return None.
    assert_eq!(decode_auxv_handle(19u64 | (99u64 << 32)), None);
}

#[test]
fn software_page_mapper_enforces_alignment_bounds_wx_and_two_phase_copy() {
    let mut mapper = SoftwarePageMapper::<8, 8>::new();
    let mut root = mapper.create_root().expect("create root");
    assert_eq!(mapper.active_roots(), 1);

    // Unaligned VA rejected.
    assert_eq!(
        mapper.map_page(&mut root, VirtAddr(0x1001), PhysFrame(0), Protection::ReadWrite),
        Err(MemError::UnalignedAddress(VirtAddr(0x1001)))
    );
    // Out-of-bounds physical frame rejected.
    assert_eq!(
        mapper.map_page(&mut root, VirtAddr(0x2000), PhysFrame(8), Protection::ReadWrite),
        Err(MemError::InvalidFrame(PhysFrame(8)))
    );

    mapper
        .map_page(&mut root, VirtAddr(0x2000), PhysFrame(0), Protection::ReadWrite)
        .unwrap();
    // Duplicate mapping rejected.
    assert_eq!(
        mapper.map_page(&mut root, VirtAddr(0x2000), PhysFrame(1), Protection::ReadOnly),
        Err(MemError::AlreadyMapped(VirtAddr(0x2000)))
    );

    // Two-phase write straddling unmapped page 0x3000 must fail WITHOUT modifying page 0x2000!
    mapper
        .write_frame(PhysFrame(0), FRAME_SIZE - 4, &[0xAA, 0xBB, 0xCC, 0xDD])
        .unwrap();
    let payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
    assert_eq!(
        write_virt_bytes(&mut mapper, &root, 0x2FFC, &payload),
        Err(MemError::UnmappedAddress(VirtAddr(0x3000)))
    );
    let mut verify = [0u8; 4];
    mapper
        .read_frame(PhysFrame(0), FRAME_SIZE - 4, &mut verify)
        .unwrap();
    assert_eq!(
        verify,
        [0xAA, 0xBB, 0xCC, 0xDD],
        "phase-1 validation must prevent partial write before unmapped page"
    );

    // Map 0x3000 and verify cross-page write + read succeed.
    mapper
        .map_page(&mut root, VirtAddr(0x3000), PhysFrame(1), Protection::ReadWrite)
        .unwrap();
    write_virt_bytes(&mut mapper, &root, 0x2FFC, &payload).unwrap();
    let mut out = [0u8; 8];
    read_virt_bytes(&mapper, &root, 0x2FFC, &mut out).unwrap();
    assert_eq!(out, payload);

    // Reseal 0x2000 to ReadExecute: writes must now be rejected.
    mapper
        .reseal_page(&mut root, VirtAddr(0x2000), Protection::ReadExecute)
        .unwrap();
    assert_eq!(
        mapper.lookup(&root, VirtAddr(0x2000)),
        Some((PhysFrame(0), Protection::ReadExecute))
    );
    assert_eq!(
        write_virt_bytes(&mut mapper, &root, 0x2000, &[0x90]),
        Err(MemError::WriteToNonWritablePage(VirtAddr(0x2000)))
    );

    // Unmap both and destroy root with zero leaked mappings.
    assert_eq!(
        mapper.unmap_page(&mut root, VirtAddr(0x2000)).unwrap(),
        Some(PhysFrame(0))
    );
    assert_eq!(
        mapper.unmap_page(&mut root, VirtAddr(0x3000)).unwrap(),
        Some(PhysFrame(1))
    );
    assert_eq!(mapper.unmap_page(&mut root, VirtAddr(0x2000)).unwrap(), None);
    mapper.destroy_root(root);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.destroyed_roots(), 1);
    assert_eq!(mapper.leaked_mappings_on_destroy(), 0);
}

#[test]
fn address_space_reserve_skips_fixed_segments_and_detects_exhaustion() {
    let mut space = AddressSpace::new((), 0x4000_0000, 0x4000_6000).unwrap();

    // Place a fixed segment directly at 0x4000_0000..0x4000_2000 and another at 0x4000_3000..0x4000_4000.
    let seg_a = PageRange::new(VirtAddr(0x4000_0000), 2 * FRAME_SIZE).unwrap();
    let seg_b = PageRange::new(VirtAddr(0x4000_3000), FRAME_SIZE).unwrap();
    space.record_range(seg_a).unwrap();

    let mut existing: [Option<Region>; MAX_REGIONS] = [None; MAX_REGIONS];
    existing[0] = Some(Region::new(
        RegionId(0),
        Epoch(1),
        seg_a,
        Protection::ReadExecute,
        RegionAttrs::NONE,
    ));
    existing[1] = Some(Region::new(
        RegionId(1),
        Epoch(1),
        seg_b,
        Protection::ReadOnly,
        RegionAttrs::NONE,
    ));

    // Request 1 byte -> rounds up to 4 KiB, skips seg_a -> lands at 0x4000_2000!
    let r1 = space
        .reserve_non_overlapping(1, &existing)
        .expect("fits between seg_a and seg_b");
    assert_eq!(r1, PageRange::new(VirtAddr(0x4000_2000), FRAME_SIZE).unwrap());

    // Request 2 pages -> skips seg_b -> lands at 0x4000_4000..0x4000_6000!
    let r2 = space
        .reserve_non_overlapping(2 * FRAME_SIZE, &existing)
        .expect("fits after seg_b");
    assert_eq!(
        r2,
        PageRange::new(VirtAddr(0x4000_4000), 2 * FRAME_SIZE).unwrap()
    );

    // Next reservation exhausts VA window cleanly.
    assert_eq!(space.reserve_non_overlapping(FRAME_SIZE, &existing), None);
    // Zero-size reservation always returns None.
    assert_eq!(space.reserve_non_overlapping(0, &existing), None);
}

#[test]
fn kernel_structural_recheck_rejects_malformed_requests_without_allocating() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    let alloc = FrameAllocator::new(&BITMAP, 16, &HINTS);
    let auth = CapAuthority::new(TEST_SECRET);
    let mut mapper = SoftwarePageMapper::<16, 16>::new();
    let mut table = ProcessMemoryTable::<_, 4>::new();
    let mut cspace = CSpace::new();

    let image = [0x90u8; 256];
    let base_budget = ResourceBudget {
        arena_bytes: FRAME_SIZE as u64,
        stack_bytes: 2 * FRAME_SIZE as u64,
        max_regions: MAX_REGIONS as u32,
    };

    let make_valid_stackless = || {
        let mut m = ManifestBuf::new(
            ProcessId(1),
            Epoch(1),
            ProgramAbi::HalosNative {
                root_frame_size: 64,
                initial_state: 0,
            },
            0x0040_1000,
        );
        m.push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
        m
    };

    // 1. Identity mismatch.
    let mut m = make_valid_stackless();
    m.pid = ProcessId(99);
    let req = ConstructRequest {
        pid: ProcessId(1),
        epoch: Epoch(1),
        manifest: &m,
        budget: base_budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::ManifestIdentityMismatch)
    );

    // 2. Budget max_regions > MAX_REGIONS.
    let m = make_valid_stackless();
    let mut bad_budget = base_budget;
    bad_budget.max_regions = (MAX_REGIONS + 1) as u32;
    let req = ConstructRequest {
        pid: ProcessId(1),
        epoch: Epoch(1),
        manifest: &m,
        budget: bad_budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::InvalidBudget)
    );

    // 3. Entry point outside RX file_size (in BSS).
    let mut m = make_valid_stackless();
    m.segments[0].mem_size = 256;
    m.entry_point = 0x0040_1080; // >= file_size (64)
    let req = ConstructRequest {
        pid: ProcessId(1),
        epoch: Epoch(1),
        manifest: &m,
        budget: base_budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::InvalidEntryPoint(0x0040_1080))
    );

    // 4. Page-granular overlapping segments (different byte ranges on same 4 KiB page!).
    let mut m = make_valid_stackless();
    m.push_segment(Segment {
        virt_addr: 0x0040_1800, // shares page 0x0040_1000 with segment 0!
        file_size: 32,
        mem_size: 32,
        source_offset: 64,
        perms: SegmentPerms::ReadWrite,
    })
    .unwrap();
    let req = ConstructRequest {
        pid: ProcessId(1),
        epoch: Epoch(1),
        manifest: &m,
        budget: base_budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::OverlappingSegments {
            first: 0,
            second: 1
        })
    );

    // 5. SystemVAmd64 rejected when allow_systemv_amd64 == false.
    let mut m = ManifestBuf::new(ProcessId(1), Epoch(1), ProgramAbi::SystemVAmd64, 0x0040_1000);
    m.stack = StackRequest {
        size: FRAME_SIZE as u64,
    };
    m.push_segment(Segment {
        virt_addr: 0x0040_1000,
        file_size: 32,
        mem_size: 32,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    let req = ConstructRequest {
        pid: ProcessId(1),
        epoch: Epoch(1),
        manifest: &m,
        budget: base_budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[EndpointId(1)],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::UnsupportedAbi)
    );

    // 6. Stackless root_frame_size smaller than FrameHeader.
    let mut m = make_valid_stackless();
    m.abi = ProgramAbi::HalosNative {
        root_frame_size: 4,
        initial_state: 0,
    };
    let req = ConstructRequest {
        pid: ProcessId(1),
        epoch: Epoch(1),
        manifest: &m,
        budget: base_budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::InvalidRootFrame)
    );

    // 7. Stackful TLS invalid file_size > mem_size.
    let mut m = ManifestBuf::new(
        ProcessId(1),
        Epoch(1),
        ProgramAbi::HalosRune(RuneMode::Stackful),
        0x0040_1000,
    );
    m.stack = StackRequest {
        size: FRAME_SIZE as u64,
    };
    m.tls = Some(TlsTemplate {
        source_offset: 0,
        file_size: 64,
        mem_size: 32,
        align: 16,
    });
    m.push_segment(Segment {
        virt_addr: 0x0040_1000,
        file_size: 32,
        mem_size: 32,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    let req = ConstructRequest {
        pid: ProcessId(1),
        epoch: Epoch(1),
        manifest: &m,
        budget: base_budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::InvalidTls)
    );

    // 8. Unaligned load_bias rejected pre-allocation.
    let m = make_valid_stackless();
    let req = ConstructRequest {
        pid: ProcessId(1),
        epoch: Epoch(1),
        manifest: &m,
        budget: base_budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0x123,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::UnalignedAddress(VirtAddr(0x123)))
    );

    // None of the rejected pre-checks allocated any frame or page-table root!
    assert_eq!(alloc.free_frame_count(), 16);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(table.live_count(), 0);
    assert_eq!(MemError::OutOfFrames.to_syscall_status(), SyscallStatus::OutOfMemory);
}
