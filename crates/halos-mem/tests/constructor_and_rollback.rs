//! End-to-end Stackless & Stackful construction, cross-page relocation,
//! OOM-sweep rollback atomicity torture, and stale-epoch rejection tests
//! for `halos-mem`.

#![no_std]
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use halos_abi::privileged::{
    ManifestBuf, ProgramAbi, Relocation, RelocationKind, RuneMode, Segment, SegmentPerms,
    StackRequest, TlsTemplate,
};
use halos_abi::{
    AT_HALOS_HANDLE_BASE, AT_HALOS_HANDLE_COUNT, AT_HALOS_HEAP_LEN, AT_HALOS_HEAP_START, AT_NULL,
    AT_PAGESZ, CapSlot, Capability, EndpointId, Epoch, ExecModel, FRAME_SIZE, FrameHeader,
    HandleKind, MAX_REGIONS, ProcessId, Protection, RegionId, ResourceBudget, ResumeContext,
    StartHandle, VirtAddr,
};
use halos_cap::{CSpace, CSpaceEntry, CapAuthority, CapClass, CapError, CapSecret};
use halos_mem::{
    ConstructRequest, ConstructServices, DEFAULT_SYNTH_VA_BASE, MemError, PageMapper,
    ProcessMemoryTable, SoftwareMapping, SoftwarePageMapper, SoftwareRoot, StagedFrame,
    USER_VA_LIMIT, construct_address_space, construct_address_space_with_rehydration,
    construct_address_space_with_staging, decode_auxv_handle, encode_frame_header_bytes,
    read_frame_header, read_start_record, read_virt_bytes, write_virt_bytes,
};
use halos_rt::{FrameAllocator, parse_start_record};

const TEST_SECRET: CapSecret = CapSecret::new([
    0x13, 0x37, 0x42, 0x99, 0xAB, 0xCD, 0xEF, 0x01, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
    0xF1, 0xE2, 0xD3, 0xC4, 0xB5, 0xA6, 0x97, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
]);

/// Helper to reset a single-word static bitmap cleanly before constructing a
/// fresh `FrameAllocator` of `frame_count <= 64`.
fn make_allocator(
    bitmap: &'static [AtomicU64; 1],
    hints: &'static [AtomicUsize; 1],
    frame_count: usize,
) -> FrameAllocator {
    bitmap[0].store(0, Ordering::Relaxed);
    hints[0].store(0, Ordering::Relaxed);
    if frame_count == 0 {
        FrameAllocator::new(&[], 0, hints)
    } else {
        FrameAllocator::new(bitmap, frame_count, hints)
    }
}

fn build_stackless_fixture(pid: ProcessId, epoch: Epoch, abi: ProgramAbi) -> (ManifestBuf, [u8; 512]) {
    let mut image = [0u8; 512];
    // Segment 0 (.text RX): offset 0..64
    for (i, b) in image[0..64].iter_mut().enumerate() {
        *b = 0x90u8.wrapping_add(i as u8);
    }
    // Segment 1 (.rodata RO): offset 64..128
    for (i, b) in image[64..128].iter_mut().enumerate() {
        *b = 0xA0u8.wrapping_add(i as u8);
    }
    // Segment 2 (.data + BSS RW): offset 128..192 (64 bytes init, 5000 bytes mem_size -> 2 pages + BSS!)
    for (i, b) in image[128..192].iter_mut().enumerate() {
        *b = 0xB0u8.wrapping_add(i as u8);
    }

    let mut manifest = ManifestBuf::new(pid, epoch, abi, 0x0040_1010);
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_2000,
            file_size: 64,
            mem_size: 64,
            source_offset: 64,
            perms: SegmentPerms::ReadOnly,
        })
        .unwrap();
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_3000,
            file_size: 64,
            mem_size: 5000, // 2 pages: [64..5000) is zero-filled BSS!
            source_offset: 128,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();

    (manifest, image)
}

fn verify_stackless_end_to_end(
    bitmap: &'static [AtomicU64; 1],
    hints: &'static [AtomicUsize; 1],
    abi: ProgramAbi,
    expected_state: u32,
    expected_frame_size: u32,
) {
    let alloc = make_allocator(bitmap, hints, 32);
    let auth = CapAuthority::new(TEST_SECRET);

    let mut mapper = SoftwarePageMapper::<32, 32>::new();
    // Poison every physical frame with 0xDE to prove clean zeroing & no stale disclosure!
    mapper.fill_all_frames(0xDE);

    let mut table = ProcessMemoryTable::<_, 4>::new();
    let pid = ProcessId(10);
    let epoch = Epoch(3);
    let (manifest, image) = build_stackless_fixture(pid, epoch, abi);

    // Extra ReadOnly memory capability for segment 1 (.rodata, RegionId(1)).
    let rodata_cap = auth.mint_memory(RegionId(1), epoch, Protection::ReadOnly);

    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
    };

    let req = ConstructRequest {
        pid,
        epoch,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_caps: &[rodata_cap],
        ipc_endpoints: &[EndpointId(77), EndpointId(88)],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };

    let mut cspace = CSpace::new();
    let resume = construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace)
        .expect("stackless construction succeeds");

    // Expected physical frames: 1 (.text) + 1 (.rodata) + 2 (.data+BSS) + 2 (HEAP) = 6 frames.
    assert_eq!(alloc.free_frame_count(), 32 - 6);
    assert_eq!(table.live_count(), 1);
    assert_eq!(mapper.active_roots(), 1);

    let proc_mem = table.get(pid, epoch).expect("committed process visible");
    assert_eq!(proc_mem.region_count(), 4);
    assert!(proc_mem.stack_region().is_none());
    assert!(proc_mem.guard_region().is_none());

    // 1. Verify W^X reseal: .text is strictly ReadExecute, .rodata is ReadOnly, .data & HEAP are ReadWrite.
    let (_, text_prot) = mapper
        .lookup(&proc_mem.space.root, VirtAddr(0x0040_1000))
        .unwrap();
    assert_eq!(text_prot, Protection::ReadExecute);
    assert!(!text_prot.permits_write() && text_prot.permits_exec());

    let (_, ro_prot) = mapper
        .lookup(&proc_mem.space.root, VirtAddr(0x0040_2000))
        .unwrap();
    assert_eq!(ro_prot, Protection::ReadOnly);
    assert!(!ro_prot.permits_write() && !ro_prot.permits_exec());

    let (_, data_prot0) = mapper
        .lookup(&proc_mem.space.root, VirtAddr(0x0040_3000))
        .unwrap();
    let (_, data_prot1) = mapper
        .lookup(&proc_mem.space.root, VirtAddr(0x0040_4000))
        .unwrap();
    assert_eq!(data_prot0, Protection::ReadWrite);
    assert_eq!(data_prot1, Protection::ReadWrite);

    // 2. Verify copied bytes + BSS zero-fill (no 0xDE poison surviving!).
    let mut data_init = [0u8; 64];
    read_virt_bytes(&mapper, &proc_mem.space.root, 0x0040_3000, &mut data_init).unwrap();
    assert_eq!(&data_init, &image[128..192]);

    let mut bss_sample = [0xFFu8; 128];
    read_virt_bytes(&mapper, &proc_mem.space.root, 0x0040_3040, &mut bss_sample).unwrap();
    assert!(bss_sample.iter().all(|&b| b == 0), "BSS page 0 must be zeroed");
    read_virt_bytes(&mapper, &proc_mem.space.root, 0x0040_4000, &mut bss_sample).unwrap();
    assert!(bss_sample.iter().all(|&b| b == 0), "BSS page 1 must be zeroed");

    // 3. Verify StartRecord is readable and valid via `halos_rt::parse_start_record`!
    let heap_reg = proc_mem.heap_region().expect("HEAP region exists");
    let start_rec = read_start_record(&mapper, &proc_mem.space.root, heap_reg.pages.start)
        .expect("read StartRecord");
    let validated = parse_start_record(&start_rec).expect("halos_rt validates StartRecord");
    assert_eq!(validated.heap_start(), VirtAddr(proc_mem.heap_bump_start));
    assert_eq!(
        validated.heap_len(),
        heap_reg.pages.end().as_usize() - proc_mem.heap_bump_start
    );
    assert!(validated.heap_start().as_usize() > heap_reg.pages.start.as_usize());
    assert_eq!(validated.handles().len(), 4);
    assert_eq!(
        validated.handles()[0],
        StartHandle {
            slot: 0,
            kind: HandleKind::RegionGrant
        }
    );
    assert_eq!(
        validated.handles()[1],
        StartHandle {
            slot: 1,
            kind: HandleKind::Endpoint
        }
    );
    assert_eq!(
        validated.handles()[2],
        StartHandle {
            slot: 2,
            kind: HandleKind::Endpoint
        }
    );
    assert_eq!(
        validated.handles()[3],
        StartHandle {
            slot: 3,
            kind: HandleKind::RegionGrant
        }
    );
    assert_eq!(validated.first_endpoint(), Some(CapSlot(1)));

    // 4. Verify ExecModel, ResumeContext, and root FrameHeader + zeroed body.
    let frame_ref = match (proc_mem.exec, resume) {
        (ExecModel::Stackless { frame: f1 }, ResumeContext::Stackless { frame: f2 }) => {
            assert_eq!(f1, f2);
            f1
        }
        other => panic!("expected Stackless exec/resume, got {other:?}"),
    };
    assert_eq!(frame_ref.region, heap_reg.id);

    let frame_va = VirtAddr(heap_reg.pages.start.as_usize() + frame_ref.offset);
    let hdr = read_frame_header(&mapper, &proc_mem.space.root, frame_va).expect("read FrameHeader");
    assert_eq!(hdr.state, expected_state);
    assert_eq!(hdr.size, expected_frame_size);
    assert_eq!(hdr.poll_entry, 0x0040_1010);

    // Frame body bytes after header must be zeroed (no 0xDE poison).
    let body_len = (expected_frame_size as usize) - core::mem::size_of::<halos_abi::FrameHeader>();
    let mut body = [0xFFu8; 128];
    read_virt_bytes(
        &mapper,
        &proc_mem.space.root,
        (frame_va.as_usize() + core::mem::size_of::<halos_abi::FrameHeader>()) as u64,
        &mut body[..body_len],
    )
    .unwrap();
    assert!(body[..body_len].iter().all(|&b| b == 0));

    // 5. Verify O(1) capability validation in CSpace.
    let heap_grant = proc_mem
        .validate_memory_cap(&cspace, &auth, CapSlot(0), heap_reg.id, Protection::ReadWrite)
        .expect("slot 0 grants RW on HEAP");
    assert_eq!(heap_grant.epoch, epoch);
    assert_eq!(
        proc_mem.validate_memory_cap(&cspace, &auth, CapSlot(0), heap_reg.id, Protection::ReadExecute),
        Err(MemError::Cap(CapError::InsufficientRights))
    );
    let ro_grant = proc_mem
        .validate_memory_cap(&cspace, &auth, CapSlot(3), RegionId(1), Protection::ReadOnly)
        .expect("slot 3 grants RO on rodata");
    assert_eq!(ro_grant.region, RegionId(1));
    assert_eq!(
        proc_mem.validate_memory_cap(&cspace, &auth, CapSlot(3), RegionId(1), Protection::ReadWrite),
        Err(MemError::Cap(CapError::InsufficientRights))
    );

    // Validate wired endpoint slots via CSpace directly.
    cspace
        .validate_slot_authority(&auth, CapSlot(1), 77, epoch, CapClass::ENDPOINT_RECV)
        .expect("endpoint 77 bound in slot 1");
    cspace
        .validate_slot_authority(&auth, CapSlot(2), 88, epoch, CapClass::ENDPOINT_SEND)
        .expect("endpoint 88 bound in slot 2");

    // 6. Bulk teardown restores 100% physical frames and bumps epoch!
    let next_epoch = table
        .destroy_process(pid, epoch, &mut mapper, &alloc)
        .expect("bulk teardown succeeds");
    assert_eq!(next_epoch, Epoch(4));
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(table.live_count(), 0);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.leaked_mappings_on_destroy(), 0);
}

#[test]
fn end_to_end_stackless_halos_native() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    verify_stackless_end_to_end(
        &BITMAP,
        &HINTS,
        ProgramAbi::HalosNative {
            root_frame_size: 96,
            initial_state: 0,
        },
        0,
        96,
    );
}

#[test]
fn end_to_end_stackless_halos_rune() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    verify_stackless_end_to_end(
        &BITMAP,
        &HINTS,
        ProgramAbi::HalosRune(RuneMode::Stackless {
            root_frame_size: 112,
            initial_state: 42,
        }),
        42,
        112,
    );
}

fn verify_stackful_end_to_end(
    bitmap: &'static [AtomicU64; 1],
    hints: &'static [AtomicUsize; 1],
    abi: ProgramAbi,
    allow_sysv: bool,
) {
    let alloc = make_allocator(bitmap, hints, 32);
    let auth = CapAuthority::new(TEST_SECRET);

    let mut mapper = SoftwarePageMapper::<32, 32>::new();
    mapper.fill_all_frames(0xCC);
    let mut table = ProcessMemoryTable::<_, 4>::new();

    let mut image = [0u8; 256];
    // Code segment bytes [0..64]
    image[0..64].fill(0xC3);
    // TLS init bytes [128..140] (12 bytes)
    let tls_init = *b"HALOS-TLS-V5";
    image[128..140].copy_from_slice(&tls_init);

    let pid = ProcessId(20);
    let epoch = Epoch(1);
    let mut manifest = ManifestBuf::new(pid, epoch, abi, 0x0040_1000);
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    manifest.stack = StackRequest {
        size: (2 * FRAME_SIZE) as u64,
    };
    manifest.tls = Some(TlsTemplate {
        source_offset: 128,
        file_size: 12,
        mem_size: 64,
        align: 16,
    });

    let budget = ResourceBudget {
        arena_bytes: FRAME_SIZE as u64,
        stack_bytes: (4 * FRAME_SIZE) as u64,
        max_regions: MAX_REGIONS as u32,
    };

    let req = ConstructRequest {
        pid,
        epoch,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[EndpointId(901)],
        allow_systemv_amd64: allow_sysv,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };

    let mut cspace = CSpace::new();
    let resume = construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace)
        .expect("stackful construction succeeds");

    // Expected physical frames: 1 (.text) + 0 (GUARD!) + 2 (STACK) + 1 (TLS) + 1 (HEAP) = 5 frames!
    assert_eq!(alloc.free_frame_count(), 32 - 5);

    let proc_mem = table.get(pid, epoch).unwrap();
    // Regions: .text, GUARD, STACK, TLS, HEAP = 5 regions.
    assert_eq!(proc_mem.region_count(), 5);

    // 1. Verify GUARD page is strictly UNMAPPED immediately below STACK!
    let guard = proc_mem.guard_region().expect("GUARD region exists");
    let stack = proc_mem.stack_region().expect("STACK region exists");
    assert_eq!(guard.pages.len, FRAME_SIZE);
    assert_eq!(guard.pages.end(), stack.pages.start);
    assert_eq!(
        mapper.lookup(&proc_mem.space.root, guard.pages.start),
        None,
        "GUARD page must have zero physical frame mapped"
    );
    assert_eq!(
        proc_mem.validate_memory_cap(&cspace, &auth, CapSlot(0), guard.id, Protection::ReadOnly),
        Err(MemError::GuardRegionAccess(guard.id))
    );

    // STACK pages must all be ReadWrite.
    for p in 0..stack.pages.page_count() {
        let va = VirtAddr(stack.pages.start.as_usize() + p * FRAME_SIZE);
        let (_, prot) = mapper.lookup(&proc_mem.space.root, va).unwrap();
        assert_eq!(prot, Protection::ReadWrite);
    }

    // 2. Verify TLS init bytes + zero-filled BSS remainder (no 0xCC poison).
    let tls = proc_mem.tls_region().expect("TLS region exists");
    let mut tls_buf = [0xFFu8; 64];
    read_virt_bytes(
        &mapper,
        &proc_mem.space.root,
        tls.pages.start.as_usize() as u64,
        &mut tls_buf,
    )
    .unwrap();
    assert_eq!(&tls_buf[..12], &tls_init);
    assert!(tls_buf[12..64].iter().all(|&b| b == 0));

    // 3. Verify ResumeContext, 16-byte stack alignment, and System V initial process image + auxv!
    let (stack_id, entry_ip, entry_sp) = match (proc_mem.exec, resume) {
        (
            ExecModel::Stackful { stack: s1 },
            ResumeContext::Stackful {
                stack: s2,
                entry_ip,
                entry_sp,
            },
        ) => {
            assert_eq!(s1, s2);
            (s1, entry_ip, entry_sp)
        }
        other => panic!("expected Stackful exec/resume, got {other:?}"),
    };
    assert_eq!(stack_id, stack.id);
    assert_eq!(entry_ip, 0x0040_1000);
    assert_eq!(entry_sp % 16, 0, "System V entry_sp must be 16-byte aligned");
    assert!(entry_sp >= stack.pages.start.as_usize() && entry_sp < stack.pages.end().as_usize());

    // Decode u64 words starting at entry_sp.
    let mut raw_words = [0u8; 17 * 8];
    read_virt_bytes(&mapper, &proc_mem.space.root, entry_sp as u64, &mut raw_words).unwrap();
    let word = |idx: usize| -> u64 {
        let off = idx * 8;
        u64::from_le_bytes([
            raw_words[off],
            raw_words[off + 1],
            raw_words[off + 2],
            raw_words[off + 3],
            raw_words[off + 4],
            raw_words[off + 5],
            raw_words[off + 6],
            raw_words[off + 7],
        ])
    };

    let heap = proc_mem.heap_region().expect("HEAP region exists");
    assert_eq!(word(0), 0, "argc == 0");
    assert_eq!(word(1), 0, "argv[0] == NULL");
    assert_eq!(word(2), 0, "envp[0] == NULL");

    // auxv pairs:
    assert_eq!(word(3), AT_PAGESZ);
    assert_eq!(word(4), FRAME_SIZE as u64);

    assert_eq!(word(5), AT_HALOS_HEAP_START);
    assert_eq!(word(6), heap.pages.start.as_usize() as u64);

    assert_eq!(word(7), AT_HALOS_HEAP_LEN);
    assert_eq!(word(8), heap.pages.len as u64);

    assert_eq!(word(9), AT_HALOS_HANDLE_COUNT);
    assert_eq!(word(10), 2); // slot 0 (HEAP RegionGrant) + slot 1 (EndpointId(901))

    assert_eq!(word(11), AT_HALOS_HANDLE_BASE);
    assert_eq!(
        decode_auxv_handle(word(12)),
        Some(StartHandle {
            slot: 0,
            kind: HandleKind::RegionGrant
        })
    );

    assert_eq!(word(13), AT_HALOS_HANDLE_BASE + 1);
    assert_eq!(
        decode_auxv_handle(word(14)),
        Some(StartHandle {
            slot: 1,
            kind: HandleKind::Endpoint
        })
    );

    assert_eq!(word(15), AT_NULL);
    assert_eq!(word(16), 0);

    // 4. Bulk teardown restores 100% physical frames.
    let next_epoch = table
        .destroy_process(pid, epoch, &mut mapper, &alloc)
        .expect("teardown succeeds");
    assert_eq!(next_epoch, Epoch(2));
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.leaked_mappings_on_destroy(), 0);
}

#[test]
fn end_to_end_stackful_halos_rune_with_tls() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    verify_stackful_end_to_end(&BITMAP, &HINTS, ProgramAbi::HalosRune(RuneMode::Stackful), false);
}

#[test]
fn end_to_end_stackful_systemv_amd64_with_tls() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    verify_stackful_end_to_end(&BITMAP, &HINTS, ProgramAbi::SystemVAmd64, true);
}

#[test]
fn cross_page_8byte_relocation_with_negative_addend_and_overflow_rejection() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    let alloc = make_allocator(&BITMAP, &HINTS, 32);
    let auth = CapAuthority::new(TEST_SECRET);
    let mut mapper = SoftwarePageMapper::<32, 32>::new();
    let mut table = ProcessMemoryTable::<_, 4>::new();

    let image = [0x90u8; 64];
    let pid = ProcessId(30);
    let epoch = Epoch(1);

    let mut manifest = ManifestBuf::new(
        pid,
        epoch,
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
        0x1000,
    );
    // Code segment at 0x1000..0x2000 (RX)
    manifest
        .push_segment(Segment {
            virt_addr: 0x1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    // Data segment spanning TWO pages: 0x2000..0x4000 (RW) so 0x2FFC straddles 0x2000 | 0x3000!
    manifest
        .push_segment(Segment {
            virt_addr: 0x2000,
            file_size: 0,
            mem_size: (2 * FRAME_SIZE) as u64,
            source_offset: 0,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();

    // 1. ET_EXEC (`load_bias == 0`): Relative64 computes `B + A = 0 + addend` across page boundary `0x2FFC`.
    manifest
        .push_relocation(Relocation {
            at_virt_addr: 0x2FFC,
            kind: RelocationKind::Relative64,
            addend: 0x0040_2D00,
        })
        .unwrap();
    // Absolute64 at 0x3010 with positive 64-bit addend:
    manifest
        .push_relocation(Relocation {
            at_virt_addr: 0x3010,
            kind: RelocationKind::Absolute64,
            addend: 0x0123_4567_89AB_CDEF,
        })
        .unwrap();

    let budget = ResourceBudget {
        arena_bytes: FRAME_SIZE as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
    };

    let req = ConstructRequest {
        pid,
        epoch,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };

    let mut cspace = CSpace::new();
    construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace)
        .expect("load_bias == 0 cross-page relocation succeeds");

    let proc_mem = table.get(pid, epoch).unwrap();
    let mut got_rel = [0u8; 8];
    read_virt_bytes(&mapper, &proc_mem.space.root, 0x2FFC, &mut got_rel).unwrap();
    assert_eq!(u64::from_le_bytes(got_rel), 0x0040_2D00);

    let mut got_abs = [0u8; 8];
    read_virt_bytes(&mapper, &proc_mem.space.root, 0x3010, &mut got_abs).unwrap();
    assert_eq!(u64::from_le_bytes(got_abs), 0x0123_4567_89AB_CDEF);

    table
        .destroy_process(pid, epoch, &mut mapper, &alloc)
        .unwrap();
    assert_eq!(alloc.free_frame_count(), 32);

    // 2. PIE/ASLR (`load_bias != 0`): segment mapping, entry point, AND cross-page B+A relocation
    //    must ALL be shifted by `load_bias`!
    let load_bias = 0x0000_0001_0000_0000u64;
    let mut pie_manifest = manifest;
    pie_manifest.epoch = Epoch(2);
    pie_manifest.relocations[0] = Relocation {
        at_virt_addr: 0x2FFC, // straddles biased 0x2000 | 0x3000
        kind: RelocationKind::Relative64,
        addend: -0x2FC,
    };
    pie_manifest.relocations[1] = Relocation {
        at_virt_addr: 0x3008,
        kind: RelocationKind::Relative64,
        addend: 0x1234,
    };
    let pie_req = ConstructRequest {
        pid,
        epoch: Epoch(2),
        manifest: &pie_manifest,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    let mut pie_cspace = CSpace::new();
    let pie_resume =
        construct_address_space(&pie_req, &mut table, &mut mapper, &alloc, &auth, &mut pie_cspace)
            .expect("non-zero load_bias cross-page relocation succeeds");
    {
        let pm = table.get(pid, Epoch(2)).unwrap();
        // Unbiased addresses must NOT be mapped; biased addresses MUST be mapped.
        assert!(mapper.lookup(&pm.space.root, VirtAddr(0x1000)).is_none());
        let (_, text_prot) = mapper
            .lookup(&pm.space.root, VirtAddr((load_bias + 0x1000) as usize))
            .expect("biased .text page mapped");
        assert_eq!(text_prot, Protection::ReadExecute);

        // Root FrameHeader poll_entry must carry `manifest.entry_point + load_bias`.
        let ResumeContext::Stackless { frame } = pie_resume else {
            panic!("expected stackless resume");
        };
        let heap = pm.heap_region().unwrap();
        let hdr = read_frame_header(
            &mapper,
            &pm.space.root,
            VirtAddr(heap.pages.start.as_usize() + frame.offset),
        )
        .unwrap();
        assert_eq!(hdr.poll_entry, (load_bias + 0x1000) as usize);

        let mut neg_bytes = [0u8; 8];
        read_virt_bytes(&mapper, &pm.space.root, load_bias + 0x2FFC, &mut neg_bytes).unwrap();
        assert_eq!(
            u64::from_le_bytes(neg_bytes),
            load_bias - 0x2FC,
            "R_X86_64_RELATIVE must compute B + A at biased VA"
        );
        let mut pos_bytes = [0u8; 8];
        read_virt_bytes(&mapper, &pm.space.root, load_bias + 0x3008, &mut pos_bytes).unwrap();
        assert_eq!(u64::from_le_bytes(pos_bytes), load_bias + 0x1234);
    }
    table
        .destroy_process(pid, Epoch(2), &mut mapper, &alloc)
        .unwrap();
    assert_eq!(alloc.free_frame_count(), 32);

    // 3. Underflowing negative addend (`B + A < 0`) triggers RelocationOverflow + full rollback!
    let mut bad_manifest = manifest;
    bad_manifest.epoch = Epoch(3);
    bad_manifest.relocations[0] = Relocation {
        at_virt_addr: 0x2FFC,
        kind: RelocationKind::Relative64,
        addend: -0x5000, // 0x4000 - 0x5000 < 0 -> i128 -> u64::try_from fails!
    };
    let bad_req = ConstructRequest {
        pid,
        epoch: Epoch(3),
        manifest: &bad_manifest,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0x4000,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    let mut bad_cspace = CSpace::new();
    assert_eq!(
        construct_address_space(&bad_req, &mut table, &mut mapper, &alloc, &auth, &mut bad_cspace),
        Err(MemError::RelocationOverflow { index: 0 })
    );
    assert_eq!(alloc.free_frame_count(), 32, "zero leaked frames on reloc overflow");
    assert_eq!(table.live_count(), 0);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.leaked_mappings_on_destroy(), 0);

    // 4. Relocation straddling TWO adjacent segments (`[0x1FFC, 0x2004)`) MUST be rejected
    //    pre-allocation without claiming any frame or page-table root!
    let mut straddle_manifest = ManifestBuf::new(
        pid,
        Epoch(3),
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
        0x1000,
    );
    straddle_manifest
        .push_segment(Segment {
            virt_addr: 0x1000,
            file_size: 64,
            mem_size: FRAME_SIZE as u64, // [0x1000, 0x2000)
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    straddle_manifest
        .push_segment(Segment {
            virt_addr: 0x2000,
            file_size: 0,
            mem_size: FRAME_SIZE as u64, // [0x2000, 0x3000)
            source_offset: 0,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();
    straddle_manifest
        .push_relocation(Relocation {
            at_virt_addr: 0x1FFC, // straddles seg 0 | seg 1!
            kind: RelocationKind::Absolute64,
            addend: 0x1234,
        })
        .unwrap();
    let straddle_req = ConstructRequest {
        pid,
        epoch: Epoch(3),
        manifest: &straddle_manifest,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0x10000,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    let prev_destroyed = mapper.destroyed_roots();
    assert_eq!(
        construct_address_space(
            &straddle_req,
            &mut table,
            &mut mapper,
            &alloc,
            &auth,
            &mut bad_cspace,
        ),
        Err(MemError::RelocationTargetInvalid { index: 0 })
    );
    assert_eq!(
        mapper.destroyed_roots(),
        prev_destroyed,
        "straddling relocation must fail in validate_request BEFORE creating a page-table root"
    );
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(mapper.active_roots(), 0);
}

#[test]
fn rollback_atomicity_torture_oom_sweep_every_frame_count() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    let auth = CapAuthority::new(TEST_SECRET);
    let mut mapper = SoftwarePageMapper::<32, 32>::new();
    let mut table = ProcessMemoryTable::<_, 4>::new();

    // 1. Stackless workload requiring 6 frames (1 .text + 1 .rodata + 2 .data + 2 HEAP).
    let (sl_manifest, sl_image) = build_stackless_fixture(
        ProcessId(40),
        Epoch(1),
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
    );
    let sl_budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
    };
    let sl_needed = 6usize;

    for avail in 0..sl_needed {
        let alloc = make_allocator(&BITMAP, &HINTS, avail);
        let req = ConstructRequest {
            pid: ProcessId(40),
            epoch: Epoch(1),
            manifest: &sl_manifest,
            budget: sl_budget,
            image_bytes: &sl_image,
            install_caps: &[],
            ipc_endpoints: &[EndpointId(1)],
            allow_systemv_amd64: false,
            load_bias: 0,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_VA_LIMIT,
            core: 0,
        };
        let mut cspace = CSpace::new();
        let res = construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace);
        assert_eq!(res, Err(MemError::OutOfFrames), "avail={avail} must OOM");
        assert_eq!(
            alloc.free_frame_count(),
            avail,
            "ZERO leaked frames on stackless OOM at avail={avail}"
        );
        assert_eq!(table.live_count(), 0, "ZERO table mutation on OOM");
        assert_eq!(mapper.active_roots(), 0, "ZERO leaked roots on OOM");
        assert_eq!(mapper.leaked_mappings_on_destroy(), 0);
    }

    // Exact boundary: avail == sl_needed must succeed!
    {
        let alloc = make_allocator(&BITMAP, &HINTS, sl_needed);
        let req = ConstructRequest {
            pid: ProcessId(40),
            epoch: Epoch(1),
            manifest: &sl_manifest,
            budget: sl_budget,
            image_bytes: &sl_image,
            install_caps: &[],
            ipc_endpoints: &[EndpointId(1)],
            allow_systemv_amd64: false,
            load_bias: 0,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_VA_LIMIT,
            core: 0,
        };
        let mut cspace = CSpace::new();
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace)
            .expect("exact frame count must succeed");
        assert_eq!(alloc.free_frame_count(), 0);
        table
            .destroy_process(ProcessId(40), Epoch(1), &mut mapper, &alloc)
            .unwrap();
        assert_eq!(alloc.free_frame_count(), sl_needed);
    }

    // 2. Stackful + TLS workload requiring 5 frames (1 .text + 0 GUARD + 2 STACK + 1 TLS + 1 HEAP).
    let mut sf_image = [0u8; 256];
    sf_image[0..32].fill(0x90);
    sf_image[64..80].fill(0x55);
    let mut sf_manifest = ManifestBuf::new(
        ProcessId(41),
        Epoch(1),
        ProgramAbi::HalosRune(RuneMode::Stackful),
        0x0040_1000,
    );
    sf_manifest
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 32,
            mem_size: 32,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    sf_manifest.stack = StackRequest {
        size: (2 * FRAME_SIZE) as u64,
    };
    sf_manifest.tls = Some(TlsTemplate {
        source_offset: 64,
        file_size: 16,
        mem_size: 64,
        align: 16,
    });
    let sf_budget = ResourceBudget {
        arena_bytes: FRAME_SIZE as u64,
        stack_bytes: (2 * FRAME_SIZE) as u64,
        max_regions: MAX_REGIONS as u32,
    };
    let sf_needed = 5usize;

    for avail in 0..sf_needed {
        let alloc = make_allocator(&BITMAP, &HINTS, avail);
        let req = ConstructRequest {
            pid: ProcessId(41),
            epoch: Epoch(1),
            manifest: &sf_manifest,
            budget: sf_budget,
            image_bytes: &sf_image,
            install_caps: &[],
            ipc_endpoints: &[],
            allow_systemv_amd64: false,
            load_bias: 0,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_VA_LIMIT,
            core: 0,
        };
        let mut cspace = CSpace::new();
        let res = construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace);
        assert_eq!(res, Err(MemError::OutOfFrames), "stackful avail={avail} must OOM");
        assert_eq!(
            alloc.free_frame_count(),
            avail,
            "ZERO leaked frames on stackful OOM at avail={avail}"
        );
        assert_eq!(table.live_count(), 0);
        assert_eq!(mapper.active_roots(), 0);
        assert_eq!(mapper.leaked_mappings_on_destroy(), 0);
    }

    // Exact boundary for stackful:
    {
        let alloc = make_allocator(&BITMAP, &HINTS, sf_needed);
        let req = ConstructRequest {
            pid: ProcessId(41),
            epoch: Epoch(1),
            manifest: &sf_manifest,
            budget: sf_budget,
            image_bytes: &sf_image,
            install_caps: &[],
            ipc_endpoints: &[],
            allow_systemv_amd64: false,
            load_bias: 0,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_VA_LIMIT,
            core: 0,
        };
        let mut cspace = CSpace::new();
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace)
            .expect("exact stackful frame count must succeed");
        assert_eq!(alloc.free_frame_count(), 0);
        table
            .destroy_process(ProcessId(41), Epoch(1), &mut mapper, &alloc)
            .unwrap();
        assert_eq!(alloc.free_frame_count(), sf_needed);
    }
}

#[test]
fn rollback_on_straddling_unmapped_relocation_va_exhaustion_and_cap_bind_failure() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    let alloc = make_allocator(&BITMAP, &HINTS, 32);
    let auth = CapAuthority::new(TEST_SECRET);
    let mut mapper = SoftwarePageMapper::<32, 32>::new();
    let mut table = ProcessMemoryTable::<_, 4>::new();

    let image = [0x90u8; 64];
    let budget = ResourceBudget {
        arena_bytes: FRAME_SIZE as u64,
        stack_bytes: (2 * FRAME_SIZE) as u64,
        max_regions: MAX_REGIONS as u32,
    };

    // 1. Invalid relocation straddling onto an unmapped page (0x2FFC where only 0x2000..0x3000 is mapped!).
    let mut m_reloc = ManifestBuf::new(
        ProcessId(50),
        Epoch(1),
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
        0x1000,
    );
    m_reloc
        .push_segment(Segment {
            virt_addr: 0x1000,
            file_size: 32,
            mem_size: 32,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    m_reloc
        .push_segment(Segment {
            virt_addr: 0x2000,
            file_size: 0,
            mem_size: FRAME_SIZE as u64, // 0x2000..0x3000 ONLY! 0x3000 is unmapped!
            source_offset: 0,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();
    m_reloc
        .push_relocation(Relocation {
            at_virt_addr: 0x2FFC, // straddles 0x2FFC..0x3004 -> unmapped 0x3000!
            kind: RelocationKind::Absolute64,
            addend: 0x1234,
        })
        .unwrap();

    let req_reloc = ConstructRequest {
        pid: ProcessId(50),
        epoch: Epoch(1),
        manifest: &m_reloc,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    let mut cspace = CSpace::new();
    assert_eq!(
        construct_address_space(&req_reloc, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::RelocationTargetInvalid { index: 0 })
    );
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(table.live_count(), 0);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.leaked_mappings_on_destroy(), 0);

    // 2. VA exhaustion mid-step-5 (after segments + GUARD + STACK claimed frames, HEAP fails VA reservation!).
    let mut m_va = ManifestBuf::new(
        ProcessId(51),
        Epoch(1),
        ProgramAbi::HalosRune(RuneMode::Stackful),
        0x1000,
    );
    m_va.push_segment(Segment {
        virt_addr: 0x1000,
        file_size: 32,
        mem_size: 32,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    m_va.stack = StackRequest {
        size: FRAME_SIZE as u64,
    };

    let req_va = ConstructRequest {
        pid: ProcessId(51),
        epoch: Epoch(1),
        manifest: &m_va,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        // Synth window of 2 pages fits GUARD (1) + STACK (1), then HEAP (1) exhausts VA!
        synth_va_base: 0x4000_0000,
        synth_va_limit: 0x4000_2000,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req_va, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::VirtualSpaceExhausted)
    );
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(table.live_count(), 0);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.leaked_mappings_on_destroy(), 0);

    // 3. Cap-bind failure in step 7 (forged MAC in install_caps) rolls back ALL staged frames!
    let (m_cap, sl_img) = build_stackless_fixture(
        ProcessId(52),
        Epoch(1),
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
    );
    let forged_cap = Capability(0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0);
    let req_forged = ConstructRequest {
        pid: ProcessId(52),
        epoch: Epoch(1),
        manifest: &m_cap,
        budget,
        image_bytes: &sl_img,
        install_caps: &[forged_cap],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req_forged, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::Cap(CapError::InvalidMac))
    );
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(table.live_count(), 0);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.leaked_mappings_on_destroy(), 0);

    // 4. Stale-epoch capability in install_caps rejected with full rollback!
    let stale_cap = auth.mint_memory(RegionId(0), Epoch(0), Protection::ReadExecute);
    let req_stale = ConstructRequest {
        pid: ProcessId(52),
        epoch: Epoch(1),
        manifest: &m_cap,
        budget,
        image_bytes: &sl_img,
        install_caps: &[stale_cap],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space(&req_stale, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::Cap(CapError::StaleEpoch))
    );
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(table.live_count(), 0);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.leaked_mappings_on_destroy(), 0);
}

#[test]
fn stale_epoch_capability_rejected_immediately_after_teardown_and_restart() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    let alloc = make_allocator(&BITMAP, &HINTS, 32);
    let auth = CapAuthority::new(TEST_SECRET);
    let mut mapper = SoftwarePageMapper::<32, 32>::new();
    let mut table = ProcessMemoryTable::<_, 4>::new();

    let pid = ProcessId(99);
    let abi = ProgramAbi::HalosNative {
        root_frame_size: 64,
        initial_state: 0,
    };
    let budget = ResourceBudget {
        arena_bytes: FRAME_SIZE as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
    };

    // Generation 1: construct PID 99 at Epoch(1).
    let (m1, img1) = build_stackless_fixture(pid, Epoch(1), abi);
    let req1 = ConstructRequest {
        pid,
        epoch: Epoch(1),
        manifest: &m1,
        budget,
        image_bytes: &img1,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    let mut cspace1 = CSpace::new();
    construct_address_space(&req1, &mut table, &mut mapper, &alloc, &auth, &mut cspace1).unwrap();

    let (old_heap_id, old_heap_token) = {
        let pm = table.get(pid, Epoch(1)).unwrap();
        let heap_id = pm.heap_region().unwrap().id;
        let cap = cspace1.get(CapSlot(0)).unwrap().cap;
        pm.validate_memory_cap(&cspace1, &auth, CapSlot(0), heap_id, Protection::ReadWrite)
            .expect("gen-1 cap valid in gen-1");
        pm.validate_memory_token(&auth, cap, heap_id, Protection::ReadWrite)
            .expect("gen-1 token valid in gen-1");
        (heap_id, cap)
    };

    // Bulk teardown bumps PID 99 to Epoch(2).
    let next_epoch = table
        .destroy_process(pid, Epoch(1), &mut mapper, &alloc)
        .unwrap();
    assert_eq!(next_epoch, Epoch(2));
    assert_eq!(alloc.free_frame_count(), 32);

    // Attempting to replay construction under retired Epoch(1) is rejected!
    let mut replay_cs = CSpace::new();
    assert_eq!(
        construct_address_space(&req1, &mut table, &mut mapper, &alloc, &auth, &mut replay_cs),
        Err(MemError::StaleEpoch {
            expected_min: Epoch(2),
            found: Epoch(1)
        })
    );
    assert_eq!(alloc.free_frame_count(), 32);

    // Generation 2: restart PID 99 under Epoch(2).
    let (m2, img2) = build_stackless_fixture(pid, Epoch(2), abi);
    let req2 = ConstructRequest {
        pid,
        epoch: Epoch(2),
        manifest: &m2,
        budget,
        image_bytes: &img2,
        install_caps: &[],
        ipc_endpoints: &[],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    let mut cspace2 = CSpace::new();
    construct_address_space(&req2, &mut table, &mut mapper, &alloc, &auth, &mut cspace2).unwrap();

    let pm2 = table.get(pid, Epoch(2)).unwrap();
    assert!(table.get(pid, Epoch(1)).is_none());
    assert_eq!(pm2.heap_region().unwrap().id, old_heap_id);

    // Stale Epoch(1) token targeting the exact same RegionId is IMMEDIATELY rejected!
    assert_eq!(
        pm2.validate_memory_token(&auth, old_heap_token, old_heap_id, Protection::ReadOnly),
        Err(MemError::Cap(CapError::StaleEpoch))
    );

    // Fresh Epoch(2) CSpace slot validates in O(1).
    let fresh_grant = pm2
        .validate_memory_cap(&cspace2, &auth, CapSlot(0), old_heap_id, Protection::ReadWrite)
        .expect("fresh epoch-2 capability validates");
    assert_eq!(fresh_grant.epoch, Epoch(2));

    // abort_commit rolls back WITHOUT bumping next_epoch so Epoch(2) can be re-constructed!
    table
        .abort_commit(pid, Epoch(2), &mut mapper, &alloc)
        .expect("abort_commit reclaims frames without advancing epoch");
    assert_eq!(table.next_epoch(pid), Some(Epoch(2)));
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(mapper.active_roots(), 0);

    let mut cspace2_retry = CSpace::new();
    construct_address_space(
        &req2,
        &mut table,
        &mut mapper,
        &alloc,
        &auth,
        &mut cspace2_retry,
    )
    .expect("re-construct at same Epoch(2) succeeds after abort_commit");

    // Final teardown restores 100% frames and bumps to Epoch(3).
    let next_epoch_3 = table
        .destroy_process(pid, Epoch(2), &mut mapper, &alloc)
        .unwrap();
    assert_eq!(next_epoch_3, Epoch(3));
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.leaked_mappings_on_destroy(), 0);
}

/// Lightweight `#![no_std]` `PageMapper` supporting > 1,024 mappings without
/// allocating 4+ MiB of frame byte arrays on the stack; keeps backing storage
/// for the first `TRACKED_BYTES` physical frames so `StartRecord` / `FrameHeader`
/// bytes are verified verbatim.
struct SparseLargeRoot<const MAX_MAPPINGS: usize> {
    entries: [Option<SoftwareMapping>; MAX_MAPPINGS],
    count: usize,
}

struct SparseLargeMapper<const MAX_MAPPINGS: usize> {
    backing: [[u8; FRAME_SIZE]; 4],
    active_roots: usize,
    leaked_mappings_on_destroy: usize,
}

impl<const MAX_MAPPINGS: usize> SparseLargeMapper<MAX_MAPPINGS> {
    const fn new() -> Self {
        Self {
            backing: [[0u8; FRAME_SIZE]; 4],
            active_roots: 0,
            leaked_mappings_on_destroy: 0,
        }
    }
}

impl<const MAX_MAPPINGS: usize> PageMapper for SparseLargeMapper<MAX_MAPPINGS> {
    type Root = SparseLargeRoot<MAX_MAPPINGS>;

    fn create_root(&mut self) -> Result<Self::Root, MemError> {
        self.active_roots += 1;
        Ok(SparseLargeRoot {
            entries: [None; MAX_MAPPINGS],
            count: 0,
        })
    }

    fn destroy_root(&mut self, root: Self::Root) {
        self.leaked_mappings_on_destroy += root.count;
        self.active_roots = self.active_roots.saturating_sub(1);
    }

    fn map_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
        frame: halos_abi::PhysFrame,
        prot: Protection,
    ) -> Result<(), MemError> {
        if !virt.is_page_aligned() {
            return Err(MemError::UnalignedAddress(virt));
        }
        let mut free_slot = None;
        for (i, slot) in root.entries.iter().enumerate() {
            match slot {
                Some(e) if e.virt == virt => return Err(MemError::AlreadyMapped(virt)),
                Some(_) => {}
                None if free_slot.is_none() => free_slot = Some(i),
                None => {}
            }
        }
        let idx = free_slot.ok_or(MemError::MapperCapacityExceeded)?;
        root.entries[idx] = Some(SoftwareMapping { virt, frame, prot });
        root.count += 1;
        Ok(())
    }

    fn reseal_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
        prot: Protection,
    ) -> Result<(), MemError> {
        for e in root.entries.iter_mut().flatten() {
            if e.virt == virt {
                e.prot = prot;
                return Ok(());
            }
        }
        Err(MemError::UnmappedAddress(virt))
    }

    fn unmap_page(
        &mut self,
        root: &mut Self::Root,
        virt: VirtAddr,
    ) -> Result<Option<halos_abi::PhysFrame>, MemError> {
        for slot in root.entries.iter_mut() {
            if let Some(e) = slot
                && e.virt == virt
            {
                let frame = e.frame;
                *slot = None;
                root.count -= 1;
                return Ok(Some(frame));
            }
        }
        Ok(None)
    }

    fn lookup(&self, root: &Self::Root, virt: VirtAddr) -> Option<(halos_abi::PhysFrame, Protection)> {
        root.entries
            .iter()
            .flatten()
            .find(|e| e.virt == virt)
            .map(|e| (e.frame, e.prot))
    }

    fn write_frame(
        &mut self,
        frame: halos_abi::PhysFrame,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemError> {
        if let Some(buf) = self.backing.get_mut(frame.0 as usize) {
            buf[offset..offset + data.len()].copy_from_slice(data);
        }
        Ok(())
    }

    fn zero_frame(&mut self, frame: halos_abi::PhysFrame) -> Result<(), MemError> {
        if let Some(buf) = self.backing.get_mut(frame.0 as usize) {
            buf.fill(0);
        }
        Ok(())
    }

    fn read_frame(
        &self,
        frame: halos_abi::PhysFrame,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), MemError> {
        if let Some(buf) = self.backing.get(frame.0 as usize) {
            out.copy_from_slice(&buf[offset..offset + out.len()]);
        } else {
            out.fill(0);
        }
        Ok(())
    }
}

#[test]
fn large_arena_over_4mib_with_caller_staging_constructs_and_tears_down_cleanly() {
    const LARGE_HEAP_FRAMES: usize = 1028; // 4 MiB + 16 KiB (> 4 MiB, > 1,024 frames!)
    const TOTAL_NEEDED: usize = 1 + LARGE_HEAP_FRAMES; // 1 .text + 1028 HEAP = 1,029 frames
    const BITMAP_WORDS: usize = TOTAL_NEEDED.div_ceil(64);
    static BITMAP: [AtomicU64; BITMAP_WORDS] = [const { AtomicU64::new(0) }; BITMAP_WORDS];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let reset_alloc = |count: usize| -> FrameAllocator {
        for w in &BITMAP {
            w.store(0, Ordering::Relaxed);
        }
        HINTS[0].store(0, Ordering::Relaxed);
        let words = count.div_ceil(64);
        FrameAllocator::new(&BITMAP[..words], count, &HINTS)
    };

    let auth = CapAuthority::new(TEST_SECRET);
    let mut mapper = SparseLargeMapper::<1100>::new();
    let mut table = ProcessMemoryTable::<_, 2>::new();
    let mut staging_buf = [StagedFrame::EMPTY; 1100];

    let image = [0x90u8; 64];
    let pid = ProcessId(70);
    let epoch = Epoch(1);
    let mut manifest = ManifestBuf::new(
        pid,
        epoch,
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
        0x0040_1000,
    );
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();

    let budget = ResourceBudget {
        arena_bytes: (LARGE_HEAP_FRAMES * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
    };
    let req = ConstructRequest {
        pid,
        epoch,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[EndpointId(5)],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };

    // 0. Empty `&mut []` staging slice fails in O(1) pre-allocation with StagingCapacityExceeded!
    let alloc = reset_alloc(TOTAL_NEEDED);
    let mut cspace = CSpace::new();
    assert_eq!(
        construct_address_space_with_staging(
            &req,
            &mut table,
            &mut mapper,
            &alloc,
            &auth,
            &mut [],
            &mut cspace,
        ),
        Err(MemError::StagingCapacityExceeded)
    );
    assert_eq!(alloc.free_frame_count(), TOTAL_NEEDED);
    assert_eq!(mapper.active_roots, 0);

    // 1. Default 512-frame wrapper rejects in O(1) with StagingCapacityExceeded and zero leaks.
    assert_eq!(
        construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace),
        Err(MemError::StagingCapacityExceeded)
    );
    assert_eq!(alloc.free_frame_count(), TOTAL_NEEDED);
    assert_eq!(mapper.active_roots, 0);
    assert_eq!(mapper.leaked_mappings_on_destroy, 0);

    // 2. OOM at 1 frame short rolls back all 1,028 staged frames cleanly.
    let short_alloc = reset_alloc(TOTAL_NEEDED - 1);
    assert_eq!(
        construct_address_space_with_staging(
            &req,
            &mut table,
            &mut mapper,
            &short_alloc,
            &auth,
            &mut staging_buf,
            &mut cspace,
        ),
        Err(MemError::OutOfFrames)
    );
    assert_eq!(short_alloc.free_frame_count(), TOTAL_NEEDED - 1);
    assert_eq!(mapper.active_roots, 0);
    assert_eq!(mapper.leaked_mappings_on_destroy, 0);

    // 3. Exact frame count succeeds with caller-supplied staging slice (> 4 MiB arena, > 1,024 frames).
    let alloc = reset_alloc(TOTAL_NEEDED);
    construct_address_space_with_staging(
        &req,
        &mut table,
        &mut mapper,
        &alloc,
        &auth,
        &mut staging_buf,
        &mut cspace,
    )
    .expect("> 4 MiB construction succeeds with caller staging buffer");
    assert_eq!(alloc.free_frame_count(), 0);
    assert_eq!(mapper.active_roots, 1);

    let pm = table.get(pid, epoch).unwrap();
    let heap = pm.heap_region().unwrap();
    assert_eq!(heap.pages.page_count(), LARGE_HEAP_FRAMES);
    let start_rec = read_start_record(&mapper, &pm.space.root, heap.pages.start).unwrap();
    let validated = parse_start_record(&start_rec).unwrap();
    assert!(validated.heap_len() > 4 * 1024 * 1024);

    // 4. Bulk teardown reclaims 100% of all 1,029 physical frames with zero leaked mappings.
    table
        .destroy_process(pid, epoch, &mut mapper, &alloc)
        .expect("bulk teardown of > 4 MiB process succeeds");
    assert_eq!(alloc.free_frame_count(), TOTAL_NEEDED);
    assert_eq!(mapper.active_roots, 0);
    assert_eq!(mapper.leaked_mappings_on_destroy, 0);
}

#[test]
fn unified_cspace_construct_preserves_existing_slots_and_rolls_back_atomically() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    let alloc = make_allocator(&BITMAP, &HINTS, 32);
    let auth = CapAuthority::new(TEST_SECRET);
    let mut mapper = SoftwarePageMapper::<32, 32>::new();
    let mut table = ProcessMemoryTable::<_, 4>::new();
    let mut staging_buf = [StagedFrame::EMPTY; 32];

    let pid = ProcessId(80);
    let epoch = Epoch(1);
    let (manifest, image) = build_stackless_fixture(
        pid,
        epoch,
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
    );
    let budget = ResourceBudget {
        arena_bytes: FRAME_SIZE as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
    };

    // Simulate a kernel PCB whose unified CSpace already holds an initial identity cap at slot 0.
    let mut pcb_cspace = CSpace::new();
    let identity_cap = auth.mint_authority(999, epoch, CapClass::ENDPOINT_SEND);
    let id_slot = pcb_cspace.insert(CSpaceEntry::authority(identity_cap)).unwrap();
    assert_eq!(id_slot, CapSlot(0));

    // 1. Failure (forged install cap) must leave `pcb_cspace` completely untouched.
    let bad_req = ConstructRequest {
        pid,
        epoch,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_caps: &[Capability(0xBAD)],
        ipc_endpoints: &[EndpointId(42)],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    assert_eq!(
        construct_address_space_with_staging(
            &bad_req,
            &mut table,
            &mut mapper,
            &alloc,
            &auth,
            &mut staging_buf,
            &mut pcb_cspace,
        ),
        Err(MemError::Cap(CapError::InvalidMac))
    );
    assert_eq!(pcb_cspace.len(), 1, "rollback must not pollute unified CSpace");
    assert_eq!(alloc.free_frame_count(), 32);

    // 2. Valid construction populates `pcb_cspace` at slots 1 & 2!
    let ok_req = ConstructRequest {
        pid,
        epoch,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[EndpointId(42)],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    construct_address_space_with_staging(
        &ok_req,
        &mut table,
        &mut mapper,
        &alloc,
        &auth,
        &mut staging_buf,
        &mut pcb_cspace,
    )
    .expect("unified CSpace construction succeeds");

    let pm = table.get(pid, epoch).unwrap();
    assert_eq!(pcb_cspace.len(), 3);

    // Slot 0 preserved; slot 1 is HEAP RegionGrant; slot 2 is EndpointId(42).
    pcb_cspace
        .validate_slot_authority(&auth, CapSlot(0), 999, epoch, CapClass::ENDPOINT_SEND)
        .expect("pre-installed slot 0 preserved");
    let heap = pm.heap_region().unwrap();
    pm.validate_memory_cap(&pcb_cspace, &auth, CapSlot(1), heap.id, Protection::ReadWrite)
        .expect("slot 1 validates against unified PCB CSpace in O(1)");
    pcb_cspace
        .validate_slot_authority(&auth, CapSlot(2), 42, epoch, CapClass::ENDPOINT_RECV)
        .expect("endpoint 42 bound in slot 2");

    // StartRecord handles must match the exact non-colliding slot indices (1 and 2)!
    let sr = read_start_record(&mapper, &pm.space.root, heap.pages.start).unwrap();
    assert_eq!(
        sr.handles(),
        &[
            StartHandle {
                slot: 1,
                kind: HandleKind::RegionGrant,
            },
            StartHandle {
                slot: 2,
                kind: HandleKind::Endpoint,
            },
        ]
    );

    table
        .destroy_process(pid, epoch, &mut mapper, &alloc)
        .unwrap();
    assert_eq!(alloc.free_frame_count(), 32);
}

#[test]
fn stackless_frame_capture_destroy_and_cross_aslr_rehydration_zero_leaks() {
    static BITMAP: [AtomicU64; 1] = [AtomicU64::new(0)];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    let alloc = make_allocator(&BITMAP, &HINTS, 32);

    let mut mapper: SoftwarePageMapper<32, 64> = SoftwarePageMapper::new();
    let mut table: ProcessMemoryTable<SoftwareRoot<64>, 4> = ProcessMemoryTable::new();
    let auth = CapAuthority::new(TEST_SECRET);
    let mut staging_buf = [StagedFrame::EMPTY; 32];

    let pid = ProcessId(91);
    let epoch1 = Epoch(1);
    let root_frame_size = 64u32;
    let abi = ProgramAbi::HalosNative {
        root_frame_size,
        initial_state: 0,
    };
    let (manifest1, image) = build_stackless_fixture(pid, epoch1, abi);
    let budget = ResourceBudget {
        arena_bytes: FRAME_SIZE as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
    };

    // 1. Construct Epoch(1) at ASLR base 0x4000_0000 and load_bias = 0.
    let req1 = ConstructRequest {
        pid,
        epoch: epoch1,
        manifest: &manifest1,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[EndpointId(7)],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: 0x4000_0000,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    let mut cspace1 = CSpace::new();
    construct_address_space_with_staging(
        &req1,
        &mut table,
        &mut mapper,
        &alloc,
        &auth,
        &mut staging_buf,
        &mut cspace1,
    )
    .expect("epoch1 stackless construct");

    // Mutate live FrameHeader.state = 9 and write hoisted continuation canary bytes into [16..64].
    let pm1 = table.get(pid, epoch1).unwrap();
    assert_eq!(pm1.heap_range.start, VirtAddr(0x4000_0000));
    assert!(pm1.region(RegionId(0)).is_some());
    assert!(pm1.region(RegionId(MAX_REGIONS as u64)).is_none());

    let ExecModel::Stackless { frame: fref1 } = pm1.exec else {
        panic!("expected stackless exec model");
    };
    let frame_va1 = (pm1.heap_range.start.as_usize() + fref1.offset) as u64;
    let live_hdr = FrameHeader {
        state: 9,
        size: root_frame_size,
        poll_entry: manifest1.entry_point as usize,
    };
    write_virt_bytes(
        &mut mapper,
        &pm1.space.root,
        frame_va1,
        &encode_frame_header_bytes(&live_hdr),
    )
    .unwrap();
    let canary: [u8; 48] = core::array::from_fn(|i| 0xA0u8.wrapping_add(i as u8));
    write_virt_bytes(&mut mapper, &pm1.space.root, frame_va1 + 16, &canary).unwrap();

    // Capture into undersized buffer fails cleanly with FrameBufferTooSmall.
    let mut tiny = [0u8; 16];
    assert_eq!(
        pm1.capture_frame(&mapper, &mut tiny),
        Err(MemError::FrameBufferTooSmall)
    );

    // Capture live Frame bytes.
    let mut captured = [0u8; 128];
    let cap_len = pm1
        .capture_frame(&mapper, &mut captured)
        .expect("capture_frame succeeds");
    assert_eq!(cap_len, root_frame_size as usize);

    // 2. Destroy Epoch(1) -> 0 leaked frames.
    let epoch2 = table
        .destroy_process(pid, epoch1, &mut mapper, &alloc)
        .unwrap();
    assert_eq!(epoch2, Epoch(2));
    assert_eq!(alloc.free_frame_count(), 32);

    // 3. Rehydrate into Epoch(2) at a DIFFERENT ASLR synth_va_base (0x4020_0000) AND load_bias (0x0010_0000)!
    let (manifest2, image2) = build_stackless_fixture(pid, epoch2, abi);
    let new_load_bias = 0x0010_0000u64;
    let new_synth_base = 0x4020_0000usize;
    let req2 = ConstructRequest {
        pid,
        epoch: epoch2,
        manifest: &manifest2,
        budget,
        image_bytes: &image2,
        install_caps: &[],
        ipc_endpoints: &[EndpointId(7)],
        allow_systemv_amd64: false,
        load_bias: new_load_bias,
        synth_va_base: new_synth_base,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };

    // Wrong captured length rejects cleanly with 0 leaked frames.
    let mut cspace2 = CSpace::new();
    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        authority: &auth,
    };
    assert_eq!(
        construct_address_space_with_rehydration(
            &req2,
            Some(&captured[..32]),
            &mut table,
            &mut services,
            &mut staging_buf,
            &mut cspace2,
        ),
        Err(MemError::InvalidRootFrame)
    );
    assert_eq!(alloc.free_frame_count(), 32);

    // Valid rehydration succeeds!
    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        authority: &auth,
    };
    construct_address_space_with_rehydration(
        &req2,
        Some(&captured[..cap_len]),
        &mut table,
        &mut services,
        &mut staging_buf,
        &mut cspace2,
    )
    .expect("rehydration succeeds across different ASLR base + load_bias");

    let pm2 = table.get(pid, epoch2).unwrap();
    assert_eq!(pm2.heap_range.start, VirtAddr(new_synth_base));
    let ExecModel::Stackless { frame: fref2 } = pm2.exec else {
        panic!("expected stackless exec model");
    };
    let frame_va2 = (pm2.heap_range.start.as_usize() + fref2.offset) as u64;
    let rehydrated_hdr = read_frame_header(&mapper, &pm2.space.root, VirtAddr(frame_va2 as usize))
        .expect("read rehydrated FrameHeader");
    assert_eq!(rehydrated_hdr.state, 9, "FrameHeader.state preserved verbatim");
    assert_eq!(rehydrated_hdr.size, root_frame_size);
    assert_eq!(
        rehydrated_hdr.poll_entry,
        (manifest2.entry_point + new_load_bias) as usize,
        "FrameHeader.poll_entry updated to newly biased entry point"
    );

    let mut rehydrated_body = [0u8; 48];
    read_virt_bytes(&mapper, &pm2.space.root, frame_va2 + 16, &mut rehydrated_body).unwrap();
    assert_eq!(rehydrated_body, canary, "hoisted frame bytes preserved verbatim");

    // 4. Destroy Epoch(2) -> 0 leaked frames & 0 leaked roots.
    table
        .destroy_process(pid, epoch2, &mut mapper, &alloc)
        .unwrap();
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.leaked_mappings_on_destroy(), 0);
}

#[test]
fn capture_frame_rejects_ring3_tampered_frame_header_size() {
    static BITMAP: [AtomicU64; 1] = [AtomicU64::new(!0u64 << 32)];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    let alloc = FrameAllocator::new(&BITMAP, 32, &HINTS);
    let mut mapper = SoftwarePageMapper::<64, 64>::new();
    let mut table = ProcessMemoryTable::<SoftwareRoot<64>, 4>::new();
    let auth = CapAuthority::new(TEST_SECRET);

    let pid = ProcessId(702);
    let epoch = Epoch(1);
    let root_frame_size = 64u32;
    let abi = ProgramAbi::HalosNative {
        root_frame_size,
        initial_state: 0,
    };
    let (manifest, image) = build_stackless_fixture(pid, epoch, abi);
    let budget = ResourceBudget {
        arena_bytes: (FRAME_SIZE * 2) as u64,
        stack_bytes: 0,
        max_regions: 8,
    };

    let req = ConstructRequest {
        pid,
        epoch,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[EndpointId(9)],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: 0x4000_0000,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    let mut cspace = CSpace::new();
    construct_address_space(&req, &mut table, &mut mapper, &alloc, &auth, &mut cspace)
        .expect("construct stackless process");

    let pm = table.get(pid, epoch).unwrap();
    assert_eq!(pm.root_frame_size, Some(root_frame_size));
    let ExecModel::Stackless { frame } = pm.exec else {
        panic!("expected stackless");
    };
    let frame_va = (pm.heap_range.start.as_usize() + frame.offset) as u64;

    // Simulate Ring-3 tampering FrameHeader.size from 64 -> 4096 while writing
    // secret heap data immediately past `root_frame_size`.
    let tampered_hdr = FrameHeader {
        state: 3,
        size: 4096,
        poll_entry: manifest.entry_point as usize,
    };
    write_virt_bytes(
        &mut mapper,
        &pm.space.root,
        frame_va,
        &encode_frame_header_bytes(&tampered_hdr),
    )
    .unwrap();
    let heap_secret = [0x5Au8; 128];
    write_virt_bytes(
        &mut mapper,
        &pm.space.root,
        frame_va + root_frame_size as u64,
        &heap_secret,
    )
    .unwrap();

    // `capture_frame` MUST reject the tampered size without reading past `root_frame_size`!
    let mut out = [0xEEu8; 4096];
    assert_eq!(
        pm.capture_frame(&mapper, &mut out),
        Err(MemError::InvalidRootFrame)
    );
    assert!(
        out.iter().all(|&b| b == 0xEE),
        "capture_frame must not copy any bytes when FrameHeader.size mismatches kernel root_frame_size"
    );

    table
        .destroy_process(pid, epoch, &mut mapper, &alloc)
        .unwrap();
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(mapper.active_roots(), 0);
}
