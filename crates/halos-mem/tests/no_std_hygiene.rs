//! `#![no_std]` + `#![forbid(unsafe_code)]` hygiene, layout, mapper,
//! 6-variant `RegionBacking`, address-space reservation, and Ring-0 structural
//! pre-check tests for `halos-mem` (ZERO dependency on `halos-rt`).

#![no_std]
#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use halos_abi::cap::CSpaceLayout;
use halos_abi::privileged::{
    ManifestBuf, ProgramAbi, Relocation, RelocationKind, Segment, SegmentPerms, StackRequest,
    TlsTemplate,
};
use halos_abi::{
    CAPTURED_FRAME_HEADER_SIZE, CapSlot, CapturedFrameHeader, DmaPerm, DomainId, DomainPolicy,
    Epoch, FRAME_SIZE, HandleKind, IoClass, IoVa, MAX_REGIONS, MAX_START_HANDLES, MountRights,
    PageRange, PciBdf, ProcessId, Protection, RegionAttrs, RegionBacking, RegionId,
    ResourceBudget, START_RECORD_MAGIC, START_RECORD_VERSION, StartHandle, StartRecord,
    SyscallStatus, TraceClass, TraceScope, VirtAddr, VolumeId,
};
use halos_cap::{
    CSpace, CapError, CapReclaimer, DomainTable, OwnedVfsMount, TraceSessionHandle, VfsMountHandle,
};
use halos_kmem::{FrameAllocator, FrameMeta, FrameState, OwnedFrameChain, PhysFrameId};
use halos_mem::{
    AddressSpace, CORE_POLL_GUARD_LOWER_VA, CORE_POLL_STACK_PAGES, CORE_POLL_STACK_TOP_VA,
    CORE_POLL_STACK_VA, CacheMode, ConstructRequest, ConstructServices, DEFAULT_SYNTH_VA_BASE,
    MemError, PageMapper, Region, START_RECORD_BYTES, SoftwarePageMapper, USER_SPACE_VA_LIMIT,
    USER_VA_LIMIT, USER_VA_MIN, construct_address_space, decode_auxv_handle,
    decode_start_record_bytes, encode_auxv_handle, encode_start_record_bytes, read_virt_bytes,
    synthesized_region_count, write_staging_virt_bytes, write_virt_bytes,
};

struct NoopReclaimer;

impl CapReclaimer for NoopReclaimer {
    fn reclaim_device_io(
        &mut self,
        _bdf: PciBdf,
        _iommu_domain: DomainId,
        _grant_epoch: Epoch,
        _rights: IoClass,
    ) {
    }
    fn reclaim_io_queue(
        &mut self,
        _bdf: PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        _grant_epoch: Epoch,
    ) {
    }
    fn reclaim_trace_session(
        &mut self,
        _handle: TraceSessionHandle,
        _scope: TraceScope,
        _owner_domain: DomainId,
        _ring_pages_per_cpu: u16,
        _exclude_owner_domain: bool,
        _rights: TraceClass,
    ) {
    }
    fn reclaim_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _rights: MountRights,
    ) {
    }
    fn reclaim_shutdown(&mut self) {}
    fn clone_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: VolumeId,
        _volume_epoch: Epoch,
        _new_rights: MountRights,
    ) -> Result<OwnedVfsMount, CapError> {
        Err(CapError::InvalidGrantSpec)
    }
}

fn pid(v: u64) -> ProcessId {
    ProcessId::new(v).unwrap()
}

fn dom(v: u64) -> DomainId {
    DomainId::new(v).unwrap()
}

fn epoch(v: u64) -> Epoch {
    Epoch::new(v).unwrap()
}

#[test]
fn no_std_layout_and_constants_hygiene() {
    assert_eq!(USER_SPACE_VA_LIMIT, 0x0000_7F80_0000_0000);
    assert_eq!(USER_VA_LIMIT, USER_SPACE_VA_LIMIT);
    assert_eq!(CORE_POLL_GUARD_LOWER_VA, 0x0000_7F80_0000_0000);
    assert_eq!(CORE_POLL_STACK_VA, 0x0000_7F80_0000_1000);
    assert_eq!(CORE_POLL_STACK_TOP_VA, 0x0000_7F80_0000_5000);
    assert_eq!(CORE_POLL_STACK_PAGES, 4);
    assert_eq!(START_RECORD_BYTES, size_of::<StartRecord>());
    assert_eq!(START_RECORD_BYTES, 288);
    assert_eq!(START_RECORD_VERSION, 2);
    assert_eq!(align_of::<StartRecord>(), 8);
    assert_eq!(CAPTURED_FRAME_HEADER_SIZE, 56);
    assert_eq!(USER_VA_MIN, FRAME_SIZE);
    const {
        assert!(DEFAULT_SYNTH_VA_BASE >= USER_VA_MIN);
        assert!(DEFAULT_SYNTH_VA_BASE < USER_VA_LIMIT);
    }

    assert_eq!(
        synthesized_region_count(ProgramAbi::halos_native_stackless(64, 0, [0x42; 32]), false),
        1
    );
    assert_eq!(
        synthesized_region_count(ProgramAbi::halos_rune_stackless(64, 0, [0x42; 32]), false),
        1
    );
    assert_eq!(
        synthesized_region_count(ProgramAbi::halos_rune_stackful(4), false),
        3
    );
    assert_eq!(
        synthesized_region_count(ProgramAbi::systemv_amd64(4), true),
        4
    );
}

#[test]
fn start_record_v2_frame_header_and_auxv_handle_roundtrip() {
    let mut rec = StartRecord::new(0x4000_0100, 3840);
    rec.rehydrated_from_epoch = 42;
    let kinds = [
        HandleKind::RegionGrant,
        HandleKind::Endpoint,
        HandleKind::ImageRead,
        HandleKind::Authority,
        HandleKind::DeviceIo,
        HandleKind::IoQueue,
        HandleKind::TraceSession,
        HandleKind::VfsMount,
        HandleKind::SystemShutdown,
    ];
    for (i, kind) in kinds.iter().enumerate() {
        rec.push_handle(StartHandle {
            slot: i as u32,
            kind: *kind,
        })
        .unwrap();
    }

    let encoded = encode_start_record_bytes(&rec);
    let decoded = decode_start_record_bytes(&encoded).expect("decode StartRecord v2");
    assert_eq!(decoded, rec);
    assert_eq!(decoded.magic, START_RECORD_MAGIC);
    assert_eq!(decoded.version, START_RECORD_VERSION);
    assert_eq!(decoded.rehydrated_from_epoch, 42);
    assert_eq!(decoded.handles().len(), kinds.len());

    let hdr = CapturedFrameHeader::new(epoch(5), 7, 128, [0xAB; 32]);
    let hdr_bytes = hdr.to_le_bytes();
    assert_eq!(CapturedFrameHeader::from_le_bytes(&hdr_bytes), Some(hdr));

    for (i, &kind) in kinds.iter().enumerate() {
        let h = StartHandle {
            slot: (i + 1) as u32,
            kind,
        };
        let raw = encode_auxv_handle(h);
        assert_eq!(decode_auxv_handle(raw), Some(h));
    }
    assert_eq!(decode_auxv_handle(19u64 | (99u64 << 32)), None);
    assert_eq!(MAX_START_HANDLES, 32);
}

#[test]
fn software_page_mapper_enforces_alignment_bounds_protection_none_and_two_phase_copy() {
    let mut mapper = SoftwarePageMapper::<8, 8>::new();
    let mut staging = mapper.create_staging_root().expect("create staging root");
    assert_eq!(mapper.active_staging_roots(), 1);
    assert_eq!(mapper.active_published_roots(), 0);
    assert_eq!(mapper.staging_shootdowns(), 0);

    // Protection::None MUST be rejected (guards remain strictly NOT PRESENT).
    assert_eq!(
        mapper.map_staging_page(
            &mut staging,
            VirtAddr(0x2000),
            PhysFrameId(0),
            Protection::None,
            CacheMode::WriteBack
        ),
        Err(MemError::InvalidProtection)
    );
    // Unaligned VA rejected.
    assert_eq!(
        mapper.map_staging_page(
            &mut staging,
            VirtAddr(0x1001),
            PhysFrameId(0),
            Protection::ReadWrite,
            CacheMode::WriteBack
        ),
        Err(MemError::UnalignedAddress(VirtAddr(0x1001)))
    );
    // Out-of-bounds physical frame rejected.
    assert_eq!(
        mapper.map_staging_page(
            &mut staging,
            VirtAddr(0x2000),
            PhysFrameId(8),
            Protection::ReadWrite,
            CacheMode::WriteBack
        ),
        Err(MemError::InvalidFrame(PhysFrameId(8)))
    );

    mapper
        .map_staging_page(
            &mut staging,
            VirtAddr(0x2000),
            PhysFrameId(0),
            Protection::ReadWrite,
            CacheMode::WriteBack,
        )
        .unwrap();
    // Duplicate mapping rejected.
    assert_eq!(
        mapper.map_staging_page(
            &mut staging,
            VirtAddr(0x2000),
            PhysFrameId(1),
            Protection::ReadOnly,
            CacheMode::WriteBack,
        ),
        Err(MemError::AlreadyMapped(VirtAddr(0x2000)))
    );

    // Two-phase staging write straddling unmapped page 0x3000 fails WITHOUT modifying 0x2000.
    mapper
        .write_frame(PhysFrameId(0), FRAME_SIZE - 4, &[0xAA, 0xBB, 0xCC, 0xDD])
        .unwrap();
    let payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
    assert_eq!(
        write_staging_virt_bytes(&mut mapper, &staging, 0x2FFC, &payload),
        Err(MemError::UnmappedAddress(VirtAddr(0x3000)))
    );
    let mut verify = [0u8; 4];
    mapper
        .read_frame(PhysFrameId(0), FRAME_SIZE - 4, &mut verify)
        .unwrap();
    assert_eq!(verify, [0xAA, 0xBB, 0xCC, 0xDD]);

    // Map 0x3000 ReadWrite & 0x4000 ReadExecute -> publish -> verify published read/write.
    mapper
        .map_staging_page(
            &mut staging,
            VirtAddr(0x3000),
            PhysFrameId(1),
            Protection::ReadWrite,
            CacheMode::WriteBack,
        )
        .unwrap();
    mapper
        .map_staging_page(
            &mut staging,
            VirtAddr(0x4000),
            PhysFrameId(2),
            Protection::ReadExecute,
            CacheMode::WriteBack,
        )
        .unwrap();
    assert_eq!(mapper.staging_shootdowns(), 0);
    assert_eq!(mapper.published_shootdowns(), 0);

    let mut root = mapper.publish_root(staging).expect("publish root");
    assert_eq!(mapper.active_staging_roots(), 0);
    assert_eq!(mapper.active_published_roots(), 1);
    assert!(root.pcid() >= 1 && root.pcid() <= 4095);

    write_virt_bytes(&mut mapper, &root, 0x2FFC, &payload).unwrap();
    let mut out = [0u8; 8];
    read_virt_bytes(&mapper, &root, 0x2FFC, &mut out).unwrap();
    assert_eq!(out, payload);

    assert_eq!(
        write_virt_bytes(&mut mapper, &root, 0x4000, &[0x90]),
        Err(MemError::WriteToNonWritablePage(VirtAddr(0x4000)))
    );

    // Runtime unmap_published_range unmaps range in 1 batch.
    assert_eq!(
        mapper
            .unmap_published_range(
                &mut root,
                PageRange::new(VirtAddr(0x2000), 2 * FRAME_SIZE).unwrap()
            )
            .unwrap(),
        2
    );
    assert_eq!(mapper.lookup_published(&root, VirtAddr(0x2000)), None);
    assert_eq!(mapper.lookup_published(&root, VirtAddr(0x3000)), None);
    assert!(mapper.lookup_published(&root, VirtAddr(0x4000)).is_some());

    // Destroy published root cleanly (never loaded on any CPU -> 0 IPIs).
    mapper.destroy_published_root(root);
    assert_eq!(mapper.active_roots(), 0);
    assert_eq!(mapper.destroyed_published_roots(), 1);
    assert_eq!(mapper.staging_shootdowns(), 0);
    assert_eq!(mapper.published_shootdowns(), 0);
}

#[test]
fn address_space_reserve_skips_fixed_segments_and_supports_all_6_region_backings() {
    let mut space = AddressSpace::new((), 0x4000_0000, 0x4000_6000).unwrap();

    let seg_a = PageRange::new(VirtAddr(0x4000_0000), 2 * FRAME_SIZE).unwrap();
    let seg_b = PageRange::new(VirtAddr(0x4000_3000), FRAME_SIZE).unwrap();
    space.record_range(seg_a).unwrap();

    let mut existing: [Option<Region>; MAX_REGIONS] = [const { None }; MAX_REGIONS];
    existing[0] = Some(Region::new_ram(
        RegionId(0),
        Epoch::INITIAL,
        seg_a,
        Protection::ReadExecute,
        RegionAttrs::NONE,
        OwnedFrameChain::empty(FrameState::UserRam),
    ));
    existing[1] = Some(Region::new_guard(RegionId(1), Epoch::INITIAL, seg_b));
    assert_eq!(existing[1].as_ref().unwrap().prot, Protection::None);
    assert_eq!(
        existing[1].as_ref().unwrap().backing,
        RegionBacking::Guard
    );
    assert!(existing[1].as_ref().unwrap().is_guard());

    let r1 = space
        .reserve_non_overlapping(1, &existing)
        .expect("fits between seg_a and seg_b");
    assert_eq!(r1, PageRange::new(VirtAddr(0x4000_2000), FRAME_SIZE).unwrap());

    let r2 = space
        .reserve_non_overlapping(2 * FRAME_SIZE, &existing)
        .expect("fits after seg_b");
    assert_eq!(
        r2,
        PageRange::new(VirtAddr(0x4000_4000), 2 * FRAME_SIZE).unwrap()
    );

    assert_eq!(space.reserve_non_overlapping(FRAME_SIZE, &existing), None);
    assert_eq!(space.reserve_non_overlapping(0, &existing), None);

    // Construct the remaining 4 RegionBacking variants cleanly.
    let bdf = PciBdf::new(0, 0, 3, 0).unwrap();
    let mmio = Region::new_mmio_bar(RegionId(2), Epoch::INITIAL, r1, bdf, 0);
    assert_eq!(
        mmio.backing,
        RegionBacking::MmioBar { bdf, bar_index: 0 }
    );
    assert!(!mmio.is_ram());

    let dma = Region::new_dma_pinned(
        RegionId(3),
        Epoch::INITIAL,
        r1,
        bdf,
        IoVa(0x1_0000_0000),
        DmaPerm::Bidirectional,
        OwnedFrameChain::empty(FrameState::DmaPinned),
    );
    assert!(matches!(dma.backing, RegionBacking::DmaPinned { .. }));

    let ioq = Region::new_io_queue_pool(
        RegionId(4),
        Epoch::INITIAL,
        r1,
        bdf,
        OwnedFrameChain::empty(FrameState::IoQueuePool),
    );
    assert_eq!(ioq.backing, RegionBacking::IoQueuePool { bdf });

    let topo = Region::new_topology_state(RegionId(5), Epoch::INITIAL, r1, Protection::ReadWrite);
    assert_eq!(topo.backing, RegionBacking::TopologyState);
    assert!(!topo.is_ram());
}

#[test]
fn kernel_structural_recheck_rejects_malformed_requests_without_allocating() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 16] = [const { FrameMeta::free() }; 16];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    BITMAP[0].store(0, Ordering::Relaxed);
    HINTS[0].store(0, Ordering::Relaxed);

    let alloc = FrameAllocator::new(&BITMAP, &META, 16, &HINTS);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut reclaimer = NoopReclaimer;
    let mut mapper = SoftwarePageMapper::<16, 16>::new();
    let mut cspace = CSpace::new();

    let image = [0x90u8; 256];
    let p = pid(5);
    let e = epoch(1);
    let abi_native = ProgramAbi::halos_native_stackless(128, 0, [0x42; 32]);
    let budget = ResourceBudget {
        arena_bytes: 8192,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
        poll_quota_tsc: 0,
    };

    let make_req = |manifest: &'static ManifestBuf| -> ConstructRequest<'static> {
        let _ = manifest;
        unreachable!()
    };
    let _ = make_req;

    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };

    // 1. Identity mismatch
    let mut m_bad_id = ManifestBuf::new(pid(99), e, abi_native, 0x0040_1000);
    m_bad_id.set_cspace_layout(&CSpaceLayout::heap_only());
    m_bad_id
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    let req = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &m_bad_id,
        budget,
        image_bytes: &image,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    assert_eq!(
        construct_address_space(&req, &mut services, &mut cspace, None, |_, _| {
            Err(CapError::InvalidGrantSpec)
        })
        .unwrap_err(),
        MemError::ManifestIdentityMismatch
    );

    // 2. PT_TLS on stackless ABI -> TlsForbiddenInStackless (InvalidArgument)
    let mut m_tls_sl = ManifestBuf::new(p, e, abi_native, 0x0040_1000);
    m_tls_sl.set_cspace_layout(&CSpaceLayout::heap_only());
    m_tls_sl
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    m_tls_sl.tls = Some(TlsTemplate {
        source_offset: 0,
        file_size: 16,
        mem_size: 32,
        align: 16,
    });
    let req_tls = ConstructRequest {
        manifest: &m_tls_sl,
        ..req
    };
    let err = construct_address_space(
        &req_tls,
        &mut services,
        &mut cspace,
        None,
        |_, _| Err(CapError::InvalidGrantSpec),
    )
    .unwrap_err();
    assert_eq!(err, MemError::TlsForbiddenInStackless);
    assert_eq!(err.to_syscall_status(), SyscallStatus::InvalidArgument);

    // 3. NO-TEXT-RELOC-EVER: Absolute64 into `.text` -> TextRelocationForbidden (PermissionDenied)
    let mut m_text_reloc = ManifestBuf::new(p, e, abi_native, 0x0040_1000);
    m_text_reloc.set_cspace_layout(&CSpaceLayout::heap_only());
    m_text_reloc
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    m_text_reloc
        .push_relocation(Relocation {
            at_virt_addr: 0x0040_1008,
            kind: RelocationKind::Absolute64,
            addend: 0x1000,
        })
        .unwrap();
    let req_text = ConstructRequest {
        manifest: &m_text_reloc,
        ..req
    };
    let err_text = construct_address_space(
        &req_text,
        &mut services,
        &mut cspace,
        None,
        |_, _| Err(CapError::InvalidGrantSpec),
    )
    .unwrap_err();
    assert_eq!(err_text, MemError::TextRelocationForbidden { index: 0 });
    assert_eq!(err_text.to_syscall_status(), SyscallStatus::PermissionDenied);

    // 4. Unaligned manifest.load_bias rejected pre-allocation
    let mut m_unaligned_bias = ManifestBuf::new(p, e, abi_native, 0x0040_1000);
    m_unaligned_bias.set_cspace_layout(&CSpaceLayout::heap_only());
    m_unaligned_bias.load_bias = 0x123;
    m_unaligned_bias
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    let req_bias = ConstructRequest {
        manifest: &m_unaligned_bias,
        ..req
    };
    assert_eq!(
        construct_address_space(
            &req_bias,
            &mut services,
            &mut cspace,
            None,
            |_, _| Err(CapError::InvalidGrantSpec)
        )
        .unwrap_err(),
        MemError::UnalignedAddress(VirtAddr(0x123))
    );

    // 5. Dormant SystemVAmd64 rejected unless explicitly enabled
    let mut m_sysv = ManifestBuf::new(p, e, ProgramAbi::systemv_amd64(1), 0x0040_1000);
    m_sysv.stack = StackRequest { size: 4096 };
    m_sysv
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    let req_sysv = ConstructRequest {
        manifest: &m_sysv,
        ..req
    };
    assert_eq!(
        construct_address_space(
            &req_sysv,
            &mut services,
            &mut cspace,
            None,
            |_, _| Err(CapError::InvalidGrantSpec)
        )
        .unwrap_err(),
        MemError::UnsupportedAbi
    );

    // Zero frames or roots leaked across all pre-check rejections!
    assert_eq!(alloc.free_frame_count(), 16);
    assert_eq!(services.mapper.active_roots(), 0);
    assert!(cspace.is_empty());
    assert_eq!(CapSlot(0).index(), 0);
}
