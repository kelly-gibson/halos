//! End-to-end v0.6.0 Zero-Writable-Instant W^X Stackless & Stackful
//! construction, `RelRo` relocation, cross-page `load_bias` relocation,
//! adversarial `NO-TEXT-RELOC-EVER` & `BERTH_ZERO_PRIVILEGE` rejection,
//! over-64-frame `OwnedFrameChain` unbounded staging + OOM rollback torture,
//! `RegionBacking::TopologyState` frame preservation, and stackless
//! continuation rehydration tests for `halos-mem` (ZERO `halos-rt`!).

#![no_std]
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use halos_abi::cap::{CSpaceLayout, CSpaceSlotSpec, ExpectedCapKind, SLOT_FLAG_OPTIONAL};
use halos_abi::privileged::{
    ManifestBuf, ProgramAbi, Relocation, RelocationKind, Segment, SegmentPerms, StackRequest,
    TlsTemplate,
};
use halos_abi::{
    AT_HALOS_HANDLE_BASE, AT_HALOS_HANDLE_COUNT, AT_HALOS_HEAP_LEN, AT_HALOS_HEAP_START, AT_NULL,
    AT_PAGESZ, CAP_SLOT_HEAP, CAPTURED_FRAME_HEADER_SIZE, CapClass, CapGrantSpec, CapSlot,
    CapturedFrameHeader, DomainId, DomainPolicy, EndpointId, EpRights, Epoch, FRAME_SIZE,
    HandleKind, IoClass, MAX_REGIONS, MountRights, PageRange, PciBdf, ProcessId, Protection,
    RegionBacking, RegionId, ResourceBudget, START_RECORD_VERSION, SlotMutation, SlotOp,
    StartHandle, SyscallStatus, TraceClass, TraceScope, VirtAddr, VolumeId,
};
use halos_cap::{
    AuthorityScope, CSpace, CSpaceSlotEntry, CapError, CapReclaimer, DomainHandle, DomainTable,
    EndpointTag, KernelCap, OwnedVfsMount, TableMinter, TraceSessionHandle, VfsMountHandle,
};
use halos_kmem::{FrameAllocator, FrameMeta, FrameState, PhysFrameId};
use halos_mem::{
    CacheMode, ConstructRequest, ConstructServices, DEFAULT_SYNTH_VA_BASE, ExecState, MemError,
    PageMapper, Region, SoftwarePageMapper, USER_SPACE_VA_LIMIT, construct_address_space,
    construct_address_space_with_rehydration, decode_auxv_handle, read_start_record,
    read_virt_bytes, reclaim_published_memory, write_virt_bytes,
};

const TEST_SCHEMA_HASH: [u8; 32] = [0x42; 32];

struct TestReclaimer;

impl CapReclaimer for TestReclaimer {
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

/// Recording wrapper around `SoftwarePageMapper` proving **Zero-Writable-Instant W^X**:
/// tracks whether ANY `map_page` call ever installed `Protection::ReadWrite` on a
/// monitored `.text`, `.rodata`, or `RelRo` VA range.
struct WxAuditMapper<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize> {
    inner: SoftwarePageMapper<MAX_FRAMES, MAX_MAPPINGS>,
    map_calls: usize,
    saw_rw_on_non_rw_va: bool,
    forbidden_rw_vas: [usize; 8],
    forbidden_rw_count: usize,
}

impl<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize> WxAuditMapper<MAX_FRAMES, MAX_MAPPINGS> {
    const fn new() -> Self {
        Self {
            inner: SoftwarePageMapper::new(),
            map_calls: 0,
            saw_rw_on_non_rw_va: false,
            forbidden_rw_vas: [0; 8],
            forbidden_rw_count: 0,
        }
    }

    fn forbid_writable_at(&mut self, va: usize) {
        self.forbidden_rw_vas[self.forbidden_rw_count] = va;
        self.forbidden_rw_count += 1;
    }
}

impl<const MAX_FRAMES: usize, const MAX_MAPPINGS: usize> PageMapper
    for WxAuditMapper<MAX_FRAMES, MAX_MAPPINGS>
{
    type StagingRoot = <SoftwarePageMapper<MAX_FRAMES, MAX_MAPPINGS> as PageMapper>::StagingRoot;
    type PublishedRoot = <SoftwarePageMapper<MAX_FRAMES, MAX_MAPPINGS> as PageMapper>::PublishedRoot;

    fn create_staging_root(&mut self) -> Result<Self::StagingRoot, MemError> {
        self.inner.create_staging_root()
    }

    fn map_staging_page(
        &mut self,
        root: &mut Self::StagingRoot,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
        cache: CacheMode,
    ) -> Result<(), MemError> {
        self.map_calls += 1;
        if prot.permits_write()
            && self.forbidden_rw_vas[..self.forbidden_rw_count].contains(&virt.as_usize())
        {
            self.saw_rw_on_non_rw_va = true;
        }
        self.inner.map_staging_page(root, virt, frame, prot, cache)
    }

    fn lookup_staging(
        &self,
        root: &Self::StagingRoot,
        virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)> {
        self.inner.lookup_staging(root, virt)
    }

    fn destroy_staging_root(&mut self, root: Self::StagingRoot) {
        self.inner.destroy_staging_root(root);
    }

    fn publish_root(
        &mut self,
        staging: Self::StagingRoot,
    ) -> Result<Self::PublishedRoot, (MemError, Self::StagingRoot)> {
        self.inner.publish_root(staging)
    }

    fn map_published_page(
        &mut self,
        root: &mut Self::PublishedRoot,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
        cache: CacheMode,
    ) -> Result<(), MemError> {
        self.inner
            .map_published_page(root, virt, frame, prot, cache)
    }

    fn unmap_published_range(
        &mut self,
        root: &mut Self::PublishedRoot,
        range: PageRange,
    ) -> Result<u32, MemError> {
        self.inner.unmap_published_range(root, range)
    }

    fn lookup_published(
        &self,
        root: &Self::PublishedRoot,
        virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)> {
        self.inner.lookup_published(root, virt)
    }

    fn destroy_published_root(&mut self, root: Self::PublishedRoot) {
        self.inner.destroy_published_root(root);
    }

    fn write_frame(
        &mut self,
        frame: PhysFrameId,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemError> {
        self.inner.write_frame(frame, offset, data)
    }

    fn zero_frame(&mut self, frame: PhysFrameId) -> Result<(), MemError> {
        self.inner.zero_frame(frame)
    }

    fn read_frame(
        &self,
        frame: PhysFrameId,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), MemError> {
        self.inner.read_frame(frame, offset, out)
    }

    fn staging_root_frame_count(&self, root: &Self::StagingRoot) -> u32 {
        self.inner.staging_root_frame_count(root)
    }

    fn pt_frames_for_staging_page(&self, root: &Self::StagingRoot, virt: VirtAddr) -> u32 {
        self.inner.pt_frames_for_staging_page(root, virt)
    }

    fn published_root_frame_count(&self, root: &Self::PublishedRoot) -> u32 {
        self.inner.published_root_frame_count(root)
    }

    fn pt_frames_for_published_page(&self, root: &Self::PublishedRoot, virt: VirtAddr) -> u32 {
        self.inner.pt_frames_for_published_page(root, virt)
    }
}

fn pid(v: u64) -> ProcessId {
    ProcessId::new(v).unwrap()
}

fn dom(v: u64) -> DomainId {
    DomainId::new(v).unwrap()
}

fn ep(v: u64) -> EndpointId {
    EndpointId::new(v).unwrap()
}

fn epoch(v: u64) -> Epoch {
    Epoch::new(v).unwrap()
}

fn reset_meta_slice(meta: &[FrameMeta]) {
    for m in meta {
        m.next_frame.store(halos_kmem::FRAME_LIST_END, Ordering::Relaxed);
        m.owner_tag.store(0, Ordering::Relaxed);
        m.flags.store(0, Ordering::Relaxed);
        m.state.store(FrameState::Free as u8, Ordering::Relaxed);
    }
}

fn make_allocator<const WORDS: usize>(
    bitmap: &'static [AtomicU64; WORDS],
    meta: &'static [FrameMeta],
    hints: &'static [AtomicUsize; 1],
    frame_count: usize,
) -> FrameAllocator {
    for w in bitmap {
        w.store(0, Ordering::Relaxed);
    }
    hints[0].store(0, Ordering::Relaxed);
    reset_meta_slice(&meta[..frame_count]);
    let used_words = frame_count.div_ceil(64);
    FrameAllocator::new(&bitmap[..used_words], &meta[..frame_count], frame_count, hints)
}

fn resolve_test_grant(
    spec: &CapGrantSpec,
    grant_domain: DomainHandle,
    ep_minter: &TableMinter<EndpointTag>,
) -> Result<CSpaceSlotEntry, CapError> {
    match *spec {
        CapGrantSpec::MintEndpoint { endpoint, rights } => {
            let handle = ep_minter.mint(endpoint.get() as u16, Epoch::INITIAL);
            Ok(CSpaceSlotEntry::new(
                grant_domain,
                KernelCap::Endpoint { ep: handle, rights },
            ))
        }
        CapGrantSpec::MintSupervisor { rights, .. } => Ok(CSpaceSlotEntry::new(
            grant_domain,
            KernelCap::Authority {
                scope: AuthorityScope::System,
                rights,
            },
        )),
        _ => Err(CapError::InvalidGrantSpec),
    }
}

fn build_relro_stackless_fixture(
    p: ProcessId,
    e: Epoch,
    abi: ProgramAbi,
) -> (ManifestBuf, [u8; 512]) {
    let mut image = [0u8; 512];
    for (i, b) in image[0..64].iter_mut().enumerate() {
        *b = 0x90u8.wrapping_add(i as u8);
    }
    for (i, b) in image[64..128].iter_mut().enumerate() {
        *b = 0xA0u8.wrapping_add(i as u8);
    }
    for (i, b) in image[128..192].iter_mut().enumerate() {
        *b = 0xC0u8.wrapping_add(i as u8);
    }
    for (i, b) in image[192..256].iter_mut().enumerate() {
        *b = 0xB0u8.wrapping_add(i as u8);
    }

    let mut manifest = ManifestBuf::new(p, e, abi, 0x0040_1010);
    manifest.set_cspace_layout(&CSpaceLayout::heap_only());
    // Seg 0: .text (ReadExecute)
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    // Seg 1: .rodata (ReadOnly)
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_2000,
            file_size: 64,
            mem_size: 64,
            source_offset: 64,
            perms: SegmentPerms::ReadOnly,
        })
        .unwrap();
    // Seg 2: .data.rel.ro (RelRo — 2 pages to also test cross-page RelRo relocation!)
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_3000,
            file_size: 64,
            mem_size: 0x1100,
            source_offset: 128,
            perms: SegmentPerms::RelRo,
        })
        .unwrap();
    // Seg 3: .data + BSS (ReadWrite — 2 pages)
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_5000,
            file_size: 64,
            mem_size: 5000,
            source_offset: 192,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();

    // Relocations in RelRo (single-page + cross-page straddling 0x40_3FFC..0x40_4004!) and RW:
    manifest
        .push_relocation(Relocation {
            at_virt_addr: 0x0040_3010,
            kind: RelocationKind::Absolute64,
            addend: 0x1122_3344_5566_7788,
        })
        .unwrap();
    manifest
        .push_relocation(Relocation {
            at_virt_addr: 0x0040_3FFC,
            kind: RelocationKind::Relative64,
            addend: 0x0040_1010,
        })
        .unwrap();
    manifest
        .push_relocation(Relocation {
            at_virt_addr: 0x0040_5008,
            kind: RelocationKind::Relative64,
            addend: 0x2000,
        })
        .unwrap();

    (manifest, image)
}

#[test]
fn stackless_zero_writable_instant_wx_relro_and_64bit_epoch_validation() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 32] = [const { FrameMeta::free() }; 32];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_allocator(&BITMAP, &META, &HINTS, 32);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let ep_minter = TableMinter::<EndpointTag>::new();
    let mut reclaimer = TestReclaimer;

    let mut mapper = WxAuditMapper::<32, 32>::new();
    mapper.inner.fill_all_frames(0xDE);
    // Assert .text, .rodata, and BOTH RelRo pages are NEVER mapped writable at any instant!
    mapper.forbid_writable_at(0x0040_1000);
    mapper.forbid_writable_at(0x0040_2000);
    mapper.forbid_writable_at(0x0040_3000);
    mapper.forbid_writable_at(0x0040_4000);

    let p = pid(10);
    // Exercise 64-bit Epoch beyond 2^32 (no 32-bit truncation!).
    let e = epoch((1u64 << 32) + 5);
    let abi = ProgramAbi::halos_native_stackless(128, 3, TEST_SCHEMA_HASH);
    let (mut manifest, image) = build_relro_stackless_fixture(p, e, abi);
    let layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSendRecv, 0, 0),
        CSpaceSlotSpec::new(
            2,
            ExpectedCapKind::SupervisorCore,
            CapClass::OBSERVE.bits(),
            0,
        ),
    ])
    .unwrap();
    manifest.set_cspace_layout(&layout);

    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
        poll_quota_tsc: 0,
    };
    let mutations = [
        SlotMutation {
            target_slot: CapSlot(1),
            op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
                endpoint: ep(7),
                rights: EpRights::SendRecv,
            }),
        },
        SlotMutation {
            target_slot: CapSlot(2),
            op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
                target_domain: dom(1),
                rights: CapClass::OBSERVE,
            }),
        },
    ];
    let req = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_mutations: &mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };

    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    let mut cspace = CSpace::new();

    let pm = construct_address_space(
        &req,
        &mut services,
        &mut cspace,
        None,
        |spec, _| resolve_test_grant(spec, root_dom, &ep_minter),
    )
    .expect("stackless RelRo construction succeeds");
    let exec = pm.exec;

    // Zero-Writable-Instant W^X proof!
    assert!(
        !services.mapper.saw_rw_on_non_rw_va,
        "text/.rodata/RelRo was mapped writable at some instant!"
    );

    // 1 (.text) + 1 (.rodata) + 2 (RelRo) + 2 (.data+BSS) + 2 (HEAP) = 8 frames.
    assert_eq!(alloc.free_frame_count(), 32 - 8);
    assert_eq!(services.mapper.map_calls, 8, "each page mapped exactly once");

    assert_eq!(pm.region_count(), 5);

    // Final PTE protections strictly match W^X (RelRo -> ReadOnly!).
    assert_eq!(
        services
            .mapper
            .lookup_published(&pm.space.root, VirtAddr(0x0040_1000))
            .unwrap()
            .1,
        Protection::ReadExecute
    );
    assert_eq!(
        services
            .mapper
            .lookup_published(&pm.space.root, VirtAddr(0x0040_2000))
            .unwrap()
            .1,
        Protection::ReadOnly
    );
    assert_eq!(
        services
            .mapper
            .lookup_published(&pm.space.root, VirtAddr(0x0040_3000))
            .unwrap()
            .1,
        Protection::ReadOnly
    );
    assert_eq!(
        services
            .mapper
            .lookup_published(&pm.space.root, VirtAddr(0x0040_4000))
            .unwrap()
            .1,
        Protection::ReadOnly
    );

    // Relocations applied cleanly into RelRo (single-page + cross-page!) AND RW.
    let mut r_abs = [0u8; 8];
    read_virt_bytes(services.mapper, &pm.space.root, 0x0040_3010, &mut r_abs).unwrap();
    assert_eq!(u64::from_le_bytes(r_abs), 0x1122_3344_5566_7788);

    let mut r_cross = [0u8; 8];
    read_virt_bytes(services.mapper, &pm.space.root, 0x0040_3FFC, &mut r_cross).unwrap();
    assert_eq!(u64::from_le_bytes(r_cross), 0x0040_1010);

    let mut r_rw = [0u8; 8];
    read_virt_bytes(services.mapper, &pm.space.root, 0x0040_5008, &mut r_rw).unwrap();
    assert_eq!(u64::from_le_bytes(r_rw), 0x2000);

    // Verify BSS zeroing (no 0xDE poison!).
    let mut bss_tail = [0xFFu8; 64];
    read_virt_bytes(services.mapper, &pm.space.root, 0x0040_6000, &mut bss_tail).unwrap();
    assert!(bss_tail.iter().all(|&b| b == 0));

    // Verify StartRecord v2 handles (slot 0 RegionGrant, slot 1 Endpoint, slot 2 Authority).
    let heap_reg = pm.heap_region().unwrap();
    let sr = read_start_record(services.mapper, &pm.space.root, heap_reg.pages.start).unwrap();
    assert_eq!(sr.version, START_RECORD_VERSION);
    assert_eq!(sr.rehydrated_from_epoch, 0);
    assert_eq!(
        sr.handles(),
        &[
            StartHandle {
                slot: 0,
                kind: HandleKind::RegionGrant
            },
            StartHandle {
                slot: 1,
                kind: HandleKind::Endpoint
            },
            StartHandle {
                slot: 2,
                kind: HandleKind::Authority
            },
        ]
    );

    // Verify O(1) MAC-free memory cap validation on CapSlot(0) HEAP.
    let grant = pm
        .validate_memory_cap(&cspace, services.domains, CAP_SLOT_HEAP, heap_reg.id, Protection::ReadWrite)
        .expect("HEAP cap valid");
    assert_eq!(grant.epoch, e);
    assert!(matches!(exec, ExecState::Stackless(meta) if meta.resume_state == 3 && meta.frame_bytes == 128));

    // Destroy reclaims all 8 frames cleanly!
    reclaim_published_memory(pm, services.mapper, &alloc, services.domains);
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(services.mapper.inner.active_roots(), 0);
    assert_eq!(services.mapper.inner.staging_shootdowns(), 0);
    cspace.drain_all(services.reclaimer);
}

#[test]
fn stackful_protection_none_guard_tls_auxv_and_topology_state_preservation() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 32] = [const { FrameMeta::free() }; 32];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_allocator(&BITMAP, &META, &HINTS, 32);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let ep_minter = TableMinter::<EndpointTag>::new();
    let mut reclaimer = TestReclaimer;
    let mut mapper = SoftwarePageMapper::<32, 32>::new();
    mapper.fill_all_frames(0xAB);

    let p = pid(20);
    let e = Epoch::INITIAL;

    let mut image = [0u8; 256];
    image[0..64].fill(0xC3);
    image[64..80].copy_from_slice(b"HALOS-TLS-INIT!!");

    let mut manifest = ManifestBuf::new(p, e, ProgramAbi::halos_rune_stackful(2), 0x0040_1000);
    let sf_layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointRecv, 0, 0),
    ])
    .unwrap();
    manifest.set_cspace_layout(&sf_layout);
    manifest.stack = StackRequest {
        size: (2 * FRAME_SIZE) as u64,
    };
    manifest.tls = Some(TlsTemplate {
        source_offset: 64,
        file_size: 16,
        mem_size: 64,
        align: 16,
    });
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
        arena_bytes: FRAME_SIZE as u64,
        stack_bytes: (4 * FRAME_SIZE) as u64,
        max_regions: MAX_REGIONS as u32,
        poll_quota_tsc: 0,
    };
    let mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintEndpoint {
            endpoint: ep(12),
            rights: EpRights::Recv,
        }),
    }];
    let req = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_mutations: &mutations,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };

    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    let mut cspace = CSpace::new();

    let mut pm = construct_address_space(
        &req,
        &mut services,
        &mut cspace,
        None,
        |spec, _| resolve_test_grant(spec, root_dom, &ep_minter),
    )
    .expect("stackful construction succeeds");
    let exec = pm.exec;

    // 1 (.text) + 0 (GUARD!) + 2 (STACK) + 1 (TLS) + 1 (HEAP) = 5 frames.
    assert_eq!(alloc.free_frame_count(), 32 - 5);

    // GUARD region MUST have Protection::None + RegionBacking::Guard and zero PTE!
    let guard = pm.guard_region().expect("GUARD region exists");
    assert_eq!(guard.prot, Protection::None);
    assert_eq!(guard.backing, RegionBacking::Guard);
    assert_eq!(guard.owned_frame_count(), 0);
    assert_eq!(
        services.mapper.lookup_published(&pm.space.root, guard.pages.start),
        None
    );

    // Validating memory cap on GUARD fails with GuardRegionAccess!
    assert_eq!(
        pm.validate_memory_cap(&cspace, services.domains, CAP_SLOT_HEAP, guard.id, Protection::ReadOnly),
        Err(MemError::GuardRegionAccess(guard.id))
    );

    // TLS initialized bytes verified.
    let tls = pm.tls_region().expect("TLS region exists");
    let mut tls_out = [0u8; 32];
    read_virt_bytes(services.mapper, &pm.space.root, tls.pages.start.as_usize() as u64, &mut tls_out).unwrap();
    assert_eq!(&tls_out[..16], b"HALOS-TLS-INIT!!");
    assert!(tls_out[16..].iter().all(|&b| b == 0));

    // Verify System V auxv carries AT_HALOS_HANDLE_BASE with Slot 0 & Slot 1.
    let ExecState::Stackful { initial_sp, .. } = exec else {
        panic!("expected Stackful exec");
    };
    let entry_sp = initial_sp.as_usize();
    assert_eq!(entry_sp % 16, 0);
    let mut stack_words = [0u8; 16 * 8];
    read_virt_bytes(services.mapper, &pm.space.root, entry_sp as u64, &mut stack_words).unwrap();
    let word = |i: usize| u64::from_le_bytes(stack_words[i * 8..(i + 1) * 8].try_into().unwrap());
    assert_eq!(word(3), AT_PAGESZ);
    assert_eq!(word(5), AT_HALOS_HEAP_START);
    assert_eq!(word(7), AT_HALOS_HEAP_LEN);
    assert_eq!(word(9), AT_HALOS_HANDLE_COUNT);
    assert_eq!(word(10), 2);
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

    // Attach a kernel-preserved `TopologyState` region backed by a permanent KernelStatic frame.
    // On `destroy_process`, its PTE MUST unmap WITHOUT freeing the KernelStatic frame!
    let topo_frame = alloc.alloc_frame(FrameState::KernelStatic).unwrap();
    let topo_fid = topo_frame.leak_static();
    let topo_va = VirtAddr(0x7000_0000);
    let topo_range = PageRange::new(topo_va, FRAME_SIZE).unwrap();
    services
        .mapper
        .map_published_page(
            &mut pm.space.root,
            topo_va,
            topo_fid,
            Protection::ReadWrite,
            CacheMode::WriteBack,
        )
        .unwrap();
    pm.attach_region(Region::new_topology_state(
        RegionId(0),
        e,
        topo_range,
        Protection::ReadWrite,
    ))
    .unwrap();

    // Free count is now 32 - 6 (5 process frames + 1 permanent KernelStatic frame).
    assert_eq!(alloc.free_frame_count(), 32 - 6);

    reclaim_published_memory(pm, services.mapper, &alloc, services.domains);

    // 5 process frames reclaimed; 1 KernelStatic frame preserved untouched!
    assert_eq!(alloc.free_frame_count(), 32 - 1);
    assert_eq!(
        alloc.frame_meta(topo_fid).unwrap().state(),
        Some(FrameState::KernelStatic)
    );
    assert_eq!(services.mapper.staging_shootdowns(), 0);
    cspace.drain_all(services.reclaimer);
}

#[test]
fn adversarial_text_rodata_straddle_relocs_and_berth_zero_privilege_rollback() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 32] = [const { FrameMeta::free() }; 32];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_allocator(&BITMAP, &META, &HINTS, 32);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let berth_dom = domains
        .create_child(root_dom, dom(2), DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();
    let ep_minter = TableMinter::<EndpointTag>::new();
    let mut reclaimer = TestReclaimer;
    let mut mapper = SoftwarePageMapper::<32, 32>::new();
    let mut cspace = CSpace::new();

    let p = pid(30);
    let e = Epoch::INITIAL;
    let abi = ProgramAbi::halos_native_stackless(128, 0, TEST_SCHEMA_HASH);
    let (base_manifest, image) = build_relro_stackless_fixture(p, e, abi);
    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
        poll_quota_tsc: 0,
    };

    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };

    // 1. Absolute64 targeting .text -> TextRelocationForbidden (0 frames allocated)
    let mut m1 = base_manifest;
    m1.push_relocation(Relocation {
        at_virt_addr: 0x0040_1000,
        kind: RelocationKind::Absolute64,
        addend: 0,
    })
    .unwrap();
    let req1 = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: berth_dom,
        grant_domain: root_dom,
        manifest: &m1,
        budget,
        image_bytes: &image,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    assert_eq!(
        construct_address_space(&req1, &mut services, &mut cspace, None, |spec, _| {
            resolve_test_grant(spec, root_dom, &ep_minter)
        })
        .err(),
        Some(MemError::TextRelocationForbidden { index: 3 })
    );

    // 2. Relative64 targeting .rodata -> TextRelocationForbidden
    let mut m2 = base_manifest;
    m2.push_relocation(Relocation {
        at_virt_addr: 0x0040_2008,
        kind: RelocationKind::Relative64,
        addend: 0,
    })
    .unwrap();
    let req2 = ConstructRequest {
        manifest: &m2,
        ..req1
    };
    assert_eq!(
        construct_address_space(&req2, &mut services, &mut cspace, None, |spec, _| {
            resolve_test_grant(spec, root_dom, &ep_minter)
        })
        .err(),
        Some(MemError::TextRelocationForbidden { index: 3 })
    );

    // 3. Straddling RelRo segment end `[0x0040_40FC, 0x0040_4104)` -> TextRelocationForbidden
    let mut m3 = base_manifest;
    m3.push_relocation(Relocation {
        at_virt_addr: 0x0040_40FC,
        kind: RelocationKind::Absolute64,
        addend: 0,
    })
    .unwrap();
    let req3 = ConstructRequest {
        manifest: &m3,
        ..req1
    };
    assert_eq!(
        construct_address_space(&req3, &mut services, &mut cspace, None, |spec, _| {
            resolve_test_grant(spec, root_dom, &ep_minter)
        })
        .err(),
        Some(MemError::TextRelocationForbidden { index: 3 })
    );

    // 4. Byzantine attempt to install CONSTRUCT authority into BERTH_ZERO_PRIVILEGE domain!
    //    All 8 staged frames MUST roll back cleanly with 0 leaks!
    let byzantine_mutations = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::MintSupervisor {
            target_domain: dom(1),
            rights: CapClass::CONSTRUCT,
        }),
    }];
    let req_byz = ConstructRequest {
        manifest: &base_manifest,
        install_mutations: &byzantine_mutations,
        ..req1
    };
    let err = construct_address_space(
        &req_byz,
        &mut services,
        &mut cspace,
        None,
        |spec, _| resolve_test_grant(spec, root_dom, &ep_minter),
    )
    .err()
    .unwrap();
    assert_eq!(err, MemError::Cap(CapError::DomainCeilingExceeded));
    assert_eq!(err.to_syscall_status(), SyscallStatus::PermissionDenied);
    assert_eq!(alloc.free_frame_count(), 32, "0 leaked frames on Byzantine rollback");
    assert_eq!(services.mapper.active_roots(), 0);
    assert_eq!(services.mapper.staging_shootdowns(), 0);
    assert!(cspace.is_empty());
}

#[test]
fn unbounded_over_64_frame_staging_and_oom_rollback_zero_leaks() {
    // 128-frame physical pool (2 bitmap words > 64 frames!)
    static BITMAP: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static META: [FrameMeta; 128] = [const { FrameMeta::free() }; 128];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut reclaimer = TestReclaimer;
    let mut mapper = SoftwarePageMapper::<128, 128>::new();
    let mut cspace = CSpace::new();

    let p = pid(40);
    let e = Epoch::INITIAL;
    let image = [0x90u8; 64];
    let mut manifest = ManifestBuf::new(
        p,
        e,
        ProgramAbi::halos_native_stackless(128, 0, TEST_SCHEMA_HASH),
        0x0040_1000,
    );
    manifest.set_cspace_layout(&CSpaceLayout::heap_only());
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    // Large 72-page BSS segment (>64 frames!) + 8-page HEAP = 81 total frames!
    manifest
        .push_segment(Segment {
            virt_addr: 0x0050_0000,
            file_size: 0,
            mem_size: (72 * FRAME_SIZE) as u64,
            source_offset: 0,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();

    let budget = ResourceBudget {
        arena_bytes: (8 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
        poll_quota_tsc: 0,
    };
    let req = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };

    // 1. OOM at 75 frames (< 81 needed): stages >64 frames via OwnedFrameChain and rolls back 100%!
    let alloc_oom = make_allocator(&BITMAP, &META, &HINTS, 75);
    let mut services_oom = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc_oom,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    assert_eq!(
        construct_address_space(
            &req,
            &mut services_oom,
            &mut cspace,
            None,
            |_, _| Err(CapError::InvalidGrantSpec)
        )
        .err(),
        Some(MemError::OutOfFrames)
    );
    assert_eq!(alloc_oom.free_frame_count(), 75, "0 leaks after >64 frame OOM rollback");
    assert_eq!(services_oom.mapper.active_roots(), 0);
    assert_eq!(services_oom.mapper.staging_shootdowns(), 0);
    assert!(cspace.is_empty());

    // 2. Exact 81 frames: succeeds and destroys cleanly with 0 leaks!
    let alloc_ok = make_allocator(&BITMAP, &META, &HINTS, 81);
    let mut services_ok = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc_ok,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    let pm_ok = construct_address_space(
        &req,
        &mut services_ok,
        &mut cspace,
        None,
        |_, _| Err(CapError::InvalidGrantSpec),
    )
    .expect("81-frame construction succeeds without fixed staging cap");
    assert_eq!(alloc_ok.free_frame_count(), 0);

    reclaim_published_memory(pm_ok, services_ok.mapper, &alloc_ok, services_ok.domains);
    assert_eq!(alloc_ok.free_frame_count(), 81);
    assert_eq!(services_ok.mapper.staging_shootdowns(), 0);
    cspace.drain_all(services_ok.reclaimer);
}

#[test]
fn pie_load_bias_relro_and_stackless_rehydration_roundtrip() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 32] = [const { FrameMeta::free() }; 32];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_allocator(&BITMAP, &META, &HINTS, 32);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut reclaimer = TestReclaimer;
    let mut mapper = SoftwarePageMapper::<32, 32>::new();

    let p = pid(50);
    let e1 = Epoch::INITIAL;
    let abi = ProgramAbi::halos_native_stackless(128, 0, TEST_SCHEMA_HASH);
    let (mut manifest1, image) = build_relro_stackless_fixture(p, e1, abi);
    manifest1.load_bias = 0x0001_0000;

    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: MAX_REGIONS as u32,
        poll_quota_tsc: 0,
    };
    let req1 = ConstructRequest {
        pid: p,
        epoch: e1,
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &manifest1,
        budget,
        image_bytes: &image,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    let mut cspace1 = CSpace::new();

    let mut pm1 = construct_address_space(
        &req1,
        &mut services,
        &mut cspace1,
        None,
        |_, _| Err(CapError::InvalidGrantSpec),
    )
    .unwrap();
    let ExecState::Stackless(meta1) = pm1.exec else {
        panic!("expected Stackless");
    };
    assert_eq!(meta1.poll_entry, VirtAddr(0x0041_1010));
    assert_eq!(meta1.schema_hash, TEST_SCHEMA_HASH);
    assert_eq!(meta1.frame_bytes, 128);

    // Check cross-page Relative64 relocation inside biased RelRo: B + A = 0x10000 + 0x401010!
    let mut cross_val = [0u8; 8];
    read_virt_bytes(
        services.mapper,
        &pm1.space.root,
        0x0040_3FFC + 0x0001_0000,
        &mut cross_val,
    )
    .unwrap();
    assert_eq!(u64::from_le_bytes(cross_val), 0x0041_1010);

    // Update Ring-0 authoritative FrameMeta.resume_state (as PollPark does) and write payload bytes,
    // capture into canonical 56B CapturedFrameHeader + 128B payload, destroy e1, and rehydrate into e2!
    pm1.frame_meta_mut().unwrap().resume_state = 9;
    write_virt_bytes(
        services.mapper,
        &pm1.space.root,
        meta1.frame_va.as_usize() as u64,
        b"CONTINUATION-OK!",
    )
    .unwrap();

    let mut captured = [0u8; CAPTURED_FRAME_HEADER_SIZE + 128];
    let n = pm1.capture_frame(services.mapper, &mut captured).unwrap();
    assert_eq!(n, CAPTURED_FRAME_HEADER_SIZE + 128);
    let cap_hdr = CapturedFrameHeader::from_le_bytes(
        captured[..CAPTURED_FRAME_HEADER_SIZE].try_into().unwrap(),
    )
    .expect("valid CapturedFrameHeader");
    assert_eq!(cap_hdr.prior_epoch, e1);
    assert_eq!(cap_hdr.resume_state, 9);
    assert_eq!(cap_hdr.frame_bytes, 128);
    assert_eq!(cap_hdr.schema_hash, TEST_SCHEMA_HASH);

    reclaim_published_memory(pm1, services.mapper, &alloc, services.domains);
    let e2 = e1.checked_next().unwrap();
    cspace1.drain_all(services.reclaimer);

    // Rehydration with mismatched schema_hash MUST fail closed with FrameSchemaMismatch -> SchemaMismatch!
    let wrong_abi = ProgramAbi::halos_native_stackless(128, 0, [0x99; 32]);
    let (mut manifest_bad, _) = build_relro_stackless_fixture(p, e2, wrong_abi);
    manifest_bad.load_bias = 0x0002_0000;
    let req_bad = ConstructRequest {
        pid: p,
        epoch: e2,
        manifest: &manifest_bad,
        synth_va_base: DEFAULT_SYNTH_VA_BASE + 0x0100_0000,
        rehydrated_from_epoch: Some(e1),
        ..req1
    };
    let mut cspace_bad = CSpace::new();
    let mismatch_err = construct_address_space_with_rehydration(
        &req_bad,
        Some(&captured),
        &mut services,
        &mut cspace_bad,
        None,
        |_, _| Err(CapError::InvalidGrantSpec),
    )
    .unwrap_err();
    assert_eq!(mismatch_err, MemError::FrameSchemaMismatch);
    assert_eq!(
        mismatch_err.to_syscall_status(),
        SyscallStatus::SchemaMismatch
    );
    assert_eq!(alloc.free_frame_count(), 32);

    let (mut manifest2, _) = build_relro_stackless_fixture(p, e2, abi);
    manifest2.load_bias = 0x0002_0000;
    let req2 = ConstructRequest {
        pid: p,
        epoch: e2,
        manifest: &manifest2,
        synth_va_base: DEFAULT_SYNTH_VA_BASE + 0x0100_0000,
        rehydrated_from_epoch: Some(e1),
        ..req1
    };
    let mut cspace2 = CSpace::new();
    let pm2 = construct_address_space_with_rehydration(
        &req2,
        Some(&captured),
        &mut services,
        &mut cspace2,
        None,
        |_, _| Err(CapError::InvalidGrantSpec),
    )
    .expect("rehydration succeeds");
    let ExecState::Stackless(meta2) = pm2.exec else {
        panic!("expected Stackless");
    };

    let sr2 = read_start_record(services.mapper, &pm2.space.root, pm2.heap_range.start).unwrap();
    assert_eq!(sr2.rehydrated_from_epoch, e1.get());

    assert_eq!(meta2.resume_state, 9);
    assert_eq!(meta2.frame_bytes, 128);
    assert_eq!(meta2.arena_bump_off, 0);
    assert_eq!(meta2.poll_entry, VirtAddr(0x0042_1010));
    assert_eq!(meta2.schema_hash, TEST_SCHEMA_HASH);

    let mut payload2 = [0u8; 16];
    read_virt_bytes(
        services.mapper,
        &pm2.space.root,
        meta2.frame_va.as_usize() as u64,
        &mut payload2,
    )
    .unwrap();
    assert_eq!(&payload2, b"CONTINUATION-OK!");

    reclaim_published_memory(pm2, services.mapper, &alloc, services.domains);
    assert_eq!(alloc.free_frame_count(), 32);
    cspace2.drain_all(services.reclaimer);
}

#[test]
fn mf1_detach_region_reuses_slots_enforces_max_regions_and_never_leaks_chain() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 32] = [const { FrameMeta::free() }; 32];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_allocator(&BITMAP, &META, &HINTS, 32);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut reclaimer = TestReclaimer;
    let mut mapper = SoftwarePageMapper::<32, 64>::new();

    let p = pid(61);
    let e = Epoch::INITIAL;
    let abi = ProgramAbi::halos_native_stackless(128, 0, TEST_SCHEMA_HASH);
    let (manifest, image) = build_relro_stackless_fixture(p, e, abi);
    // 4 manifest segments + 1 HEAP = 5 regions; set max_regions = 6 so only 1 extra slot fits!
    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: 6,
        poll_quota_tsc: 0,
    };
    let req = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    let mut cspace = CSpace::new();
    let mut pm = construct_address_space(&req, &mut services, &mut cspace, None, |_, _| {
        Err(CapError::InvalidGrantSpec)
    })
    .unwrap();

    assert_eq!(pm.max_regions(), 6);
    assert_eq!(pm.region_count(), 5);
    let free_after_construct = alloc.free_frame_count();
    let bdf = halos_abi::PciBdf::new(0, 0, 4, 0).unwrap();

    // Run 40 (> MAX_REGIONS = 32) sequential attach + detach DMA cycles reusing slot 5!
    for cycle in 0..40usize {
        let range = pm.reserve_non_overlapping(FRAME_SIZE).expect("VA available");
        let f = alloc.alloc_frame_from(0, FrameState::DmaPinned).unwrap();
        let fid = f.id();
        let mut chain = halos_kmem::OwnedFrameChain::empty(FrameState::DmaPinned);
        alloc.link_frame_chain(&mut chain, f, p.get() as u32);
        services
            .mapper
            .map_published_page(
                &mut pm.space.root,
                range.start,
                fid,
                Protection::ReadWrite,
                CacheMode::WriteBack,
            )
            .unwrap();
        let reg = Region::new_dma_pinned(
            RegionId(0),
            e,
            range,
            bdf,
            halos_abi::IoVa(fid.byte_addr()),
            halos_abi::DmaPerm::Bidirectional,
            chain,
        );
        let rid = pm
            .attach_region(reg)
            .expect("vacant slot reuse must succeed across > MAX_REGIONS cycles");
        assert_eq!(pm.region_count(), 6);
        assert_eq!(pm.space.mapped_count(), 6);

        // Second attach while at max_regions == 6 MUST fail with RegionLimitExceeded
        // AND return the Region with its OwnedFrameChain intact (zero leaks)!
        if cycle == 0 {
            let extra_range = pm.reserve_non_overlapping(FRAME_SIZE).unwrap();
            let f2 = alloc.alloc_frame_from(0, FrameState::DmaPinned).unwrap();
            let mut chain2 = halos_kmem::OwnedFrameChain::empty(FrameState::DmaPinned);
            alloc.link_frame_chain(&mut chain2, f2, p.get() as u32);
            let extra_reg = Region::new_dma_pinned(
                RegionId(0),
                e,
                extra_range,
                bdf,
                halos_abi::IoVa(0x2000),
                halos_abi::DmaPerm::Bidirectional,
                chain2,
            );
            let (err, mut returned_reg) = pm.attach_region(extra_reg).unwrap_err();
            assert_eq!(err, MemError::RegionLimitExceeded);
            let mut returned_chain = returned_reg.take_frames().expect("chain returned intact");
            alloc.transition_frame_chain_state(
                &mut returned_chain,
                FrameState::DmaPinned,
                FrameState::UserRam,
            );
            alloc.free_frame_chain(returned_chain, FrameState::UserRam);
        }

        // Detach removes BOTH regions[rid] and space.mapped_ranges entry.
        let mut detached = pm.detach_region(rid).expect("detach returns region");
        assert_eq!(pm.region_count(), 5);
        assert_eq!(pm.space.mapped_count(), 5);
        assert!(pm.find_region(rid).is_none());
        let _ = services
            .mapper
            .unmap_published_range(&mut pm.space.root, detached.pages);
        let mut c = detached.take_frames().expect("detached chain present");
        alloc.transition_frame_chain_state(&mut c, FrameState::DmaPinned, FrameState::UserRam);
        alloc.free_frame_chain(c, FrameState::UserRam);
        assert_eq!(alloc.free_frame_count(), free_after_construct);
    }

    reclaim_published_memory(pm, services.mapper, &alloc, services.domains);
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(services.domains.used_memory_frames(root_dom).unwrap(), 0);
    cspace.drain_all(services.reclaimer);
}

/// Lightweight `#![no_std]` mapper for large-frame budget tests (`> 512` frames)
/// without putting a multi-MiB frame byte backing array on the test thread stack.
struct BudgetTestStagingRoot {
    mapped: usize,
    first_heap_va: Option<VirtAddr>,
    first_heap_frame: Option<PhysFrameId>,
    text_va: Option<VirtAddr>,
}

struct BudgetTestPublishedRoot {
    _mapped: usize,
}

struct BudgetTestMapper {
    active_roots: usize,
    staging_shootdowns: usize,
    pt_per_root: u32,
}

impl PageMapper for BudgetTestMapper {
    type StagingRoot = BudgetTestStagingRoot;
    type PublishedRoot = BudgetTestPublishedRoot;

    fn create_staging_root(&mut self) -> Result<Self::StagingRoot, MemError> {
        self.active_roots += 1;
        Ok(BudgetTestStagingRoot {
            mapped: 0,
            first_heap_va: None,
            first_heap_frame: None,
            text_va: None,
        })
    }

    fn map_staging_page(
        &mut self,
        root: &mut Self::StagingRoot,
        virt: VirtAddr,
        frame: PhysFrameId,
        prot: Protection,
        _cache: CacheMode,
    ) -> Result<(), MemError> {
        if prot == Protection::None {
            return Err(MemError::InvalidProtection);
        }
        if prot == Protection::ReadExecute && root.text_va.is_none() {
            root.text_va = Some(virt);
        } else if prot == Protection::ReadWrite && root.first_heap_va.is_none() {
            root.first_heap_va = Some(virt);
            root.first_heap_frame = Some(frame);
        }
        root.mapped += 1;
        Ok(())
    }

    fn lookup_staging(
        &self,
        root: &Self::StagingRoot,
        virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)> {
        if root.first_heap_va == Some(virt) {
            return Some((root.first_heap_frame?, Protection::ReadWrite));
        }
        if root.text_va == Some(virt) {
            return Some((PhysFrameId(0), Protection::ReadExecute));
        }
        Some((PhysFrameId(0), Protection::ReadWrite))
    }

    fn destroy_staging_root(&mut self, _root: Self::StagingRoot) {
        self.active_roots = self.active_roots.saturating_sub(1);
    }

    fn publish_root(
        &mut self,
        staging: Self::StagingRoot,
    ) -> Result<Self::PublishedRoot, (MemError, Self::StagingRoot)> {
        Ok(BudgetTestPublishedRoot {
            _mapped: staging.mapped,
        })
    }

    fn map_published_page(
        &mut self,
        _root: &mut Self::PublishedRoot,
        _virt: VirtAddr,
        _frame: PhysFrameId,
        prot: Protection,
        _cache: CacheMode,
    ) -> Result<(), MemError> {
        if prot == Protection::None {
            return Err(MemError::InvalidProtection);
        }
        Ok(())
    }

    fn unmap_published_range(
        &mut self,
        _root: &mut Self::PublishedRoot,
        _range: PageRange,
    ) -> Result<u32, MemError> {
        Ok(0)
    }

    fn lookup_published(
        &self,
        _root: &Self::PublishedRoot,
        _virt: VirtAddr,
    ) -> Option<(PhysFrameId, Protection)> {
        Some((PhysFrameId(0), Protection::ReadWrite))
    }

    fn destroy_published_root(&mut self, _root: Self::PublishedRoot) {
        self.active_roots = self.active_roots.saturating_sub(1);
    }

    fn write_frame(
        &mut self,
        _frame: PhysFrameId,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemError> {
        if offset.checked_add(data.len()).is_none_or(|e| e > FRAME_SIZE) {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        Ok(())
    }

    fn zero_frame(&mut self, _frame: PhysFrameId) -> Result<(), MemError> {
        Ok(())
    }

    fn read_frame(
        &self,
        _frame: PhysFrameId,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(), MemError> {
        if offset.checked_add(out.len()).is_none_or(|e| e > FRAME_SIZE) {
            return Err(MemError::FrameOffsetOutOfBounds);
        }
        out.fill(0);
        Ok(())
    }

    fn staging_root_frame_count(&self, _root: &Self::StagingRoot) -> u32 {
        self.pt_per_root
    }

    fn pt_frames_for_staging_page(&self, _root: &Self::StagingRoot, _virt: VirtAddr) -> u32 {
        0
    }

    fn published_root_frame_count(&self, _root: &Self::PublishedRoot) -> u32 {
        self.pt_per_root
    }

    fn pt_frames_for_published_page(&self, _root: &Self::PublishedRoot, _virt: VirtAddr) -> u32 {
        0
    }
}

#[test]
fn mf4_domain_policy_max_memory_frames_enforced_with_zero_leaks() {
    // BERTH_ZERO_PRIVILEGE has max_memory_frames == 512.
    // Requesting a 512-frame arena + 1 .text frame + 1 root PT frame = 514 frames > 512
    // MUST fail closed with CapError::MemoryBudgetExceeded (SyscallStatus::OutOfMemory)
    // and 0 leaked frames!
    static BITMAP: [AtomicU64; 10] = [const { AtomicU64::new(0) }; 10];
    static META: [FrameMeta; 600] = [const { FrameMeta::free() }; 600];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_allocator(&BITMAP, &META, &HINTS, 600);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let berth_dom = domains
        .create_child(root_dom, dom(2), DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();
    assert_eq!(domains.policy_of(berth_dom).unwrap().max_memory_frames, 512);

    let mut reclaimer = TestReclaimer;
    let mut mapper = BudgetTestMapper {
        active_roots: 0,
        staging_shootdowns: 0,
        pt_per_root: 1,
    };
    let mut cspace = CSpace::new();

    let p = pid(62);
    let e = Epoch::INITIAL;
    let mut manifest = ManifestBuf::new(
        p,
        e,
        ProgramAbi::halos_native_stackless(128, 0, TEST_SCHEMA_HASH),
        0x0040_1000,
    );
    manifest.set_cspace_layout(&CSpaceLayout::heap_only());
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 16,
            mem_size: FRAME_SIZE as u64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    let image = [0x90u8; 64];

    // 511 frames arena + 1 frame .text + 1 root PT frame = 513 frames > 512 ceiling!
    let over_budget = ResourceBudget {
        arena_bytes: (511 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: 16,
        poll_quota_tsc: 0,
    };
    let req_over = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: berth_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget: over_budget,
        image_bytes: &image,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    let err = construct_address_space(
        &req_over,
        &mut services,
        &mut cspace,
        None,
        |_, _| Err(CapError::InvalidGrantSpec),
    )
    .err()
    .unwrap();
    assert_eq!(err, MemError::Cap(CapError::MemoryBudgetExceeded));
    assert_eq!(err.to_syscall_status(), halos_abi::SyscallStatus::OutOfMemory);
    assert_eq!(alloc.free_frame_count(), 600, "0 leaked frames on budget rejection");
    assert_eq!(services.domains.used_memory_frames(berth_dom).unwrap(), 0);
    assert_eq!(services.mapper.active_roots, 0);
    assert_eq!(services.mapper.staging_shootdowns, 0);
    assert!(cspace.is_empty());

    // Exact fit: 510 frames arena + 1 frame .text + 1 root PT frame = 512 frames <= 512 -> succeeds!
    let exact_budget = ResourceBudget {
        arena_bytes: (510 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: 16,
        poll_quota_tsc: 0,
    };
    let req_ok = ConstructRequest {
        budget: exact_budget,
        ..req_over
    };
    let pm_ok = construct_address_space(&req_ok, &mut services, &mut cspace, None, |_, _| {
        Err(CapError::InvalidGrantSpec)
    })
    .expect("exact 512 frames (511 RAM + 1 PT) fits BERTH_ZERO_PRIVILEGE");
    assert_eq!(services.domains.used_memory_frames(berth_dom).unwrap(), 512);
    assert_eq!(alloc.free_frame_count(), 600 - 511);

    reclaim_published_memory(pm_ok, services.mapper, &alloc, services.domains);
    assert_eq!(services.domains.used_memory_frames(berth_dom).unwrap(), 0);
    assert_eq!(alloc.free_frame_count(), 600);
    assert_eq!(services.mapper.active_roots, 0);
    assert_eq!(services.mapper.staging_shootdowns, 0);
    cspace.drain_all(services.reclaimer);
}

#[test]
fn mf5_rollback_atomic_construct_leaves_caller_and_target_cspace_untouched() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 16] = [const { FrameMeta::free() }; 16];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_allocator(&BITMAP, &META, &HINTS, 4); // Deliberately OOM (< 8 needed)
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let child_dom = domains
        .create_child(root_dom, dom(2), DomainPolicy::BERTH_ZERO_PRIVILEGE)
        .unwrap();
    let ep_minter = TableMinter::<EndpointTag>::new();
    let mut reclaimer = TestReclaimer;
    let mut mapper = SoftwarePageMapper::<16, 32>::new();

    // Caller holds a movable Endpoint capability in slot 3.
    let mut caller_cspace = CSpace::new();
    let ep_handle = ep_minter.mint(1, Epoch::INITIAL);
    caller_cspace
        .install_at(
            &domains,
            root_dom,
            CapSlot(3),
            CSpaceSlotEntry::new(
                root_dom,
                KernelCap::Endpoint {
                    ep: ep_handle,
                    rights: EpRights::SendRecv,
                },
            ),
            &mut reclaimer,
        )
        .unwrap();

    let p = pid(63);
    let e = Epoch::INITIAL;
    let (mut manifest, image) = build_relro_stackless_fixture(
        p,
        e,
        ProgramAbi::halos_native_stackless(128, 0, TEST_SCHEMA_HASH),
    );
    let layout_mf5 = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(1, ExpectedCapKind::EndpointSend, 0, SLOT_FLAG_OPTIONAL),
    ])
    .unwrap();
    manifest.set_cspace_layout(&layout_mf5);
    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
        stack_bytes: 0,
        max_regions: 16,
        poll_quota_tsc: 0,
    };
    let muts = [SlotMutation {
        target_slot: CapSlot(1),
        op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
            caller_slot: CapSlot(3),
            move_from_caller: true,
            attenuate_rights: halos_abi::RightsAttenuation::Endpoint(EpRights::Send),
        }),
    }];
    let req = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: child_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_mutations: &muts,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };

    // Case 1: OOM during memory staging -> NEITHER caller_cspace NOR target_cspace (incl. slot 0) mutated!
    let mut target_cspace = CSpace::new();
    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    assert_eq!(
        construct_address_space(
            &req,
            &mut services,
            &mut target_cspace,
            Some(&mut caller_cspace),
            |_, _| Err(CapError::InvalidGrantSpec),
        )
        .err(),
        Some(MemError::OutOfFrames)
    );
    assert!(target_cspace.is_empty(), "target_cspace (incl. CapSlot(0)) must stay untouched on OOM");
    assert!(
        caller_cspace.get_live(services.domains, CapSlot(3)).is_ok(),
        "caller_cspace moved slot MUST stay intact on OOM"
    );
    assert_eq!(alloc.free_frame_count(), 4);
    assert_eq!(services.domains.used_memory_frames(child_dom).unwrap(), 0);

    // Case 2: Revoked grant_domain -> fails upfront before mutating either CSpace!
    let revocable_dom = services
        .domains
        .create_child(root_dom, dom(3), DomainPolicy::LOGIC_SANDBOX)
        .unwrap();
    let mut revoked_out = [None; halos_cap::MAX_DOMAINS];
    services
        .domains
        .revoke_subtree(revocable_dom, &mut revoked_out)
        .unwrap();
    let req_revoked = ConstructRequest {
        grant_domain: revocable_dom,
        ..req
    };
    assert_eq!(
        construct_address_space(
            &req_revoked,
            &mut services,
            &mut target_cspace,
            Some(&mut caller_cspace),
            |_, _| Err(CapError::InvalidGrantSpec),
        )
        .err(),
        Some(MemError::Cap(CapError::DomainRevoked))
    );
    assert!(target_cspace.is_empty());
    assert!(caller_cspace.get_live(services.domains, CapSlot(3)).is_ok());

    caller_cspace.drain_all(services.reclaimer);
}

#[test]
fn publish_root_failure_preserves_caller_moved_cap_and_target_cspace_retryable() {
    use halos_abi::RightsAttenuation;
    use halos_cap::OwnedDeviceGrant;
    use halos_mem::AddressSpace;

    #[derive(Default)]
    struct DeviceCountingReclaimer {
        reclaimed_devices: usize,
    }
    impl CapReclaimer for DeviceCountingReclaimer {
        fn reclaim_device_io(
            &mut self,
            _bdf: PciBdf,
            _iommu_domain: DomainId,
            _grant_epoch: Epoch,
            _rights: IoClass,
        ) {
            self.reclaimed_devices += 1;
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

    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 16] = [const { FrameMeta::free() }; 16];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_allocator(&BITMAP, &META, &HINTS, 16);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let child_dom = domains
        .create_child(root_dom, dom(2), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut reclaimer = DeviceCountingReclaimer::default();
    let mut mapper: SoftwarePageMapper<16, 16> = SoftwarePageMapper::new();

    // Linear AddressSpace::new returns `(MemError, R)` intact on invalid bounds!
    let linear_root = mapper.create_staging_root().unwrap();
    let (bounds_err, returned_root) = AddressSpace::new(linear_root, 0, FRAME_SIZE).unwrap_err();
    assert_eq!(bounds_err, MemError::InvalidAddressSpaceBounds);
    mapper.destroy_staging_root(returned_root);
    assert_eq!(mapper.active_roots(), 0);

    // Caller holds a linear DeviceIo grant in CapSlot(3) that will be MOVED to target CapSlot(2).
    let bdf = PciBdf::new(0, 2, 0, 0).unwrap();
    let mut caller_cspace = CSpace::new();
    caller_cspace
        .install_at(
            &domains,
            root_dom,
            CapSlot(3),
            CSpaceSlotEntry::new(
                root_dom,
                KernelCap::DeviceIo {
                    grant: OwnedDeviceGrant::mint(bdf, dom(2), Epoch::INITIAL),
                    rights: IoClass::MMIO,
                },
            ),
            &mut reclaimer,
        )
        .unwrap();

    let p = pid(9);
    let e = epoch(1);
    let image = [0x90u8; 64];
    let mut manifest = ManifestBuf::new(
        p,
        e,
        ProgramAbi::halos_native_stackless(128, 0, TEST_SCHEMA_HASH),
        0x0040_1000,
    );
    let dev_layout = CSpaceLayout::from_validated_slice(&[
        CSpaceSlotSpec::SELF_HEAP,
        CSpaceSlotSpec::new(2, ExpectedCapKind::DeviceIo, IoClass::MMIO.bits(), 0),
    ])
    .unwrap();
    manifest.set_cspace_layout(&dev_layout);
    manifest
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    let muts = [SlotMutation {
        target_slot: CapSlot(2),
        op: SlotOp::Replace(CapGrantSpec::DelegateFromCaller {
            caller_slot: CapSlot(3),
            move_from_caller: true,
            attenuate_rights: RightsAttenuation::Keep,
        }),
    }];
    let req = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: child_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget: ResourceBudget {
            arena_bytes: (2 * FRAME_SIZE) as u64,
            stack_bytes: 0,
            max_regions: MAX_REGIONS as u32,
            poll_quota_tsc: 0,
        },
        image_bytes: &image,
        install_mutations: &muts,
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };

    // Inject publish_root failure: must rollback staging (0 IPIs, 0 frame leaks) AND
    // leave caller_cspace[3] intact + target_cspace[0] empty so construction is retryable!
    mapper.fail_next_publish();
    let mut target_cspace = CSpace::new();
    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    assert_eq!(
        construct_address_space(
            &req,
            &mut services,
            &mut target_cspace,
            Some(&mut caller_cspace),
            |_, _| Err(CapError::InvalidGrantSpec),
        )
        .err(),
        Some(MemError::MapperCapacityExceeded)
    );
    assert!(
        target_cspace.get_raw(CAP_SLOT_HEAP).is_err() && target_cspace.is_empty(),
        "target_cspace[CapSlot(0)] MUST stay empty on publish_root failure"
    );
    assert!(
        caller_cspace.get_live(services.domains, CapSlot(3)).is_ok(),
        "caller_cspace moved linear DeviceIo cap MUST stay intact on publish_root failure"
    );
    assert_eq!(services.reclaimer.reclaimed_devices, 0);
    assert_eq!(alloc.free_frame_count(), 16);
    assert_eq!(services.domains.used_memory_frames(child_dom).unwrap(), 0);
    assert_eq!(services.mapper.active_roots(), 0);
    assert_eq!(services.mapper.published_shootdowns(), 0);

    // Retry immediately with the exact same request & CSpaces -> succeeds cleanly!
    let pm = construct_address_space(
        &req,
        &mut services,
        &mut target_cspace,
        Some(&mut caller_cspace),
        |_, _| Err(CapError::InvalidGrantSpec),
    )
    .expect("retry after publish_root failure MUST succeed");
    assert!(target_cspace.get_raw(CAP_SLOT_HEAP).is_ok());
    assert!(target_cspace.get_raw(CapSlot(2)).is_ok());
    assert!(caller_cspace.get_raw(CapSlot(3)).is_err());

    reclaim_published_memory(pm, services.mapper, &alloc, services.domains);
    target_cspace.drain_all(services.reclaimer);
    caller_cspace.drain_all(services.reclaimer);
    assert_eq!(services.reclaimer.reclaimed_devices, 1);
    assert_eq!(alloc.free_frame_count(), 16);
}
