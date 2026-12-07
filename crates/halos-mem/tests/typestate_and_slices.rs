//! Comprehensive HALOS v0.6-M2 tests for `halos-mem` (`QA-011`, `QA-012`, `QA-013`):
//! - Linear `StagingRoot` -> `PublishedRoot` typestate: 0 IPIs on construction &
//!   rollback (incl. `publish_root` failure), <= 1 targeted batched shootdown IPI
//!   strictly to `ever_loaded_cpus \ {local_cpu}` on teardown, unconditional
//!   release-mode panic on `active_cpus != 0`, and strict teardown ordering
//!   (`destroy_published_root` BEFORE freeing `UserRam` frames!).
//! - Non-contiguous `ValidatedUserSlice` / `ValidatedUserSliceMut` / `ParkedUserSliceMut`:
//!   cross-page scatter-gather copy across non-contiguous frames (up to 64 KiB +
//!   straddle across 17 pages), `copy_user_to_user`, `MmioBar`/`Guard`/`DmaPinned`/
//!   `IoQueuePool`/`TopologyState`/cross-region-gap/overlapping-output rejection,
//!   and `len == 0` cleanliness (`0x0`, `0x1` allowed; `MmioBar`/`Guard` rejected).
//! - Option B `CorePollStack` invariants: stackless processes synthesize zero
//!   per-process stack regions (`PML4[255] == 0` at rest).
//! - 64 concurrent `ProcessMemory` slots (`MAX_PROCESS_MEMORY_SLOTS = 64`) with 0 leaks.

#![no_std]
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use halos_abi::cap::CSpaceLayout;
use halos_abi::privileged::{ManifestBuf, ProgramAbi, Segment, SegmentPerms, StackRequest};
use halos_abi::{
    DmaPerm, DomainId, DomainPolicy, Epoch, FRAME_SIZE, IoClass, IoVa, MAX_REGIONS, MountRights,
    PageRange, PciBdf, ProcessId, Protection, RegionBacking, RegionId, ResourceBudget,
    SyscallStatus, TraceClass, TraceScope, VirtAddr, VolumeId,
};
use halos_cap::{
    CSpace, CapError, CapReclaimer, DomainTable, OwnedVfsMount, TraceSessionHandle, VfsMountHandle,
};
use halos_kmem::{FrameAllocator, FrameMeta, FrameState, OwnedFrameChain, PhysFrameId};
use halos_mem::{
    ActivePollStackFrames, CORE_POLL_GUARD_LOWER_VA, CORE_POLL_STACK_PAGES,
    CORE_POLL_STACK_TOP_VA, CORE_POLL_STACK_VA, CacheMode, ConstructRequest, ConstructServices,
    DEFAULT_SYNTH_VA_BASE, MAX_VALIDATED_SLICE_PAGES, MemError, PageMapper, Region,
    SoftwarePageMapper, USER_SPACE_VA_LIMIT, construct_address_space, copy_user_to_user,
    reclaim_published_memory, stage_address_space_standalone,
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

fn make_alloc<const WORDS: usize>(
    bitmap: &'static [AtomicU64; WORDS],
    meta: &'static [FrameMeta],
    hints: &'static [AtomicUsize; 1],
    frame_count: usize,
) -> FrameAllocator {
    for w in bitmap {
        w.store(0, Ordering::Relaxed);
    }
    hints[0].store(0, Ordering::Relaxed);
    for m in &meta[..frame_count] {
        m.next_frame
            .store(halos_kmem::FRAME_LIST_END, Ordering::Relaxed);
        m.owner_tag.store(0, Ordering::Relaxed);
        m.flags.store(0, Ordering::Relaxed);
        m.state.store(FrameState::Free as u8, Ordering::Relaxed);
    }
    let words = frame_count.div_ceil(64);
    FrameAllocator::new(&bitmap[..words], &meta[..frame_count], frame_count, hints)
}

fn minimal_stackless_manifest(p: ProcessId, e: Epoch) -> ManifestBuf {
    let mut m = ManifestBuf::new(
        p,
        e,
        ProgramAbi::halos_native_stackless(128, 0, [0x42; 32]),
        0x0040_1000,
    );
    m.set_cspace_layout(&CSpaceLayout::heap_only());
    m.push_segment(Segment {
        virt_addr: 0x0040_1000,
        file_size: 64,
        mem_size: 64,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    m
}

/// Auditing mapper proving `QA-011` Rule 2: `destroy_published_root` executes
/// STRICTLY BEFORE any `UserRam` frame is returned to `FrameAllocator`!
struct TeardownOrderMapper<'a, const F: usize, const M: usize> {
    inner: SoftwarePageMapper<F, M>,
    alloc: &'a FrameAllocator,
    free_frames_at_destroy_root: Option<usize>,
}

impl<const F: usize, const M: usize> PageMapper for TeardownOrderMapper<'_, F, M> {
    type StagingRoot = <SoftwarePageMapper<F, M> as PageMapper>::StagingRoot;
    type PublishedRoot = <SoftwarePageMapper<F, M> as PageMapper>::PublishedRoot;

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
        self.free_frames_at_destroy_root = Some(self.alloc.free_frame_count());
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

#[test]
fn staging_zero_ipis_publish_failure_rollback_and_one_batch_targeted_teardown() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 32] = [const { FrameMeta::free() }; 32];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_alloc(&BITMAP, &META, &HINTS, 32);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut reclaimer = NoopReclaimer;
    let mut mapper = TeardownOrderMapper::<32, 32> {
        inner: SoftwarePageMapper::new(),
        alloc: &alloc,
        free_frames_at_destroy_root: None,
    };
    let image = [0x90u8; 64];
    let p = pid(1);
    let e = Epoch::INITIAL;
    let manifest = minimal_stackless_manifest(p, e);
    let budget = ResourceBudget {
        arena_bytes: (2 * FRAME_SIZE) as u64,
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

    // 1. Failing `publish_root` linearly rolls back 100% of frames with 0 IPIs!
    mapper.inner.fail_next_publish();
    let mut cspace_fail = CSpace::new();
    let staged = stage_address_space_standalone(
        &req,
        None,
        (&mut mapper, &alloc, &mut domains),
        (&cspace_fail, None),
    )
    .expect("staging succeeds with 0 IPIs");
    assert_eq!(mapper.inner.staging_shootdowns(), 0);
    assert_eq!(mapper.inner.published_shootdowns(), 0);
    assert_eq!(
        staged
            .publish_into_memory(&mut mapper, &alloc, &mut domains)
            .unwrap_err(),
        MemError::MapperCapacityExceeded
    );
    assert_eq!(alloc.free_frame_count(), 32, "0 leaked frames on publish_root failure");
    assert_eq!(domains.used_memory_frames(root_dom).unwrap(), 0);
    assert_eq!(mapper.inner.active_roots(), 0);
    assert_eq!(mapper.inner.staging_shootdowns(), 0);
    assert_eq!(mapper.inner.published_shootdowns(), 0);
    cspace_fail.drain_all(&mut reclaimer);

    // 2. Normal construction executes 0 shootdown IPIs.
    let mut cspace = CSpace::new();
    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    let mut pm = construct_address_space(&req, &mut services, &mut cspace, None, |_, _| {
        Err(CapError::InvalidGrantSpec)
    })
    .unwrap();
    assert_eq!(services.mapper.inner.staging_shootdowns(), 0);
    assert_eq!(services.mapper.inner.published_shootdowns(), 0);
    assert_eq!(alloc.free_frame_count(), 32 - 3); // 1 .text + 2 HEAP

    // Simulate process running across CPUs 0, 1, 2, 3 and then leaving all CPUs.
    for cpu in 0..4u32 {
        pm.space.root.enter_cpu(cpu);
        pm.space.root.leave_cpu(cpu);
    }
    assert_eq!(pm.space.root.ever_loaded_cpus(), 0b1111);
    assert_eq!(pm.space.root.active_cpus(), 0);

    // Teardown on local_cpu = 0 fires EXACTLY 1 batched targeted shootdown IPI to {1, 2, 3}
    // AND executes `destroy_published_root` STRICTLY BEFORE any UserRam frame is freed!
    services.mapper.inner.set_local_cpu(0);
    reclaim_published_memory(pm, services.mapper, &alloc, services.domains);
    assert_eq!(
        services.mapper.free_frames_at_destroy_root,
        Some(32 - 3),
        "destroy_published_root MUST execute BEFORE UserRam frames are freed (QA-011)"
    );
    assert_eq!(services.mapper.inner.staging_shootdowns(), 0);
    assert_eq!(services.mapper.inner.published_shootdowns(), 1);
    assert_eq!(services.mapper.inner.local_tlb_flushes(), 1);
    assert_eq!(services.mapper.inner.last_shootdown_target_mask(), 0b1110);
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(services.domains.used_memory_frames(root_dom).unwrap(), 0);
    cspace.drain_all(services.reclaimer);
}

#[test]
#[should_panic(expected = "destroy_published_root called while active on CPUs")]
fn destroy_published_root_panics_when_active_cpus_non_zero() {
    let mut mapper = SoftwarePageMapper::<4, 4>::new();
    let staging = mapper.create_staging_root().unwrap();
    let mut published = mapper.publish_root(staging).unwrap();
    published.enter_cpu(2);
    // Unconditional release-mode assertion MUST fire!
    mapper.destroy_published_root(published);
}

#[test]
fn validated_user_slice_scatter_gather_64k_straddle_and_security_rejections() {
    // 64 physical frames: plenty for 2 processes with 64 KiB + straddle (17+ pages) each.
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 64] = [const { FrameMeta::free() }; 64];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_alloc(&BITMAP, &META, &HINTS, 64);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut reclaimer = NoopReclaimer;
    let mut mapper = SoftwarePageMapper::<64, 32>::new();

    // Interleave frame allocation before constructing sender & receiver so their
    // HEAP physical frames are guaranteed non-contiguous!
    let decoy1 = alloc.alloc_frame(FrameState::UserRam).unwrap();
    let decoy2 = alloc.alloc_frame(FrameState::UserRam).unwrap();

    let image = [0x90u8; 64];
    let p_src = pid(10);
    let p_dst = pid(11);
    let e = Epoch::INITIAL;

    let mut m_src = ManifestBuf::new(p_src, e, ProgramAbi::systemv_amd64(1), 0x0040_1000);
    m_src.stack = StackRequest {
        size: FRAME_SIZE as u64,
    };
    m_src
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    let mut m_dst = ManifestBuf::new(p_dst, e, ProgramAbi::systemv_amd64(1), 0x0040_1000);
    m_dst.stack = StackRequest {
        size: FRAME_SIZE as u64,
    };
    m_dst
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 64,
            mem_size: 64,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();

    // 18-page (72 KiB) HEAP per process so a misaligned 64 KiB slice straddles 17 pages!
    let budget = ResourceBudget {
        arena_bytes: (18 * FRAME_SIZE) as u64,
        stack_bytes: FRAME_SIZE as u64,
        max_regions: MAX_REGIONS as u32,
        poll_quota_tsc: 0,
    };
    let req_src = ConstructRequest {
        pid: p_src,
        epoch: e,
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &m_src,
        budget,
        image_bytes: &image,
        install_mutations: &[],
        allow_systemv_amd64: true,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let req_dst = ConstructRequest {
        pid: p_dst,
        manifest: &m_dst,
        ..req_src
    };

    let mut c_src = CSpace::new();
    let mut c_dst = CSpace::new();
    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    let mut pm_src =
        construct_address_space(&req_src, &mut services, &mut c_src, None, |_, _| {
            Err(CapError::InvalidGrantSpec)
        })
        .unwrap();
    // Free decoys between src and dst so dst's frames reuse holes (non-contiguous!).
    alloc.free_frame(decoy1, FrameState::UserRam);
    alloc.free_frame(decoy2, FrameState::UserRam);
    let pm_dst = construct_address_space(&req_dst, &mut services, &mut c_dst, None, |_, _| {
        Err(CapError::InvalidGrantSpec)
    })
    .unwrap();

    let src_heap = pm_src.heap_range.start.as_usize();
    let dst_heap = pm_dst.heap_range.start.as_usize();
    let guard_va = pm_src.guard_region().unwrap().pages.start;

    // Attach MmioBar, DmaPinned, IoQueuePool, and TopologyState regions to p_src
    // and prove ALL are structurally rejected by ValidatedUserSlice!
    let bdf = PciBdf::new(0, 0, 5, 0).unwrap();
    let (mmio_va, dma_va, ioq_va, topo_va) = {
        let pm = &mut pm_src;
        let mmio_r = pm.reserve_non_overlapping(FRAME_SIZE).unwrap();
        services
            .mapper
            .map_published_page(
                &mut pm.space.root,
                mmio_r.start,
                PhysFrameId(60),
                Protection::ReadWrite,
                CacheMode::StrongUncacheable,
            )
            .unwrap();
        pm.attach_region(Region::new_mmio_bar(RegionId(0), e, mmio_r, bdf, 0))
            .unwrap();

        let dma_r = pm.reserve_non_overlapping(FRAME_SIZE).unwrap();
        let dma_f = alloc.alloc_frame(FrameState::DmaPinned).unwrap();
        let dma_fid = dma_f.id();
        let mut dma_chain = OwnedFrameChain::empty(FrameState::DmaPinned);
        alloc.link_frame_chain(&mut dma_chain, dma_f, 10);
        services
            .mapper
            .map_published_page(
                &mut pm.space.root,
                dma_r.start,
                dma_fid,
                Protection::ReadWrite,
                CacheMode::WriteBack,
            )
            .unwrap();
        pm.attach_region(Region::new_dma_pinned(
            RegionId(0),
            e,
            dma_r,
            bdf,
            IoVa(0x1_0000_0000),
            DmaPerm::Bidirectional,
            dma_chain,
        ))
        .unwrap();

        let ioq_r = pm.reserve_non_overlapping(FRAME_SIZE).unwrap();
        let ioq_f = alloc.alloc_frame(FrameState::IoQueuePool).unwrap();
        let ioq_fid = ioq_f.id();
        let mut ioq_chain = OwnedFrameChain::empty(FrameState::IoQueuePool);
        alloc.link_frame_chain(&mut ioq_chain, ioq_f, 10);
        services
            .mapper
            .map_published_page(
                &mut pm.space.root,
                ioq_r.start,
                ioq_fid,
                Protection::ReadWrite,
                CacheMode::WriteBack,
            )
            .unwrap();
        pm.attach_region(Region::new_io_queue_pool(
            RegionId(0),
            e,
            ioq_r,
            bdf,
            ioq_chain,
        ))
        .unwrap();

        let topo_r = pm.reserve_non_overlapping(FRAME_SIZE).unwrap();
        let topo_f = alloc.alloc_frame(FrameState::KernelStatic).unwrap();
        let topo_fid = topo_f.leak_static();
        services
            .mapper
            .map_published_page(
                &mut pm.space.root,
                topo_r.start,
                topo_fid,
                Protection::ReadWrite,
                CacheMode::WriteBack,
            )
            .unwrap();
        pm.attach_region(Region::new_topology_state(
            RegionId(0),
            e,
            topo_r,
            Protection::ReadWrite,
        ))
        .unwrap();

        (mmio_r.start, dma_r.start, ioq_r.start, topo_r.start)
    };

    // 1. Structural rejections on p_src.
    {
        let pm = &pm_src;
        for bad_va in [guard_va, mmio_va, dma_va, ioq_va, topo_va] {
            let err_r = pm.validate_user_read(services.mapper, bad_va, 16).unwrap_err();
            assert_eq!(err_r, MemError::NonRamSliceAccess);
            assert_eq!(err_r.to_syscall_status(), SyscallStatus::InvalidArgument);

            let err_w = pm.validate_user_write(services.mapper, bad_va, 16).unwrap_err();
            assert_eq!(err_w, MemError::NonRamSliceAccess);
        }

        // Write to ReadExecute `.text` rejected; read from `.text` allowed.
        assert!(pm.validate_user_read(services.mapper, VirtAddr(0x0040_1000), 16).is_ok());
        assert_eq!(
            pm.validate_user_write(services.mapper, VirtAddr(0x0040_1000), 16),
            Err(MemError::WriteToNonWritablePage(VirtAddr(0x0040_1000)))
        );

        // Cross-region gap / straddle past HEAP end rejected!
        let heap_end = pm.heap_range.end().as_usize();
        assert!(pm.validate_user_read(services.mapper, VirtAddr(heap_end - 8), 16).is_err());

        // Overflow and >= USER_SPACE_VA_LIMIT rejected.
        assert_eq!(
            pm.validate_user_read(services.mapper, VirtAddr(usize::MAX - 4), 16),
            Err(MemError::AddressOverflow)
        );
        assert_eq!(
            pm.validate_user_read(services.mapper, VirtAddr(USER_SPACE_VA_LIMIT), 16),
            Err(MemError::InvalidVirtualAddress(USER_SPACE_VA_LIMIT as u64))
        );

        // `len == 0` succeeds at 0x0, 0x1 (NonNull::dangling()), and valid RAM,
        // but STILL rejects MmioBar and Guard (`QA-013` rule 3)!
        let z0 = pm.validate_user_read(services.mapper, VirtAddr(0), 0).unwrap();
        assert_eq!(z0.chunk_count(), 0);
        assert!(z0.is_empty());
        let z1 = pm.validate_user_write(services.mapper, VirtAddr(1), 0).unwrap();
        assert_eq!(z1.chunk_count(), 0);
        assert_eq!(
            pm.validate_user_read(services.mapper, mmio_va, 0),
            Err(MemError::NonRamSliceAccess)
        );
        assert_eq!(
            pm.validate_user_write(services.mapper, guard_va, 0),
            Err(MemError::NonRamSliceAccess)
        );

        // Multi-output slice pair rejects overlap, accepts disjoint & zero-len!
        assert_eq!(
            pm.validate_user_write_pair(
                services.mapper,
                (VirtAddr(src_heap), 64),
                (VirtAddr(src_heap + 32), 64),
            ),
            Err(MemError::OverlappingUserSlices)
        );
        assert!(
            pm.validate_user_write_pair(
                services.mapper,
                (VirtAddr(src_heap), 64),
                (VirtAddr(src_heap + 64), 40),
            )
            .is_ok()
        );
    }

    // 2. Full 64 KiB misaligned cross-page scatter-gather copy (17 non-contiguous pages!)
    //    using `copy_from_slice` -> `copy_user_to_user` -> `copy_to_slice`!
    const BULK_LEN: usize = 65_536;
    let src_va = VirtAddr(src_heap + 137); // Misaligned -> spans 17 pages!
    let dst_va = VirtAddr(dst_heap + 2911); // Different misalignment -> 17 pages!

    // Populate sender's 64 KiB via `copy_from_kernel_with` (callback API!).
    {
        let dst_mut = pm_src
            .validate_user_write(services.mapper, src_va, BULK_LEN)
            .unwrap();
        assert_eq!(dst_mut.chunk_count(), 17);
        assert!(dst_mut.chunk_count() <= MAX_VALIDATED_SLICE_PAGES);

        // Write deterministic pattern page-chunk by page-chunk without 64 KiB stack array.
        let mut pattern_block = [0u8; 4096];
        for chunk_idx in 0..16usize {
            for (j, b) in pattern_block.iter_mut().enumerate() {
                *b = ((chunk_idx * 131 + j * 17) & 0xFF) as u8;
            }
            let sub_va = VirtAddr(src_va.as_usize() + chunk_idx * 4096);
            let sub_slice = pm_src
                .validate_user_write(services.mapper, sub_va, 4096)
                .unwrap();
            let written = sub_slice
                .copy_from_kernel_with(&pattern_block, MemError::FrameBufferTooSmall, |f, off, d| {
                    services.mapper.write_frame(f, off, d)
                })
                .unwrap();
            assert_eq!(written, 4096);
        }
    }

    // Perform direct cross-address-space `copy_user_to_user` (0 allocations, 0 CR3 switches)!
    {
        let src_slice = pm_src
            .validate_user_read(services.mapper, src_va, BULK_LEN)
            .unwrap();
        let dst_parked = pm_dst
            .validate_user_write(services.mapper, dst_va, BULK_LEN)
            .unwrap()
            .try_into_parked()
            .expect("persistent HEAP slice can park");
        assert_eq!(dst_parked.owner_pid(), p_dst);
        assert_eq!(dst_parked.owner_epoch(), e);

        let copied = copy_user_to_user(services.mapper, &src_slice, &dst_parked).unwrap();
        assert_eq!(copied, BULK_LEN);
    }

    // Verify every single byte of all 65,536 bytes in receiver via `copy_to_slice`!
    {
        let mut verify_block = [0u8; 4096];
        for chunk_idx in 0..16usize {
            let sub_va = VirtAddr(dst_va.as_usize() + chunk_idx * 4096);
            let sub_read = pm_dst
                .validate_user_read(services.mapper, sub_va, 4096)
                .unwrap();
            assert_eq!(sub_read.copy_to_slice(services.mapper, &mut verify_block).unwrap(), 4096);
            for (j, &b) in verify_block.iter().enumerate() {
                let expected = ((chunk_idx * 131 + j * 17) & 0xFF) as u8;
                assert_eq!(b, expected, "mismatch at block {chunk_idx} offset {j}");
            }
        }
    }

    // Unpin DMA & IoQueuePool chains cleanly before destroying p_src.
    {
        for reg in pm_src.regions_iter_mut() {
            match reg.backing {
                RegionBacking::DmaPinned { .. } => {
                    if let Some(chain) = reg.frames_mut() {
                        alloc.transition_frame_chain_state(
                            chain,
                            FrameState::DmaPinned,
                            FrameState::UserRam,
                        );
                    }
                }
                RegionBacking::IoQueuePool { .. } => {
                    if let Some(chain) = reg.frames_mut() {
                        alloc.transition_frame_chain_state(
                            chain,
                            FrameState::IoQueuePool,
                            FrameState::UserRam,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    reclaim_published_memory(pm_src, services.mapper, &alloc, services.domains);
    reclaim_published_memory(pm_dst, services.mapper, &alloc, services.domains);
    // 63 free frames + 1 permanent KernelStatic TopologyState frame preserved.
    assert_eq!(alloc.free_frame_count(), 63);
    c_src.drain_all(services.reclaimer);
    c_dst.drain_all(services.reclaimer);
}

#[test]
fn option_b_core_poll_stack_zero_per_process_stack_frames_active_slices_unparkable_and_64_procs() {
    // 1. Verify Option B `CorePollStack` (`QA-018` §4):
    //    - Stackless construction allocates 0 per-process stack/guard regions & 0 stack frames!
    //    - Active `CorePollStack` `[0x7F80_0000_1000..0x5000)` resolves via
    //      `validate_user_{read,write,write_pair}_with_poll_stack` ONLY when
    //      `poll_stack.is_some() && mem.is_stackless()`.
    //    - Lower guard (`0x7F80_0000_0000..0x1000`), upper guard (`>= 0x5000`),
    //      straddles, and `len == 0` in either guard page fail closed!
    //    - `try_into_parked()` rejects any `CorePollStack` slice with
    //      `MemError::CorePollStackCannotPark` (`SyscallStatus::InvalidArgument`)!
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 32] = [const { FrameMeta::free() }; 32];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_alloc(&BITMAP, &META, &HINTS, 32);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut reclaimer = NoopReclaimer;
    let mut mapper = SoftwarePageMapper::<32, 32>::new();
    let mut cspace = CSpace::new();

    let p = pid(77);
    let e = Epoch::INITIAL;
    let manifest = minimal_stackless_manifest(p, e);
    let image = [0x90u8; 64];

    // 1 .text + 1 HEAP = 2 regions, 3 frames total (0 stack regions, 0 stack frames!).
    let req = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget: ResourceBudget {
            arena_bytes: (2 * FRAME_SIZE) as u64,
            stack_bytes: 0,
            max_regions: 2,
            poll_quota_tsc: 0,
        },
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
    let pm = construct_address_space(&req, &mut services, &mut cspace, None, |_, _| {
        Err(CapError::InvalidGrantSpec)
    })
    .unwrap();
    assert_eq!(alloc.free_frame_count(), 32 - 3);
    assert_eq!(services.domains.used_memory_frames(root_dom).unwrap(), 3);
    assert_eq!(pm.region_count(), 2);
    assert!(pm.is_stackless());
    assert!(pm.stack_region().is_none());
    assert!(pm.guard_region().is_none());

    // Allocate 4 core-local poll-stack test frames (UserRam so the test can reclaim them cleanly).
    let owned_ps = [
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
        alloc.alloc_frame(FrameState::UserRam).unwrap(),
    ];
    let active_ps = ActivePollStackFrames {
        frames: [
            owned_ps[0].id(),
            owned_ps[1].id(),
            owned_ps[2].id(),
            owned_ps[3].id(),
        ],
    };
    assert_eq!(CORE_POLL_STACK_PAGES, 4);

    // Without active poll stack (`None`), PML4[255] fails closed!
    let ps_va = VirtAddr(CORE_POLL_STACK_VA + FRAME_SIZE - 16);
    assert_eq!(
        pm.validate_user_write(services.mapper, ps_va, 64),
        Err(MemError::InvalidVirtualAddress(ps_va.as_usize() as u64))
    );

    // With active poll stack, cross-page write/read inside [CORE_POLL_STACK_VA, TOP) succeeds!
    let ps_slice = pm
        .validate_user_write_with_poll_stack(services.mapper, ps_va, 64, Some(&active_ps))
        .expect("active CorePollStack write validates");
    assert!(ps_slice.is_from_poll_stack());
    assert_eq!(ps_slice.chunk_count(), 2);
    assert_eq!(ps_slice.chunks()[0].frame, active_ps.frames[0]);
    assert_eq!(ps_slice.chunks()[1].frame, active_ps.frames[1]);
    ps_slice
        .copy_from_slice(services.mapper, &[0x5Au8; 64])
        .unwrap();

    let mut back = [0u8; 64];
    pm.validate_user_read_with_poll_stack(services.mapper, ps_va, 64, Some(&active_ps))
        .expect("active CorePollStack read validates")
        .copy_to_slice(services.mapper, &mut back)
        .unwrap();
    assert_eq!(back, [0x5Au8; 64]);

    // Parking a CorePollStack slice MUST fail closed with CorePollStackCannotPark!
    let err_park = ps_slice.try_into_parked().unwrap_err();
    assert_eq!(err_park, MemError::CorePollStackCannotPark);
    assert_eq!(err_park.to_syscall_status(), SyscallStatus::InvalidArgument);

    // Lower guard, upper guard, straddles, and `len == 0` in either guard page fail closed!
    let lower_guard = VirtAddr(CORE_POLL_GUARD_LOWER_VA);
    let upper_guard = VirtAddr(CORE_POLL_STACK_TOP_VA);
    assert!(matches!(
        pm.validate_user_read_with_poll_stack(services.mapper, lower_guard, 8, Some(&active_ps)),
        Err(MemError::InvalidVirtualAddress(_))
    ));
    assert!(matches!(
        pm.validate_user_read_with_poll_stack(services.mapper, lower_guard, 0, Some(&active_ps)),
        Err(MemError::InvalidVirtualAddress(_))
    ));
    assert!(matches!(
        pm.validate_user_read_with_poll_stack(services.mapper, upper_guard, 8, Some(&active_ps)),
        Err(MemError::InvalidVirtualAddress(_))
    ));
    assert!(matches!(
        pm.validate_user_read_with_poll_stack(services.mapper, upper_guard, 0, Some(&active_ps)),
        Err(MemError::InvalidVirtualAddress(_))
    ));
    // Straddling lower guard -> stack page 0 rejected!
    assert!(matches!(
        pm.validate_user_read_with_poll_stack(
            services.mapper,
            VirtAddr(CORE_POLL_STACK_VA - 8),
            16,
            Some(&active_ps)
        ),
        Err(MemError::InvalidVirtualAddress(_))
    ));
    // Straddling stack page 3 -> upper guard rejected!
    assert!(matches!(
        pm.validate_user_read_with_poll_stack(
            services.mapper,
            VirtAddr(CORE_POLL_STACK_TOP_VA - 8),
            16,
            Some(&active_ps)
        ),
        Err(MemError::InvalidVirtualAddress(_))
    ));
    // `len == 0` inside mapped CorePollStack is allowed, and still unparkable!
    let zero_ps = pm
        .validate_user_write_with_poll_stack(services.mapper, ps_va, 0, Some(&active_ps))
        .expect("zero-len inside mapped poll stack allowed");
    assert_eq!(zero_ps.try_into_parked(), Err(MemError::CorePollStackCannotPark));

    let [f0, f1, f2, f3] = owned_ps;
    alloc.free_frame(f0, FrameState::UserRam);
    alloc.free_frame(f1, FrameState::UserRam);
    alloc.free_frame(f2, FrameState::UserRam);
    alloc.free_frame(f3, FrameState::UserRam);

    reclaim_published_memory(pm, services.mapper, &alloc, services.domains);
    assert_eq!(alloc.free_frame_count(), 32);
    assert_eq!(services.domains.used_memory_frames(root_dom).unwrap(), 0);
    cspace.drain_all(services.reclaimer);

    // 2. Uniform 64 concurrent live ProcessMemory slots (`MAX_PROCESS_MEMORY_SLOTS = 64`)!
    struct SlimRoot;
    struct SlimMapper {
        active: usize,
    }
    impl PageMapper for SlimMapper {
        type StagingRoot = SlimRoot;
        type PublishedRoot = SlimRoot;
        fn create_staging_root(&mut self) -> Result<SlimRoot, MemError> {
            self.active += 1;
            Ok(SlimRoot)
        }
        fn map_staging_page(
            &mut self,
            _: &mut SlimRoot,
            _: VirtAddr,
            _: PhysFrameId,
            _: Protection,
            _: CacheMode,
        ) -> Result<(), MemError> {
            Ok(())
        }
        fn lookup_staging(&self, _: &SlimRoot, _: VirtAddr) -> Option<(PhysFrameId, Protection)> {
            Some((PhysFrameId(0), Protection::ReadWrite))
        }
        fn destroy_staging_root(&mut self, _: SlimRoot) {
            self.active -= 1;
        }
        fn publish_root(&mut self, s: SlimRoot) -> Result<SlimRoot, (MemError, SlimRoot)> {
            Ok(s)
        }
        fn map_published_page(
            &mut self,
            _: &mut SlimRoot,
            _: VirtAddr,
            _: PhysFrameId,
            _: Protection,
            _: CacheMode,
        ) -> Result<(), MemError> {
            Ok(())
        }
        fn unmap_published_range(&mut self, _: &mut SlimRoot, _: PageRange) -> Result<u32, MemError> {
            Ok(0)
        }
        fn lookup_published(&self, _: &SlimRoot, _: VirtAddr) -> Option<(PhysFrameId, Protection)> {
            Some((PhysFrameId(0), Protection::ReadWrite))
        }
        fn destroy_published_root(&mut self, _: SlimRoot) {
            self.active -= 1;
        }
        fn write_frame(&mut self, _: PhysFrameId, _: usize, _: &[u8]) -> Result<(), MemError> {
            Ok(())
        }
        fn zero_frame(&mut self, _: PhysFrameId) -> Result<(), MemError> {
            Ok(())
        }
        fn read_frame(&self, _: PhysFrameId, _: usize, out: &mut [u8]) -> Result<(), MemError> {
            out.fill(0);
            Ok(())
        }
        fn staging_root_frame_count(&self, _: &SlimRoot) -> u32 {
            0
        }
        fn pt_frames_for_staging_page(&self, _: &SlimRoot, _: VirtAddr) -> u32 {
            0
        }
        fn published_root_frame_count(&self, _: &SlimRoot) -> u32 {
            0
        }
        fn pt_frames_for_published_page(&self, _: &SlimRoot, _: VirtAddr) -> u32 {
            0
        }
    }

    static BIG_BITMAP: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    static BIG_META: [FrameMeta; 256] = [const { FrameMeta::free() }; 256];
    static BIG_HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
    let big_alloc = make_alloc(&BIG_BITMAP, &BIG_META, &BIG_HINTS, 256);
    let mut big_domains = DomainTable::new();
    let big_dom = big_domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut slim_mapper = SlimMapper { active: 0 };
    let mut live_mems: [Option<halos_mem::ProcessMemory<SlimRoot>>; 64] = [const { None }; 64];

    let mut big_services = ConstructServices {
        mapper: &mut slim_mapper,
        frame_alloc: &big_alloc,
        domains: &mut big_domains,
        reclaimer: &mut reclaimer,
    };

    for i in 1..=64u64 {
        let pi = pid(i);
        let mi = minimal_stackless_manifest(pi, Epoch::INITIAL);
        let mut ci = CSpace::new();
        let req_i = ConstructRequest {
            pid: pi,
            epoch: Epoch::INITIAL,
            target_domain: big_dom,
            grant_domain: big_dom,
            manifest: &mi,
            budget: ResourceBudget {
                arena_bytes: FRAME_SIZE as u64,
                stack_bytes: 0,
                max_regions: 8,
                poll_quota_tsc: 0,
            },
            image_bytes: &image,
            install_mutations: &[],
            allow_systemv_amd64: false,
            synth_va_base: DEFAULT_SYNTH_VA_BASE,
            synth_va_limit: USER_SPACE_VA_LIMIT,
            core: 0,
            rehydrated_from_epoch: None,
        };
        let pm_i = construct_address_space(&req_i, &mut big_services, &mut ci, None, |_, _| {
            Err(CapError::InvalidGrantSpec)
        })
        .unwrap();
        live_mems[(i - 1) as usize] = Some(pm_i);
        ci.drain_all(big_services.reclaimer);
    }
    assert_eq!(big_services.mapper.active, 64);
    assert_eq!(big_alloc.free_frame_count(), 256 - 128);

    for slot in &mut live_mems {
        let pm_i = slot.take().unwrap();
        reclaim_published_memory(pm_i, big_services.mapper, &big_alloc, big_services.domains);
    }
    assert_eq!(big_services.mapper.active, 0);
    assert_eq!(big_alloc.free_frame_count(), 256);
    assert_eq!(big_services.domains.used_memory_frames(big_dom).unwrap(), 0);
}

#[test]
fn adjacent_ram_region_straddle_returns_non_ram_slice_access() {
    static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
    static META: [FrameMeta; 16] = [const { FrameMeta::free() }; 16];
    static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];

    let alloc = make_alloc(&BITMAP, &META, &HINTS, 16);
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(dom(1), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();
    let mut reclaimer = NoopReclaimer;
    let mut mapper: SoftwarePageMapper<16, 16> = SoftwarePageMapper::new();
    let image = [0x90u8; 64];

    let p = pid(1);
    let e = Epoch::INITIAL;
    let mut manifest = ManifestBuf::new(
        p,
        e,
        ProgramAbi::halos_native_stackless(128, 0, [0x42; 32]),
        0x0040_1000,
    );
    manifest.set_cspace_layout(&CSpaceLayout::heap_only());
    // Two immediately adjacent `RegionBacking::Ram` segments: [0x0040_1000, 0x0040_2000) and [0x0040_2000, 0x0040_3000).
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
            source_offset: 0,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();

    let mut cspace = CSpace::new();
    let mut services = ConstructServices {
        mapper: &mut mapper,
        frame_alloc: &alloc,
        domains: &mut domains,
        reclaimer: &mut reclaimer,
    };
    let req = ConstructRequest {
        pid: p,
        epoch: e,
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &manifest,
        budget: ResourceBudget {
            arena_bytes: FRAME_SIZE as u64,
            stack_bytes: 0,
            max_regions: MAX_REGIONS as u32,
            poll_quota_tsc: 0,
        },
        image_bytes: &image,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let pm = construct_address_space(&req, &mut services, &mut cspace, None, |_, _| {
        Err(CapError::InvalidGrantSpec)
    })
    .unwrap();

    // Straddling the boundary between two adjacent RAM regions MUST return NonRamSliceAccess!
    assert_eq!(
        pm.validate_user_read(services.mapper, VirtAddr(0x0040_1FF8), 16),
        Err(MemError::NonRamSliceAccess)
    );
    assert_eq!(
        pm.validate_user_write(services.mapper, VirtAddr(0x0040_1FF8), 16),
        Err(MemError::NonRamSliceAccess)
    );

    reclaim_published_memory(pm, services.mapper, &alloc, services.domains);
    cspace.drain_all(services.reclaimer);
    assert_eq!(alloc.free_frame_count(), 16);
}
