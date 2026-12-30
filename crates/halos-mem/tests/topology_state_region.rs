//! Tests for 33-frame `KernelStatic` `TopologyStateRegion` mapping, zero-quota
//! preservation across Core teardown/recovery, and BLAKE3 bank commit verification
//! (`SENTINEL-SPEC-v0_6_0.md §4.3.2`, `HALOS-MEMORY-SPEC-v0_6_0.md §4.4, §7`,
//! `ARCH-QA-LOG QA-022 §2`).

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use halos_abi::cap::CSpaceLayout;
use halos_abi::privileged::{ManifestBuf, ProgramAbi, Segment, SegmentPerms, StackRequest};
use halos_abi::{
    DomainId, DomainPolicy, Epoch, FRAME_SIZE, FaultKind, ProcessId, Protection, RegionBacking,
    ResourceBudget, SyscallStatus, TOPOLOGY_BANK_HEADER_SIZE, TOPOLOGY_REGION_PAGES,
    TOPOLOGY_REGION_VA, TOPOLOGY_STATE_HASH_DOMAIN, TopologyBankHeader, TopologyBankId, VirtAddr,
};
use halos_cap::{
    CSpace, CapError, CapReclaimer, DomainTable, OwnedVfsMount, TraceSessionHandle, VfsMountHandle,
};
use halos_hash::Hasher;
use halos_kmem::{FrameAllocator, FrameMeta, FrameState};
use halos_mem::{
    ConstructRequest, DEFAULT_SYNTH_VA_BASE, MemError, PageMapper, SoftwarePageMapper,
    TopologyStateFrames, USER_SPACE_VA_LIMIT, map_topology_state_region_published,
    read_topology_recovery_header, reclaim_published_memory, record_core_recovery_header,
    stage_address_space_standalone, verify_and_commit_topology_bank, write_topology_bank_payload,
};

struct NoopReclaimer;

impl CapReclaimer for NoopReclaimer {
    fn reclaim_device_io(
        &mut self,
        _bdf: halos_abi::PciBdf,
        _iommu_domain: DomainId,
        _grant_epoch: Epoch,
        _rights: halos_abi::IoClass,
    ) {
    }
    fn reclaim_io_queue(
        &mut self,
        _bdf: halos_abi::PciBdf,
        _queue_index: u16,
        _max_descriptors: u16,
        _grant_epoch: Epoch,
    ) {
    }
    fn reclaim_trace_session(
        &mut self,
        _handle: TraceSessionHandle,
        _scope: halos_abi::TraceScope,
        _owner_domain: DomainId,
        _ring_pages_per_cpu: u16,
        _exclude_owner_domain: bool,
        _rights: halos_abi::TraceClass,
    ) {
    }
    fn reclaim_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: halos_abi::VolumeId,
        _volume_epoch: Epoch,
        _rights: halos_abi::MountRights,
    ) {
    }
    fn reclaim_shutdown(&mut self) {}
    fn clone_vfs_mount(
        &mut self,
        _handle: VfsMountHandle,
        _volume_id: halos_abi::VolumeId,
        _volume_epoch: Epoch,
        _new_rights: halos_abi::MountRights,
    ) -> Result<OwnedVfsMount, CapError> {
        Err(CapError::InvalidGrantSpec)
    }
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

fn minimal_core_manifest(pid: ProcessId, epoch: Epoch) -> (ManifestBuf, Vec<u8>) {
    let mut img = vec![0u8; 4096];
    img[0..4].copy_from_slice(&[0x90, 0x90, 0x90, 0xC3]);

    let mut manifest = ManifestBuf::new(pid, epoch, ProgramAbi::halos_native_stackful(2), 0x40_0000);
    let Ok(()) = manifest.push_segment(Segment {
        virt_addr: 0x40_0000,
        file_size: 4096,
        mem_size: 4096,
        source_offset: 0,
        perms: SegmentPerms::ReadExecute,
    }) else {
        panic!("push_segment failed");
    };
    manifest.stack = StackRequest {
        size: 2 * FRAME_SIZE as u64,
    };
    manifest.set_cspace_layout(&CSpaceLayout::heap_only());
    (manifest, img)
}

fn build_signed_bank_bytes(
    bank: TopologyBankId,
    commit_seq: u64,
    epoch: Epoch,
    payload: &[u8],
) -> Vec<u8> {
    let Ok(payload_len) = u32::try_from(payload.len()) else {
        panic!("payload too large");
    };
    let mut hdr = TopologyBankHeader::new(bank, commit_seq, epoch, payload_len, [0u8; 32]);
    let mut hasher = Hasher::new_derive_key(TOPOLOGY_STATE_HASH_DOMAIN);
    hasher.update(&hdr.authenticated_prefix_bytes());
    hasher.update(payload);
    hdr.bank_blake3 = hasher.finalize();

    let mut out = Vec::with_capacity(TOPOLOGY_BANK_HEADER_SIZE + payload.len());
    out.extend_from_slice(&hdr.to_bytes());
    out.extend_from_slice(payload);
    out
}

fn assert_all_topology_frames_kernel_static(alloc: &FrameAllocator, topo: &TopologyStateFrames) {
    for &frame in topo.all_frames() {
        let Some(meta) = alloc.frame_meta(frame) else {
            panic!("missing frame meta");
        };
        assert_eq!(
            meta.state.load(Ordering::Acquire),
            FrameState::KernelStatic as u8,
            "every committed TopologyStateRegion frame must be sealed as KernelStatic"
        );
    }
}

fn exercise_bank_commits(mapper: &mut SoftwarePageMapper<128, 128>, topo: &TopologyStateFrames) -> Vec<u8> {
    // 3. Stage and commit Bank A (seq=1) + multi-page Bank B (seq=2, 5000 B across 2 frames).
    let primary_payload = b"core-topology-snapshot-seq-1";
    let bank_a_bytes =
        build_signed_bank_bytes(TopologyBankId::BankA, 1, Epoch::INITIAL, primary_payload);
    assert!(write_topology_bank_payload(mapper, topo, TopologyBankId::BankA, &bank_a_bytes).is_ok());
    let Ok(hdr_after_a) = verify_and_commit_topology_bank(
        mapper,
        topo,
        TopologyBankId::BankA,
        1,
        Epoch::INITIAL,
    ) else {
        panic!("commit Bank A seq=1");
    };
    assert_eq!(hdr_after_a.active_bank(), Some(TopologyBankId::BankA));
    assert_eq!(hdr_after_a.committed_seq, 1);

    // Attempting to overwrite active Bank A fails closed!
    assert_eq!(
        verify_and_commit_topology_bank(mapper, topo, TopologyBankId::BankA, 2, Epoch::INITIAL),
        Err(MemError::InvalidTopologyCommit)
    );
    // Non-monotonic seq fails closed!
    assert_eq!(
        verify_and_commit_topology_bank(mapper, topo, TopologyBankId::BankB, 3, Epoch::INITIAL),
        Err(MemError::InvalidTopologyCommit)
    );

    // Tampered 1-bit payload in Bank B fails with TopologyIntegrityError -> IntegrityError!
    let mut secondary_payload = vec![0xA5u8; 5_000];
    for (i, b) in secondary_payload.iter_mut().enumerate() {
        *b = u8::try_from((i.wrapping_mul(31) ^ 0x5A) & 0xFF).unwrap_or(0);
    }
    let mut bad_bank_b =
        build_signed_bank_bytes(TopologyBankId::BankB, 2, Epoch::INITIAL, &secondary_payload);
    bad_bank_b[TOPOLOGY_BANK_HEADER_SIZE + 4_500] ^= 0x01;
    assert!(write_topology_bank_payload(mapper, topo, TopologyBankId::BankB, &bad_bank_b).is_ok());
    let Err(err) =
        verify_and_commit_topology_bank(mapper, topo, TopologyBankId::BankB, 2, Epoch::INITIAL)
    else {
        panic!("expected tamper failure");
    };
    assert_eq!(err, MemError::TopologyIntegrityError);
    assert_eq!(err.to_syscall_status(), SyscallStatus::IntegrityError);

    // Valid multi-page Bank B commit succeeds.
    let good_bank_b =
        build_signed_bank_bytes(TopologyBankId::BankB, 2, Epoch::INITIAL, &secondary_payload);
    assert!(write_topology_bank_payload(mapper, topo, TopologyBankId::BankB, &good_bank_b).is_ok());
    let Ok(hdr_after_b) = verify_and_commit_topology_bank(
        mapper,
        topo,
        TopologyBankId::BankB,
        2,
        Epoch::INITIAL,
    ) else {
        panic!("commit multi-page Bank B seq=2");
    };
    assert_eq!(hdr_after_b.active_bank(), Some(TopologyBankId::BankB));
    assert_eq!(hdr_after_b.committed_seq, 2);
    secondary_payload
}

struct RecoveryVerifyCtx<'a> {
    alloc: &'a FrameAllocator,
    root_dom: halos_cap::DomainHandle,
    topo: &'a TopologyStateFrames,
    core_pid: ProcessId,
    budget: ResourceBudget,
    img: &'a [u8],
    free_before_topo: usize,
    secondary_payload: &'a [u8],
}

fn verify_epoch2_recovery_preservation(
    ctx: &RecoveryVerifyCtx<'_>,
    mapper: &mut SoftwarePageMapper<128, 128>,
    domains: &mut DomainTable,
) {
    let Some(epoch2) = Epoch::INITIAL.checked_next() else {
        panic!("epoch2 overflow");
    };
    let Ok(rec_hdr) = record_core_recovery_header(mapper, ctx.topo, FaultKind::PageFault, epoch2)
    else {
        panic!("record recovery header");
    };
    assert_eq!(rec_hdr.recovery_count, 1);
    assert_eq!(rec_hdr.last_fault(), Some(FaultKind::PageFault));
    assert_eq!(rec_hdr.current_core_epoch, 2);
    assert_eq!(rec_hdr.active_bank(), Some(TopologyBankId::BankB));
    assert_eq!(rec_hdr.committed_seq, 2);

    let (manifest_e2, _) = minimal_core_manifest(ctx.core_pid, epoch2);
    let mut cspace_e2 = CSpace::new();
    let mut reclaimer = NoopReclaimer;
    let req_e2 = ConstructRequest {
        pid: ctx.core_pid,
        epoch: epoch2,
        target_domain: ctx.root_dom,
        grant_domain: ctx.root_dom,
        manifest: &manifest_e2,
        budget: ctx.budget,
        image_bytes: ctx.img,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let Ok(staged_e2) = stage_address_space_standalone(
        &req_e2,
        None,
        (mapper, ctx.alloc, domains),
        (&cspace_e2, None),
    ) else {
        panic!("stage Core Epoch(2)");
    };
    let Ok(mut mem_e2) = staged_e2.publish_into_memory(mapper, ctx.alloc, domains) else {
        panic!("publish Core Epoch(2)");
    };
    cspace_e2.drain_all(&mut reclaimer);

    assert!(map_topology_state_region_published(&mut mem_e2, mapper, ctx.topo).is_ok());

    let mut read_back_byte = [0u8; 1];
    assert!(
        mapper
            .read_frame(
                ctx.topo.bank_frames(TopologyBankId::BankB)[1],
                4_500 + TOPOLOGY_BANK_HEADER_SIZE - FRAME_SIZE,
                &mut read_back_byte,
            )
            .is_ok()
    );
    assert_eq!(read_back_byte[0], ctx.secondary_payload[4_500]);

    reclaim_published_memory(mem_e2, mapper, ctx.alloc, domains);
    assert_eq!(domains.used_memory_frames(ctx.root_dom), Ok(0));
    assert_eq!(
        ctx.alloc.free_frame_count(),
        ctx.free_before_topo - TOPOLOGY_REGION_PAGES
    );
    assert_all_topology_frames_kernel_static(ctx.alloc, ctx.topo);
}

fn assert_epoch1_topology_bijection(
    mem_e1: &halos_mem::ProcessMemory<<SoftwarePageMapper<128, 128> as PageMapper>::PublishedRoot>,
    mapper: &SoftwarePageMapper<128, 128>,
    topo: &TopologyStateFrames,
    hdr_reg: halos_abi::RegionId,
    banks_reg: halos_abi::RegionId,
) {
    let Some(r_hdr) = mem_e1.find_region(hdr_reg) else {
        panic!("missing hdr region");
    };
    let Some(r_banks) = mem_e1.find_region(banks_reg) else {
        panic!("missing banks region");
    };
    assert_eq!(r_hdr.backing, RegionBacking::TopologyState);
    assert_eq!(r_hdr.prot, Protection::ReadOnly);
    assert_eq!(r_hdr.page_count(), 1);
    assert_eq!(r_banks.backing, RegionBacking::TopologyState);
    assert_eq!(r_banks.prot, Protection::ReadWrite);
    assert_eq!(r_banks.page_count(), 32);
    assert_eq!(
        mapper.lookup_published(&mem_e1.space.root, VirtAddr(TOPOLOGY_REGION_VA)),
        Some((topo.header_frame(), Protection::ReadOnly))
    );
    for (i, &frame) in topo.all_frames()[1..].iter().enumerate() {
        let va = VirtAddr(TOPOLOGY_REGION_VA + (i + 1) * FRAME_SIZE);
        assert_eq!(
            mapper.lookup_published(&mem_e1.space.root, va),
            Some((frame, Protection::ReadWrite))
        );
    }
    assert_eq!(
        mem_e1
            .validate_user_read(mapper, VirtAddr(TOPOLOGY_REGION_VA), 40)
            .err(),
        Some(MemError::NonRamSliceAccess)
    );
}

#[test]
fn topology_state_region_33_frame_mapping_zero_quota_preservation_and_bank_commit() {
    static BITMAP: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static META: [FrameMeta; 128] = [const { FrameMeta::free() }; 128];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];

    let alloc = make_alloc(&BITMAP, &META, &HINTS, 128);
    let mut mapper: Box<SoftwarePageMapper<128, 128>> = Box::new(SoftwarePageMapper::new());
    let mut domains = DomainTable::new();
    let root_dom = domains
        .create_root(DomainId::new(1).unwrap(), DomainPolicy::SENTINEL_CORE_ROOT)
        .unwrap();

    // 1. Allocate 33 permanent KernelStatic frames for TopologyStateRegion.
    let free_before_topo = alloc.free_frame_count();
    let topo = TopologyStateFrames::allocate_kernel_static(&alloc, &mut *mapper, Epoch::INITIAL)
        .expect("allocate 33 KernelStatic frames");
    assert_eq!(
        alloc.free_frame_count(),
        free_before_topo - TOPOLOGY_REGION_PAGES
    );
    assert_all_topology_frames_kernel_static(&alloc, &topo);
    assert_eq!(
        domains.used_memory_frames(root_dom).unwrap(),
        0,
        "KernelStatic TopologyStateRegion must charge 0 DomainTable UserRam frames"
    );

    let cold_hdr = read_topology_recovery_header(&*mapper, &topo).expect("read cold header");
    assert_eq!(cold_hdr.active_bank(), None);
    assert_eq!(cold_hdr.committed_seq, 0);
    assert_eq!(cold_hdr.current_core_epoch, 1);
    assert_eq!(cold_hdr.recovery_count, 0);

    // 2. Construct Core Epoch(1), map TopologyStateRegion into StagingRoot (0 IPIs), and publish.
    let core_pid = ProcessId::new(1).unwrap();
    let (manifest_e1, img) = minimal_core_manifest(core_pid, Epoch::INITIAL);
    let budget = ResourceBudget {
        arena_bytes: 2 * FRAME_SIZE as u64,
        stack_bytes: 2 * FRAME_SIZE as u64,
        max_regions: 16,
        poll_quota_tsc: 0,
    };
    let mut cspace_e1 = CSpace::new();
    let mut reclaimer = NoopReclaimer;
    let req_e1 = ConstructRequest {
        pid: core_pid,
        epoch: Epoch::INITIAL,
        target_domain: root_dom,
        grant_domain: root_dom,
        manifest: &manifest_e1,
        budget,
        image_bytes: &img,
        install_mutations: &[],
        allow_systemv_amd64: false,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_SPACE_VA_LIMIT,
        core: 0,
        rehydrated_from_epoch: None,
    };
    let mut staged = stage_address_space_standalone(
        &req_e1,
        None,
        (&mut *mapper, &alloc, &mut domains),
        (&cspace_e1, None),
    )
    .expect("stage Core Epoch(1)");

    let charged_before_map = staged.charged_frames();
    let domain_used_before_map = domains.used_memory_frames(root_dom).unwrap();
    let (hdr_reg, banks_reg) = staged
        .map_topology_state_region(&mut *mapper, &topo)
        .expect("map 33-frame TopologyStateRegion into staging root");
    assert_eq!(staged.charged_frames(), charged_before_map);
    assert_eq!(domains.used_memory_frames(root_dom).unwrap(), domain_used_before_map);
    assert_eq!(mapper.staging_shootdowns(), 0);

    let mem_e1 = staged
        .publish_into_memory(&mut *mapper, &alloc, &mut domains)
        .expect("publish Core Epoch(1)");
    cspace_e1.drain_all(&mut reclaimer);

    assert_epoch1_topology_bijection(&mem_e1, &mapper, &topo, hdr_reg, banks_reg);

    let secondary_payload = exercise_bank_commits(&mut mapper, &topo);

    // 4. Simulate Core Epoch(1) fault + teardown: 0 KernelStatic frames freed.
    let free_after_e1_construct = alloc.free_frame_count();
    let e1_charged = mem_e1.charged_frames() as usize;
    reclaim_published_memory(mem_e1, &mut *mapper, &alloc, &mut domains);
    assert_eq!(domains.used_memory_frames(root_dom).unwrap(), 0);
    assert_eq!(alloc.free_frame_count(), free_after_e1_construct + e1_charged);
    assert_eq!(alloc.free_frame_count(), free_before_topo - TOPOLOGY_REGION_PAGES);
    assert_all_topology_frames_kernel_static(&alloc, &topo);

    let verify_ctx = RecoveryVerifyCtx {
        alloc: &alloc,
        root_dom,
        topo: &topo,
        core_pid,
        budget,
        img: &img,
        free_before_topo,
        secondary_payload: &secondary_payload,
    };
    verify_epoch2_recovery_preservation(&verify_ctx, &mut mapper, &mut domains);
}

struct FaultInjectMapper {
    inner: SoftwarePageMapper<64, 64>,
    zero_calls: usize,
    fail_zero_at: Option<usize>,
    fail_write: bool,
}

impl PageMapper for FaultInjectMapper {
    type StagingRoot = <SoftwarePageMapper<64, 64> as PageMapper>::StagingRoot;
    type PublishedRoot = <SoftwarePageMapper<64, 64> as PageMapper>::PublishedRoot;

    fn create_staging_root(&mut self) -> Result<Self::StagingRoot, MemError> {
        self.inner.create_staging_root()
    }
    fn map_staging_page(
        &mut self,
        root: &mut Self::StagingRoot,
        va: VirtAddr,
        frame: halos_kmem::PhysFrameId,
        prot: Protection,
        cache: halos_mem::CacheMode,
    ) -> Result<(), MemError> {
        self.inner.map_staging_page(root, va, frame, prot, cache)
    }
    fn lookup_staging(
        &self,
        root: &Self::StagingRoot,
        virt: VirtAddr,
    ) -> Option<(halos_kmem::PhysFrameId, Protection)> {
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
        va: VirtAddr,
        frame: halos_kmem::PhysFrameId,
        prot: Protection,
        cache: halos_mem::CacheMode,
    ) -> Result<(), MemError> {
        self.inner.map_published_page(root, va, frame, prot, cache)
    }
    fn unmap_published_range(
        &mut self,
        root: &mut Self::PublishedRoot,
        range: halos_abi::PageRange,
    ) -> Result<u32, MemError> {
        self.inner.unmap_published_range(root, range)
    }
    fn lookup_published(
        &self,
        root: &Self::PublishedRoot,
        va: VirtAddr,
    ) -> Option<(halos_kmem::PhysFrameId, Protection)> {
        self.inner.lookup_published(root, va)
    }
    fn destroy_published_root(&mut self, root: Self::PublishedRoot) {
        self.inner.destroy_published_root(root);
    }
    fn zero_frame(&mut self, frame: halos_kmem::PhysFrameId) -> Result<(), MemError> {
        let idx = self.zero_calls;
        self.zero_calls += 1;
        if self.fail_zero_at == Some(idx) {
            return Err(MemError::OutOfFrames);
        }
        self.inner.zero_frame(frame)
    }
    fn write_frame(
        &mut self,
        frame: halos_kmem::PhysFrameId,
        offset: usize,
        data: &[u8],
    ) -> Result<(), MemError> {
        if self.fail_write {
            return Err(MemError::OutOfFrames);
        }
        self.inner.write_frame(frame, offset, data)
    }
    fn read_frame(
        &self,
        frame: halos_kmem::PhysFrameId,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<(), MemError> {
        self.inner.read_frame(frame, offset, dst)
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
    fn pt_frames_for_published_page(
        &self,
        root: &Self::PublishedRoot,
        virt: VirtAddr,
    ) -> u32 {
        self.inner.pt_frames_for_published_page(root, virt)
    }
}

#[test]
fn allocate_kernel_static_leaks_zero_frames_on_oom_and_mapper_failure() {
    static SMALL_BITMAP: [AtomicU64; 1] = [AtomicU64::new(0)];
    static SMALL_META: [FrameMeta; 32] = [const { FrameMeta::free() }; 32];
    static SMALL_HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    static BITMAP: [AtomicU64; 1] = [AtomicU64::new(0)];
    static META: [FrameMeta; 64] = [const { FrameMeta::free() }; 64];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];

    // 1. OOM when fewer than 33 frames are available.
    let small_alloc = make_alloc(&SMALL_BITMAP, &SMALL_META, &SMALL_HINTS, 32);
    let mut small_mapper: Box<SoftwarePageMapper<32, 32>> = Box::new(SoftwarePageMapper::new());
    assert_eq!(
        TopologyStateFrames::allocate_kernel_static(&small_alloc, &mut *small_mapper, Epoch::INITIAL),
        Err(MemError::OutOfFrames)
    );
    assert_eq!(small_alloc.free_frame_count(), 32);

    // 2. Mapper error mid-way through `zero_frame` (frame #17) leaks 0 frames.
    // 3. Mapper error on Page 0 `write_frame` (after all 33 frames zeroed) leaks 0 frames.
    let alloc = make_alloc(&BITMAP, &META, &HINTS, 64);

    let mut mapper = Box::new(FaultInjectMapper {
        inner: SoftwarePageMapper::new(),
        zero_calls: 0,
        fail_zero_at: Some(17),
        fail_write: false,
    });
    assert_eq!(
        TopologyStateFrames::allocate_kernel_static(&alloc, &mut *mapper, Epoch::INITIAL),
        Err(MemError::OutOfFrames)
    );
    assert_eq!(
        alloc.free_frame_count(),
        64,
        "mid-zero failure must roll back all claimed KernelStatic frames"
    );

    mapper.zero_calls = 0;
    mapper.fail_zero_at = None;
    mapper.fail_write = true;
    assert_eq!(
        TopologyStateFrames::allocate_kernel_static(&alloc, &mut *mapper, Epoch::INITIAL),
        Err(MemError::OutOfFrames)
    );
    assert_eq!(
        alloc.free_frame_count(),
        64,
        "Page-0 header write failure must roll back all 33 claimed KernelStatic frames"
    );
}
