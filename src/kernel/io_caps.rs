//! Capability-scoped Ring-3 hardware I/O resource manager backed directly by
//! single-root `ProcessMemory<X86PublishedRoot>` and hardware IOMMU SLPTs
//! (`IOMMU-IO-SPEC-v0_6_0.md §3–§6`, `ARCH-QA-LOG QA-008, QA-013, QA-015, QA-028`).
//!
//! - Every `PCIe` MMIO BAR (`IO_MAP_MMIO = 0x10`) is reserved dynamically via
//!   `ProcessMemory::reserve_non_overlapping` (strictly `< USER_SPACE_VA_LIMIT`,
//!   keeping `PML4[255]` empty) and attached as `RegionBacking::MmioBar`, with
//!   any MSI-X Table and PBA pages strictly excluded (`NOT PRESENT` in Ring 3).
//! - Every DMA buffer (`IO_ALLOC_DMA = 0x11`, `1..=64` pages) is allocated as
//!   `FrameState::DmaPinned`, mapped into the device's hardware `IommuDomain`
//!   at a guarded `IoVa >= 4 GiB` with directional `DmaPerm`, attached as
//!   `RegionBacking::DmaPinned`, and emitted in the canonical 32-byte
//!   `DmaGrantInfo` struct via `PHYS_MAP_BASE` (`0` `STAC`/`CLAC`).
//! - On `IO_FREE_DMA`, `CapReclaimer::reclaim_device_io`, fault isolation, or
//!   process/domain teardown:
//!   1. All IRQ routes for `bdf` are unbound and device interrupts quiesced.
//!   2. PCI Bus Master is cleared (`BUS_MASTER = 0`), the hardware device is
//!      reset, and the `IommuDomain` is detached (or per-grant SLPT leaves
//!      cleared) under lock.
//!   3. Strictly OUTSIDE `KERNEL_STATE`, [`DeferredIoReclaim::reclaim_outside_lock`]
//!      executes hardware IOTLB/Context invalidation FIRST, then CPU TLB
//!      shootdowns, and ONLY THEN frees physical SLPT and `UserRam`-transitioned
//!      DMA/`IoQueuePool` frames, guaranteeing `leaked_frames == 0`.

use halos_abi::{
    DMA_GRANT_INFO_WIRE_SIZE, DmaGrantInfo, DmaPerm, EndpointId, Epoch, FRAME_SIZE, IoClass, IoVa,
    MAX_PCI_BAR_BYTES, MAX_REGIONS, NonZeroEpoch, PCI_BAR_MAP_INFO_WIRE_SIZE, PageRange, PciBdf,
    ProcessId, Protection, RegionBacking, RegionId, SyscallStatus, VirtAddr, WireCodec,
};
use halos_cap::{DomainHandle, DomainTable, EndpointHandle};
use halos_kmem::{FrameAllocator, FrameState, OwnedFrameChain, PhysFrameId};
use halos_mem::{
    CacheMode, PageMapper, ProcessMemory, Region, ValidatedUserSlice, ValidatedUserSliceMut,
};
use halos_trace::{ProbeEvent, ProbeProvider, probe_id};

use crate::arch::iommu::{self, DetachedIommuDomain};
use crate::arch::paging::{X86PageMapper, X86PublishedRoot, direct_map_limit};
use crate::arch::{self, pci, percpu, tlb, uaccess};
use crate::kernel::htrace;
use crate::kernel::irq;

/// Validate a readable caller buffer for I/O input structs, supporting active
/// `CorePollStack` buffers uniformly with `ipc_bridge::validate_caller_read`.
pub(crate) fn validate_io_user_read<'a>(
    mem: &'a ProcessMemory<X86PublishedRoot>,
    mapper: &X86PageMapper,
    user_va: u64,
    len: usize,
) -> Result<ValidatedUserSlice<'a>, SyscallStatus> {
    let va_usize = usize::try_from(user_va).map_err(|_| SyscallStatus::InvalidArgument)?;
    let cpu = percpu::by_id(arch::core_id());
    let poll_frames = cpu
        .is_in_stackless_poll()
        .then(|| cpu.core_poll_stack_active_frames());
    mem.validate_user_read_with_poll_stack(mapper, VirtAddr(va_usize), len, poll_frames.as_ref())
        .map_err(|_| SyscallStatus::InvalidArgument)
}

/// Validate a writable caller buffer for I/O output structs, supporting active
/// `CorePollStack` buffers and marking `poll_stack_kernel_dirty` uniformly with
/// `ipc_bridge::validate_caller_write` (`NIT-1`).
pub(crate) fn validate_io_user_write<'a>(
    mem: &'a ProcessMemory<X86PublishedRoot>,
    mapper: &X86PageMapper,
    user_va: u64,
    len: usize,
) -> Result<ValidatedUserSliceMut<'a>, SyscallStatus> {
    let va_usize = usize::try_from(user_va).map_err(|_| SyscallStatus::InvalidArgument)?;
    let cpu = percpu::by_id(arch::core_id());
    let poll_frames = cpu
        .is_in_stackless_poll()
        .then(|| cpu.core_poll_stack_active_frames());
    let slice = mem
        .validate_user_write_with_poll_stack(mapper, VirtAddr(va_usize), len, poll_frames.as_ref())
        .map_err(|_| SyscallStatus::InvalidArgument)?;
    if poll_frames.is_some() {
        cpu.mark_poll_stack_dirty_range(user_va, len);
    }
    Ok(slice)
}

/// Maximum number of 4 KiB pages permitted in a single `IO_ALLOC_DMA` grant (`64` = 256 KiB).
pub const MAX_IO_DMA_PAGES_PER_GRANT: u64 = 64;
const MAX_IO_DMA_PAGES_PER_GRANT_USIZE: usize = 64;
const _: () = assert!(MAX_IO_DMA_PAGES_PER_GRANT == MAX_IO_DMA_PAGES_PER_GRANT_USIZE as u64);

/// Maximum `DmaPinned` regions tracked per driver device.
pub const MAX_IO_DMA_PAGES_PER_PROC: usize = 32;

/// Maximum 4 KiB MMIO BAR pages mapped per device (`64 MiB / 4 KiB = 16384`).
pub const MAX_MMIO_BAR_PAGES: usize = (64 * 1024 * 1024) / FRAME_SIZE;
const _: () = assert!(MAX_PCI_BAR_BYTES == 64 * 1024 * 1024);

/// Maximum distinct MMIO BARs mapped concurrently for one `PCIe` device.
pub const MAX_MMIO_BARS_PER_DEV: usize = 2;

/// Maximum concurrent device owners tracked by [`IoResourceTracker`].
pub const MAX_IO_TRACKED_DEVICES: usize = 16;

/// Maximum distinct `PCIe` devices detached in a single stack-local reclaim batch
/// (`MAX_IO_TRACKED_DEVICES + MAX_IO_QUEUE_DEVICES = 24`; `NEW-MF-2`).
pub const MAX_DEFERRED_IO_BATCH: usize =
    MAX_IO_TRACKED_DEVICES + crate::kernel::io_queue::MAX_IO_QUEUE_DEVICES;

/// Capacity of [`DeferredDomainCredits`] and deferred frame chains (`NEW-MF-2`).
pub const MAX_DEFERRED_IO_CREDITS: usize = MAX_DEFERRED_IO_BATCH;

/// Worst-case number of new 4-level SLPT intermediate/leaf page-table frames
/// allocated by a single contiguous `IO_ALLOC_DMA` / `IoQueuePool` grant of
/// `<= 64` pages (`<= 256 KiB`), even if crossing a 2 MiB, 1 GiB, or 512 GiB
/// boundary (`2 PDPT + 2 PD + 2 PT = 6`).
pub(crate) const WORST_CASE_SLPT_GRANT_PT_FRAMES: u32 = 6;

/// Exclusive `PCIe` BDF ownership record (mapped MMIO BARs and pinned DMA pages
/// live authoritatively in `ProcessMemory.regions`; `SIMPLIFY-1`, `NEW-MF-1`).
#[derive(Copy, Clone, Debug)]
struct DeviceOwnerRecord {
    bdf: PciBdf,
    pid: ProcessId,
    epoch: Epoch,
    domain: DomainHandle,
    grant_epoch: NonZeroEpoch,
    iommu_domain_id: Option<u16>,
}

/// Deferred domain frame credit emitted strictly AFTER physical DMA/SLPT frame
/// reclamation outside `KERNEL_STATE` (`SIMPLIFY-1` / `QA-017`).
#[derive(Copy, Clone, Debug)]
pub struct DeferredDomainCredit {
    pub domain: DomainHandle,
    pub freed: u32,
}

/// Stack-local batch of domain frame credits returned by [`DeferredIoReclaim::reclaim_outside_lock`].
pub struct DeferredDomainCredits {
    pub entries: [Option<DeferredDomainCredit>; MAX_DEFERRED_IO_CREDITS],
    pub len: usize,
}

impl DeferredDomainCredits {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            entries: [None; MAX_DEFERRED_IO_CREDITS],
            len: 0,
        }
    }

    #[inline]
    pub fn push(&mut self, domain: DomainHandle, freed: u32) {
        if freed == 0 {
            return;
        }
        for existing in self.entries[..self.len].iter_mut().flatten() {
            if existing.domain == domain {
                existing.freed = existing.freed.saturating_add(freed);
                return;
            }
        }
        if self.len < self.entries.len() {
            self.entries[self.len] = Some(DeferredDomainCredit { domain, freed });
            self.len += 1;
        }
    }
}

/// Stack-local deferred IOTLB invalidation + CPU TLB shootdown + physical DMA/SLPT
/// frame reclamation batch (`SIMPLIFY-1` / `QA-017` / `IOMMU-IO-SPEC §3.3, §6.4` / `NEW-MF-2`).
///
/// Sized for `MAX_DEFERRED_IO_BATCH` (`24` = all tracked `DeviceIo` + `IoQueue` devices)
/// with compact parallel arrays and in-place `&mut self` reclamation so unoptimized debug
/// kernel stacks stay comfortably bounded without by-value stack copies.
///
/// Strict reclamation ordering inside [`Self::reclaim_outside_lock`]:
/// 1. Hardware IOTLB & detached IOMMU domain invalidations + SLPT frame frees.
/// 2. Targeted Ring-3 CPU TLB shootdowns (`<= 1` IPI per PCID).
/// 3. Physical free of `UserRam`-transitioned DMA / `IoQueuePool` frame chains.
pub struct DeferredIoReclaim {
    iotlb_flushes: [(u16, u16); MAX_DEFERRED_IO_BATCH],
    iotlb_flush_len: u8,
    detached_domains: [Option<(DomainHandle, DetachedIommuDomain)>; MAX_DEFERRED_IO_BATCH],
    detached_domain_len: u8,
    shootdown_pcids: [u16; MAX_DEFERRED_IO_BATCH],
    shootdown_masks: [u64; MAX_DEFERRED_IO_BATCH],
    shootdown_len: u8,
    chains: [Option<(DomainHandle, OwnedFrameChain)>; MAX_DEFERRED_IO_CREDITS],
    chain_len: u8,
    extra_credit_domains: [Option<DomainHandle>; MAX_DEFERRED_IO_CREDITS],
    extra_credit_freed: [u32; MAX_DEFERRED_IO_CREDITS],
    extra_credit_len: u8,
    detached_trace_mask: u16,
    reset_records: [Option<IoResetRecord>; MAX_DEFERRED_IO_BATCH],
}

impl Default for DeferredIoReclaim {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl DeferredIoReclaim {
    /// Constant empty initializer avoiding return-value copies in debug builds.
    pub const EMPTY: Self = Self::new();

    #[inline]
    pub const fn new() -> Self {
        Self {
            iotlb_flushes: [(0, 0); MAX_DEFERRED_IO_BATCH],
            iotlb_flush_len: 0,
            detached_domains: [const { None }; MAX_DEFERRED_IO_BATCH],
            detached_domain_len: 0,
            shootdown_pcids: [0; MAX_DEFERRED_IO_BATCH],
            shootdown_masks: [0; MAX_DEFERRED_IO_BATCH],
            shootdown_len: 0,
            chains: [const { None }; MAX_DEFERRED_IO_CREDITS],
            chain_len: 0,
            extra_credit_domains: [None; MAX_DEFERRED_IO_CREDITS],
            extra_credit_freed: [0; MAX_DEFERRED_IO_CREDITS],
            extra_credit_len: 0,
            detached_trace_mask: 0,
            reset_records: [None; MAX_DEFERRED_IO_BATCH],
        }
    }

    /// Record an in-lock hardware reset entry for `ResetOutcomeLog` without
    /// duplicating a 1 KiB array on Ring-0 call stacks.
    #[inline]
    pub fn push_reset_record(&mut self, rec: IoResetRecord) {
        for slot in &mut self.reset_records {
            if slot.is_none() {
                *slot = Some(rec);
                return;
            }
        }
        panic!("DeferredIoReclaim reset_records capacity exceeded");
    }

    /// Borrow the in-lock hardware reset entries for `prepare_teardown`.
    #[inline]
    pub fn reset_records_mut(&mut self) -> &mut [Option<IoResetRecord>; MAX_DEFERRED_IO_BATCH] {
        &mut self.reset_records
    }

    /// Pop the next unconsumed hardware reset record for `flush_live_unpins`.
    #[inline]
    pub fn take_next_reset_record(&mut self) -> Option<IoResetRecord> {
        for slot in &mut self.reset_records {
            if let Some(rec) = slot.take() {
                return Some(rec);
            }
        }
        None
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.iotlb_flush_len == 0
            && self.detached_domain_len == 0
            && self.shootdown_len == 0
            && self.chain_len == 0
            && self.extra_credit_len == 0
            && self.detached_trace_mask == 0
    }

    /// Record a deferred domain-selective IOTLB invalidation for `(domain_id, unit_idx)`.
    pub fn push_iotlb_flush(&mut self, domain_id: u16, unit_idx: usize) {
        let Ok(unit_u16) = u16::try_from(unit_idx) else {
            panic!("DeferredIoReclaim unit_idx overflow");
        };
        let len = self.iotlb_flush_len as usize;
        for &existing in &self.iotlb_flushes[..len] {
            if existing == (domain_id, unit_u16) {
                return;
            }
        }
        assert!(
            len < self.iotlb_flushes.len(),
            "DeferredIoReclaim iotlb_flushes capacity exceeded"
        );
        self.iotlb_flushes[len] = (domain_id, unit_u16);
        self.iotlb_flush_len += 1;
    }

    /// Record a detached hardware `IommuDomain` whose Context/IOTLB flush and SLPT
    /// frame reclamation must execute outside `KERNEL_STATE` before DMA frames free.
    pub fn push_detached_domain(&mut self, domain: DomainHandle, detached: DetachedIommuDomain) {
        let len = self.detached_domain_len as usize;
        assert!(
            len < self.detached_domains.len(),
            "DeferredIoReclaim detached_domains capacity exceeded"
        );
        self.detached_domains[len] = Some((domain, detached));
        self.detached_domain_len += 1;
    }

    /// Record a detached `TraceSession` slot index whose cross-CPU IRQ-quiescent barrier
    /// and `FrameState::TraceRing` frame reclamation must execute strictly OUTSIDE
    /// `KERNEL_STATE` (`HTRACE-SPEC §3.3`, `QA-032 §1b`).
    #[inline]
    pub fn push_detached_trace(&mut self, slot_idx: u16) {
        assert!((slot_idx as usize) < htrace::MAX_TRACE_SESSIONS);
        self.detached_trace_mask |= 1u16 << slot_idx;
    }

    /// Record a deferred `(pcid, ever_loaded_cpus)` TLB shootdown, coalescing masks
    /// for identical PCIDs so at most 1 shootdown fires per address space.
    pub fn push_shootdown(&mut self, pcid: u16, ever_cpus: u64) {
        let len = self.shootdown_len as usize;
        for i in 0..len {
            if self.shootdown_pcids[i] == pcid {
                self.shootdown_masks[i] |= ever_cpus;
                return;
            }
        }
        if len < self.shootdown_pcids.len() {
            self.shootdown_pcids[len] = pcid;
            self.shootdown_masks[len] = ever_cpus;
            self.shootdown_len += 1;
        }
    }

    /// Record a `UserRam`-transitioned DMA or `IoQueuePool` chain to free strictly
    /// AFTER hardware IOTLB flushes and CPU TLB shootdowns, coalescing same-domain
    /// chains via `FrameAllocator::append_frame_chain` so multi-region processes
    /// consume at most 1 slot per unique `DomainHandle`.
    pub fn push_dma_chain(
        &mut self,
        domain: DomainHandle,
        chain: OwnedFrameChain,
        frame_alloc: &FrameAllocator,
    ) {
        if chain.is_empty() {
            return;
        }
        let len = self.chain_len as usize;
        for existing in self.chains[..len].iter_mut().flatten() {
            if existing.0 == domain && existing.1.state() == chain.state() {
                frame_alloc.append_frame_chain(&mut existing.1, chain);
                return;
            }
        }
        assert!(
            len < self.chains.len(),
            "DeferredIoReclaim chain capacity exceeded"
        );
        self.chains[len] = Some((domain, chain));
        self.chain_len += 1;
    }

    /// Record an already-freed physical frame credit to apply to `DomainTable` outside lock.
    pub fn push_credit(&mut self, domain: DomainHandle, freed: u32) {
        if freed == 0 {
            return;
        }
        let len = self.extra_credit_len as usize;
        for i in 0..len {
            if self.extra_credit_domains[i] == Some(domain) {
                self.extra_credit_freed[i] = self.extra_credit_freed[i].saturating_add(freed);
                return;
            }
        }
        if len < self.extra_credit_domains.len() {
            self.extra_credit_domains[len] = Some(domain);
            self.extra_credit_freed[len] = freed;
            self.extra_credit_len += 1;
        }
    }

    /// Execute all deferred hardware IOTLB flushes, detached IOMMU domain SLPT
    /// frees, targeted CPU TLB shootdowns, and reclaimed DMA/`IoQueuePool` frame
    /// frees strictly OUTSIDE `KERNEL_STATE` (`SIMPLIFY-1` / `QA-017` / `IOMMU-IO-SPEC §3.3`).
    #[inline(never)]
    pub fn reclaim_outside_lock(
        &mut self,
        frame_alloc: &FrameAllocator,
    ) -> DeferredDomainCredits {
        let mut credits = DeferredDomainCredits::empty();

        // Step 1: Hardware IOMMU IOTLB & Context invalidation FIRST (before ANY DMA RAM frees!).
        let iotlb_len = self.iotlb_flush_len as usize;
        for &(domain_id, unit_idx) in &self.iotlb_flushes[..iotlb_len] {
            iommu::flush_domain_iotlb_outside_lock(domain_id, unit_idx as usize);
        }
        self.iotlb_flush_len = 0;

        let detached_len = self.detached_domain_len as usize;
        for slot in &mut self.detached_domains[..detached_len] {
            if let Some((domain, detached)) = slot.take() {
                let freed_slpt = detached.flush_and_free_outside_lock(frame_alloc);
                credits.push(domain, freed_slpt);
            }
        }
        self.detached_domain_len = 0;

        // Step 2: Targeted CPU TLB shootdowns (`<= 1` IPI per PCID).
        let sd_len = self.shootdown_len as usize;
        for i in 0..sd_len {
            tlb::shootdown_pcid_targeted(self.shootdown_pcids[i], self.shootdown_masks[i]);
        }
        self.shootdown_len = 0;

        // Step 3: Free `UserRam`-transitioned DMA / `IoQueuePool` chains + forward extra credits.
        let chain_len = self.chain_len as usize;
        for slot in &mut self.chains[..chain_len] {
            if let Some((domain, chain)) = slot.take() {
                let freed = u32::try_from(
                    frame_alloc.free_frame_chain(chain, FrameState::UserRam),
                )
                .unwrap_or(u32::MAX);
                credits.push(domain, freed);
            }
        }
        self.chain_len = 0;

        let credit_len = self.extra_credit_len as usize;
        for i in 0..credit_len {
            if let Some(domain) = self.extra_credit_domains[i].take() {
                credits.push(domain, self.extra_credit_freed[i]);
                self.extra_credit_freed[i] = 0;
            }
        }
        self.extra_credit_len = 0;

        // Step 4: Cross-CPU IRQ-quiescent barrier + `FrameState::TraceRing` reclamation (`QA-032 §1b`).
        let trace_mask = self.detached_trace_mask;
        if trace_mask != 0 {
            self.detached_trace_mask = 0;
            htrace::reclaim_detached_sessions_outside_lock(trace_mask, frame_alloc, &mut credits);
        }
        credits
    }

    /// Synchronous test/single-core helper: execute IOTLB flushes, CPU shootdowns,
    /// free DMA/SLPT frames, and credit `domains` immediately.
    #[inline(never)]
    pub fn reclaim_sync(&mut self, domains: &mut DomainTable, frame_alloc: &FrameAllocator) {
        if self.is_empty() {
            return;
        }
        let credits = self.reclaim_outside_lock(frame_alloc);
        for c in credits.entries[..credits.len].iter().flatten() {
            domains.credit_frames(c.domain, c.freed);
        }
    }
}

/// Outcome of synchronously halting PCI Bus Master + detaching IOMMU + resetting
/// hardware for an owned device during `CapReclaimer::reclaim_device_io` or
/// `CapReclaimer::reclaim_io_queue`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct IoResetRecord {
    pub bdf: PciBdf,
    pub pid: ProcessId,
    pub epoch: Epoch,
    pub reset_ok: bool,
    pub is_io_queue: bool,
}

/// Fixed-capacity tracker binding each active `PCIe` [`PciBdf`] to its exclusive
/// owning `(ProcessId, Epoch, DomainHandle)` and hardware `IommuDomain` so
/// `CapReclaimer::reclaim_device_io`, IDT `0x42` fault attribution, and teardown
/// synchronously quiesce hardware and reclaim all MMIO/DMA/SLPT frames.
pub struct IoResourceTracker {
    owners: [Option<DeviceOwnerRecord>; MAX_IO_TRACKED_DEVICES],
}

impl Default for IoResourceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl IoResourceTracker {
    /// Construct an empty [`IoResourceTracker`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            owners: [None; MAX_IO_TRACKED_DEVICES],
        }
    }

    /// Returns `true` if any active driver currently holds exclusive `PCIe` BDF ownership.
    #[inline]
    pub fn has_active_resources(&self) -> bool {
        self.owners.iter().any(Option::is_some)
    }

    /// Look up the live `(ProcessId, Epoch)` currently owning `bdf` via `DeviceIo`
    /// (used by IDT `0x42` `IOMMU_FAULT_VECTOR` fault attribution; `IOMMU-IO-SPEC §7`).
    #[inline]
    pub fn owner_of_bdf(&self, bdf: PciBdf) -> Option<(ProcessId, Epoch)> {
        self.owners
            .iter()
            .flatten()
            .find(|r| r.bdf == bdf)
            .map(|r| (r.pid, r.epoch))
    }

    #[inline]
    fn has_any_mmio_for_bdf(mem: &ProcessMemory<X86PublishedRoot>, bdf: PciBdf) -> bool {
        mem.regions_iter()
            .any(|r| matches!(r.backing, RegionBacking::MmioBar { bdf: r_bdf, .. } if r_bdf == bdf))
    }

    #[inline]
    fn has_mmio_bar_for_bdf(
        mem: &ProcessMemory<X86PublishedRoot>,
        bdf: PciBdf,
        bar_index: u8,
    ) -> bool {
        mem.regions_iter().any(|r| {
            matches!(
                r.backing,
                RegionBacking::MmioBar {
                    bdf: r_bdf,
                    bar_index: r_bar,
                } if r_bdf == bdf && r_bar == bar_index
            )
        })
    }

    #[inline]
    fn mmio_bar_count_for_bdf(mem: &ProcessMemory<X86PublishedRoot>, bdf: PciBdf) -> usize {
        mem.regions_iter()
            .filter(|r| {
                matches!(r.backing, RegionBacking::MmioBar { bdf: r_bdf, .. } if r_bdf == bdf)
            })
            .count()
    }

    #[inline]
    fn dma_count_for_bdf(mem: &ProcessMemory<X86PublishedRoot>, bdf: PciBdf) -> usize {
        mem.regions_iter()
            .filter(|r| {
                matches!(r.backing, RegionBacking::DmaPinned { bdf: r_bdf, .. } if r_bdf == bdf)
            })
            .count()
    }

    #[inline]
    fn has_any_io_for_bdf(mem: &ProcessMemory<X86PublishedRoot>, bdf: PciBdf) -> bool {
        mem.regions_iter().any(|r| {
            matches!(
                r.backing,
                RegionBacking::MmioBar { bdf: r_bdf, .. }
                    | RegionBacking::DmaPinned { bdf: r_bdf, .. }
                    if r_bdf == bdf
            )
        })
    }

    fn release_slot_if_unused(
        &mut self,
        slot_idx: usize,
        mem: &ProcessMemory<X86PublishedRoot>,
        deferred_io: &mut DeferredIoReclaim,
    ) {
        if let Some(rec) = self.owners[slot_idx]
            && !Self::has_any_io_for_bdf(mem, rec.bdf)
            && !irq::has_route_for_bdf(rec.bdf)
        {
            if rec.iommu_domain_id.is_some()
                && let Some(detached) = iommu::detach_device_domain_phase1(rec.bdf)
            {
                deferred_io.push_detached_domain(rec.domain, detached);
            }
            self.owners[slot_idx] = None;
        }
    }

    fn find_or_alloc_slot(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        domain: DomainHandle,
        bdf: PciBdf,
        grant_epoch: NonZeroEpoch,
    ) -> Result<usize, SyscallStatus> {
        if crate::kernel::io_queue::is_bdf_active(bdf) {
            return Err(SyscallStatus::PermissionDenied);
        }
        for (idx, slot) in self.owners.iter().enumerate() {
            if let Some(rec) = slot
                && rec.bdf == bdf
            {
                if rec.pid == pid && rec.epoch == epoch && rec.grant_epoch == grant_epoch {
                    return Ok(idx);
                }
                return Err(SyscallStatus::PermissionDenied);
            }
        }
        let idx = self
            .owners
            .iter()
            .position(Option::is_none)
            .ok_or(SyscallStatus::CapacityExceeded)?;
        self.owners[idx] = Some(DeviceOwnerRecord {
            bdf,
            pid,
            epoch,
            domain,
            grant_epoch,
            iommu_domain_id: None,
        });
        Ok(idx)
    }

    fn ensure_iommu_domain_bound(
        &mut self,
        slot_idx: usize,
        domains: &mut DomainTable,
        frame_alloc: &'static FrameAllocator,
    ) -> Result<Option<u16>, SyscallStatus> {
        // MF-1: Pre-charge worst-case root SLPT PML4 frame BEFORE allocating it so
        // quota exhaustion fails cleanly without ever pushing an uncharged domain
        // into `DeferredIoReclaim` (zero `used_frames` underflow!).
        const ROOT_SLPT_PRECHARGE: u32 = 1;
        if !iommu::is_active() {
            return Ok(None);
        }
        let rec = self.owners[slot_idx].ok_or(SyscallStatus::InvalidState)?;
        if let Some(did) = rec.iommu_domain_id {
            return Ok(Some(did));
        }
        domains
            .charge_frames(rec.domain, ROOT_SLPT_PRECHARGE)
            .map_err(halos_cap::CapError::to_syscall_status)?;
        let owner_pid = u32::try_from(rec.pid.get()).unwrap_or(u32::MAX);
        let (did, init_pt) = match iommu::attach_device_domain(rec.bdf, owner_pid, frame_alloc) {
            Ok(pair) => pair,
            Err(err) => {
                domains.credit_frames(rec.domain, ROOT_SLPT_PRECHARGE);
                return Err(err);
            }
        };
        if init_pt < ROOT_SLPT_PRECHARGE {
            domains.credit_frames(rec.domain, ROOT_SLPT_PRECHARGE - init_pt);
        }
        if let Some(r) = self.owners[slot_idx].as_mut() {
            r.iommu_domain_id = Some(did);
        }
        Ok(Some(did))
    }

    fn validate_bar_for_map(
        dev: &pci::PciFunctionDesc,
        bar_idx: u64,
        user_info_cap: usize,
        wants_bus_master: bool,
    ) -> Result<(u8, pci::PciMemoryBar, usize), SyscallStatus> {
        let Ok(bar_u8) = u8::try_from(bar_idx) else {
            return Err(SyscallStatus::InvalidArgument);
        };
        if (bar_u8 as usize) >= 6 {
            return Err(SyscallStatus::InvalidArgument);
        }
        let Some(bar) = dev.bars[bar_u8 as usize] else {
            return Err(SyscallStatus::InvalidArgument);
        };
        if bar.size == 0 || bar.phys_base == 0 {
            return Err(SyscallStatus::InvalidArgument);
        }
        if user_info_cap < PCI_BAR_MAP_INFO_WIRE_SIZE {
            return Err(SyscallStatus::CapacityExceeded);
        }
        if dev.has_msix_virtio_collision() {
            return Err(SyscallStatus::PermissionDenied);
        }
        if wants_bus_master && cfg!(feature = "require-iommu") && !iommu::is_active() {
            return Err(SyscallStatus::PermissionDenied);
        }
        let bar_size = usize::try_from(bar.size).map_err(|_| SyscallStatus::CapacityExceeded)?;
        let page_count = bar_size.div_ceil(FRAME_SIZE);
        if page_count == 0 || page_count > MAX_MMIO_BAR_PAGES {
            return Err(SyscallStatus::CapacityExceeded);
        }
        let mappable_pages = (0..page_count)
            .filter(|&i| {
                let page_off = (i * FRAME_SIZE) as u64;
                !dev.msix
                    .is_some_and(|m| m.page_is_excluded(bar_u8, page_off))
            })
            .count();
        if mappable_pages == 0 {
            return Err(SyscallStatus::PermissionDenied);
        }
        Ok((bar_u8, bar, page_count))
    }

    fn map_bar_pages_uc(
        dev: &pci::PciFunctionDesc,
        bar_spec: (u8, pci::PciMemoryBar, PageRange, usize),
        mem: &mut ProcessMemory<X86PublishedRoot>,
        domains: &mut DomainTable,
        hw: (&mut X86PageMapper, &mut DeferredIoReclaim),
    ) -> Result<(), SyscallStatus> {
        let (bar_u8, bar, range, page_count) = bar_spec;
        let (mapper, deferred_io) = hw;
        let dom = mem.domain;
        for i in 0..page_count {
            let page_off = (i * FRAME_SIZE) as u64;
            if dev
                .msix
                .is_some_and(|m| m.page_is_excluded(bar_u8, page_off))
            {
                continue;
            }
            let va = VirtAddr(range.start.as_usize() + i * FRAME_SIZE);
            let pa = bar.phys_base + page_off;
            let needed_pt = mapper.pt_frames_for_published_page(&mem.space.root, va);
            if let Err(err) = domains.charge_frames(dom, needed_pt) {
                Self::unmap_prefix_deferred(range.start, i, mem, mapper, deferred_io);
                return Err(err.to_syscall_status());
            }
            let pt_before = mapper.published_root_frame_count(&mem.space.root);
            let map_res = mapper.map_user_mmio_page(&mut mem.space.root, va, pa);
            let pt_after = mapper.published_root_frame_count(&mem.space.root);
            let actual_pt = pt_after.saturating_sub(pt_before);

            if map_res.is_err() {
                domains.credit_frames(dom, needed_pt.saturating_sub(actual_pt));
                mem.record_charged_frames(actual_pt);
                Self::unmap_prefix_deferred(range.start, i, mem, mapper, deferred_io);
                return Err(SyscallStatus::OutOfMemory);
            }
            if actual_pt < needed_pt {
                domains.credit_frames(dom, needed_pt - actual_pt);
            } else if actual_pt > needed_pt && domains.charge_frames(dom, actual_pt - needed_pt).is_err() {
                // Defensive accounting adjustment; `needed_pt` is already an upper bound.
            }
            mem.record_charged_frames(actual_pt);
        }
        Ok(())
    }

    fn unmap_prefix_deferred(
        start: VirtAddr,
        pages: usize,
        mem: &mut ProcessMemory<X86PublishedRoot>,
        mapper: &mut X86PageMapper,
        deferred_io: &mut DeferredIoReclaim,
    ) {
        if pages > 0
            && let Some(mapped_prefix) = PageRange::new(start, pages * FRAME_SIZE)
            && let Ok(Some((pcid, ever))) =
                mapper.unmap_published_range_deferred(&mut mem.space.root, mapped_prefix)
        {
            deferred_io.push_shootdown(pcid, ever);
        }
    }

    fn rollback_mmio_region(
        &mut self,
        slot_idx: usize,
        region_id: Option<RegionId>,
        range: PageRange,
        mem: &mut ProcessMemory<X86PublishedRoot>,
        mapper: &mut X86PageMapper,
        deferred_io: &mut DeferredIoReclaim,
    ) {
        if let Some(id) = region_id {
            let _ = mem.detach_region(id);
        }
        if let Ok(Some((pcid, ever))) =
            mapper.unmap_published_range_deferred(&mut mem.space.root, range)
        {
            deferred_io.push_shootdown(pcid, ever);
        }
        self.release_slot_if_unused(slot_idx, mem, deferred_io);
    }

    /// Map a verified `PCIe` MMIO BAR (`cap_invoke::IO_MAP_MMIO = 0x10`) into
    /// `(pid, epoch)`'s isolated Ring-3 `ProcessMemory.regions`, strictly excluding
    /// any MSI-X Table/PBA pages (`NOT PRESENT` in Ring 3; `IOMMU-IO-SPEC §5.2`),
    /// copying the canonical 48-byte [`PciBarMapInfo`] via `PHYS_MAP_BASE`,
    /// binding the hardware `IommuDomain` and setting `PCI_CMD_BUS_MASTER = 1`
    /// strictly iff `held_rights.contains(IoClass::DMA)`, and returning `mmio_base_va`.
    pub fn map_mmio(
        &mut self,
        owner: (ProcessId, Epoch, PciBdf, IoClass, NonZeroEpoch),
        bar_idx: u64,
        user_buf: (u64, usize),
        mem: &mut ProcessMemory<X86PublishedRoot>,
        domains: &mut DomainTable,
        hw: (&mut X86PageMapper, &'static FrameAllocator, &mut DeferredIoReclaim),
    ) -> Result<u64, SyscallStatus> {
        let (pid, epoch, bdf, held_rights, grant_epoch) = owner;
        let (user_info_ptr, user_info_cap) = user_buf;
        let (mapper, frame_alloc, deferred_io) = hw;

        let dev = pci::find_by_bdf(bdf).ok_or(SyscallStatus::NotFound)?;
        let wants_bus_master = held_rights.contains(IoClass::DMA);
        let (bar_u8, bar, page_count) =
            Self::validate_bar_for_map(&dev, bar_idx, user_info_cap, wants_bus_master)?;
        let byte_len = page_count * FRAME_SIZE;

        let already_had_mmio = Self::has_any_mmio_for_bdf(mem, bdf);
        let dom = mem.domain;
        let slot_idx = self.find_or_alloc_slot(pid, epoch, dom, bdf, grant_epoch)?;
        if Self::has_mmio_bar_for_bdf(mem, bdf, bar_u8) {
            return Err(SyscallStatus::AlreadyExists);
        }
        if Self::mmio_bar_count_for_bdf(mem, bdf) >= MAX_MMIO_BARS_PER_DEV {
            self.release_slot_if_unused(slot_idx, mem, deferred_io);
            return Err(SyscallStatus::CapacityExceeded);
        }
        if validate_io_user_write(mem, mapper, user_info_ptr, PCI_BAR_MAP_INFO_WIRE_SIZE).is_err() {
            self.release_slot_if_unused(slot_idx, mem, deferred_io);
            return Err(SyscallStatus::InvalidArgument);
        }
        let region_limit = MAX_REGIONS.min(mem.max_regions() as usize);
        if mem.region_count() >= region_limit {
            self.release_slot_if_unused(slot_idx, mem, deferred_io);
            return Err(SyscallStatus::CapacityExceeded);
        }
        let Some(range) = mem.reserve_non_overlapping(byte_len) else {
            self.release_slot_if_unused(slot_idx, mem, deferred_io);
            return Err(SyscallStatus::OutOfMemory);
        };
        let mmio_base_va = range.start.as_usize() as u64;

        if let Err(err) = Self::map_bar_pages_uc(
            &dev,
            (bar_u8, bar, range, page_count),
            mem,
            domains,
            (mapper, deferred_io),
        ) {
            self.release_slot_if_unused(slot_idx, mem, deferred_io);
            return Err(err);
        }

        let region = Region::new_mmio_bar(RegionId(0), epoch, range, bdf, bar_u8);
        let Ok(region_id) = mem.attach_region(region) else {
            self.rollback_mmio_region(slot_idx, None, range, mem, mapper, deferred_io);
            return Err(SyscallStatus::CapacityExceeded);
        };

        let Some(pci_info) =
            dev.build_bar_map_info(bar_u8, mmio_base_va, u64::from(region_id.0))
        else {
            self.rollback_mmio_region(slot_idx, Some(region_id), range, mem, mapper, deferred_io);
            return Err(SyscallStatus::InvalidArgument);
        };
        let mut wire = [0u8; PCI_BAR_MAP_INFO_WIRE_SIZE];
        let copy_ok = pci_info.encode_to_slice(&mut wire).is_ok()
            && validate_io_user_write(mem, mapper, user_info_ptr, PCI_BAR_MAP_INFO_WIRE_SIZE)
                .is_ok_and(|slice| uaccess::copy_to_validated(&slice, &wire).is_ok());
        if !copy_ok {
            self.rollback_mmio_region(slot_idx, Some(region_id), range, mem, mapper, deferred_io);
            return Err(SyscallStatus::InvalidArgument);
        }

        // Bind hardware IommuDomain BEFORE enabling `PCI_CMD_BUS_MASTER = 1`!
        if wants_bus_master
            && let Err(err) = self.ensure_iommu_domain_bound(slot_idx, domains, frame_alloc)
        {
            self.rollback_mmio_region(slot_idx, Some(region_id), range, mem, mapper, deferred_io);
            return Err(err);
        }

        // Synchronously reset hardware on the first BAR map, setting `BUS_MASTER = 1`
        // strictly iff `held_rights.contains(IoClass::DMA)` (`QA-028 §1`).
        if !already_had_mmio && !pci::reset_device(bdf, wants_bus_master) {
            self.rollback_mmio_region(slot_idx, Some(region_id), range, mem, mapper, deferred_io);
            return Err(SyscallStatus::InvalidState);
        }

        Ok(mmio_base_va)
    }

    fn alloc_and_map_dma_frames(
        pid: ProcessId,
        num_pages: usize,
        range: PageRange,
        frame_ids: &mut [PhysFrameId; MAX_IO_DMA_PAGES_PER_GRANT_USIZE],
        mem: &mut ProcessMemory<X86PublishedRoot>,
        domains: &mut DomainTable,
        hw: (&mut X86PageMapper, &'static FrameAllocator, &mut DeferredIoReclaim),
    ) -> Result<OwnedFrameChain, SyscallStatus> {
        let (mapper, frame_alloc, deferred_io) = hw;
        let dom = mem.domain;
        let owner_pid = u32::try_from(pid.get()).unwrap_or(u32::MAX);
        let mut chain = OwnedFrameChain::empty(FrameState::DmaPinned);
        let mut mapped_pages = 0usize;
        let mut alloc_err: Option<SyscallStatus> = None;
        let dm_limit = direct_map_limit();

        for (i, fid_slot) in frame_ids.iter_mut().enumerate().take(num_pages) {
            let va = VirtAddr(range.start.as_usize() + i * FRAME_SIZE);
            let needed_pt = mapper.pt_frames_for_published_page(&mem.space.root, va);
            let Some(pre_charge) = 1u32.checked_add(needed_pt) else {
                alloc_err = Some(SyscallStatus::OutOfMemory);
                break;
            };
            if let Err(err) = domains.charge_frames(dom, pre_charge) {
                alloc_err = Some(err.to_syscall_status());
                break;
            }
            let Some(frame) =
                frame_alloc.alloc_frame_from(crate::arch::core_id(), FrameState::DmaPinned)
            else {
                domains.credit_frames(dom, pre_charge);
                alloc_err = Some(SyscallStatus::OutOfMemory);
                break;
            };
            let fid = frame.id();
            let phys = frame.phys_addr();
            if phys
                .checked_add(FRAME_SIZE as u64)
                .is_none_or(|end| end > dm_limit)
            {
                let mut tmp = OwnedFrameChain::empty(FrameState::DmaPinned);
                frame_alloc.link_frame_chain(&mut tmp, frame, owner_pid);
                frame_alloc.transition_frame_chain_state(
                    &mut tmp,
                    FrameState::DmaPinned,
                    FrameState::UserRam,
                );
                frame_alloc.free_frame_chain(tmp, FrameState::UserRam);
                domains.credit_frames(dom, pre_charge);
                alloc_err = Some(SyscallStatus::OutOfMemory);
                break;
            }

            let pt_before = mapper.published_root_frame_count(&mem.space.root);
            let map_ok = mapper.zero_frame(fid).is_ok()
                && mapper
                    .map_published_page(
                        &mut mem.space.root,
                        va,
                        fid,
                        Protection::ReadWrite,
                        CacheMode::WriteBack,
                    )
                    .is_ok();
            let pt_after = mapper.published_root_frame_count(&mem.space.root);
            let actual_pt = pt_after.saturating_sub(pt_before);

            if !map_ok {
                let mut tmp = OwnedFrameChain::empty(FrameState::DmaPinned);
                frame_alloc.link_frame_chain(&mut tmp, frame, owner_pid);
                frame_alloc.transition_frame_chain_state(
                    &mut tmp,
                    FrameState::DmaPinned,
                    FrameState::UserRam,
                );
                frame_alloc.free_frame_chain(tmp, FrameState::UserRam);
                domains.credit_frames(dom, pre_charge.saturating_sub(actual_pt));
                mem.record_charged_frames(actual_pt);
                alloc_err = Some(SyscallStatus::OutOfMemory);
                break;
            }
            if actual_pt < needed_pt {
                domains.credit_frames(dom, needed_pt - actual_pt);
            } else if actual_pt > needed_pt && domains.charge_frames(dom, actual_pt - needed_pt).is_err() {
                // Defensive accounting adjustment; `needed_pt` is already an upper bound.
            }
            mem.record_charged_frames(1 + actual_pt);
            frame_alloc.link_frame_chain(&mut chain, frame, owner_pid);
            *fid_slot = fid;
            mapped_pages += 1;
        }

        if let Some(err) = alloc_err {
            Self::unmap_prefix_deferred(range.start, mapped_pages, mem, mapper, deferred_io);
            let pages = chain.len();
            if pages > 0 {
                frame_alloc.transition_frame_chain_state(
                    &mut chain,
                    FrameState::DmaPinned,
                    FrameState::UserRam,
                );
                mem.record_credited_frames(pages);
                deferred_io.push_dma_chain(dom, chain, frame_alloc);
            }
            return Err(err);
        }
        Ok(chain)
    }

    fn map_dma_iova(
        iommu_dom_id: Option<u16>,
        dom: DomainHandle,
        pid: ProcessId,
        frame_ids: &[PhysFrameId],
        perm: DmaPerm,
        domains: &mut DomainTable,
        frame_alloc: &'static FrameAllocator,
    ) -> Result<IoVa, SyscallStatus> {
        let Some(did) = iommu_dom_id else {
            return Ok(IoVa(frame_ids[0].byte_addr()));
        };
        domains
            .charge_frames(dom, WORST_CASE_SLPT_GRANT_PT_FRAMES)
            .map_err(halos_cap::CapError::to_syscall_status)?;
        let pt_before = iommu::domain_slpt_frame_count(did);
        let owner_pid = u32::try_from(pid.get()).unwrap_or(u32::MAX);
        match iommu::map_dma_grant(did, frame_ids, perm, owner_pid, frame_alloc) {
            Ok((mapped_iova, slpt_added)) => {
                let actual_added = iommu::domain_slpt_frame_count(did)
                    .saturating_sub(pt_before)
                    .max(slpt_added);
                if actual_added < WORST_CASE_SLPT_GRANT_PT_FRAMES {
                    domains.credit_frames(dom, WORST_CASE_SLPT_GRANT_PT_FRAMES - actual_added);
                }
                Ok(mapped_iova)
            }
            Err(err) => {
                let actual_added = iommu::domain_slpt_frame_count(did).saturating_sub(pt_before);
                if actual_added < WORST_CASE_SLPT_GRANT_PT_FRAMES {
                    domains.credit_frames(dom, WORST_CASE_SLPT_GRANT_PT_FRAMES - actual_added);
                }
                Err(err)
            }
        }
    }

    fn rollback_dma_mapping(
        &mut self,
        slot_idx: usize,
        unmap_iova: Option<(PciBdf, IoVa, u32)>,
        range: PageRange,
        mut chain: Option<OwnedFrameChain>,
        mem: &mut ProcessMemory<X86PublishedRoot>,
        hw: (&mut X86PageMapper, &FrameAllocator, &mut DeferredIoReclaim),
    ) {
        let (mapper, frame_alloc, deferred_io) = hw;
        let dom = mem.domain;
        if let Some((bdf, iova, pages_u32)) = unmap_iova
            && let Some((d_id, u_idx)) = iommu::unmap_dma_grant_phase1(bdf, iova, pages_u32)
        {
            deferred_io.push_iotlb_flush(d_id, u_idx);
        }
        if let Ok(Some((pcid, ever))) =
            mapper.unmap_published_range_deferred(&mut mem.space.root, range)
        {
            deferred_io.push_shootdown(pcid, ever);
        }
        if let Some(mut c) = chain.take() {
            let pages = c.len();
            frame_alloc.transition_frame_chain_state(
                &mut c,
                FrameState::DmaPinned,
                FrameState::UserRam,
            );
            mem.record_credited_frames(pages);
            deferred_io.push_dma_chain(dom, c, frame_alloc);
        }
        self.release_slot_if_unused(slot_idx, mem, deferred_io);
    }

    fn prepare_dma_alloc_slot(
        &mut self,
        owner: (ProcessId, Epoch, PciBdf, NonZeroEpoch),
        num_pages_u64: u64,
        user_buf: (u64, usize),
        mem: &mut ProcessMemory<X86PublishedRoot>,
        hw: (&X86PageMapper, &mut DeferredIoReclaim),
    ) -> Result<(usize, usize, u32, usize, u32, PageRange), SyscallStatus> {
        let (pid, epoch, bdf, grant_epoch) = owner;
        let (user_out_ptr, user_out_cap) = user_buf;
        let (mapper, deferred_io) = hw;

        let _dev = pci::find_by_bdf(bdf).ok_or(SyscallStatus::NotFound)?;
        if cfg!(feature = "require-iommu") && !iommu::is_active() {
            return Err(SyscallStatus::PermissionDenied);
        }
        if num_pages_u64 == 0
            || num_pages_u64 > MAX_IO_DMA_PAGES_PER_GRANT
            || (!iommu::is_active() && num_pages_u64 != 1)
        {
            return Err(SyscallStatus::InvalidArgument);
        }
        let num_pages =
            usize::try_from(num_pages_u64).map_err(|_| SyscallStatus::InvalidArgument)?;
        let num_pages_u32 =
            u32::try_from(num_pages).map_err(|_| SyscallStatus::InvalidArgument)?;
        let byte_len = num_pages * FRAME_SIZE;
        let byte_len_u32 = u32::try_from(byte_len).map_err(|_| SyscallStatus::InvalidArgument)?;
        if user_out_cap < DMA_GRANT_INFO_WIRE_SIZE {
            return Err(SyscallStatus::CapacityExceeded);
        }

        let dom = mem.domain;
        let slot_idx = self.find_or_alloc_slot(pid, epoch, dom, bdf, grant_epoch)?;
        if Self::dma_count_for_bdf(mem, bdf) >= MAX_IO_DMA_PAGES_PER_PROC {
            self.release_slot_if_unused(slot_idx, mem, deferred_io);
            return Err(SyscallStatus::CapacityExceeded);
        }
        if validate_io_user_write(mem, mapper, user_out_ptr, DMA_GRANT_INFO_WIRE_SIZE).is_err() {
            self.release_slot_if_unused(slot_idx, mem, deferred_io);
            return Err(SyscallStatus::InvalidArgument);
        }
        let region_limit = MAX_REGIONS.min(mem.max_regions() as usize);
        if mem.region_count() >= region_limit {
            self.release_slot_if_unused(slot_idx, mem, deferred_io);
            return Err(SyscallStatus::CapacityExceeded);
        }
        let Some(range) = mem.reserve_non_overlapping(byte_len) else {
            self.release_slot_if_unused(slot_idx, mem, deferred_io);
            return Err(SyscallStatus::OutOfMemory);
        };
        Ok((
            slot_idx,
            num_pages,
            num_pages_u32,
            byte_len,
            byte_len_u32,
            range,
        ))
    }

    fn write_dma_grant_info(
        info: &DmaGrantInfo,
        user_out_ptr: u64,
        mem: &ProcessMemory<X86PublishedRoot>,
        mapper: &X86PageMapper,
    ) -> bool {
        let mut wire = [0u8; DMA_GRANT_INFO_WIRE_SIZE];
        info.encode_to_slice(&mut wire).is_ok()
            && validate_io_user_write(mem, mapper, user_out_ptr, DMA_GRANT_INFO_WIRE_SIZE)
                .is_ok_and(|slice| uaccess::copy_to_validated(&slice, &wire).is_ok())
    }

    fn emit_dma_map_probe(
        pid: ProcessId,
        dom: DomainHandle,
        bdf: PciBdf,
        iova: IoVa,
        byte_len: usize,
        perm: DmaPerm,
        domains: &DomainTable,
    ) {
        if htrace::is_provider_enabled(ProbeProvider::IO) {
            let dom_id = domains.domain_id_of(dom).ok();
            htrace::emit_probe(ProbeEvent::new_optional(
                ProbeProvider::IO,
                probe_id::IO_DMA_MAP,
                Some(pid),
                dom_id,
                [u64::from(bdf.to_u32()), iova.0, byte_len as u64, perm as u64],
            ));
        }
    }

    /// Allocate `1..=64` zeroed 4 KiB `FrameState::DmaPinned` frames (`cap_invoke::IO_ALLOC_DMA = 0x11`),
    /// map them into the device's hardware `IommuDomain` at a guarded `IoVa >= 4 GiB`
    /// with directional `DmaPerm`, attach as `RegionBacking::DmaPinned`, copy the
    /// canonical 32-byte [`DmaGrantInfo`] to `user_out_ptr`, emit `io:dma_map (0x0800)`,
    /// and return `iova.0`.
    pub fn alloc_dma_pages(
        &mut self,
        owner: (ProcessId, Epoch, PciBdf, NonZeroEpoch),
        dma: (u64, DmaPerm),
        user_buf: (u64, usize),
        mem: &mut ProcessMemory<X86PublishedRoot>,
        domains: &mut DomainTable,
        hw: (&mut X86PageMapper, &'static FrameAllocator, &mut DeferredIoReclaim),
    ) -> Result<u64, SyscallStatus> {
        let (pid, epoch, bdf, _) = owner;
        let (num_pages_u64, perm) = dma;
        let (user_out_ptr, _) = user_buf;
        let (mapper, frame_alloc, deferred_io) = hw;
        let dom = mem.domain;

        let (slot_idx, num_pages, num_pages_u32, byte_len, byte_len_u32, range) =
            self.prepare_dma_alloc_slot(owner, num_pages_u64, user_buf, mem, (mapper, deferred_io))?;

        let iommu_dom_id = match self.ensure_iommu_domain_bound(slot_idx, domains, frame_alloc) {
            Ok(id) => id,
            Err(err) => {
                self.release_slot_if_unused(slot_idx, mem, deferred_io);
                return Err(err);
            }
        };

        let mut frame_ids = [PhysFrameId(0); MAX_IO_DMA_PAGES_PER_GRANT_USIZE];
        let chain = match Self::alloc_and_map_dma_frames(
            pid,
            num_pages,
            range,
            &mut frame_ids,
            mem,
            domains,
            (mapper, frame_alloc, deferred_io),
        ) {
            Ok(c) => c,
            Err(err) => {
                self.release_slot_if_unused(slot_idx, mem, deferred_io);
                return Err(err);
            }
        };

        let iova = match Self::map_dma_iova(
            iommu_dom_id,
            dom,
            pid,
            &frame_ids[..num_pages],
            perm,
            domains,
            frame_alloc,
        ) {
            Ok(dev_iova) => dev_iova,
            Err(err) => {
                self.rollback_dma_mapping(
                    slot_idx,
                    None,
                    range,
                    Some(chain),
                    mem,
                    (mapper, frame_alloc, deferred_io),
                );
                return Err(err);
            }
        };

        let region = Region::new_dma_pinned(RegionId(0), epoch, range, bdf, iova, perm, chain);
        let region_id = match mem.attach_region(region) {
            Ok(id) => id,
            Err((_, mut returned_region)) => {
                let unmap_iova = iommu_dom_id.map(|_| (bdf, iova, num_pages_u32));
                self.rollback_dma_mapping(
                    slot_idx,
                    unmap_iova,
                    range,
                    returned_region.take_frames(),
                    mem,
                    (mapper, frame_alloc, deferred_io),
                );
                return Err(SyscallStatus::CapacityExceeded);
            }
        };

        let info = DmaGrantInfo {
            region_id: u64::from(region_id.0),
            user_va: range.start.as_usize() as u64,
            iova,
            byte_len: byte_len_u32,
            perm,
            reserved: [0; 3],
        };
        if !Self::write_dma_grant_info(&info, user_out_ptr, mem, mapper) {
            let unmap_iova = iommu_dom_id.map(|_| (bdf, iova, num_pages_u32));
            let frames = mem
                .detach_region(region_id)
                .and_then(|mut detached| detached.take_frames());
            self.rollback_dma_mapping(
                slot_idx,
                unmap_iova,
                range,
                frames,
                mem,
                (mapper, frame_alloc, deferred_io),
            );
            return Err(SyscallStatus::InvalidArgument);
        }

        Self::emit_dma_map_probe(pid, dom, bdf, iova, byte_len, perm, domains);
        Ok(iova.0)
    }

    /// Free one explicitly identified `DmaPinned` region (`cap_invoke::IO_FREE_DMA = 0x12`),
    /// clearing SLPT entries, deferring IOTLB flush + targeted CPU TLB shootdown +
    /// physical frame free strictly OUTSIDE `KERNEL_STATE`, emitting `io:dma_unmap (0x0801)`,
    /// and returning `RAX = pages_freed` (`IOMMU-IO-SPEC §6.1`, `QA-028 §4`).
    pub fn free_dma_region(
        &mut self,
        owner: (ProcessId, Epoch, PciBdf, NonZeroEpoch),
        region_id_raw: u64,
        mem: &mut ProcessMemory<X86PublishedRoot>,
        domains: &DomainTable,
        hw: (&mut X86PageMapper, &FrameAllocator, &mut DeferredIoReclaim),
    ) -> Result<u64, SyscallStatus> {
        let (pid, epoch, bdf, grant_epoch) = owner;
        let (mapper, frame_alloc, deferred_io) = hw;
        let Ok(id_u16) = u16::try_from(region_id_raw) else {
            return Err(SyscallStatus::InvalidArgument);
        };
        let region_id = RegionId(id_u16);
        let dom = mem.domain;

        // Enforce generation-bound ownership before mutating regions/SLPT (`NEW-MF-1`).
        let mut owner_slot = None;
        for (slot_idx, slot) in self.owners.iter().enumerate() {
            if let Some(rec) = slot
                && rec.bdf == bdf
            {
                if rec.pid != pid || rec.epoch != epoch || rec.grant_epoch != grant_epoch {
                    return Err(SyscallStatus::PermissionDenied);
                }
                owner_slot = Some(slot_idx);
                break;
            }
        }

        let iova = {
            let Some(reg) = mem.find_region(region_id) else {
                return Err(SyscallStatus::NotFound);
            };
            match reg.backing {
                RegionBacking::DmaPinned {
                    bdf: r_bdf,
                    iova_base,
                    ..
                } if r_bdf == bdf => iova_base,
                _ => return Err(SyscallStatus::PermissionDenied),
            }
        };
        let mut detached = mem.detach_region(region_id).ok_or(SyscallStatus::NotFound)?;
        let pages = detached.pages;
        let Some(mut chain) = detached.take_frames() else {
            return Err(SyscallStatus::NotFound);
        };

        let chain_pages = chain.len();
        let page_count = chain_pages as usize;
        let byte_len = page_count * FRAME_SIZE;

        // Clear SLPT leaf entries under lock and defer IOTLB invalidation BEFORE DMA frames free!
        if let Some(slot_idx) = owner_slot
            && let Some(rec) = self.owners[slot_idx]
            && rec.iommu_domain_id.is_some()
            && let Some((d_id, u_idx)) = iommu::unmap_dma_grant_phase1(bdf, iova, chain_pages)
        {
            deferred_io.push_iotlb_flush(d_id, u_idx);
        }

        if let Ok(Some((pcid, ever))) =
            mapper.unmap_published_range_deferred(&mut mem.space.root, pages)
        {
            deferred_io.push_shootdown(pcid, ever);
        }
        if chain.state() == FrameState::DmaPinned {
            frame_alloc.transition_frame_chain_state(
                &mut chain,
                FrameState::DmaPinned,
                FrameState::UserRam,
            );
        }
        mem.record_credited_frames(chain_pages);
        deferred_io.push_dma_chain(dom, chain, frame_alloc);

        if let Some(slot_idx) = owner_slot {
            self.release_slot_if_unused(slot_idx, mem, deferred_io);
        }

        if htrace::is_provider_enabled(ProbeProvider::IO) {
            let dom_id = domains.domain_id_of(dom).ok();
            htrace::emit_probe(ProbeEvent::new_optional(
                ProbeProvider::IO,
                probe_id::IO_DMA_UNMAP,
                Some(pid),
                dom_id,
                [u64::from(bdf.to_u32()), iova.0, byte_len as u64, 0],
            ));
        }

        Ok(u64::from(chain_pages))
    }

    /// Bind a hardware IRQ for a `DeviceIo` grant (`cap_invoke::IO_BIND_IRQ = 0x13`),
    /// stamping `grant_epoch` into [`DeviceOwnerRecord`] and rejecting any competing
    /// active `grant_epoch` for `bdf` (`NEW-MF-1`).
    pub fn bind_irq_for_grant(
        &mut self,
        owner: (ProcessId, Epoch, DomainHandle, PciBdf, NonZeroEpoch),
        irq_src_idx: u16,
        notify: (EndpointHandle, EndpointId, u8),
        mem: &ProcessMemory<X86PublishedRoot>,
        deferred_io: &mut DeferredIoReclaim,
    ) -> Result<u8, SyscallStatus> {
        let (pid, epoch, domain, bdf, grant_epoch) = owner;
        let _dev = pci::find_by_bdf(bdf).ok_or(SyscallStatus::NotFound)?;
        let slot_idx = self.find_or_alloc_slot(pid, epoch, domain, bdf, grant_epoch)?;
        match irq::bind_irq(bdf, irq_src_idx, (pid, epoch), notify) {
            Ok(vec) => Ok(vec),
            Err(status) => {
                self.release_slot_if_unused(slot_idx, mem, deferred_io);
                Err(status)
            }
        }
    }

    /// Verify that a `DeviceIo` grant calling `IO_ACK_IRQ` matches the active
    /// `DeviceOwnerRecord` (if bound) (`NEW-MF-1`).
    pub fn verify_grant_for_irq_ack(
        &self,
        pid: ProcessId,
        epoch: Epoch,
        bdf: PciBdf,
        grant_epoch: NonZeroEpoch,
    ) -> Result<(), SyscallStatus> {
        for rec in self.owners.iter().flatten() {
            if rec.bdf == bdf {
                if rec.pid == pid && rec.epoch == epoch && rec.grant_epoch == grant_epoch {
                    return Ok(());
                }
                return Err(SyscallStatus::PermissionDenied);
            }
        }
        Ok(())
    }

    /// Synchronously reset the hardware device at `bdf` with Bus Master disabled
    /// and interrupts quiesced (`cap_invoke::IO_RESET_DEVICE = 0x15`), enforcing
    /// generation-bound `grant_epoch` exclusivity (`NEW-MF-1`).
    pub fn reset_device(
        &mut self,
        owner: (ProcessId, Epoch, DomainHandle, PciBdf, NonZeroEpoch),
    ) -> Result<(), SyscallStatus> {
        let (pid, epoch, domain, bdf, grant_epoch) = owner;
        let _dev = pci::find_by_bdf(bdf).ok_or(SyscallStatus::NotFound)?;
        let _slot_idx = self.find_or_alloc_slot(pid, epoch, domain, bdf, grant_epoch)?;
        pci::quiesce_interrupts(bdf);
        if pci::reset_device(bdf, false) {
            Ok(())
        } else {
            Err(SyscallStatus::InvalidState)
        }
    }

    /// Generation-bound reclamation (`NEW-MF-1`): synchronously unbind IRQs, halt
    /// hardware DMA (`BUS_MASTER = 0`), detach hardware `IommuDomain` phase-1, and
    /// reset `bdf` STRICTLY iff an active [`DeviceOwnerRecord`] matches BOTH `bdf`
    /// AND `grant_epoch`.
    ///
    /// If no active record matches `(bdf, grant_epoch)` (unactivated grant, already
    /// detached by `pre_halt_process_io`, or unwound duplicate mint), returns `None`
    /// immediately as a pure O(1) NO-OP without touching hardware or any active owner!
    pub fn halt_and_detach_by_grant(
        &mut self,
        bdf: PciBdf,
        grant_epoch: NonZeroEpoch,
    ) -> Option<(IoResetRecord, Option<(DomainHandle, DetachedIommuDomain)>)> {
        let slot_idx = self
            .owners
            .iter()
            .position(|s| matches!(s, Some(r) if r.bdf == bdf && r.grant_epoch == grant_epoch))?;
        let rec = self.owners[slot_idx].take()?;
        let _ = irq::unbind_all_for_bdf(rec.bdf);
        pci::quiesce_interrupts(rec.bdf);
        let hw_reset_ok = if pci::find_by_bdf(rec.bdf).is_some() {
            pci::reset_device(rec.bdf, false)
        } else {
            true
        };
        let detached_iommu = if rec.iommu_domain_id.is_some() {
            iommu::detach_device_domain_phase1(rec.bdf).map(|d| (rec.domain, d))
        } else {
            None
        };
        // Hardware IOMMU detachment guarantees zero DMA access once IOTLB flushes,
        // even if a wedged device ignores `device_status = 0`!
        let reset_ok = detached_iommu.is_some() || hw_reset_ok;
        if !reset_ok {
            crate::serial_println!(
                "[IO] WARNING: PCI device reset failed for bdf={:#x} pid={} epoch={}; quarantining DMA frames",
                rec.bdf.to_u32(),
                rec.pid.get(),
                rec.epoch.get(),
            );
        }
        Some((
            IoResetRecord {
                bdf: rec.bdf,
                pid: rec.pid,
                epoch: rec.epoch,
                reset_ok,
                is_io_queue: false,
            },
            detached_iommu,
        ))
    }

    /// Synchronously halt hardware DMA & detach every `DeviceIo` device owned by
    /// `(pid, epoch)`, streaming each detached outcome directly to `on_detached`
    /// with zero intermediate stack arrays (`NEW-MF-2`).
    pub fn halt_and_detach_for_process(
        &mut self,
        pid: ProcessId,
        epoch: Epoch,
        mut on_detached: impl FnMut(IoResetRecord, Option<(DomainHandle, DetachedIommuDomain)>),
    ) {
        for slot in &mut self.owners {
            if matches!(slot, Some(r) if r.pid == pid && r.epoch == epoch)
                && let Some(rec) = slot.take()
            {
                let _ = irq::unbind_all_for_bdf(rec.bdf);
                pci::quiesce_interrupts(rec.bdf);
                let hw_reset_ok = if pci::find_by_bdf(rec.bdf).is_some() {
                    pci::reset_device(rec.bdf, false)
                } else {
                    true
                };
                let detached_iommu = if rec.iommu_domain_id.is_some() {
                    iommu::detach_device_domain_phase1(rec.bdf).map(|d| (rec.domain, d))
                } else {
                    None
                };
                let reset_ok = detached_iommu.is_some() || hw_reset_ok;
                if !reset_ok {
                    crate::serial_println!(
                        "[IO] WARNING: PCI device reset failed for bdf={:#x} pid={} epoch={}; quarantining DMA frames",
                        rec.bdf.to_u32(),
                        rec.pid.get(),
                        rec.epoch.get(),
                    );
                }
                on_detached(
                    IoResetRecord {
                        bdf: rec.bdf,
                        pid: rec.pid,
                        epoch: rec.epoch,
                        reset_ok,
                        is_io_queue: false,
                    },
                    detached_iommu,
                );
            }
        }
    }

    /// Scenario B (live-process revocation): detach & unmap all `MmioBar`,
    /// `DmaPinned`, and `IoQueuePool` regions belonging to `rec.bdf` on a still-live
    /// `ProcessMemory`, deferring targeted TLB shootdowns + physical frame reclamation
    /// into `deferred_io` strictly OUTSIDE `KERNEL_STATE` (`SIMPLIFY-1`).
    pub fn unpin_bdf_in_live_mem(
        rec: IoResetRecord,
        mem: &mut ProcessMemory<X86PublishedRoot>,
        hw: (&mut X86PageMapper, &FrameAllocator, &mut DeferredIoReclaim),
    ) {
        let (mapper, frame_alloc, deferred_io) = hw;
        let dom = mem.domain;
        let mut mmio_ids = [RegionId(0); MAX_REGIONS];
        let mut mmio_count = 0usize;
        let mut pinned_ids = [RegionId(0); MAX_REGIONS];
        let mut pinned_is_pool = [false; MAX_REGIONS];
        let mut pinned_count = 0usize;

        for reg in mem.regions_iter() {
            match reg.backing {
                RegionBacking::MmioBar { bdf, .. }
                    if bdf == rec.bdf && mmio_count < mmio_ids.len() =>
                {
                    mmio_ids[mmio_count] = reg.id;
                    mmio_count += 1;
                }
                RegionBacking::DmaPinned { bdf, .. }
                    if bdf == rec.bdf && pinned_count < pinned_ids.len() =>
                {
                    pinned_ids[pinned_count] = reg.id;
                    pinned_is_pool[pinned_count] = false;
                    pinned_count += 1;
                }
                RegionBacking::IoQueuePool { bdf, .. }
                    if bdf == rec.bdf && pinned_count < pinned_ids.len() =>
                {
                    pinned_ids[pinned_count] = reg.id;
                    pinned_is_pool[pinned_count] = true;
                    pinned_count += 1;
                }
                _ => {}
            }
        }

        for &rid in &mmio_ids[..mmio_count] {
            if let Some(detached) = mem.detach_region(rid)
                && let Ok(Some((pcid, ever))) =
                    mapper.unmap_published_range_deferred(&mut mem.space.root, detached.pages)
            {
                deferred_io.push_shootdown(pcid, ever);
            }
        }

        for i in 0..pinned_count {
            let rid = pinned_ids[i];
            let src_state = if pinned_is_pool[i] {
                FrameState::IoQueuePool
            } else {
                FrameState::DmaPinned
            };
            if let Some(mut detached) = mem.detach_region(rid) {
                if let Ok(Some((pcid, ever))) =
                    mapper.unmap_published_range_deferred(&mut mem.space.root, detached.pages)
                {
                    deferred_io.push_shootdown(pcid, ever);
                }
                if let Some(mut chain) = detached.take_frames() {
                    if rec.reset_ok {
                        let pages = chain.len();
                        if chain.state() == src_state {
                            frame_alloc.transition_frame_chain_state(
                                &mut chain,
                                src_state,
                                FrameState::UserRam,
                            );
                        }
                        mem.record_credited_frames(pages);
                        deferred_io.push_dma_chain(dom, chain, frame_alloc);
                    } else {
                        if chain.state() == src_state {
                            frame_alloc.transition_frame_chain_state(
                                &mut chain,
                                src_state,
                                FrameState::VmmResetQuarantined,
                            );
                        }
                        let _ = chain.leak_quarantined();
                    }
                }
            }
        }
    }

    /// Scenario A (process teardown): prepare every `DmaPinned` and `IoQueuePool`
    /// region inside a departing `ProcessMemory` BEFORE `reclaim_published_memory`
    /// / `reclaim_published_root_and_frames` destroys the root and frees `UserRam` chains.
    pub fn prepare_mem_for_teardown(
        mem: &mut ProcessMemory<X86PublishedRoot>,
        reset_outcomes: &mut [Option<IoResetRecord>],
        frame_alloc: &FrameAllocator,
    ) {
        let mut pinned_entries: [Option<(RegionId, PciBdf, FrameState)>; MAX_REGIONS] =
            [None; MAX_REGIONS];
        let mut pinned_count = 0usize;

        for reg in mem.regions_iter() {
            match reg.backing {
                RegionBacking::DmaPinned { bdf, .. } if pinned_count < pinned_entries.len() => {
                    pinned_entries[pinned_count] = Some((reg.id, bdf, FrameState::DmaPinned));
                    pinned_count += 1;
                }
                RegionBacking::IoQueuePool { bdf, .. } if pinned_count < pinned_entries.len() => {
                    pinned_entries[pinned_count] = Some((reg.id, bdf, FrameState::IoQueuePool));
                    pinned_count += 1;
                }
                _ => {}
            }
        }

        for &(rid, bdf, src_state) in pinned_entries[..pinned_count].iter().flatten() {
            let mut reset_ok = None;
            for rec in reset_outcomes.iter().flatten() {
                if rec.pid == mem.pid && rec.epoch == mem.epoch && rec.bdf == bdf {
                    reset_ok = Some(rec.reset_ok);
                    break;
                }
            }
            let ok = reset_ok.unwrap_or_else(|| {
                let _ = irq::unbind_all_for_bdf(bdf);
                pci::quiesce_interrupts(bdf);
                if pci::find_by_bdf(bdf).is_some() {
                    pci::reset_device(bdf, false)
                } else {
                    true
                }
            });
            if let Some(reg) = mem.find_region_mut(rid)
                && let Some(chain) = reg.frames_mut()
                && chain.state() == src_state
            {
                let dst_state = if ok {
                    FrameState::UserRam
                } else {
                    FrameState::VmmResetQuarantined
                };
                frame_alloc.transition_frame_chain_state(chain, src_state, dst_state);
            }
        }

        // Consume all reset records belonging to this torn-down process so
        // `flush_live_unpins_deferred` skips it cleanly.
        for slot in reset_outcomes.iter_mut() {
            if matches!(slot, Some(r) if r.pid == mem.pid && r.epoch == mem.epoch) {
                *slot = None;
            }
        }
    }
}
