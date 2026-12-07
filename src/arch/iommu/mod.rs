//! Mandatory Hardware IOMMU Subsystem (`IOMMU-IO-SPEC-v0_6_0.md §3`, `QA-028`).
//!
//! Probes and initializes hardware DMA + Interrupt Remapping in strict priority:
//! 1. **Intel VT-d** (`ACPI DMAR` — DRHD + 4-level SLPT + Queued Invalidation +
//!    Interrupt Remapping `EIME = 0` + `IOMMU_FAULT_VECTOR = 0x42`)
//! 2. **AMD-Vi** (`ACPI IVRS` — IVHD + default-deny DTE + 4-level AMD v1 SLPT +
//!    Command Buffer `COMPLETION_WAIT` + Event Log)
//! 3. **Paravirtual `virtio-iommu`** (`PCI 0x1AF4:0x1057` — VirtIO 1.2 `requestq`
//!    `ATTACH`/`DETACH`/`MAP`/`UNMAP` with `bypass = 0`)
//! 4. **None (Mediated-Only Mode):** Under `cfg(feature = "require-iommu")` (default),
//!    `CapGrantSpec::MintDeviceIo(IoClass::DMA)` fails closed with `PermissionDenied`
//!    while `CapGrantSpec::MintIoQueue` remains available for Firecracker microVMs.
//!
//! # Lock Ordering
//! `KERNEL_STATE` (outer) -> `IOMMU_STATE` (leaf). `IOMMU_STATE` MUST NEVER
//! acquire `KERNEL_STATE`. All synchronous IOTLB / Context invalidation barriers
//! on teardown/unmap run strictly outside `KERNEL_STATE`.

pub mod amdvi;
pub mod slpt;
pub mod virtio_iommu;
pub mod vtd;

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use halos_abi::{
    DmaPerm, FRAME_SIZE, IOVA_ARENA_BASE, IOVA_ARENA_END, IoVa, MAX_DMA_PAGES_PER_GRANT, PciBdf,
    SyscallStatus,
};
use halos_kmem::{FrameAllocator, PhysFrameId};

use crate::arch::acpi::AcpiInfo;
use crate::arch::iommu::amdvi::AmdViPlatform;
use crate::arch::iommu::slpt::{SlptFormat, SlptReclaimParts, SlptTree};
use crate::arch::iommu::virtio_iommu::VirtioIommuDriver;
use crate::arch::iommu::vtd::{VtdPlatform, VtdUnitStatus};
use crate::arch::pci;
use crate::serial::IrqSpinLock;

/// IDT vector assigned to hardware IOMMU primary DMA fault interrupts (`IOMMU-IO-SPEC §3.1.1`).
pub const IOMMU_FAULT_VECTOR: u8 = 0x42;

/// Maximum concurrent isolated hardware `IommuDomain`s (`domain_id` in `1..=32`).
pub const MAX_IOMMU_DOMAINS: usize = 32;

/// Active hardware IOMMU backend type.
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum IommuBackendKind {
    None = 0,
    IntelVtd = 1,
    AmdVi = 2,
    VirtioIommu = 3,
}

impl IommuBackendKind {
    #[inline]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::IntelVtd,
            2 => Self::AmdVi,
            3 => Self::VirtioIommu,
            _ => Self::None,
        }
    }
}

/// Summary returned by [`init`] during early hardware bring-up.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct IommuInitSummary {
    pub kind: IommuBackendKind,
    pub unit_count: usize,
    pub interrupt_remapping: bool,
    pub coherent: bool,
    pub caching_mode: bool,
}

/// Hardware DMA fault record drained from VT-d `FRCD` or AMD-Vi Event Log.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DmaFaultEvent {
    pub bdf: PciBdf,
    pub fault_iova: u64,
    pub is_write: bool,
    pub reason_code: u8,
}

struct IommuDomainSlot {
    domain_id: u16,
    bdf: PciBdf,
    unit_idx: usize,
    slpt: Option<SlptTree>,
    /// Fallback guarded IOVA bump cursor for `virtio-iommu` (which has no guest SLPT).
    virtio_next_iova: u64,
}

/// Detached hardware `IommuDomain` whose Context Entry / DTE is already cleared,
/// ready for synchronous IOTLB invalidation and `FrameState::PageTable` reclamation
/// strictly OUTSIDE `KERNEL_STATE` (`IOMMU-IO-SPEC §3.3`, `QA-017`).
pub struct DetachedIommuDomain {
    pub domain_id: u16,
    pub bdf: PciBdf,
    unit_idx: usize,
    slpt: Option<SlptReclaimParts>,
}

impl DetachedIommuDomain {
    /// Complete synchronous hardware Context+IOTLB invalidation and free all SLPT
    /// `FrameState::PageTable` frames (`leaked_frames == 0`).
    pub fn flush_and_free_outside_lock(self, frame_alloc: &FrameAllocator) -> u32 {
        {
            let mut st = IOMMU_STATE.lock();
            match st.kind {
                IommuBackendKind::IntelVtd => {
                    if let Some(u) = st.vtd.unit_mut(self.unit_idx) {
                        u.qi_invalidate_context_and_iotlb_domain(
                            self.domain_id,
                            Some(self.bdf.requester_id()),
                        );
                    }
                }
                IommuBackendKind::AmdVi => {
                    if let Some(u) = st.amdvi.unit_mut(self.unit_idx) {
                        u.invalidate_devtab_entry(self.bdf.requester_id());
                        u.invalidate_all_pages(self.domain_id);
                    }
                }
                IommuBackendKind::VirtioIommu | IommuBackendKind::None => {}
            }
        }
        match self.slpt {
            Some(parts) => parts.free_all(frame_alloc),
            None => 0,
        }
    }
}

struct GlobalIommuState {
    kind: IommuBackendKind,
    vtd: VtdPlatform,
    amdvi: AmdViPlatform,
    virtio: Option<VirtioIommuDriver>,
    domains: [Option<IommuDomainSlot>; MAX_IOMMU_DOMAINS],
    last_fault: Option<DmaFaultEvent>,
    /// Supervisor-claimed PCI BDF reserved for `virtio-iommu` (excluded from Ring 3).
    reserved_bdf: Option<PciBdf>,
}

impl GlobalIommuState {
    const fn new() -> Self {
        Self {
            kind: IommuBackendKind::None,
            vtd: VtdPlatform::empty(),
            amdvi: AmdViPlatform::empty(),
            virtio: None,
            domains: [const { None }; MAX_IOMMU_DOMAINS],
            last_fault: None,
            reserved_bdf: None,
        }
    }
}

static IOMMU_ACTIVE: AtomicBool = AtomicBool::new(false);
static IOMMU_KIND: AtomicU8 = AtomicU8::new(IommuBackendKind::None as u8);
static IOMMU_IR_ACTIVE: AtomicBool = AtomicBool::new(false);
static IOMMU_FAULT_COUNT: AtomicU64 = AtomicU64::new(0);
static IOMMU_STATE: IrqSpinLock<GlobalIommuState> = IrqSpinLock::new(GlobalIommuState::new());

/// Probe and initialize platform hardware IOMMU translation (`DMAR` -> `IVRS` ->
/// `virtio-iommu` -> `None`) BEFORE loading boot modules or launching Ring 3.
///
/// Panics boot if firmware advertises a `DMAR` or `IVRS` table whose hardware fails
/// to enable translation (`IOMMU-IO-SPEC §3.1.1`: fail-closed on broken silicon).
pub fn init(acpi: Option<&AcpiInfo>, phys_alloc: &'static FrameAllocator) -> IommuInitSummary {
    // 1. Intel VT-d via ACPI `DMAR` (initialized strictly in-place inside `.bss`).
    if let Some(a) = acpi
        && let Some(dmar) = &a.dmar
    {
        let summary = {
            let mut st = IOMMU_STATE.lock();
            st.vtd
                .init_in_place(dmar, phys_alloc)
                .expect("ACPI DMAR present but Intel VT-d hardware initialization failed");
            st.kind = IommuBackendKind::IntelVtd;
            IommuInitSummary {
                kind: IommuBackendKind::IntelVtd,
                unit_count: st.vtd.unit_count(),
                interrupt_remapping: st.vtd.any_ir_enabled(),
                coherent: st.vtd.all_coherent(),
                caching_mode: st.vtd.any_caching_mode(),
            }
        };
        IOMMU_IR_ACTIVE.store(summary.interrupt_remapping, Ordering::Release);
        IOMMU_KIND.store(IommuBackendKind::IntelVtd as u8, Ordering::Release);
        IOMMU_ACTIVE.store(true, Ordering::Release);
        return summary;
    }

    // 2. AMD-Vi via ACPI `IVRS` (initialized strictly in-place inside `.bss`).
    if let Some(a) = acpi
        && let Some(ivrs) = &a.ivrs
    {
        let summary = {
            let mut st = IOMMU_STATE.lock();
            st.amdvi
                .init_in_place(ivrs, phys_alloc)
                .expect("ACPI IVRS present but AMD-Vi hardware initialization failed");
            st.kind = IommuBackendKind::AmdVi;
            IommuInitSummary {
                kind: IommuBackendKind::AmdVi,
                unit_count: ivrs.ivhd_count,
                interrupt_remapping: false,
                coherent: true,
                caching_mode: false,
            }
        };
        IOMMU_IR_ACTIVE.store(false, Ordering::Release);
        IOMMU_KIND.store(IommuBackendKind::AmdVi as u8, Ordering::Release);
        IOMMU_ACTIVE.store(true, Ordering::Release);
        return summary;
    }

    // 3. Paravirtual `virtio-iommu` (`PCI 0x1AF4:0x1057`).
    if let Some(desc) = pci::find_virtio_iommu() {
        let drv = VirtioIommuDriver::init(desc, phys_alloc)
            .expect("PCI virtio-iommu (0x1AF4:0x1057) discovered but initialization failed");
        let bdf = drv.bdf();
        {
            let mut st = IOMMU_STATE.lock();
            st.virtio = Some(drv);
            st.kind = IommuBackendKind::VirtioIommu;
            st.reserved_bdf = Some(bdf);
        }
        IOMMU_IR_ACTIVE.store(false, Ordering::Release);
        IOMMU_KIND.store(IommuBackendKind::VirtioIommu as u8, Ordering::Release);
        IOMMU_ACTIVE.store(true, Ordering::Release);
        return IommuInitSummary {
            kind: IommuBackendKind::VirtioIommu,
            unit_count: 1,
            interrupt_remapping: false,
            coherent: true,
            caching_mode: false,
        };
    }

    // 4. No hardware IOMMU present -> Mediated-Only (`IoQueue`) Mode.
    IOMMU_IR_ACTIVE.store(false, Ordering::Release);
    IOMMU_KIND.store(IommuBackendKind::None as u8, Ordering::Release);
    IOMMU_ACTIVE.store(false, Ordering::Release);
    IommuInitSummary {
        kind: IommuBackendKind::None,
        unit_count: 0,
        interrupt_remapping: false,
        coherent: false,
        caching_mode: false,
    }
}

/// Returns `true` iff an active hardware IOMMU is currently translating upstream PCIe DMA.
#[inline]
pub fn is_active() -> bool {
    IOMMU_ACTIVE.load(Ordering::Acquire)
}

/// Active hardware IOMMU backend kind.
#[inline]
pub fn backend_kind() -> IommuBackendKind {
    IommuBackendKind::from_u8(IOMMU_KIND.load(Ordering::Acquire))
}

/// Returns `true` iff hardware Interrupt Remapping (`VT-d IR`) is enabled and active.
#[inline]
pub fn is_interrupt_remapping_active() -> bool {
    IOMMU_IR_ACTIVE.load(Ordering::Acquire)
}

/// Returns `true` iff `bdf` is claimed exclusively by the kernel's IOMMU driver
/// (e.g., `virtio-iommu`) and must never be granted to Ring 3.
#[inline]
pub fn is_bdf_reserved_by_iommu(bdf: PciBdf) -> bool {
    IOMMU_STATE.lock().reserved_bdf == Some(bdf)
}

/// Query primary Intel VT-d unit hardware status (`GSTS.TES`, `GSTS.IRES`, `GSTS.QIES`, etc.).
pub fn vtd_primary_status() -> Option<VtdUnitStatus> {
    let st = IOMMU_STATE.lock();
    if st.kind == IommuBackendKind::IntelVtd {
        st.vtd.primary_status()
    } else {
        None
    }
}

/// Total hardware IOMMU DMA faults observed since boot.
#[inline]
pub fn dma_fault_count() -> u64 {
    IOMMU_FAULT_COUNT.load(Ordering::Acquire)
}

/// Most recent hardware IOMMU DMA fault event drained by `0x42` ISR.
pub fn last_dma_fault() -> Option<DmaFaultEvent> {
    IOMMU_STATE.lock().last_fault
}

/// Reset recorded DMA fault diagnostics between bare-metal `#[test_case]` runs.
#[cfg(test)]
pub fn reset_fault_stats_for_test() {
    IOMMU_FAULT_COUNT.store(0, Ordering::Release);
    IOMMU_STATE.lock().last_fault = None;
}

/// Total number of allocated VT-d Interrupt Remapping Table Entries across all DRHD units.
#[cfg(test)]
pub fn vtd_irte_in_use_count() -> usize {
    let st = IOMMU_STATE.lock();
    if st.kind != IommuBackendKind::IntelVtd {
        return 0;
    }
    let mut total = 0usize;
    for i in 0..st.vtd.unit_count() {
        if let Some(u) = st.vtd.unit(i) {
            total += u.irte_in_use_count();
        }
    }
    total
}

#[inline(never)]
fn attach_vtd_slot(
    vtd: &mut VtdPlatform,
    slot: &mut Option<IommuDomainSlot>,
    bdf: PciBdf,
    domain_id: u16,
    owner_tag: u32,
    phys_alloc: &'static FrameAllocator,
) -> Result<(u16, u32), SyscallStatus> {
    let unit_idx = match vtd.unit_index_for_bdf(bdf) {
        Some(i) => i,
        None => {
            #[cfg(test)]
            {
                if pci::find_by_bdf(bdf).is_some_and(|d| d.is_mock) && vtd.unit_count() > 0 {
                    0
                } else {
                    return Err(SyscallStatus::NotFound);
                }
            }
            #[cfg(not(test))]
            {
                return Err(SyscallStatus::NotFound);
            }
        }
    };
    let coherent = vtd.unit(unit_idx).is_some_and(vtd::VtdUnit::coherent);
    let tree = SlptTree::new(SlptFormat::Vtd, coherent, phys_alloc, owner_tag)?;
    let root_phys = tree.root_phys();
    let pt_frames = tree.pt_frame_count();
    if let Err(err) = vtd
        .unit_mut(unit_idx)
        .ok_or(SyscallStatus::NotFound)?
        .bind_device(bdf, domain_id, root_phys, phys_alloc)
    {
        let _ = tree.destroy(phys_alloc);
        return Err(err);
    }
    *slot = Some(IommuDomainSlot {
        domain_id,
        bdf,
        unit_idx,
        slpt: Some(tree),
        virtio_next_iova: 0,
    });
    Ok((domain_id, pt_frames))
}

#[inline(never)]
fn attach_amdvi_slot(
    amdvi: &mut AmdViPlatform,
    slot: &mut Option<IommuDomainSlot>,
    bdf: PciBdf,
    domain_id: u16,
    owner_tag: u32,
    phys_alloc: &'static FrameAllocator,
) -> Result<(u16, u32), SyscallStatus> {
    let unit_idx = amdvi
        .unit_index_for_bdf(bdf)
        .ok_or(SyscallStatus::NotFound)?;
    let tree = SlptTree::new(SlptFormat::AmdVi, true, phys_alloc, owner_tag)?;
    let root_phys = tree.root_phys();
    let pt_frames = tree.pt_frame_count();
    if let Err(err) = amdvi
        .unit_mut(unit_idx)
        .ok_or(SyscallStatus::NotFound)?
        .bind_device(bdf, domain_id, root_phys)
    {
        let _ = tree.destroy(phys_alloc);
        return Err(err);
    }
    *slot = Some(IommuDomainSlot {
        domain_id,
        bdf,
        unit_idx,
        slpt: Some(tree),
        virtio_next_iova: 0,
    });
    Ok((domain_id, pt_frames))
}

#[inline(never)]
fn attach_virtio_slot(
    virtio: &mut Option<VirtioIommuDriver>,
    slot: &mut Option<IommuDomainSlot>,
    bdf: PciBdf,
    domain_id: u16,
) -> Result<(u16, u32), SyscallStatus> {
    let viommu = virtio.as_mut().ok_or(SyscallStatus::InvalidState)?;
    viommu.attach(domain_id, bdf)?;
    *slot = Some(IommuDomainSlot {
        domain_id,
        bdf,
        unit_idx: 0,
        slpt: None,
        virtio_next_iova: IOVA_ARENA_BASE + (FRAME_SIZE as u64),
    });
    Ok((domain_id, 0))
}

/// Allocate an isolated `IommuDomain` (`domain_id` in `1..=32`), create its empty
/// 4-level SLPT (`FrameState::PageTable`), and bind `bdf` in hardware.
///
/// Returns `(domain_id, initial_pt_frames_allocated)` (`1` for VT-d/AMD-Vi PML4, `0` for `virtio-iommu`).
/// If `bdf` is already bound, returns `Err(SyscallStatus::AlreadyExists)`.
#[inline(never)]
pub fn attach_device_domain(
    bdf: PciBdf,
    owner_tag: u32,
    phys_alloc: &'static FrameAllocator,
) -> Result<(u16, u32), SyscallStatus> {
    let mut st = IOMMU_STATE.lock();
    if st.reserved_bdf == Some(bdf) {
        return Err(SyscallStatus::PermissionDenied);
    }
    if st.domains.iter().flatten().any(|d| d.bdf == bdf) {
        return Err(SyscallStatus::AlreadyExists);
    }
    let slot_idx = st
        .domains
        .iter()
        .position(|s| s.is_none())
        .ok_or(SyscallStatus::CapacityExceeded)?;
    let domain_id = (slot_idx as u16) + 1;

    let GlobalIommuState {
        kind,
        vtd,
        amdvi,
        virtio,
        domains,
        ..
    } = &mut *st;
    let slot = &mut domains[slot_idx];
    match *kind {
        IommuBackendKind::None => Err(SyscallStatus::PermissionDenied),
        IommuBackendKind::IntelVtd => {
            attach_vtd_slot(vtd, slot, bdf, domain_id, owner_tag, phys_alloc)
        }
        IommuBackendKind::AmdVi => {
            attach_amdvi_slot(amdvi, slot, bdf, domain_id, owner_tag, phys_alloc)
        }
        IommuBackendKind::VirtioIommu => attach_virtio_slot(virtio, slot, bdf, domain_id),
    }
}

/// Look up the active `domain_id` currently bound to `bdf`, if any.
pub fn domain_id_for_bdf(bdf: PciBdf) -> Option<u16> {
    let st = IOMMU_STATE.lock();
    st.domains
        .iter()
        .flatten()
        .find(|d| d.bdf == bdf)
        .map(|d| d.domain_id)
}

/// Current number of `FrameState::PageTable` frames owned by `domain_id`'s SLPT (`0` for `virtio-iommu`).
pub fn domain_slpt_frame_count(domain_id: u16) -> u32 {
    let Some(idx) = (domain_id as usize).checked_sub(1) else {
        return 0;
    };
    let st = IOMMU_STATE.lock();
    st.domains
        .get(idx)
        .and_then(|s| s.as_ref())
        .filter(|d| d.domain_id == domain_id)
        .and_then(|d| d.slpt.as_ref())
        .map_or(0, SlptTree::pt_frame_count)
}

/// Map `frames` (`1..=MAX_DMA_PAGES_PER_GRANT`) at a fresh guarded `IoVa >= 4 GiB`
/// inside `domain_id` with strict directional `DmaPerm`.
///
/// Returns `(iova_base, new_slpt_pt_frames_allocated)`.
pub fn map_dma_grant(
    domain_id: u16,
    frames: &[PhysFrameId],
    perm: DmaPerm,
    owner_tag: u32,
    phys_alloc: &'static FrameAllocator,
) -> Result<(IoVa, u32), SyscallStatus> {
    if frames.is_empty() || frames.len() > MAX_DMA_PAGES_PER_GRANT {
        return Err(SyscallStatus::InvalidArgument);
    }
    let idx = (domain_id as usize).checked_sub(1).ok_or(SyscallStatus::InvalidArgument)?;
    let mut st = IOMMU_STATE.lock();
    let GlobalIommuState {
        kind,
        vtd,
        amdvi,
        virtio,
        domains,
        ..
    } = &mut *st;
    let dom = domains
        .get_mut(idx)
        .and_then(|s| s.as_mut())
        .filter(|d| d.domain_id == domain_id)
        .ok_or(SyscallStatus::NotFound)?;

    match *kind {
        IommuBackendKind::None => Err(SyscallStatus::PermissionDenied),
        IommuBackendKind::IntelVtd => {
            let tree = dom.slpt.as_mut().ok_or(SyscallStatus::InvalidState)?;
            let (iova, new_pt) = tree.map_guarded_frames(frames, perm, phys_alloc, owner_tag)?;
            // Under Caching Mode (`CAP.CM == 1`, QEMU `-device intel-iommu,caching-mode=on`),
            // software MUST also invalidate IOTLB on newly-present mappings.
            if let Some(u) = vtd.unit_mut(dom.unit_idx)
                && u.caching_mode()
            {
                u.qi_invalidate_iotlb_domain(domain_id);
            }
            Ok((iova, new_pt))
        }
        IommuBackendKind::AmdVi => {
            let tree = dom.slpt.as_mut().ok_or(SyscallStatus::InvalidState)?;
            let (iova, new_pt) = tree.map_guarded_frames(frames, perm, phys_alloc, owner_tag)?;
            if let Some(u) = amdvi.unit_mut(dom.unit_idx) {
                u.invalidate_all_pages(domain_id);
            }
            Ok((iova, new_pt))
        }
        IommuBackendKind::VirtioIommu => {
            let viommu = virtio.as_mut().ok_or(SyscallStatus::InvalidState)?;
            let page = FRAME_SIZE as u64;
            let span = (frames.len() as u64)
                .checked_mul(page)
                .ok_or(SyscallStatus::OutOfMemory)?;
            let stride = span.checked_add(page).ok_or(SyscallStatus::OutOfMemory)?;
            let base = dom.virtio_next_iova;
            let end = base.checked_add(span).ok_or(SyscallStatus::OutOfMemory)?;
            let next = base.checked_add(stride).ok_or(SyscallStatus::OutOfMemory)?;
            if end > IOVA_ARENA_END {
                return Err(SyscallStatus::OutOfMemory);
            }
            viommu.map_frames(domain_id, IoVa(base), frames, perm)?;
            dom.virtio_next_iova = next;
            Ok((IoVa(base), 0))
        }
    }
}

/// Phase 1 (under `KERNEL_STATE`): clear SLPT leaf PTEs for `[iova, iova + page_count * 4096)`
/// without running the IOTLB invalidation barrier yet. Returns `(domain_id, unit_idx)`
/// so Phase 2 can execute [`flush_domain_iotlb_outside_lock`] outside `KERNEL_STATE`
/// before freeing physical RAM frames.
pub fn unmap_dma_grant_phase1(
    bdf: PciBdf,
    iova: IoVa,
    page_count: u32,
) -> Option<(u16, usize)> {
    let mut st = IOMMU_STATE.lock();
    let GlobalIommuState {
        kind,
        virtio,
        domains,
        ..
    } = &mut *st;
    let dom = domains.iter_mut().flatten().find(|d| d.bdf == bdf)?;
    let domain_id = dom.domain_id;
    let unit_idx = dom.unit_idx;
    match *kind {
        IommuBackendKind::IntelVtd | IommuBackendKind::AmdVi => {
            if let Some(tree) = dom.slpt.as_mut() {
                let _ = tree.unmap_range(iova, page_count);
            }
            Some((domain_id, unit_idx))
        }
        IommuBackendKind::VirtioIommu => {
            if let Some(viommu) = virtio.as_mut() {
                let _ = viommu.unmap_range(domain_id, iova, page_count);
            }
            Some((domain_id, unit_idx))
        }
        IommuBackendKind::None => None,
    }
}

/// Phase 2 (strictly OUTSIDE `KERNEL_STATE`): execute synchronous domain-selective
/// hardware IOTLB invalidation (`QI` / `COMPLETION_WAIT`) before freeing DMA frames.
pub fn flush_domain_iotlb_outside_lock(domain_id: u16, unit_idx: usize) {
    let mut st = IOMMU_STATE.lock();
    match st.kind {
        IommuBackendKind::IntelVtd => {
            if let Some(u) = st.vtd.unit_mut(unit_idx) {
                u.qi_invalidate_iotlb_domain(domain_id);
            }
        }
        IommuBackendKind::AmdVi => {
            if let Some(u) = st.amdvi.unit_mut(unit_idx) {
                u.invalidate_all_pages(domain_id);
            }
        }
        IommuBackendKind::VirtioIommu | IommuBackendKind::None => {}
    }
}

/// Phase 1 (during teardown/revocation): clear `bdf`'s hardware Context Entry / DTE
/// (or `virtio-iommu` DETACH) so hardware immediately blocks further DMA, and extract
/// compact [`DetachedIommuDomain`] for post-lock IOTLB flush + SLPT frame reclamation.
pub fn detach_device_domain_phase1(bdf: PciBdf) -> Option<DetachedIommuDomain> {
    let mut st = IOMMU_STATE.lock();
    let GlobalIommuState {
        kind,
        vtd,
        amdvi,
        virtio,
        domains,
        ..
    } = &mut *st;
    let pos = domains
        .iter()
        .position(|s| matches!(s, Some(d) if d.bdf == bdf))?;
    let dom = domains[pos].take()?;

    match *kind {
        IommuBackendKind::IntelVtd => {
            if let Some(u) = vtd.unit_mut(dom.unit_idx) {
                u.clear_context_entry_no_flush(dom.bdf);
            }
        }
        IommuBackendKind::AmdVi => {
            if let Some(u) = amdvi.unit_mut(dom.unit_idx) {
                u.clear_context_entry_no_flush(dom.bdf);
            }
        }
        IommuBackendKind::VirtioIommu => {
            if let Some(viommu) = virtio.as_mut() {
                let _ = viommu.detach(dom.domain_id, dom.bdf);
            }
        }
        IommuBackendKind::None => {}
    }

    Some(DetachedIommuDomain {
        domain_id: dom.domain_id,
        bdf: dom.bdf,
        unit_idx: dom.unit_idx,
        slpt: dom.slpt.map(SlptTree::into_reclaim_parts),
    })
}

/// Allocate a VT-d Interrupt Remapping entry (`EIME = 0` xAPIC `DST[47:40]`, `QA-028 §2`)
/// for `(bdf, vector, dest_apic_id, level_triggered)`, returning
/// `Some((unit_idx, irte_idx, remappable_msi_addr, remappable_msi_data))` when IR is active.
pub fn alloc_interrupt_remap(
    bdf: PciBdf,
    vector: u8,
    dest_apic_id: u8,
    level_triggered: bool,
) -> Option<(usize, u16, u64, u32)> {
    let mut st = IOMMU_STATE.lock();
    if st.kind == IommuBackendKind::IntelVtd {
        let unit_idx = match st.vtd.unit_index_for_bdf(bdf) {
            Some(i) => i,
            None => {
                #[cfg(test)]
                {
                    if pci::find_by_bdf(bdf).is_some_and(|d| d.is_mock)
                        && st.vtd.unit_count() > 0
                    {
                        0
                    } else {
                        return None;
                    }
                }
                #[cfg(not(test))]
                {
                    return None;
                }
            }
        };
        let (irte_idx, addr, data) = st
            .vtd
            .unit_mut(unit_idx)?
            .alloc_irte(bdf, vector, dest_apic_id, level_triggered)?;
        Some((unit_idx, irte_idx, addr, data))
    } else {
        None
    }
}

/// Free a previously allocated VT-d Interrupt Remapping entry (`P = 0` + QI IEC flush).
pub fn free_interrupt_remap(unit_idx: usize, irte_idx: u16) {
    let mut st = IOMMU_STATE.lock();
    if st.kind == IommuBackendKind::IntelVtd
        && let Some(u) = st.vtd.unit_mut(unit_idx)
    {
        u.free_irte(irte_idx);
    }
}

/// Look up an `IoVa` inside `bdf`'s active SLPT (diagnostic/test helper).
#[cfg(test)]
pub fn lookup_bdf_iova(bdf: PciBdf, iova: IoVa) -> Option<(PhysFrameId, DmaPerm)> {
    let st = IOMMU_STATE.lock();
    let dom = st.domains.iter().flatten().find(|d| d.bdf == bdf)?;
    dom.slpt.as_ref()?.lookup(iova)
}

/// Drain all pending hardware IOMMU DMA faults (`IOMMU_FAULT_VECTOR = 0x42`),
/// immediately quiesce every offending PCIe function (`BUS_MASTER = 0`, mask MSI-X,
/// clear Context Entry / DTE + synchronous QI flush), update fault telemetry, and
/// return the drained [`DmaFaultEvent`]s for 3-way SMP process isolation (`QA-028 §3`).
pub fn drain_and_quiesce_faults(out: &mut [Option<DmaFaultEvent>; 16]) -> usize {
    let count = {
        let mut st = IOMMU_STATE.lock();
        let n = match st.kind {
            IommuBackendKind::IntelVtd => st.vtd.drain_all_faults(out),
            IommuBackendKind::AmdVi => st.amdvi.drain_all_events(out),
            IommuBackendKind::VirtioIommu | IommuBackendKind::None => 0,
        };
        if n > 0 {
            if let Some(last) = out[n - 1] {
                st.last_fault = Some(last);
            }
            IOMMU_FAULT_COUNT.fetch_add(n as u64, Ordering::AcqRel);
        }
        // Immediately clear offending device's Context Entry / DTE + flush QI
        // inside IOMMU hardware so it cannot storm `0x42` while Ring 0 isolates owner!
        let GlobalIommuState {
            kind,
            vtd,
            amdvi,
            virtio,
            domains,
            ..
        } = &mut *st;
        for ev in out[..n].iter().flatten() {
            if let Some(dom) = domains.iter().flatten().find(|d| d.bdf == ev.bdf) {
                let did = dom.domain_id;
                let uidx = dom.unit_idx;
                match *kind {
                    IommuBackendKind::IntelVtd => {
                        if let Some(u) = vtd.unit_mut(uidx) {
                            u.unbind_device(ev.bdf, did);
                        }
                    }
                    IommuBackendKind::AmdVi => {
                        if let Some(u) = amdvi.unit_mut(uidx) {
                            u.unbind_device(ev.bdf, did);
                        }
                    }
                    IommuBackendKind::VirtioIommu => {
                        if let Some(viommu) = virtio.as_mut() {
                            let _ = viommu.detach(did, ev.bdf);
                        }
                    }
                    IommuBackendKind::None => {}
                }
            }
        }
        n
    };

    // Immediately halt PCI Bus Master + mask MSI-X on every offending BDF outside IOMMU_STATE.
    for ev in out[..count].iter().flatten() {
        let _ = pci::set_bus_master(ev.bdf, false);
        pci::quiesce_interrupts(ev.bdf);
    }

    count
}
