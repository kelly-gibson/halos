//! Region descriptor with complete 6-variant [`RegionBacking`], linear
//! [`OwnedFrameChain`] ownership, and stack memory structures
//! (`HALOS-MEMORY-SPEC-v0_6_0.md §4.4, §4.7`).

use halos_abi::{
    DmaPerm, Epoch, IoVa, PageRange, PciBdf, Protection, RegionAttrs, RegionBacking, RegionId,
    VirtAddr,
};
use halos_kmem::{FrameState, OwnedFrameChain};

/// Unit of memory ownership, protection, backing classification, capability
/// scoping, and deterministic bulk reclamation (`HALOS-MEMORY §4.4`).
///
/// Deliberately non-`Copy` and non-`Clone` because RAM/DMA/IoQueue regions
/// linearly own an intrusive [`OwnedFrameChain`] of physical frames.
#[derive(Eq, PartialEq, Debug)]
pub struct Region {
    pub id: RegionId,
    /// Generation in which this region was created.
    pub epoch: Epoch,
    /// Contiguous, page-aligned virtual address range covered by this region.
    pub pages: PageRange,
    /// Structural W^X protection (`None` iff `RegionBacking::Guard`).
    pub prot: Protection,
    /// Orthogonal non-protection attributes (`HEAP`, `STACK`, `GUARD`, `TLS`, etc.).
    pub attrs: RegionAttrs,
    /// Authoritative physical backing classification (`Ram`, `Guard`, `MmioBar`,
    /// `DmaPinned`, `IoQueuePool`, or `TopologyState`).
    pub backing: RegionBacking,
    /// Linearly owned physical frame chain for reclaimable backings (`Ram`,
    /// `DmaPinned`, `IoQueuePool`); `None` for `Guard`, `MmioBar`, and
    /// `TopologyState` (whose 33 `KernelStatic` frames are preserved across Core faults).
    pub(crate) frames: Option<OwnedFrameChain>,
}

impl Region {
    /// Construct a [`RegionBacking::Ram`] region linearly owning `frames`.
    pub fn new_ram(
        id: RegionId,
        epoch: Epoch,
        pages: PageRange,
        prot: Protection,
        attrs: RegionAttrs,
        frames: OwnedFrameChain,
    ) -> Self {
        assert_ne!(
            prot,
            Protection::None,
            "halos-mem: Ram region cannot use Protection::None"
        );
        assert!(
            !attrs.contains(RegionAttrs::GUARD),
            "halos-mem: Ram region cannot carry RegionAttrs::GUARD"
        );
        assert_eq!(
            frames.state(),
            FrameState::UserRam,
            "halos-mem: Ram region requires FrameState::UserRam chain"
        );
        Self {
            id,
            epoch,
            pages,
            prot,
            attrs,
            backing: RegionBacking::Ram,
            frames: Some(frames),
        }
    }

    /// Construct an unmapped [`RegionBacking::Guard`] reservation (`Protection::None`,
    /// `RegionAttrs::GUARD`, zero owned physical frames).
    #[inline]
    pub const fn new_guard(id: RegionId, epoch: Epoch, pages: PageRange) -> Self {
        Self {
            id,
            epoch,
            pages,
            prot: Protection::None,
            attrs: RegionAttrs::GUARD,
            backing: RegionBacking::Guard,
            frames: None,
        }
    }

    /// Construct a `PCIe` [`RegionBacking::MmioBar`] region (`ReadWrite` UC+NX;
    /// physical BAR pages are never passed to `FrameAllocator`).
    #[inline]
    pub const fn new_mmio_bar(
        id: RegionId,
        epoch: Epoch,
        pages: PageRange,
        bdf: PciBdf,
        bar_index: u8,
    ) -> Self {
        Self {
            id,
            epoch,
            pages,
            prot: Protection::ReadWrite,
            attrs: RegionAttrs::NONE,
            backing: RegionBacking::MmioBar { bdf, bar_index },
            frames: None,
        }
    }

    /// Construct an IOMMU-isolated [`RegionBacking::DmaPinned`] region linearly
    /// owning `FrameState::DmaPinned` frames.
    pub fn new_dma_pinned(
        id: RegionId,
        epoch: Epoch,
        pages: PageRange,
        bdf: PciBdf,
        iova_base: IoVa,
        perm: DmaPerm,
        frames: OwnedFrameChain,
    ) -> Self {
        assert_eq!(
            frames.state(),
            FrameState::DmaPinned,
            "halos-mem: DmaPinned region requires FrameState::DmaPinned chain"
        );
        Self {
            id,
            epoch,
            pages,
            prot: Protection::ReadWrite,
            attrs: RegionAttrs::NONE,
            backing: RegionBacking::DmaPinned {
                bdf,
                iova_base,
                perm,
            },
            frames: Some(frames),
        }
    }

    /// Construct a kernel-mediated [`RegionBacking::IoQueuePool`] region linearly
    /// owning `FrameState::IoQueuePool` frames.
    pub fn new_io_queue_pool(
        id: RegionId,
        epoch: Epoch,
        pages: PageRange,
        bdf: PciBdf,
        frames: OwnedFrameChain,
    ) -> Self {
        assert_eq!(
            frames.state(),
            FrameState::IoQueuePool,
            "halos-mem: IoQueuePool region requires FrameState::IoQueuePool chain"
        );
        Self {
            id,
            epoch,
            pages,
            prot: Protection::ReadWrite,
            attrs: RegionAttrs::NONE,
            backing: RegionBacking::IoQueuePool { bdf },
            frames: Some(frames),
        }
    }

    /// Construct a kernel-preserved [`RegionBacking::TopologyState`] mapping
    /// (`FrameState::KernelStatic`); PTEs unmap on Core fault without freeing frames.
    #[inline]
    pub const fn new_topology_state(
        id: RegionId,
        epoch: Epoch,
        pages: PageRange,
        prot: Protection,
    ) -> Self {
        Self {
            id,
            epoch,
            pages,
            prot,
            attrs: RegionAttrs::NONE,
            backing: RegionBacking::TopologyState,
            frames: None,
        }
    }

    /// Returns `true` if this region is an intentionally unmapped `GUARD`
    /// reservation (`Protection::None` + `RegionBacking::Guard` + `RegionAttrs::GUARD`).
    #[inline]
    pub const fn is_guard(&self) -> bool {
        matches!(self.backing, RegionBacking::Guard)
            || matches!(self.prot, Protection::None)
            || self.attrs.contains(RegionAttrs::GUARD)
    }

    /// Returns `true` iff this region's backing is normal user RAM eligible for
    /// `ValidatedUserSlice` copies (`HALOS-MEMORY §4.5`).
    #[inline]
    pub const fn is_ram(&self) -> bool {
        matches!(self.backing, RegionBacking::Ram)
    }

    /// Number of `FRAME_SIZE` virtual pages spanned by this region.
    #[inline]
    pub const fn page_count(&self) -> usize {
        self.pages.page_count()
    }

    /// Number of owned physical frames currently attached to this region.
    #[inline]
    pub const fn owned_frame_count(&self) -> u32 {
        match &self.frames {
            Some(chain) => chain.len(),
            None => 0,
        }
    }

    /// Borrow the owned physical frame chain mutably (e.g., for IOMMU/IoQueue
    /// `transition_frame_chain_state` prior to reclamation).
    #[inline]
    pub fn frames_mut(&mut self) -> Option<&mut OwnedFrameChain> {
        self.frames.as_mut()
    }

    /// Take the linearly owned [`OwnedFrameChain`] out of this region for
    /// deterministic reclamation.
    #[inline]
    pub fn take_frames(&mut self) -> Option<OwnedFrameChain> {
        self.frames.take()
    }

    /// Returns `true` if `addr` falls within `[self.pages.start, self.pages.end())`.
    #[inline]
    pub const fn contains_addr(&self, addr: VirtAddr) -> bool {
        let a = addr.as_usize();
        let start = self.pages.start.as_usize();
        let end = self.pages.end().as_usize();
        a >= start && a < end
    }

    /// Returns `true` if this region's page range overlaps `range`.
    #[inline]
    pub const fn overlaps(&self, range: PageRange) -> bool {
        self.pages.overlaps(range)
    }
}

/// Conventional descending per-process stack descriptor used by stackful arms
/// (`HALOS-MEMORY §4.7`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProcessStack {
    /// `STACK`-attributed, `ReadWrite`, `GUARD`-bounded backing region.
    pub region: RegionId,
    /// Highest address (exclusive stack top); the stack grows downward from here.
    pub base: usize,
    /// Lowest usable address; a `Protection::None` `GUARD` page lies immediately below.
    pub limit: usize,
}

/// Conventional descending per-core running stack descriptor (`HALOS-MEMORY §4.7`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct SchedulerStack {
    /// `STACK`-attributed backing region, `GUARD`-bounded.
    pub region: RegionId,
    /// Highest address (exclusive stack top); the stack grows downward from here.
    pub base: usize,
    /// Lowest usable address; a `Protection::None` `GUARD` page lies immediately below.
    pub limit: usize,
}
