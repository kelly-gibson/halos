//! Region descriptor and stack memory structures (HALOS-MEMORY-SPEC v0.5.0
//! §4.4, §4.6).

use halos_abi::{Epoch, PageRange, Protection, RegionAttrs, RegionId, VirtAddr};

/// Unit of memory ownership, protection, capability scoping, and bulk
/// reclamation (HALOS-MEMORY §4.4).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct Region {
    pub id: RegionId,
    /// Generation in which this region was created.
    pub epoch: Epoch,
    /// Contiguous, page-aligned virtual address range covered by this region.
    pub pages: PageRange,
    /// Structural W^X protection (`ReadOnly`, `ReadWrite`, or `ReadExecute`).
    pub prot: Protection,
    /// Orthogonal non-protection attributes (`HEAP`, `STACK`, `GUARD`, `TLS`, etc.).
    pub attrs: RegionAttrs,
}

impl Region {
    /// Construct a [`Region`] descriptor.
    #[inline]
    pub const fn new(
        id: RegionId,
        epoch: Epoch,
        pages: PageRange,
        prot: Protection,
        attrs: RegionAttrs,
    ) -> Self {
        Self {
            id,
            epoch,
            pages,
            prot,
            attrs,
        }
    }

    /// Returns `true` if this region is an intentionally unmapped `GUARD` page range.
    #[inline]
    pub const fn is_guard(&self) -> bool {
        self.attrs.contains(RegionAttrs::GUARD)
    }

    /// Number of `FRAME_SIZE` virtual pages spanned by this region.
    #[inline]
    pub const fn page_count(&self) -> usize {
        self.pages.page_count()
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

/// Conventional descending per-process stack descriptor used by the stackful
/// arms (`HalosRune(Stackful)` and `SystemVAmd64`; HALOS-MEMORY §4.6).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProcessStack {
    /// `STACK`-attributed, `ReadWrite`, `GUARD`-bounded backing region.
    pub region: RegionId,
    /// Highest address (exclusive stack top); the stack grows downward from here.
    pub base: usize,
    /// Lowest usable address; a `GUARD` page lies immediately below.
    pub limit: usize,
}

/// Conventional descending per-scheduler-thread running stack descriptor
/// borrowed by stackless processes while on-core (HALOS-MEMORY §4.6).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct SchedulerStack {
    /// `STACK`-attributed backing region, `GUARD`-bounded.
    pub region: RegionId,
    /// Highest address (exclusive stack top); the stack grows downward from here.
    pub base: usize,
    /// Lowest usable address; a `GUARD` page lies immediately below.
    pub limit: usize,
}
