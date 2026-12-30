//! Lock-free physical frame allocator, linear [`OwnedPhysFrame`], and boot-sized
//! `[FrameMeta; N]` table (`HALOS-MEMORY-SPEC-v0_6_0.md §4.2`, `ADR-0001`, `QA-001`).
//!
//! # Key Guarantees
//! - **Linear Ownership:** [`OwnedPhysFrame`] and [`OwnedFrameChain`] have
//!   private inner fields, are `#[must_use]`, and are neither `Copy` nor
//!   `Clone`. No public `from_raw` constructor exists; intrusive chain teardown
//!   happens exclusively inside [`FrameAllocator::free_frame_chain`].
//! - **Strict Release/Acquire Ownership Handoff (`ADR-0001 §3.2`):**
//!   `free_frame` resets `FrameMeta[idx]` BEFORE clearing `bitmap[w]` with
//!   `Ordering::Release`; `alloc_frame_from` wins `compare_exchange_weak` with
//!   `Ordering::Acquire` BEFORE mutating `FrameMeta[idx]`.
//! - **Unconditional Release-Mode Assertions (`ADR-0001 §2`):** Bounds checks,
//!   allowed-state whitelists, state-transition validation, and double-free
//!   detection use unconditional `assert!` (never `debug_assert!`) so the
//!   sealed phantom tail can never be unsealed in production builds.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Architectural physical frame size in bytes (4 KiB).
pub const FRAME_SIZE: usize = 4096;

/// Intrusive singly-linked frame chain terminator (`HALOS-MEMORY-SPEC §4.2`, `QA-001`).
pub const FRAME_LIST_END: u64 = u64::MAX;

#[inline]
fn frame_idx(raw: u64) -> usize {
    let Ok(idx) = usize::try_from(raw) else {
        panic!("halos-kmem: frame id exceeds usize");
    };
    idx
}

#[inline]
fn chain_idx(raw: u64) -> usize {
    let Ok(idx) = usize::try_from(raw) else {
        panic!("halos-kmem: chain index exceeds usize");
    };
    idx
}

/// Identity of the executing CPU core, for hint-slot selection. Best-effort by
/// contract: a wrong answer degrades scan locality, never correctness.
///
/// On bare-metal x86_64 targets (`not(test)`, `not(miri)`), executes `RDTSCP`
/// to read `IA32_TSC_AUX` programmed per core during SMP bring-up.
#[inline]
pub fn core_id() -> usize {
    #[cfg(all(target_arch = "x86_64", not(test), not(miri), not(loom)))]
    {
        let aux: u32;
        // SAFETY: `rdtscp` reads `IA32_TSC_AUX` without accessing memory or
        // modifying flags.
        unsafe {
            core::arch::asm!(
                "rdtscp",
                out("eax") _,
                out("edx") _,
                out("ecx") aux,
                options(nomem, nostack, preserves_flags),
            );
        }
        aux as usize
    }
    #[cfg(any(test, miri, loom, not(target_arch = "x86_64")))]
    {
        0
    }
}

/// Copyable read-only physical frame coordinate (`phys_addr = id.0 * 4096`).
///
/// Used as an address coordinate for PTEs and intrusive list inspection;
/// **never** accepted by [`FrameAllocator::free_frame`].
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Default)]
pub struct PhysFrameId(pub u64);

impl PhysFrameId {
    /// Compute the physical byte address of this frame, returning `None` on
    /// `u64` overflow.
    #[inline]
    pub const fn checked_byte_addr(self) -> Option<u64> {
        self.0.checked_mul(FRAME_SIZE as u64)
    }

    /// Compute the physical byte address (`self.0 * FRAME_SIZE`), panicking on
    /// `u64` overflow.
    #[inline]
    pub const fn byte_addr(self) -> u64 {
        match self.checked_byte_addr() {
            Some(addr) => addr,
            None => panic!("PhysFrameId::byte_addr overflow"),
        }
    }

    /// Construct a [`PhysFrameId`] from a 4 KiB-aligned physical byte address.
    #[inline]
    pub const fn from_byte_addr(addr: u64) -> Option<Self> {
        let page = FRAME_SIZE as u64;
        if addr.is_multiple_of(page) {
            Some(Self(addr / page))
        } else {
            None
        }
    }

    /// Zero-based index into `[FrameMeta; N]`.
    #[inline]
    pub fn index(self) -> usize {
        frame_idx(self.0)
    }
}

/// Move-only linear ownership token for an intrusive `FrameMeta.next_frame`
/// chain of homogeneous physical 4 KiB frames (`HALOS-MEMORY-SPEC §4.2`, `QA-001`).
///
/// Deliberately NOT `Copy` and NOT `Clone`. Private fields prevent raw `u64`
/// chain-head forgery or double-free: callers prepend frames via
/// [`FrameAllocator::link_frame_chain`], transition state via
/// [`FrameAllocator::transition_frame_chain_state`], and linearly consume the
/// chain via [`FrameAllocator::free_frame_chain`] (or [`Self::leak_static`] /
/// [`Self::leak_quarantined`] for permanent kernel/quarantined chains).
#[must_use = "OwnedFrameChain is a linear physical frame chain; pass to free_frame_chain or leak_static"]
#[derive(Eq, PartialEq, Debug)]
pub struct OwnedFrameChain {
    head: u64,
    len: u32,
    state: FrameState,
}

impl OwnedFrameChain {
    /// Construct an empty frame chain expecting frames in `state`.
    #[inline]
    pub const fn empty(state: FrameState) -> Self {
        Self {
            head: FRAME_LIST_END,
            len: 0,
            state,
        }
    }

    /// Read-only coordinate of the head frame, or `None` if the chain is empty.
    #[inline]
    pub const fn head_id(&self) -> Option<PhysFrameId> {
        if self.head == FRAME_LIST_END {
            None
        } else {
            Some(PhysFrameId(self.head))
        }
    }

    /// Number of physical frames currently linked in this chain.
    #[inline]
    pub const fn len(&self) -> u32 {
        self.len
    }

    /// Returns `true` if this chain contains zero frames.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Homogeneous [`FrameState`] shared by every frame in this chain.
    #[inline]
    pub const fn state(&self) -> FrameState {
        self.state
    }

    /// Permanently consume this linear chain for a static boot/kernel region
    /// (`FrameState::KernelStatic`, e.g. `TopologyStateRegion`) that lives
    /// until power-off, returning its head coordinate if non-empty.
    #[inline]
    pub fn leak_static(self) -> Option<PhysFrameId> {
        assert_eq!(
            self.state,
            FrameState::KernelStatic,
            "halos-kmem: leak_static requires FrameState::KernelStatic (found {:?})",
            self.state
        );
        self.head_id()
    }

    /// Permanently consume a quarantined chain (`FrameState::VmmResetQuarantined`)
    /// after a defective VMM reset failure, returning its head coordinate if non-empty.
    #[inline]
    pub fn leak_quarantined(self) -> Option<PhysFrameId> {
        assert_eq!(
            self.state,
            FrameState::VmmResetQuarantined,
            "halos-kmem: leak_quarantined requires FrameState::VmmResetQuarantined (found {:?})",
            self.state
        );
        self.head_id()
    }

    #[inline]
    const fn into_parts(self) -> (u64, u32, FrameState) {
        (self.head, self.len, self.state)
    }
}

/// Move-only linear ownership token for one allocated 4 KiB physical RAM frame
/// (`HALOS-MEMORY-SPEC §4.2`, `ADR-0001 §2`).
///
/// Deliberately NOT `Copy` and NOT `Clone`. Private inner field; constructible
/// ONLY inside `halos-kmem` (never via a public `from_raw` escape hatch).
#[must_use = "OwnedPhysFrame is a linear physical resource; transfer to an owner, chain via link_frame_chain, or pass to free_frame"]
#[repr(transparent)]
#[derive(Eq, PartialEq, Debug)]
pub struct OwnedPhysFrame(u64);

impl OwnedPhysFrame {
    /// Read-only coordinate of this owned physical frame.
    #[inline]
    pub const fn id(&self) -> PhysFrameId {
        PhysFrameId(self.0)
    }

    /// Physical byte address (`self.id().byte_addr()`).
    #[inline]
    pub const fn phys_addr(&self) -> u64 {
        self.id().byte_addr()
    }

    /// Overflow-checked physical byte address.
    #[inline]
    pub const fn checked_phys_addr(&self) -> Option<u64> {
        self.id().checked_byte_addr()
    }

    /// Permanently consume this linear frame token for a static kernel
    /// allocation (`FrameState::KernelStatic`) that lives until power-off.
    #[inline]
    pub fn leak_static(self) -> PhysFrameId {
        let OwnedPhysFrame(raw) = self;
        PhysFrameId(raw)
    }

    #[inline]
    const fn consume_raw(self) -> u64 {
        self.0
    }
}

/// Explicit lifecycle typestate of every physical 4 KiB frame in `[FrameMeta; N]`
/// (`HALOS-MEMORY-SPEC-v0_6_0.md §4.2`, `ARCH-QA-LOG QA-001`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum FrameState {
    /// Firmware, kernel image, boot modules, or allocator metadata (never freeable).
    Reserved = 0,
    /// Unallocated in bitmap (`bit == 0`).
    Free = 1,
    /// Permanent `PerCpu`, master PML4, `CorePollStack`, `TopologyStateRegion`, or supervisor stacks.
    KernelStatic = 2,
    /// CPU user PML4/PDPT/PD/PT or IOMMU SLPT intermediate page-table frame (`next_frame`).
    PageTable = 3,
    /// Owned by `RegionBacking::Ram`, linked via `next_frame`.
    UserRam = 4,
    /// Pinned in an `IommuDomain` SLPT (`RegionBacking::DmaPinned`); direct free forbidden!
    DmaPinned = 5,
    /// Owned by in-flight `OwnedIpcPayload::TierBBulk`.
    IpcBulk = 6,
    /// Owned by `OwnedTraceSession` per-CPU trace ring.
    TraceRing = 7,
    /// Pinned in `OwnedIoQueueGrant` (`RegionBacking::IoQueuePool`); unpinned on reset before free.
    IoQueuePool = 8,
    /// Defective vIOMMU-less VMM failed `IoQueue` reset; permanently isolated (`IOMMU-IO-SPEC §4.2`).
    VmmResetQuarantined = 9,
}

impl FrameState {
    /// Decode a raw `u8` discriminant into a [`FrameState`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Reserved),
            1 => Some(Self::Free),
            2 => Some(Self::KernelStatic),
            3 => Some(Self::PageTable),
            4 => Some(Self::UserRam),
            5 => Some(Self::DmaPinned),
            6 => Some(Self::IpcBulk),
            7 => Some(Self::TraceRing),
            8 => Some(Self::IoQueuePool),
            9 => Some(Self::VmmResetQuarantined),
            _ => None,
        }
    }

    /// Returns `true` if `alloc_frame_from` is permitted to allocate a frame
    /// directly into this state.
    #[inline]
    pub const fn is_alloc_target(self) -> bool {
        matches!(
            self,
            Self::KernelStatic
                | Self::PageTable
                | Self::UserRam
                | Self::DmaPinned
                | Self::IpcBulk
                | Self::TraceRing
                | Self::IoQueuePool
        )
    }

    /// Returns `true` if `free_frame` / `free_frame_chain` is permitted to
    /// reclaim a frame directly from this state (`ADR-0001 §2`).
    ///
    /// `Reserved`, `Free`, `KernelStatic`, `DmaPinned`, `IoQueuePool`, and
    /// `VmmResetQuarantined` MUST NOT be passed directly to `free_frame`.
    #[inline]
    pub const fn is_directly_freeable(self) -> bool {
        matches!(
            self,
            Self::PageTable | Self::UserRam | Self::IpcBulk | Self::TraceRing
        )
    }
}

/// 16-byte per-frame metadata record in `PHYS_MAP_BASE` (4 records per 64-byte
/// cache line; `HALOS-MEMORY-SPEC-v0_6_0.md §4.2`, `QA-001`).
#[repr(C, align(16))]
pub struct FrameMeta {
    /// Intrusive singly-linked list next-frame index (`FRAME_LIST_END` at tail).
    pub next_frame: AtomicU64,
    /// Diagnostic owner tag (`ProcessId`, `DeviceId`, or `CoreId`).
    pub owner_tag: AtomicU32,
    /// Current [`FrameState`] discriminant.
    pub state: AtomicU8,
    /// Auxiliary flags byte.
    pub flags: AtomicU8,
    /// Explicit zeroed padding to 16 bytes.
    pub pad: [u8; 2],
}

#[cfg(not(loom))]
const _: () = {
    assert!(core::mem::size_of::<FrameMeta>() == 16);
    assert!(core::mem::align_of::<FrameMeta>() == 16);
};

impl FrameMeta {
    /// Construct a [`FrameMeta`] initialized to `state` with `FRAME_LIST_END`.
    #[cfg(not(loom))]
    #[inline]
    pub const fn new(state: FrameState) -> Self {
        Self {
            next_frame: AtomicU64::new(FRAME_LIST_END),
            owner_tag: AtomicU32::new(0),
            state: AtomicU8::new(state as u8),
            flags: AtomicU8::new(0),
            pad: [0; 2],
        }
    }

    /// Construct a [`FrameMeta`] initialized to `state` under `cfg(loom)`.
    #[cfg(loom)]
    #[inline]
    pub fn new(state: FrameState) -> Self {
        Self {
            next_frame: AtomicU64::new(FRAME_LIST_END),
            owner_tag: AtomicU32::new(0),
            state: AtomicU8::new(state as u8),
            flags: AtomicU8::new(0),
            pad: [0; 2],
        }
    }

    /// Construct a `FrameState::Free` metadata record.
    #[cfg(not(loom))]
    #[inline]
    pub const fn free() -> Self {
        Self::new(FrameState::Free)
    }

    /// Construct a `FrameState::Free` metadata record under `cfg(loom)`.
    #[cfg(loom)]
    #[inline]
    pub fn free() -> Self {
        Self::new(FrameState::Free)
    }

    /// Construct a `FrameState::Reserved` metadata record.
    #[cfg(not(loom))]
    #[inline]
    pub const fn reserved() -> Self {
        Self::new(FrameState::Reserved)
    }

    /// Construct a `FrameState::Reserved` metadata record under `cfg(loom)`.
    #[cfg(loom)]
    #[inline]
    pub fn reserved() -> Self {
        Self::new(FrameState::Reserved)
    }

    /// Load the current [`FrameState`] (`Ordering::Relaxed`).
    #[inline]
    pub fn state(&self) -> Option<FrameState> {
        FrameState::from_u8(self.state.load(Ordering::Relaxed))
    }

    /// Load the intrusive `next_frame` link (`Ordering::Relaxed`).
    #[inline]
    pub fn next_frame(&self) -> u64 {
        self.next_frame.load(Ordering::Relaxed)
    }

    /// Load the diagnostic `owner_tag` (`Ordering::Relaxed`).
    #[inline]
    pub fn owner_tag(&self) -> u32 {
        self.owner_tag.load(Ordering::Relaxed)
    }

    /// Load the auxiliary `flags` byte (`Ordering::Relaxed`).
    #[inline]
    pub fn flags(&self) -> u8 {
        self.flags.load(Ordering::Relaxed)
    }
}

/// Lock-free physical frame allocator backed by dynamically-sized boot-carved
/// `bitmap` and `[FrameMeta; N]` slices (`HALOS-MEMORY-SPEC §4.2`, `ADR-0001`).
///
/// Lifts both `MAX_PHYS_FRAMES = 65_536` and `MAX_PT_FRAMES = 64`: physical
/// RAM size is determined solely by the slices passed to [`FrameAllocator::new`].
#[cfg(not(loom))]
pub struct FrameAllocator {
    bitmap: &'static [AtomicU64],
    meta: &'static [FrameMeta],
    frame_count: usize,
    hints: &'static [AtomicUsize],
}

/// Loom-instrumented [`FrameAllocator`] owning `Arc<Vec<_>>`-backed slices so
/// each `loom::model` iteration creates and drops fresh causal atomic state cleanly.
#[cfg(loom)]
#[derive(Clone)]
pub struct FrameAllocator {
    bitmap: loom::sync::Arc<std::vec::Vec<AtomicU64>>,
    meta: loom::sync::Arc<std::vec::Vec<FrameMeta>>,
    frame_count: usize,
    hints: loom::sync::Arc<std::vec::Vec<AtomicUsize>>,
}

impl FrameAllocator {
    /// Build a [`FrameAllocator`] over boot-carved `bitmap`, `meta`, and
    /// per-core `hints` slices.
    ///
    /// Seals phantom tail bits (`frame_count..bitmap.len() * 64`) to `1` using
    /// `fetch_or(..., Ordering::Relaxed)` (preserving any already-reserved low
    /// bits). Callers MUST publish `&'static FrameAllocator` across a
    /// `Release`/`Acquire` edge (e.g., [`crate::OnceInit`]) before APs invoke
    /// `alloc_frame` (`ADR-0001 §3.1`).
    #[cfg(not(loom))]
    pub fn new(
        bitmap: &'static [AtomicU64],
        meta: &'static [FrameMeta],
        frame_count: usize,
        hints: &'static [AtomicUsize],
    ) -> Self {
        assert!(!hints.is_empty(), "halos-kmem: at least one hint slot required");
        assert_eq!(
            bitmap.len(),
            frame_count.div_ceil(64),
            "halos-kmem: bitmap length must equal frame_count.div_ceil(64)"
        );
        assert_eq!(
            meta.len(),
            frame_count,
            "halos-kmem: FrameMeta slice length must equal frame_count"
        );
        let tail = frame_count % 64;
        if tail != 0 {
            bitmap[frame_count / 64].fetch_or(!0u64 << tail, Ordering::Relaxed);
        }
        Self {
            bitmap,
            meta,
            frame_count,
            hints,
        }
    }

    /// Build a loom-instrumented [`FrameAllocator`] with `frame_count` free frames
    /// and `num_hints` per-core scan hint slots, sealing phantom tail bits identically
    /// to [`Self::new`].
    #[cfg(loom)]
    pub fn new_loom(frame_count: usize, num_hints: usize) -> Self {
        assert!(num_hints > 0, "halos-kmem: at least one hint slot required");
        let words = frame_count.div_ceil(64);
        let bitmap = loom::sync::Arc::new((0..words).map(|_| AtomicU64::new(0)).collect::<std::vec::Vec<_>>());
        let meta = loom::sync::Arc::new((0..frame_count).map(|_| FrameMeta::free()).collect::<std::vec::Vec<_>>());
        let hints = loom::sync::Arc::new((0..num_hints).map(|_| AtomicUsize::new(0)).collect::<std::vec::Vec<_>>());
        let tail = frame_count % 64;
        if tail != 0 {
            bitmap[frame_count / 64].fetch_or(!0u64 << tail, Ordering::Relaxed);
        }
        Self {
            bitmap,
            meta,
            frame_count,
            hints,
        }
    }

    /// Total number of valid physical frames managed by this allocator.
    #[inline]
    pub const fn frame_count(&self) -> usize {
        self.frame_count
    }

    /// Point-in-time count of free frames across the bitmap.
    ///
    /// Sealed phantom tail bits are `1` and therefore never counted as free.
    #[inline]
    pub fn free_frame_count(&self) -> usize {
        self.bitmap
            .iter()
            .map(|word| word.load(Ordering::Relaxed).count_zeros() as usize)
            .sum()
    }

    /// Inspect the [`FrameMeta`] record for `id`, or `None` if out of range.
    #[inline]
    pub fn frame_meta(&self, id: PhysFrameId) -> Option<&FrameMeta> {
        let idx = usize::try_from(id.0).ok()?;
        self.meta.get(idx)
    }

    /// Reserve a single frame permanently as [`FrameState::Reserved`] during
    /// single-threaded boot initialization (idempotent if already reserved).
    pub fn reserve_frame(&self, id: PhysFrameId) {
        let idx = frame_idx(id.0);
        assert!(
            idx < self.frame_count,
            "halos-kmem: reserve_frame out of bounds ({idx} >= {})",
            self.frame_count
        );
        let mask = 1u64 << (idx % 64);
        self.bitmap[idx / 64].fetch_or(mask, Ordering::Relaxed);
        let m = &self.meta[idx];
        m.next_frame.store(FRAME_LIST_END, Ordering::Relaxed);
        m.owner_tag.store(0, Ordering::Relaxed);
        m.flags.store(0, Ordering::Relaxed);
        m.state.store(FrameState::Reserved as u8, Ordering::Relaxed);
    }

    /// Reserve a half-open range of frames `[start, start + count)` as
    /// [`FrameState::Reserved`] during boot initialization.
    pub fn reserve_range(&self, start: PhysFrameId, count: usize) {
        let start_idx = frame_idx(start.0);
        let Some(end_idx) = start_idx.checked_add(count) else {
            panic!("halos-kmem: reserve_range overflow");
        };
        assert!(
            end_idx <= self.frame_count,
            "halos-kmem: reserve_range out of bounds ({end_idx} > {})",
            self.frame_count
        );
        for idx in start_idx..end_idx {
            self.reserve_frame(PhysFrameId(idx as u64));
        }
    }

    /// Claim one free frame on the current CPU core and tag its metadata with
    /// `state`.
    #[inline]
    pub fn alloc_frame(&self, state: FrameState) -> Option<OwnedPhysFrame> {
        self.alloc_frame_from(core_id(), state)
    }

    /// Claim one free frame starting from `core`'s scan hint and tag its
    /// [`FrameMeta`] with `state` (`ADR-0001 §3.2`).
    ///
    /// Wins `bitmap[w].compare_exchange_weak(..., Ordering::Acquire,
    /// Ordering::Relaxed)` BEFORE mutating `FrameMeta[idx]`, pairing with
    /// `free_frame`'s `Ordering::Release` clear to establish happens-before over
    /// both `FrameMeta[idx]` and the 4 KiB physical page.
    pub fn alloc_frame_from(&self, core: usize, state: FrameState) -> Option<OwnedPhysFrame> {
        assert!(
            state.is_alloc_target(),
            "halos-kmem: illegal alloc_frame target state {state:?}"
        );
        let words = self.bitmap.len();
        if words == 0 {
            return None;
        }
        let hint = &self.hints[core % self.hints.len()];
        let start = hint.load(Ordering::Relaxed) % words;

        for offset in 0..words {
            let i = (start + offset) % words;
            let mut word = self.bitmap[i].load(Ordering::Relaxed);

            while word != u64::MAX {
                let bit = word.trailing_ones();
                match self.bitmap[i].compare_exchange_weak(
                    word,
                    word | (1u64 << bit),
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        let idx = i * 64 + bit as usize;
                        // SAFETY / ORDERING: `Acquire` CAS above synchronized
                        // with the prior owner's `Release` bit-clear in
                        // `free_frame`, granting exclusive ownership of
                        // `self.meta[idx]` and the 4 KiB physical page.
                        let meta = &self.meta[idx];
                        let prev = meta.state.swap(state as u8, Ordering::Relaxed);
                        assert_eq!(
                            prev,
                            FrameState::Free as u8,
                            "halos-kmem: allocated frame {idx} had non-Free metadata state {prev}"
                        );
                        meta.next_frame.store(FRAME_LIST_END, Ordering::Relaxed);
                        meta.owner_tag.store(0, Ordering::Relaxed);
                        meta.flags.store(0, Ordering::Relaxed);
                        hint.store(i, Ordering::Relaxed);
                        return Some(OwnedPhysFrame(idx as u64));
                    }
                    Err(observed) => word = observed,
                }
            }
        }
        None
    }

    /// Claim `count` physically contiguous free frames strictly below `max_phys_addr`
    /// and seal every frame permanently as [`FrameState::KernelStatic`] (for early-boot
    /// hardware tables such as AMD-Vi's `DeviceTable`).
    ///
    /// Atomically rolls back any partial claim if another CPU races for a frame in the
    /// candidate run. Returns the base [`PhysFrameId`] of the contiguous run.
    pub fn alloc_contiguous_static(&self, count: usize, max_phys_addr: u64) -> Option<PhysFrameId> {
        if count == 0 {
            return None;
        }
        let max_frames = usize::try_from(max_phys_addr / (FRAME_SIZE as u64))
            .unwrap_or(self.frame_count)
            .min(self.frame_count);
        if count > max_frames {
            return None;
        }

        let mut start = 0usize;
        while start + count <= max_frames {
            // Fast scan for a candidate contiguous run of `count` zero bits.
            let mut run_ok = true;
            let mut fail_idx = start;
            for idx in start..(start + count) {
                let word = self.bitmap[idx / 64].load(Ordering::Relaxed);
                if (word & (1u64 << (idx % 64))) != 0 {
                    run_ok = false;
                    fail_idx = idx;
                    break;
                }
            }
            if !run_ok {
                start = fail_idx + 1;
                continue;
            }

            // Atomically claim all `count` frames in `[start, start + count)`.
            let mut claimed = 0usize;
            while claimed < count {
                let idx = start + claimed;
                let w = idx / 64;
                let mask = 1u64 << (idx % 64);
                let mut cur = self.bitmap[w].load(Ordering::Relaxed);
                let mut ok = false;
                while (cur & mask) == 0 {
                    match self.bitmap[w].compare_exchange_weak(
                        cur,
                        cur | mask,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => {
                            ok = true;
                            break;
                        }
                        Err(obs) => cur = obs,
                    }
                }
                if !ok {
                    break;
                }
                claimed += 1;
            }

            if claimed == count {
                for (idx, meta) in self.meta.iter().enumerate().skip(start).take(count) {
                    let prev = meta
                        .state
                        .swap(FrameState::KernelStatic as u8, Ordering::Relaxed);
                    assert_eq!(
                        prev,
                        FrameState::Free as u8,
                        "halos-kmem: contiguous frame {idx} had non-Free metadata state {prev}"
                    );
                    meta.next_frame.store(FRAME_LIST_END, Ordering::Relaxed);
                    meta.owner_tag.store(0, Ordering::Relaxed);
                    meta.flags.store(0, Ordering::Relaxed);
                }
                return Some(PhysFrameId(start as u64));
            }

            // Roll back partial claim (metadata was not yet touched).
            for back in 0..claimed {
                let idx = start + back;
                let w = idx / 64;
                let mask = 1u64 << (idx % 64);
                self.bitmap[w].fetch_and(!mask, Ordering::Release);
            }
            start = start + claimed + 1;
        }
        None
    }

    /// Return a linearly owned frame to the free pool (`ADR-0001 §2, §3.2`).
    ///
    /// Enforces **unconditional release-mode `assert!`** checks on:
    /// 1. `idx < self.frame_count` (phantom tail can never be unsealed),
    /// 2. `expected` is in the directly-freeable whitelist
    ///    (`PageTable | UserRam | IpcBulk | TraceRing`),
    /// 3. atomic CAS `meta[idx].state: expected -> Free` BEFORE touching
    ///    `next_frame`/`owner_tag`/`flags` or clearing the bitmap bit (so a
    ///    wrong-state free never clobbers live metadata), and
    /// 4. `(prev_word & mask) != 0` (no double free).
    ///
    /// Resets `FrameMeta[idx]` **BEFORE** clearing the bitmap bit with
    /// `Ordering::Release`.
    pub fn free_frame(&self, frame: OwnedPhysFrame, expected: FrameState) {
        let raw = frame.consume_raw();
        let idx = frame_idx(raw);
        assert!(
            idx < self.frame_count,
            "halos-kmem: out-of-bounds frame free ({idx} >= {})",
            self.frame_count
        );
        assert!(
            expected.is_directly_freeable(),
            "halos-kmem: illegal free_frame expected state {expected:?} \
             (Reserved/Free/KernelStatic/DmaPinned/IoQueuePool/VmmResetQuarantined must unpin or never free)"
        );

        let meta = &self.meta[idx];
        let res = meta.state.compare_exchange(
            expected as u8,
            FrameState::Free as u8,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        assert!(
            res.is_ok(),
            "halos-kmem: frame {idx} state mismatch on free (was {:?}, expected {expected:?})",
            res.err()
        );
        meta.next_frame.store(FRAME_LIST_END, Ordering::Relaxed);
        meta.owner_tag.store(0, Ordering::Relaxed);
        meta.flags.store(0, Ordering::Relaxed);

        let mask = 1u64 << (idx % 64);
        // `Release` publishes all prior `FrameMeta[idx]` and `PHYS_MAP_BASE`
        // stores before clearing the bitmap bit!
        let prev_word = self.bitmap[idx / 64].fetch_and(!mask, Ordering::Release);
        assert!(
            (prev_word & mask) != 0,
            "halos-kmem: double free of physical frame {idx}"
        );
    }

    /// Prepend a linearly owned frame onto an intrusive [`OwnedFrameChain`]
    /// (e.g., `X86PageTableRoot::pt_chain` or `RegionBacking::Ram::frames`),
    /// consuming `frame` and updating `chain` in place.
    pub fn link_frame_chain(
        &self,
        chain: &mut OwnedFrameChain,
        frame: OwnedPhysFrame,
        owner_tag: u32,
    ) {
        let raw = frame.consume_raw();
        let idx = frame_idx(raw);
        assert!(
            idx < self.frame_count,
            "halos-kmem: link_frame_chain out of bounds ({idx} >= {})",
            self.frame_count
        );
        assert!(
            chain.head == FRAME_LIST_END
                || usize::try_from(chain.head).is_ok_and(|h| h < self.frame_count),
            "halos-kmem: link_frame_chain invalid head ({:#x})",
            chain.head
        );
        assert!(
            raw != chain.head,
            "halos-kmem: link_frame_chain self-cycle detected on frame {idx}"
        );
        assert!(
            !matches!(chain.state, FrameState::Free | FrameState::Reserved),
            "halos-kmem: cannot link frame {idx} into {:?} chain",
            chain.state
        );
        let meta = &self.meta[idx];
        let state = meta.state.load(Ordering::Relaxed);
        assert_eq!(
            state,
            chain.state as u8,
            "halos-kmem: link_frame_chain state mismatch on frame {idx} (meta {state}, chain {:?})",
            chain.state
        );
        let prev_next = meta.next_frame.load(Ordering::Relaxed);
        assert_eq!(
            prev_next,
            FRAME_LIST_END,
            "halos-kmem: frame {idx} already linked (next_frame = {prev_next:#x})"
        );
        let Some(new_len) = chain.len.checked_add(1) else {
            panic!("halos-kmem: frame chain length overflow");
        };
        meta.next_frame.store(chain.head, Ordering::Relaxed);
        meta.owner_tag.store(owner_tag, Ordering::Relaxed);
        chain.head = raw;
        chain.len = new_len;
    }

    /// Splice `src` onto the front of `dst` in place (consuming `src`), preserving
    /// identical `FrameState` and zero-cycle intrusive chain invariants.
    pub fn append_frame_chain(&self, dst: &mut OwnedFrameChain, src: OwnedFrameChain) {
        assert_eq!(
            dst.state, src.state,
            "halos-kmem: append_frame_chain state mismatch ({:?} vs {:?})",
            dst.state, src.state
        );
        if src.len == 0 {
            assert_eq!(
                src.head, FRAME_LIST_END,
                "halos-kmem: corrupt empty src chain head ({:#x})",
                src.head
            );
            return;
        }
        if dst.len == 0 {
            assert_eq!(
                dst.head, FRAME_LIST_END,
                "halos-kmem: corrupt empty dst chain head ({:#x})",
                dst.head
            );
            *dst = src;
            return;
        }
        let Some(new_len) = dst.len.checked_add(src.len) else {
            panic!("halos-kmem: append_frame_chain length overflow");
        };
        let mut cur = src.head;
        let mut steps = 0u32;
        loop {
            let idx = frame_idx(cur);
            assert!(
                idx < self.frame_count,
                "halos-kmem: append_frame_chain out of bounds ({idx} >= {})",
                self.frame_count
            );
            let Some(next_steps) = steps.checked_add(1) else {
                panic!("halos-kmem: append_frame_chain step overflow");
            };
            steps = next_steps;
            assert!(
                steps <= src.len,
                "halos-kmem: append_frame_chain cycle detected on frame {idx}"
            );
            let next = self.meta[idx].next_frame.load(Ordering::Relaxed);
            if next == FRAME_LIST_END {
                assert_eq!(
                    steps, src.len,
                    "halos-kmem: append_frame_chain length mismatch ({steps} != {})",
                    src.len
                );
                self.meta[idx].next_frame.store(dst.head, Ordering::Relaxed);
                break;
            }
            cur = next;
        }
        dst.head = src.head;
        dst.len = new_len;
    }

    /// Linearly consume and reclaim every frame in `chain`, verifying every
    /// node matches `expected` and returning the number of reclaimed frames.
    ///
    /// This is the sole sanctioned path for reconstructing linear
    /// [`OwnedPhysFrame`] tokens from intrusive chains — no public `from_raw`
    /// escape hatch exists (`QA-001`).
    pub fn free_frame_chain(&self, chain: OwnedFrameChain, expected: FrameState) -> usize {
        let (head, len, state) = chain.into_parts();
        assert!(
            expected.is_directly_freeable(),
            "halos-kmem: illegal free_frame_chain expected state {expected:?}"
        );
        assert_eq!(
            state, expected,
            "halos-kmem: free_frame_chain state mismatch (chain {state:?}, expected {expected:?})",
        );
        let expected_len = len as usize;
        let mut cur = head;
        let mut freed = 0usize;
        while cur != FRAME_LIST_END {
            let idx = chain_idx(cur);
            assert!(
                idx < self.frame_count,
                "halos-kmem: free_frame_chain out of bounds ({idx} >= {})",
                self.frame_count
            );
            assert!(
                freed < self.frame_count,
                "halos-kmem: cycle detected in intrusive frame chain at frame {idx}"
            );
            let next = self.meta[idx].next_frame.load(Ordering::Relaxed);
            self.free_frame(OwnedPhysFrame(cur), expected);
            cur = next;
            freed += 1;
        }
        assert_eq!(
            freed, expected_len,
            "halos-kmem: free_frame_chain length mismatch (freed {freed}, tracked {expected_len})"
        );
        freed
    }

    /// Explicitly transition a single allocated frame's [`FrameState`] (e.g.,
    /// `DmaPinned -> UserRam` after IOTLB invalidation, or `IoQueuePool ->
    /// UserRam` / `VmmResetQuarantined` after device reset).
    ///
    /// Unconditionally forbids `Free`, `Reserved`, and `KernelStatic` in BOTH
    /// `from` and `to`, and forbids un-quarantining `VmmResetQuarantined`.
    pub fn transition_frame_state(&self, id: PhysFrameId, from: FrameState, to: FrameState) {
        let idx = frame_idx(id.0);
        assert!(
            idx < self.frame_count,
            "halos-kmem: transition_frame_state out of bounds ({idx} >= {})",
            self.frame_count
        );
        assert!(
            !matches!(
                from,
                FrameState::Free
                    | FrameState::Reserved
                    | FrameState::KernelStatic
                    | FrameState::VmmResetQuarantined
            ),
            "halos-kmem: illegal transition source state {from:?}"
        );
        assert!(
            !matches!(
                to,
                FrameState::Free | FrameState::Reserved | FrameState::KernelStatic
            ),
            "halos-kmem: illegal transition target state {to:?} (use free_frame to release or alloc_frame for KernelStatic)"
        );
        let mask = 1u64 << (idx % 64);
        assert!(
            (self.bitmap[idx / 64].load(Ordering::Relaxed) & mask) != 0,
            "halos-kmem: transition_frame_state on unallocated frame {idx}"
        );
        let res = self.meta[idx].state.compare_exchange(
            from as u8,
            to as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        assert!(
            res.is_ok(),
            "halos-kmem: frame {idx} state transition mismatch (expected {from:?}, found {:?})",
            res.err()
        );
    }

    /// Linearly seal a standalone, directly-freeable [`OwnedPhysFrame`] into the
    /// permanently absorbing [`FrameState::KernelStatic`] state (`QA-023`).
    ///
    /// Consumes `frame` so it can never be passed to [`Self::free_frame`]
    /// afterward, preserving `KernelStatic` as strictly irreversible while
    /// enabling atomic stage-then-seal multi-frame kernel allocations (e.g.,
    /// `TopologyStateRegion`).
    pub fn seal_kernel_static(&self, frame: OwnedPhysFrame, expected: FrameState) -> PhysFrameId {
        let raw = frame.consume_raw();
        let idx = frame_idx(raw);
        assert!(
            idx < self.frame_count,
            "halos-kmem: seal_kernel_static out of bounds ({idx} >= {})",
            self.frame_count
        );
        assert!(
            expected.is_directly_freeable(),
            "halos-kmem: illegal seal_kernel_static source state {expected:?}"
        );
        let mask = 1u64 << (idx % 64);
        assert!(
            (self.bitmap[idx / 64].load(Ordering::Relaxed) & mask) != 0,
            "halos-kmem: seal_kernel_static on unallocated frame {idx}"
        );
        let meta = &self.meta[idx];
        assert_eq!(
            meta.next_frame.load(Ordering::Relaxed),
            FRAME_LIST_END,
            "halos-kmem: seal_kernel_static requires standalone unlinked frame {idx}"
        );
        let res = meta.state.compare_exchange(
            expected as u8,
            FrameState::KernelStatic as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        assert!(
            res.is_ok(),
            "halos-kmem: seal_kernel_static state mismatch on frame {idx} (expected {expected:?}, found {:?})",
            res.err()
        );
        PhysFrameId(raw)
    }

    /// Transition every frame in an [`OwnedFrameChain`] from `from` to `to`,
    /// updating `chain.state` and returning the number of transitioned frames.
    pub fn transition_frame_chain_state(
        &self,
        chain: &mut OwnedFrameChain,
        from: FrameState,
        to: FrameState,
    ) -> usize {
        assert!(
            !matches!(
                from,
                FrameState::Free
                    | FrameState::Reserved
                    | FrameState::KernelStatic
                    | FrameState::VmmResetQuarantined
            ),
            "halos-kmem: illegal transition source state {from:?}"
        );
        assert!(
            !matches!(
                to,
                FrameState::Free | FrameState::Reserved | FrameState::KernelStatic
            ),
            "halos-kmem: illegal transition target state {to:?}"
        );
        assert_eq!(
            chain.state, from,
            "halos-kmem: transition_frame_chain_state mismatch (chain {:?}, from {from:?})",
            chain.state
        );
        let mut cur = chain.head;
        let mut count = 0usize;
        while cur != FRAME_LIST_END {
            let idx = chain_idx(cur);
            assert!(
                idx < self.frame_count,
                "halos-kmem: transition_frame_chain_state out of bounds ({idx} >= {})",
                self.frame_count
            );
            assert!(
                count < self.frame_count,
                "halos-kmem: cycle detected in intrusive frame chain at frame {idx}"
            );
            let next = self.meta[idx].next_frame.load(Ordering::Relaxed);
            self.transition_frame_state(PhysFrameId(cur), from, to);
            cur = next;
            count += 1;
        }
        assert_eq!(
            count, chain.len as usize,
            "halos-kmem: transition_frame_chain_state length mismatch (visited {count}, tracked {})",
            chain.len
        );
        chain.state = to;
        count
    }

    /// Set the diagnostic `owner_tag` on an owned frame.
    #[inline]
    pub fn set_owner_tag(&self, frame: &OwnedPhysFrame, owner_tag: u32) {
        let idx = frame_idx(frame.0);
        assert!(idx < self.frame_count, "halos-kmem: frame out of bounds");
        self.meta[idx].owner_tag.store(owner_tag, Ordering::Relaxed);
    }

    /// Set the auxiliary `flags` byte on an owned frame.
    #[inline]
    pub fn set_flags(&self, frame: &OwnedPhysFrame, flags: u8) {
        let idx = frame_idx(frame.0);
        assert!(idx < self.frame_count, "halos-kmem: frame out of bounds");
        self.meta[idx].flags.store(flags, Ordering::Relaxed);
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::once::OnceInit;
    use core::cell::UnsafeCell;
    #[cfg(not(miri))]
    use std::{boxed::Box, vec};
    use std::{thread, vec::Vec};

    /// Leak a fresh dynamic backing for a test allocator (strictly bounded in
    /// tests, or use static arrays for Miri zero-leak hygiene).
    struct StaticBacking<const FRAMES: usize, const WORDS: usize, const CORES: usize> {
        bitmap: [AtomicU64; WORDS],
        meta: [FrameMeta; FRAMES],
        hints: [AtomicUsize; CORES],
    }

    impl<const FRAMES: usize, const WORDS: usize, const CORES: usize>
        StaticBacking<FRAMES, WORDS, CORES>
    {
        const fn new() -> Self {
            Self {
                bitmap: [const { AtomicU64::new(0) }; WORDS],
                meta: [const { FrameMeta::free() }; FRAMES],
                hints: [const { AtomicUsize::new(0) }; CORES],
            }
        }

        fn init(&'static self) -> FrameAllocator {
            FrameAllocator::new(&self.bitmap, &self.meta, FRAMES, &self.hints)
        }
    }

    #[test]
    fn frame_meta_layout_and_state_discriminants() {
        assert_eq!(core::mem::size_of::<FrameMeta>(), 16);
        assert_eq!(core::mem::align_of::<FrameMeta>(), 16);
        assert_eq!(FRAME_LIST_END, u64::MAX);

        let expected = [
            (0u8, FrameState::Reserved),
            (1, FrameState::Free),
            (2, FrameState::KernelStatic),
            (3, FrameState::PageTable),
            (4, FrameState::UserRam),
            (5, FrameState::DmaPinned),
            (6, FrameState::IpcBulk),
            (7, FrameState::TraceRing),
            (8, FrameState::IoQueuePool),
            (9, FrameState::VmmResetQuarantined),
        ];
        for (raw, variant) in expected {
            assert_eq!(variant as u8, raw);
            assert_eq!(FrameState::from_u8(raw), Some(variant));
        }
        assert_eq!(FrameState::from_u8(10), None);
        assert_eq!(FrameState::from_u8(u8::MAX), None);

        assert_eq!(PhysFrameId(4).byte_addr(), 4 * 4096);
        assert_eq!(PhysFrameId::from_byte_addr(4 * 4096), Some(PhysFrameId(4)));
        assert_eq!(PhysFrameId::from_byte_addr(4 * 4096 + 1), None);
        assert_eq!(PhysFrameId(u64::MAX).checked_byte_addr(), None);
    }

    #[test]
    fn sealed_tail_makes_phantom_frames_unallocatable() {
        static BACKING: StaticBacking<100, 2, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        assert_eq!(alloc.frame_count(), 100);
        assert_eq!(alloc.free_frame_count(), 100);

        let mut got = Vec::new();
        while let Some(f) = alloc.alloc_frame_from(0, FrameState::UserRam) {
            assert_eq!(alloc.frame_meta(f.id()).unwrap().state(), Some(FrameState::UserRam));
            got.push(f);
        }
        assert_eq!(alloc.free_frame_count(), 0);
        assert_eq!(got.len(), 100);
        assert!(got.iter().all(|f| f.id().0 < 100));

        // Return all 100 frames cleanly.
        for f in got {
            alloc.free_frame(f, FrameState::UserRam);
        }
        assert_eq!(alloc.free_frame_count(), 100);
    }

    #[test]
    fn dynamic_large_frame_pool_beyond_65536_frames() {
        // Proves MAX_PHYS_FRAMES = 65_536 ceiling is completely abolished.
        #[cfg(miri)]
        let (alloc, n) = {
            static BACKING: StaticBacking<130, 3, 2> = StaticBacking::new();
            (BACKING.init(), 130usize)
        };
        #[cfg(not(miri))]
        let (alloc, n) = {
            const N: usize = 70_000; // > 256 MiB (65_536 frames)
            let words = N.div_ceil(64);
            let bitmap: &'static [AtomicU64] = Box::leak(
                (0..words)
                    .map(|_| AtomicU64::new(0))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            );
            let meta: &'static [FrameMeta] = Box::leak(
                (0..N)
                    .map(|_| FrameMeta::free())
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            );
            let hints: &'static [AtomicUsize] = Box::leak(
                vec![AtomicUsize::new(0), AtomicUsize::new(words / 2)].into_boxed_slice(),
            );
            (FrameAllocator::new(bitmap, meta, N, hints), N)
        };

        assert_eq!(alloc.frame_count(), n);
        assert_eq!(alloc.free_frame_count(), n);

        let f_hi = alloc.alloc_frame_from(1, FrameState::PageTable).unwrap();
        assert!(f_hi.id().0 < n as u64);
        alloc.free_frame(f_hi, FrameState::PageTable);
        assert_eq!(alloc.free_frame_count(), n);
    }

    #[test]
    fn intrusive_frame_chain_link_transition_and_free() {
        static BACKING: StaticBacking<128, 2, 2> = StaticBacking::new();
        let alloc = BACKING.init();

        // Reserve frames 0..4 as firmware/kernel metadata.
        alloc.reserve_range(PhysFrameId(0), 4);
        assert_eq!(alloc.free_frame_count(), 124);
        assert_eq!(
            alloc.frame_meta(PhysFrameId(2)).unwrap().state(),
            Some(FrameState::Reserved)
        );

        // Chain 80 page-table frames (exceeds old MAX_PT_FRAMES = 64!).
        let mut pt_chain = OwnedFrameChain::empty(FrameState::PageTable);
        assert!(pt_chain.is_empty());
        assert_eq!(pt_chain.head_id(), None);
        assert_eq!(pt_chain.len(), 0);
        assert_eq!(pt_chain.state(), FrameState::PageTable);

        for _ in 0..80 {
            let f = alloc.alloc_frame_from(0, FrameState::PageTable).unwrap();
            assert!(f.id().0 >= 4);
            alloc.link_frame_chain(&mut pt_chain, f, 42);
        }
        assert_eq!(pt_chain.len(), 80);
        assert!(!pt_chain.is_empty());
        assert_eq!(alloc.free_frame_count(), 44);
        assert_eq!(
            alloc.frame_meta(pt_chain.head_id().unwrap()).unwrap().owner_tag(),
            42
        );

        let freed_pt = alloc.free_frame_chain(pt_chain, FrameState::PageTable);
        assert_eq!(freed_pt, 80);
        assert_eq!(alloc.free_frame_count(), 124);

        // DMA pin -> unpin transition -> free_frame_chain
        let mut dma_chain = OwnedFrameChain::empty(FrameState::DmaPinned);
        for _ in 0..10 {
            let f = alloc.alloc_frame_from(1, FrameState::DmaPinned).unwrap();
            alloc.link_frame_chain(&mut dma_chain, f, 7);
        }
        assert_eq!(dma_chain.len(), 10);
        let unpinned = alloc.transition_frame_chain_state(
            &mut dma_chain,
            FrameState::DmaPinned,
            FrameState::UserRam,
        );
        assert_eq!(unpinned, 10);
        assert_eq!(dma_chain.state(), FrameState::UserRam);
        let freed_dma = alloc.free_frame_chain(dma_chain, FrameState::UserRam);
        assert_eq!(freed_dma, 10);
        assert_eq!(alloc.free_frame_count(), 124);

        // Permanent KernelStatic chain (e.g., TopologyStateRegion) via leak_static
        let mut static_chain = OwnedFrameChain::empty(FrameState::KernelStatic);
        for _ in 0..3 {
            let f = alloc.alloc_frame_from(0, FrameState::KernelStatic).unwrap();
            alloc.link_frame_chain(&mut static_chain, f, 99);
        }
        assert_eq!(static_chain.len(), 3);
        let static_head = static_chain.leak_static();
        assert!(static_head.is_some());
        assert_eq!(alloc.free_frame_count(), 121);
    }

    #[test]
    fn wrong_state_free_panics_without_clobbering_metadata_or_bitmap() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let f = alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        let id = f.id();
        alloc.set_owner_tag(&f, 0xCAFE);
        alloc.set_flags(&f, 0x5A);
        let free_before = alloc.free_frame_count();

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            alloc.free_frame(f, FrameState::PageTable);
        }));
        assert!(res.is_err(), "wrong-state free_frame must panic");

        // Atomic CAS checked state BEFORE mutating metadata or bitmap!
        let m = alloc.frame_meta(id).unwrap();
        assert_eq!(m.state(), Some(FrameState::UserRam));
        assert_eq!(m.owner_tag(), 0xCAFE);
        assert_eq!(m.flags(), 0x5A);
        assert_eq!(m.next_frame(), FRAME_LIST_END);
        assert_eq!(alloc.free_frame_count(), free_before);

        // Cleanly reclaim with the true expected state.
        alloc.free_frame(OwnedPhysFrame(id.0), FrameState::UserRam);
        assert_eq!(alloc.free_frame_count(), 64);
    }

    #[test]
    fn append_frame_chain_splices_non_empty_and_empty_chains_with_zero_leaks() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let mut dst = OwnedFrameChain::empty(FrameState::UserRam);
        let mut src = OwnedFrameChain::empty(FrameState::UserRam);
        for _ in 0..3 {
            let f = alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
            alloc.link_frame_chain(&mut src, f, 1);
        }
        // Empty dst adopts src in O(1).
        alloc.append_frame_chain(&mut dst, src);
        assert_eq!(dst.len(), 3);

        // Appending empty src is a no-op.
        alloc.append_frame_chain(&mut dst, OwnedFrameChain::empty(FrameState::UserRam));
        assert_eq!(dst.len(), 3);

        // Non-empty src splices onto non-empty dst.
        let mut src2 = OwnedFrameChain::empty(FrameState::UserRam);
        for _ in 0..4 {
            let f = alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
            alloc.link_frame_chain(&mut src2, f, 2);
        }
        alloc.append_frame_chain(&mut dst, src2);
        assert_eq!(dst.len(), 7);
        assert_eq!(alloc.free_frame_chain(dst, FrameState::UserRam), 7);
        assert_eq!(alloc.free_frame_count(), 64);
    }

    #[test]
    #[should_panic(expected = "illegal transition source state")]
    fn transition_from_kernel_static_panics_unconditionally() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let f = alloc.alloc_frame_from(0, FrameState::KernelStatic).unwrap();
        let id = f.leak_static();
        alloc.transition_frame_state(id, FrameState::KernelStatic, FrameState::UserRam);
    }

    #[test]
    #[should_panic(expected = "illegal transition target state")]
    fn transition_to_kernel_static_panics_unconditionally() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let f = alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        let id = f.id();
        alloc.transition_frame_state(id, FrameState::UserRam, FrameState::KernelStatic);
    }

    #[test]
    fn seal_kernel_static_promotes_directly_freeable_frame_irreversibly() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let f = alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        let expected_id = f.id();
        let sealed = alloc.seal_kernel_static(f, FrameState::UserRam);
        assert_eq!(sealed, expected_id);
        assert_eq!(
            alloc.frame_meta(sealed).unwrap().state.load(Ordering::Acquire),
            FrameState::KernelStatic as u8
        );
        assert_eq!(alloc.free_frame_count(), 63);
    }

    #[test]
    #[should_panic(expected = "illegal seal_kernel_static source state")]
    fn seal_kernel_static_rejects_non_directly_freeable_source() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let f = alloc.alloc_frame_from(0, FrameState::DmaPinned).unwrap();
        let _ = alloc.seal_kernel_static(f, FrameState::DmaPinned);
    }

    #[test]
    #[should_panic(expected = "seal_kernel_static state mismatch")]
    fn seal_kernel_static_rejects_wrong_expected_state() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let f = alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        let _ = alloc.seal_kernel_static(f, FrameState::PageTable);
    }

    #[test]
    #[should_panic(expected = "state mismatch")]
    fn link_frame_chain_rejects_mismatched_state() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let mut chain = OwnedFrameChain::empty(FrameState::PageTable);
        let f = alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        alloc.link_frame_chain(&mut chain, f, 1);
    }

    #[test]
    #[should_panic(expected = "state mismatch on free")]
    fn wrong_state_free_panics_unconditionally() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let f = alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        alloc.free_frame(f, FrameState::PageTable);
    }

    #[test]
    #[should_panic(expected = "illegal free_frame expected state")]
    fn dma_pinned_direct_free_panics_unconditionally() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let f = alloc.alloc_frame_from(0, FrameState::DmaPinned).unwrap();
        alloc.free_frame(f, FrameState::DmaPinned);
    }

    #[test]
    #[should_panic(expected = "double free of physical frame")]
    fn double_free_via_internal_duplicate_panics_unconditionally() {
        static BACKING: StaticBacking<64, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        let f = alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        let raw = f.id().0;
        alloc.free_frame(f, FrameState::UserRam);
        // Simulate a corrupted metadata state + duplicate free inside crate tests.
        alloc.meta[usize::try_from(raw).unwrap()]
            .state
            .store(FrameState::UserRam as u8, Ordering::Relaxed);
        alloc.free_frame(OwnedPhysFrame(raw), FrameState::UserRam);
    }

    #[test]
    #[should_panic(expected = "out-of-bounds frame free")]
    fn out_of_bounds_frame_free_panics_unconditionally() {
        static BACKING: StaticBacking<60, 1, 1> = StaticBacking::new();
        let alloc = BACKING.init();
        alloc.free_frame(OwnedPhysFrame(60), FrameState::UserRam);
    }

    /// Multi-threaded concurrency test proving Release/Acquire handoff over
    /// non-atomic simulated physical page memory + `FrameMeta` under Miri.
    #[test]
    fn multithreaded_alloc_free_metadata_and_page_handoff_miri() {
        #[cfg(miri)]
        const FRAMES: usize = 32;
        #[cfg(not(miri))]
        const FRAMES: usize = 128;

        #[cfg(miri)]
        const ITERS: usize = 24;
        #[cfg(not(miri))]
        const ITERS: usize = 250;

        const WORDS: usize = FRAMES.div_ceil(64);
        const CORES: usize = 4;

        struct PageSim([UnsafeCell<u64>; FRAMES]);
        // SAFETY: Each slot `idx` is exclusively owned by the thread holding
        // `OwnedPhysFrame(idx)`, synchronized across threads by `Release` in
        // `free_frame` and `Acquire` in `alloc_frame_from`.
        unsafe impl Sync for PageSim {}

        static BACKING: StaticBacking<FRAMES, WORDS, CORES> = StaticBacking::new();
        static ALLOC: OnceInit<FrameAllocator> = OnceInit::new();
        static PAGES: PageSim = PageSim([const { UnsafeCell::new(0) }; FRAMES]);

        let alloc = ALLOC.init(|| BACKING.init());

        thread::scope(|s| {
            for core in 0..CORES {
                s.spawn(move || {
                    for iter in 0..ITERS {
                        let f = loop {
                            if let Some(frame) = alloc.alloc_frame_from(core, FrameState::UserRam) {
                                break frame;
                            }
                            thread::yield_now();
                        };
                        let idx = f.id().index();
                        let stamp = ((core as u64) << 32) | (iter as u64 + 1);
                        alloc.set_owner_tag(&f, u32::try_from(core).unwrap() + 1);
                        // Non-atomic read/write to the physical page simulated in PAGES[idx].
                        // Miri flags a data race here if `free_frame` -> `alloc_frame_from`
                        // lacks a Release -> Acquire happens-before edge!
                        let cell = PAGES.0[idx].get();
                        // SAFETY: `OwnedPhysFrame(idx)` grants exclusive access to `PAGES.0[idx]`.
                        let _prev = unsafe { core::ptr::read(cell) };
                        // SAFETY: `OwnedPhysFrame(idx)` grants exclusive write access to `PAGES.0[idx]`.
                        unsafe { core::ptr::write(cell, stamp) };
                        // SAFETY: `OwnedPhysFrame(idx)` still owns `PAGES.0[idx]` until `free_frame`.
                        let observed = unsafe { core::ptr::read(cell) };
                        assert_eq!(observed, stamp);
                        alloc.free_frame(f, FrameState::UserRam);
                    }
                });
            }
        });

        assert_eq!(alloc.free_frame_count(), FRAMES);
    }

    #[test]
    fn alloc_contiguous_static_skips_reserved_and_caps_phys() {
        const FRAMES: usize = 32;
        const WORDS: usize = 1;
        static BACKING: StaticBacking<FRAMES, WORDS, 1> = StaticBacking::new();
        static ALLOC: OnceInit<FrameAllocator> = OnceInit::new();
        let alloc = ALLOC.init(|| BACKING.init());

        // Reserve frame 2 so a 4-frame contiguous request must start at frame 3.
        alloc.reserve_frame(PhysFrameId(2));
        let base = alloc
            .alloc_contiguous_static(4, (FRAMES as u64) * (FRAME_SIZE as u64))
            .expect("4 contiguous frames");
        assert_eq!(base, PhysFrameId(3));
        for meta in &alloc.meta[3..7] {
            assert_eq!(meta.state(), Some(FrameState::KernelStatic));
        }
        assert_eq!(alloc.free_frame_count(), FRAMES - 5);

        // Request exceeding max_phys_addr cap must fail cleanly.
        assert!(alloc.alloc_contiguous_static(8, 10 * (FRAME_SIZE as u64)).is_none());
        assert_eq!(alloc.free_frame_count(), FRAMES - 5);
    }
}
