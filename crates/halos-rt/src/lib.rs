//! halos-rt — SPIKE
//!
//! Exploration scaffold for the HALOS region-oriented memory runtime
//! (HALOS-MEMORY-SPEC v0.5.0). Throwaway code to answer one question.
//!
//! Spike question: can the lock-free frame allocator (§4.2) and the bump arena
//! (§4.5) be built `#![no_std]` with no external crates, and is the
//! `Relaxed` / `compare_exchange_weak` claim correct under real concurrency?
//!
//! Finding (see ADR-0001): the steady-state disjointness / no-double-allocate
//! property is settled by the modification-order rule for read-modify-write
//! and holds under *any* ordering; the only ordering-sensitive obligation is
//! the *publication* of an allocator's initial state (the frame allocator's
//! tail seal), which the type does not enforce and the ADR records as a
//! precondition.
//!
//! Out of scope for this spike: the constructor (§7), regions/teardown,
//! capabilities, manifests. Those are separate spikes.

#![cfg_attr(not(test), no_std)]
#![allow(dead_code)]

use core::alloc::Layout;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Shared ABI newtypes (mirror of SENTINEL §5.1). When the spikes consolidate,
/// lift 'em into a shared `halos-abi` crate rather than duplicating them.
pub mod abi {
    #[repr(transparent)]
    #[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Debug)]
    pub struct Epoch(pub u64);

    #[repr(transparent)]
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    pub struct ProcessId(pub u64);
}

pub const FRAME_SIZE: usize = 4096;

/// Physical frame number. Byte address = (number as usize) * FRAME_SIZE.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PhysFrame(pub u64);

/// Platform virtual address.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VirtAddr(pub usize);

/// W^X is structural: there is no Read-Write-Execute variant (§4.4).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Protection {
    ReadOnly = 0,
    ReadWrite = 1,
    ReadExecute = 2,
}

/// Identity of the executing core, for hint-slot selection. Best-effort by
/// contract: a wrong answer degrades scan locality, never correctness.
///
/// On the target this reads the per-CPU identity the kernel establishes at
/// bring-up (RDPID / IA32_TSC_AUX, or a per-CPU struct via GS). The host
/// tests never call this — they drive `alloc_frame_from` directly, because
/// the core id is ambient *input*, and inputs are parameters at the seam.
fn core_id() -> usize {
    todo!("kernel bring-up: per-CPU identity (RDPID / IA32_TSC_AUX)")
}

/// Lock-free physical frame allocator: one bit per frame, per-core hints (§4.2).
///
/// Invariant (established in `new`, maintained thereafter): **every clear bit
/// is a valid frame.** Bits past `frame_count` in the final word are sealed
/// to `1` at construction, so the hot path needs no bounds check — a phantom
/// frame is unrepresentable as a free bit, in the same way W^X memory is
/// unrepresentable in `Protection`. Safety is structural, not procedural (§2).
///
/// PUBLICATION PRECONDITION (ADR-0001, hazard 1): the seal store in `new` uses
/// `Relaxed`, which is sound only because construction has single ownership.
/// For the seal to be visible to a *different* core's first `alloc_frame`, the
/// `&FrameAllocator` must be published across a `Release`/`Acquire` edge (the
/// boot path's once-cell, or the SIPI handshake). The type cannot enforce this;
/// a `Relaxed` publication permits another core to observe an unsealed tail
/// word and hand out a frame past `frame_count`.
pub struct FrameAllocator {
    bitmap: &'static [AtomicU64], // 0 = free, 1 = allocated
    /// Total valid frames. Not consulted by `alloc_frame` (the sealed tail
    /// makes a bounds check unnecessary); retained to police `free_frame`.
    frame_count: usize,
    hints: &'static [AtomicUsize],
}

impl FrameAllocator {
    /// Build over a zeroed bitmap. Not `const`: construction seals the tail,
    /// and that plain `Relaxed` store is sound only because the allocator is
    /// not yet shared (see the publication precondition above).
    pub fn new(
        bitmap: &'static [AtomicU64],
        frame_count: usize,
        hints: &'static [AtomicUsize],
    ) -> Self {
        assert!(!hints.is_empty(), "at least one hint slot");
        assert_eq!(
            bitmap.len(),
            frame_count.div_ceil(64),
            "bitmap sized exactly for frame_count"
        );
        // Seal the phantom tail: frames the last word describes but the
        // machine does not have are marked allocated, forever.
        let tail = frame_count % 64;
        if tail != 0 {
            bitmap[frame_count / 64].store(!0u64 << tail, Ordering::Relaxed);
        }
        Self { bitmap, frame_count, hints }
    }

    /// Claim one free frame, or `None` under physical exhaustion.
    /// (`None` *is* the exhaustion signal per §4.2; callers map it to their
    /// own error domain — e.g. the constructor's rollback path.)
    pub fn alloc_frame(&self) -> Option<PhysFrame> {
        self.alloc_frame_from(core_id())
    }

    /// The entire claim protocol, with the ambient core identity made
    /// explicit. `Relaxed` is sufficient throughout: the bit is bookkeeping,
    /// memory validity comes from the page mapping, and no-double-allocate
    /// follows from the per-word modification-order rule, not from ordering
    /// strength (ADR-0001).
    ///
    /// Public because core identity is an *input*, and the parameterized form
    /// is the honest seam for every host-side consumer — in-crate tests and
    /// out-of-crate examples alike. Kernel callers use `alloc_frame`.
    pub fn alloc_frame_from(&self, core: usize) -> Option<PhysFrame> {
        let words = self.bitmap.len();
        let hint = &self.hints[core % self.hints.len()];
        let start = hint.load(Ordering::Relaxed) % words;

        // Outer: visit every word once, from this core's hint, wrapping.
        for offset in 0..words {
            let i = (start + offset) % words;
            let mut word = self.bitmap[i].load(Ordering::Relaxed);

            // Inner: CAS-claim the first free bit; on a lost race, retry on the
            // observed value — the contender may have taken a different bit,
            // leaving this word still profitable. The sealed tail means
            // `trailing_ones` can only land on a valid frame: there is no
            // `frame >= frame_count` guard here, and ADR-0001 proves its
            // absence sound.
            while word != u64::MAX {
                let bit = word.trailing_ones();
                match self.bitmap[i].compare_exchange_weak(
                    word,
                    word | 1 << bit,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        hint.store(i, Ordering::Relaxed);
                        return Some(PhysFrame(i as u64 * 64 + bit as u64));
                    }
                    Err(observed) => word = observed,
                }
            }
        }
        None // physical exhaustion
    }

    /// Return a frame to the free pool. Freed exactly once, at teardown or
    /// constructor rollback, by the owning region (§4.2): a second free is a
    /// caller bug, not a tolerated operation. No CAS loop is needed — a single
    /// atomic AND clears the bit, and under the exactly-once contract it
    /// cannot conflict with itself.
    pub fn free_frame(&self, frame: PhysFrame) {
        debug_assert!(
            (frame.0 as usize) < self.frame_count,
            "free of phantom frame {frame:?} would unseal the tail"
        );
        let mask = 1u64 << (frame.0 % 64);
        let prev = self.bitmap[(frame.0 / 64) as usize].fetch_and(!mask, Ordering::Relaxed);
        debug_assert!(prev & mask != 0, "double free of {frame:?}");
    }
}

/// Bump allocator over one region: lock-free, allocation-only, never rewinds
/// (§4.5). Also the C heap (brk/sbrk) for ELF processes.
///
/// `base` is kept as a pointer, not an address, so that handed-out pointers
/// carry the *provenance* of the backing allocation (ADR-0001, hazard 3). In
/// the kernel `base` is the mapped region address exposed as a pointer; on the
/// host harness it is the real backing allocation's pointer, which keeps Miri
/// meaningful when a worker writes through a returned pointer to prove memory
/// disjointness rather than mere address disjointness.
pub struct ProcessArena {
    base: *mut u8,     // provenance source; never dereferenced by the arena
    bump: AtomicUsize, // current absolute address
    end: usize,        // one-past-the-end absolute address
}

// Sound because: `base` is only used to *derive* return pointers (it is never
// read or written through by the arena itself); every observable mutation goes
// through `bump`, whose modification order makes concurrent claims disjoint; so
// no two threads ever obtain aliasing pointers. The raw pointer is the only
// reason the auto-derive is withheld.
unsafe impl Sync for ProcessArena {}
unsafe impl Send for ProcessArena {}

impl ProcessArena {
    /// Build an arena over the half-open byte range `[base, base + len)`.
    /// Not `const`: the arena is synthesized at run time by the constructor
    /// (sized from the `ResourceBudget`), never in a `static` initializer, so
    /// const-ness buys nothing and the pointer-to-address cast is free to use.
    pub fn new(base: *mut u8, len: usize) -> Self {
        let base_addr = base as usize;
        let end = base_addr
            .checked_add(len)
            .expect("arena range must not wrap the address space");
        Self { base, bump: AtomicUsize::new(base_addr), end }
    }

    pub fn base_addr(&self) -> usize {
        self.base as usize
    }

    /// Allocate `layout`-sized, `layout`-aligned bytes, or null on OOM.
    /// Lock-free, overflow-checked end to end, never rewinds.
    ///
    /// Precondition: `layout.size() > 0`. The arena backs a `GlobalAlloc`
    /// shim, whose contract already forbids a zero-size request; a zero-size
    /// allocation would not advance `bump`, so two of them would return the
    /// same pointer and silently break the pairwise-disjoint invariant the
    /// harness checks. The decision (ADR-0001) is to treat size 0 as a caller
    /// error rather than to mint dangling pointers.
    #[inline]
    pub fn alloc_raw(&self, layout: Layout) -> *mut u8 {
        debug_assert!(layout.size() > 0, "zero-size allocation is a caller error");
        let size = layout.size();
        let align = layout.align(); // power of two, by Layout's invariant
        let mut current = self.bump.load(Ordering::Relaxed);
        loop {
            // Overflow in the alignment round-up is now a null return, not a
            // debug panic / release wrap-to-a-pointer-below-base (hazard 2).
            let aligned = match align_up(current, align) {
                Some(a) => a,
                None => return core::ptr::null_mut(),
            };
            let next = match aligned.checked_add(size) {
                Some(n) if n <= self.end => n,
                _ => return core::ptr::null_mut(), // OOM or overflow
            };
            match self
                .bump
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                // Derive the result from `base` so it carries provenance,
                // rather than fabricating a pointer from an integer.
                Ok(_) => return self.base.wrapping_add(aligned - self.base_addr()),
                Err(observed) => current = observed,
            }
        }
    }
}

/// Round `addr` up to a multiple of `align` (a power of two), or `None` if the
/// round-up would overflow the address space. Two ALU ops on the common path;
/// the `checked_add` closes the high-address arena hazard at no measurable cost
/// (there is nothing here for SIMD to accelerate).
#[inline]
const fn align_up(addr: usize, align: usize) -> Option<usize> {
    match addr.checked_add(align - 1) {
        Some(s) => Some(s & !(align - 1)),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{boxed::Box, thread, vec, vec::Vec};

    /// Leak a zeroed bitmap + hint table into 'static, as the kernel's boot
    /// path will carve them out of reserved physical memory.
    fn leaked_allocator(frame_count: usize, cores: usize) -> &'static FrameAllocator {
        let words = frame_count.div_ceil(64);
        let bitmap: &'static [AtomicU64] =
            Box::leak((0..words).map(|_| AtomicU64::new(0)).collect());
        let hints: &'static [AtomicUsize] =
            Box::leak((0..cores).map(|_| AtomicUsize::new(0)).collect());
        Box::leak(Box::new(FrameAllocator::new(bitmap, frame_count, hints)))
    }

    #[test]
    fn align_up_rounds_to_power_of_two() {
        assert_eq!(align_up(0, 8), Some(0));
        assert_eq!(align_up(1, 8), Some(8));
        assert_eq!(align_up(8, 8), Some(8));
        assert_eq!(align_up(9, 16), Some(16));
    }

    /// Hazard 2, pinned: at the top of the address space the round-up overflows.
    /// The old code panicked (debug) or returned a pointer below base (release);
    /// the checked form returns `None`, which `alloc_raw` turns into null.
    #[test]
    fn align_up_saturates_at_the_address_space_ceiling() {
        assert_eq!(align_up(usize::MAX - 32, 64), None);
    }

    #[test]
    fn arena_high_address_request_returns_null_not_wild_pointer() {
        // No backing memory; we never dereference. This exercises arithmetic
        // only — the contract is "null, never a pointer outside the arena."
        let arena = ProcessArena::new((usize::MAX - 32) as *mut u8, 32);
        let p = arena.alloc_raw(Layout::from_size_align(16, 64).unwrap());
        assert!(p.is_null());
    }

    #[test]
    fn arena_hands_out_aligned_disjoint_ranges() {
        let mut backing = vec![0u8; 4096];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());

        let a = arena.alloc_raw(Layout::from_size_align(16, 16).unwrap());
        let b = arena.alloc_raw(Layout::from_size_align(16, 16).unwrap());
        assert!(!a.is_null() && !b.is_null());
        assert_eq!(a as usize % 16, 0);
        assert_eq!(b as usize % 16, 0);
        assert_ne!(a, b);
        assert!((b as usize) >= (a as usize) + 16);
    }

    #[test]
    fn arena_returns_null_on_exhaustion() {
        let mut backing = vec![0u8; 64];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        assert!(!arena
            .alloc_raw(Layout::from_size_align(64, 1).unwrap())
            .is_null());
        assert!(arena
            .alloc_raw(Layout::from_size_align(1, 1).unwrap())
            .is_null());
    }

    /// Exhaustion is not monotone: an allocation whose alignment padding would
    /// cross `end` fails *without advancing bump*, and a later smaller, less
    /// aligned allocation still succeeds from the same cursor. The "failed
    /// alloc leaves bump untouched" property is what makes this hold. Offsets
    /// are anchored to a computed 64-boundary so the scenario is deterministic
    /// regardless of the host allocator's base alignment.
    #[test]
    fn arena_exhaustion_is_not_monotone() {
        let mut backing = vec![0u8; 256];
        let base_ptr = backing.as_mut_ptr();
        let base_addr = base_ptr as usize;
        let aligned64 = (base_addr + 63) & !63; // first 64-boundary at/after base
        let pad = aligned64 - base_addr; // 0..=63

        // End the arena at aligned64 + 32: a 32-byte tail beyond a 64-boundary.
        let arena = ProcessArena::new(base_ptr, pad + 32);

        // Drive the cursor to aligned64 + 8 (8 bytes past the boundary).
        let first = arena.alloc_raw(Layout::from_size_align(pad + 8, 1).unwrap());
        assert!(!first.is_null());

        // 64-aligned request: its start rounds up to aligned64 + 64, past end.
        // Must fail, and must not move the cursor.
        let bump_before = arena.bump.load(Ordering::Relaxed);
        let big = arena.alloc_raw(Layout::from_size_align(8, 64).unwrap());
        assert!(big.is_null(), "alignment padding crosses end -> null");
        assert_eq!(
            arena.bump.load(Ordering::Relaxed),
            bump_before,
            "a failed allocation must not advance bump"
        );

        // 8-aligned, 16 bytes: aligned64 + 8 -> + 24, within the 32-byte tail.
        let small = arena.alloc_raw(Layout::from_size_align(16, 8).unwrap());
        assert!(!small.is_null(), "exhaustion is not monotone");
    }

    /// The sealed tail: a frame count that is not a multiple of 64 drains to
    /// exactly `frame_count` distinct, in-range frames — the phantom bits in
    /// the last word are never handed out, with no bounds check in the loop.
    #[test]
    fn sealed_tail_makes_phantom_frames_unallocatable() {
        let alloc = leaked_allocator(100, 1); // 2 words, tail 36 -> 28 phantom bits
        let mut got = Vec::new();
        while let Some(f) = alloc.alloc_frame_from(0) {
            got.push(f.0);
        }
        got.sort_unstable();
        got.dedup();
        assert_eq!(got.len(), 100, "exactly frame_count frames, no duplicates");
        assert!(got.iter().all(|&n| n < 100), "frames 100..128 never handed out");
    }

    /// Free returns a frame to circulation; the next claim can observe it.
    #[test]
    fn freed_frames_are_reused() {
        let alloc = leaked_allocator(64, 1);
        while alloc.alloc_frame_from(0).is_some() {}
        assert_eq!(alloc.alloc_frame_from(0), None, "exhausted");

        alloc.free_frame(PhysFrame(17));
        assert_eq!(
            alloc.alloc_frame_from(0),
            Some(PhysFrame(17)),
            "the only free bit is the one just cleared"
        );
        assert_eq!(alloc.alloc_frame_from(0), None, "exhausted again");
    }

    /// SPIKE TARGET — frame allocator (§4.2).
    /// N threads, each playing a distinct core, drain the allocator under
    /// contention. Success: the union of claims is exactly the frame set —
    /// no duplicate, no phantom, no loss. Per ADR-0001 this guards the
    /// *implementation* (no reuse of a stale `word`), not the ordering choice.
    #[test]
    fn frame_allocator_never_double_allocates() {
        const FRAMES: usize = 10_000; // not a multiple of 64: tail in play
        const CORES: usize = 8;
        let alloc = leaked_allocator(FRAMES, CORES);

        let mut claimed: Vec<u64> = thread::scope(|s| {
            let workers: Vec<_> = (0..CORES)
                .map(|core| {
                    s.spawn(move || {
                        let mut got = Vec::new();
                        while let Some(f) = alloc.alloc_frame_from(core) {
                            got.push(f.0);
                        }
                        got
                    })
                })
                .collect();
            workers.into_iter().flat_map(|w| w.join().unwrap()).collect()
        });

        assert_eq!(alloc.alloc_frame_from(0), None, "fully drained");
        claimed.sort_unstable();
        let len_before = claimed.len();
        claimed.dedup();
        assert_eq!(claimed.len(), len_before, "no frame claimed twice");
        assert_eq!(claimed.len(), FRAMES, "every frame claimed exactly once");
        assert!(claimed.iter().all(|&n| (n as usize) < FRAMES), "no phantoms");
    }

    /// SPIKE TARGET — arena (§4.5), now implemented.
    /// N threads hammer `alloc_raw`, and crucially each worker *writes its id
    /// through every returned pointer*. This proves disjointness-of-memory,
    /// not merely disjointness-of-addresses: were two ranges to alias, a byte
    /// would read back as the wrong writer. The write-through-pointer is also
    /// what makes this test meaningful under Miri, which the provenance-
    /// carrying return path keeps sound.
    #[test]
    fn arena_is_correct_under_concurrency() {
        const WORKERS: usize = 8;
        const PER_WORKER: usize = 256;
        const SLOT: usize = 16; // bytes per allocation

        let mut backing = vec![0u8; WORKERS * PER_WORKER * SLOT * 2];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        let base = arena.base_addr();
        let end = base + backing.len();
        let arena = &arena; // shared across scoped threads (ProcessArena: Sync)

        let mut ranges: Vec<(usize, u8)> = thread::scope(|s| {
            let workers: Vec<_> = (0..WORKERS)
                .map(|w| {
                    let id = w as u8 + 1; // nonzero, so 0 means "never written"
                    s.spawn(move || {
                        let mut mine = Vec::new();
                        for _ in 0..PER_WORKER {
                            let p = arena
                                .alloc_raw(Layout::from_size_align(SLOT, 8).unwrap());
                            assert!(!p.is_null(), "sized to never exhaust");
                            // Provenance-carrying write through the returned ptr.
                            unsafe { core::ptr::write_bytes(p, id, SLOT) };
                            mine.push((p as usize, id));
                        }
                        mine
                    })
                })
                .collect();
            workers.into_iter().flat_map(|w| w.join().unwrap()).collect()
        });

        // Addresses: aligned, in-bounds, pairwise-disjoint.
        ranges.sort_unstable_by_key(|&(addr, _)| addr);
        for &(addr, _) in &ranges {
            assert_eq!(addr % 8, 0, "alignment honored");
            assert!(addr >= base && addr + SLOT <= end, "in bounds");
        }
        for pair in ranges.windows(2) {
            assert!(pair[0].0 + SLOT <= pair[1].0, "ranges disjoint by address");
        }

        // Memory: every byte still holds its writer's id — no cross-corruption.
        for &(addr, id) in &ranges {
            let p = arena.base.wrapping_add(addr - base);
            for off in 0..SLOT {
                assert_eq!(unsafe { *p.add(off) }, id, "no aliasing in memory");
            }
        }
    }
}
