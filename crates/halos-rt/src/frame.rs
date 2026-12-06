//! Lock-free physical frame allocator (HALOS-MEMORY-SPEC v0.5.0 §4.2, ADR-0001).
//!
//! Flat one-bit-per-frame bitmap with sealed phantom tail and per-core scan
//! hints. All steady-state operations use `Ordering::Relaxed` per ADR-0001
//! Decision 1; initial-state publication across cores must cross a
//! `Release`/`Acquire` edge per ADR-0001 Decision 2.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use halos_abi::PhysFrame;

/// Identity of the executing core, for hint-slot selection. Best-effort by
/// contract: a wrong answer degrades scan locality, never correctness.
///
/// On bare-metal x86_64 targets (`not(test)`), executes `RDTSCP` to read
/// `IA32_TSC_AUX` programmed by the BSP and every AP during per-CPU bring-up.
/// Host tests and non-x86_64 targets return `0` (host tests drive
/// [`FrameAllocator::alloc_frame_from`] directly).
#[inline]
pub fn core_id() -> usize {
    #[cfg(all(target_arch = "x86_64", not(test), not(miri)))]
    {
        let aux: u32;
        // SAFETY: `rdtscp` is universally supported on x86_64 KVM/TCG targets and
        // reads `IA32_TSC_AUX` initialized per core without touching memory or flags.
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
    #[cfg(any(test, miri, not(target_arch = "x86_64")))]
    {
        0
    }
}

/// Lock-free physical frame allocator: one bit per frame, per-core hints
/// (HALOS-MEMORY §4.2).
///
/// Invariant (established in [`FrameAllocator::new`], maintained thereafter):
/// **every clear bit is a valid frame.** Bits past `frame_count` in the final
/// word are sealed to `1` at construction, so the hot path needs no bounds
/// check — a phantom frame is unrepresentable as a free bit, in the same way
/// W^X memory is unrepresentable in `Protection`. Safety is structural, not
/// procedural (HALOS-MEMORY §2, ADR-0001 Decision 3).
///
/// # Publication Precondition (ADR-0001 Decision 2)
///
/// The tail-seal store in [`FrameAllocator::new`] uses `Ordering::Relaxed`,
/// which is sound only because construction has single ownership. For the seal
/// to be visible to a *different* core's first [`FrameAllocator::alloc_frame`],
/// the `&FrameAllocator` must be published across a `Release`/`Acquire` edge
/// (the boot path's once-cell, or the SIPI handshake). The type cannot enforce
/// this; a `Relaxed` publication permits another core to observe an unsealed
/// tail word and hand out a frame past `frame_count`.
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
        Self {
            bitmap,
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
    /// Uses `Ordering::Relaxed` per-word loads; under concurrent allocation
    /// this is a best-effort snapshot (per-word consistent, not a global cut).
    /// Sealed phantom tail bits are `1` and therefore never counted as free.
    #[inline]
    pub fn free_frame_count(&self) -> usize {
        self.bitmap
            .iter()
            .map(|word| word.load(Ordering::Relaxed).count_zeros() as usize)
            .sum()
    }

    /// Claim one free frame, or `None` under physical exhaustion.
    ///
    /// `None` is the exhaustion signal per HALOS-MEMORY §4.2; callers map it
    /// to their own error domain (e.g., constructor rollback).
    pub fn alloc_frame(&self) -> Option<PhysFrame> {
        self.alloc_frame_from(core_id())
    }

    /// The entire claim protocol, with the ambient core identity made
    /// explicit. `Relaxed` is sufficient throughout: the bit is bookkeeping,
    /// memory validity comes from the page mapping, and no-double-allocate
    /// follows from the per-word modification-order rule, not from ordering
    /// strength (ADR-0001 Decision 1).
    ///
    /// Public because core identity is an input, and the parameterized form is
    /// the honest seam for host-side consumers (unit tests, examples). Kernel
    /// callers use [`FrameAllocator::alloc_frame`].
    pub fn alloc_frame_from(&self, core: usize) -> Option<PhysFrame> {
        let words = self.bitmap.len();
        if words == 0 {
            return None;
        }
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
            // `frame >= frame_count` guard here, and ADR-0001 Decision 3 proves
            // its absence sound.
            while word != u64::MAX {
                let bit = word.trailing_ones();
                match self.bitmap[i].compare_exchange_weak(
                    word,
                    word | (1u64 << bit),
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
    /// constructor rollback, by the owning region (HALOS-MEMORY §4.2): a
    /// second free is a caller bug, not a tolerated operation. No CAS loop is
    /// needed — a single atomic AND clears the bit, and under the exactly-once
    /// contract it cannot conflict with itself.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, vec::Vec};

    /// The sealed tail: a frame count that is not a multiple of 64 drains to
    /// exactly `frame_count` distinct, in-range frames — the phantom bits in
    /// the last word are never handed out, with no bounds check in the loop.
    #[test]
    fn sealed_tail_makes_phantom_frames_unallocatable() {
        static BITMAP: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
        static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
        let alloc = FrameAllocator::new(&BITMAP, 100, &HINTS);
        assert_eq!(alloc.frame_count(), 100);
        assert_eq!(alloc.free_frame_count(), 100);

        let mut got = Vec::new();
        while let Some(f) = alloc.alloc_frame_from(0) {
            got.push(f.0);
        }
        assert_eq!(alloc.free_frame_count(), 0);
        got.sort_unstable();
        got.dedup();
        assert_eq!(got.len(), 100, "exactly frame_count frames, no duplicates");
        assert!(
            got.iter().all(|&n| n < 100),
            "frames 100..128 never handed out"
        );
    }

    /// Free returns a frame to circulation; the next claim can observe it.
    #[test]
    fn freed_frames_are_reused() {
        static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
        static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
        let alloc = FrameAllocator::new(&BITMAP, 64, &HINTS);
        assert_eq!(alloc.free_frame_count(), 64);

        while alloc.alloc_frame_from(0).is_some() {}
        assert_eq!(alloc.alloc_frame_from(0), None, "exhausted");
        assert_eq!(alloc.free_frame_count(), 0);

        alloc.free_frame(PhysFrame(17));
        assert_eq!(alloc.free_frame_count(), 1);
        assert_eq!(
            alloc.alloc_frame_from(0),
            Some(PhysFrame(17)),
            "the only free bit is the one just cleared"
        );
        assert_eq!(alloc.free_frame_count(), 0);
        assert_eq!(alloc.alloc_frame_from(0), None, "exhausted again");
    }

    #[test]
    fn zero_frame_allocator_returns_none() {
        static BITMAP: [AtomicU64; 0] = [];
        static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
        let alloc = FrameAllocator::new(&BITMAP, 0, &HINTS);
        assert_eq!(alloc.frame_count(), 0);
        assert_eq!(alloc.free_frame_count(), 0);
        assert_eq!(alloc.alloc_frame_from(0), None);
    }

    #[test]
    #[should_panic(expected = "double free")]
    fn double_free_panics_in_debug() {
        static BITMAP: [AtomicU64; 1] = [const { AtomicU64::new(0) }; 1];
        static HINTS: [AtomicUsize; 1] = [const { AtomicUsize::new(0) }; 1];
        let alloc = FrameAllocator::new(&BITMAP, 64, &HINTS);
        let f = alloc.alloc_frame_from(0).unwrap();
        alloc.free_frame(f);
        alloc.free_frame(f);
    }

    /// Concurrency test — frame allocator (HALOS-MEMORY §4.2, ADR-0001).
    /// N threads, each playing a distinct core, drain the allocator under
    /// contention. Success: the union of claims is exactly the frame set —
    /// no duplicate, no phantom, no loss.
    #[test]
    fn frame_allocator_never_double_allocates() {
        #[cfg(miri)]
        const FRAMES: usize = 200; // 4 words, 56 phantom bits (tail in play)
        #[cfg(not(miri))]
        const FRAMES: usize = 10_000; // 157 words, 48 phantom bits (tail in play)

        #[cfg(miri)]
        const CORES: usize = 4;
        #[cfg(not(miri))]
        const CORES: usize = 8;

        const WORDS: usize = FRAMES.div_ceil(64);
        static BITMAP: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];
        static HINTS: [AtomicUsize; CORES] = [const { AtomicUsize::new(0) }; CORES];

        let alloc = FrameAllocator::new(&BITMAP, FRAMES, &HINTS);
        assert_eq!(alloc.free_frame_count(), FRAMES);
        let alloc = &alloc;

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
        assert_eq!(alloc.free_frame_count(), 0);
        claimed.sort_unstable();
        let len_before = claimed.len();
        claimed.dedup();
        assert_eq!(claimed.len(), len_before, "no frame claimed twice");
        assert_eq!(claimed.len(), FRAMES, "every frame claimed exactly once");
        assert!(claimed.iter().all(|&n| (n as usize) < FRAMES), "no phantoms");
    }
}
