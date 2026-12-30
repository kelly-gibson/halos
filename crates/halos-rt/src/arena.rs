//! Lock-free monotonic bump arena (`HALOS-MEMORY-SPEC v0.6.0 §4.5`, `ADR-0001`).
//!
//! Preserves all ADR-0001 invariants:
//! - Strict pointer provenance via `base: *mut u8` and `ptr.addr()` (Decision 3.3)
//! - `Relaxed` monotonic CAS loop that never rewinds
//! - Overflow-checked [`align_up`] re-exported from `halos-kmem`
//! - `assert!(layout.size() > 0)` in raw allocation paths (active in debug and release)

use core::alloc::Layout;
use core::sync::atomic::{AtomicUsize, Ordering};

pub use halos_kmem::align_up;

/// Bump allocator over one region: lock-free, allocation-only, never rewinds
/// (`HALOS-MEMORY §4.5`).
///
/// `base` is kept as a provenance-carrying pointer, not an integer address, so
/// every handed-out pointer derives from `base` via `wrapping_add` and passes
/// `-Zmiri-strict-provenance`.
pub struct ProcessArena {
    base: *mut u8,     // provenance source; never dereferenced by the arena
    bump: AtomicUsize, // current absolute address
    end: usize,        // one-past-the-end absolute address
}

// SAFETY: `base` is only used to derive return pointers (it is never read or
// written through by the arena itself); every observable mutation goes through
// `bump`, whose modification order makes concurrent claims pairwise disjoint;
// so no two threads ever obtain aliasing pointers. The raw pointer field is the
// only reason auto-traits `Send`/`Sync` are withheld.
unsafe impl Sync for ProcessArena {}
// SAFETY: `ProcessArena` owns its `[base, end)` slice exclusively and synchronizes
// bump progress atomically, so transferring ownership across threads is sound.
unsafe impl Send for ProcessArena {}

impl ProcessArena {
    /// Build an arena over the half-open byte range `[base, base + len)`.
    ///
    /// Panics if `base.addr() + len` overflows `usize`.
    pub fn new(base: *mut u8, len: usize) -> Self {
        let base_addr = base.addr();
        let Some(end) = base_addr.checked_add(len) else {
            panic!("arena range must not wrap the address space");
        };
        Self {
            base,
            bump: AtomicUsize::new(base_addr),
            end,
        }
    }

    /// Base virtual address of this arena.
    #[inline]
    pub fn base_addr(&self) -> usize {
        self.base.addr()
    }

    /// Total capacity of this arena in bytes (`end - base`).
    #[inline]
    pub fn len(&self) -> usize {
        self.end - self.base_addr()
    }

    /// Returns `true` if the arena was constructed with zero capacity.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of bytes consumed from this arena so far (`bump - base`).
    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.bump.load(Ordering::Relaxed) - self.base_addr()
    }

    /// Number of bytes remaining before the arena ceiling (`end - bump`).
    #[inline]
    pub fn remaining_bytes(&self) -> usize {
        self.end - self.bump.load(Ordering::Relaxed)
    }

    /// Allocate `layout`-sized, `layout`-aligned bytes, or null on OOM.
    /// Lock-free, overflow-checked end to end, never rewinds.
    ///
    /// # Precondition
    /// `layout.size() > 0`. Zero-size allocation is a caller error (callers
    /// needing ZST support should use [`crate::ArenaAllocator`], which returns
    /// an aligned dangling pointer without touching `bump`).
    #[inline]
    pub fn alloc_raw(&self, layout: Layout) -> *mut u8 {
        assert!(layout.size() > 0, "zero-size allocation is a caller error");
        let size = layout.size();
        let align = layout.align();
        let base_addr = self.base_addr();
        let mut current = self.bump.load(Ordering::Relaxed);
        loop {
            let Some(aligned) = align_up(current, align) else {
                return core::ptr::null_mut();
            };
            let next = match aligned.checked_add(size) {
                Some(n) if n <= self.end => n,
                _ => return core::ptr::null_mut(),
            };
            match self.bump.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return self.base.wrapping_add(aligned - base_addr),
                Err(observed) => current = observed,
            }
        }
    }

    /// Allocate `layout`-sized, `layout`-aligned bytes and zero-initialize them,
    /// or return null on OOM.
    ///
    /// # Precondition
    /// `layout.size() > 0`.
    #[inline]
    pub fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        assert!(layout.size() > 0, "zero-size allocation is a caller error");
        let ptr = self.alloc_raw(layout);
        if !ptr.is_null() {
            // SAFETY: `alloc_raw` returned a non-null, exclusively claimed,
            // provenance-carrying pointer to `layout.size()` writable bytes.
            unsafe { core::ptr::write_bytes(ptr, 0, layout.size()) };
        }
        ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, vec, vec::Vec};

    #[test]
    fn align_up_rounds_to_power_of_two() {
        assert_eq!(align_up(0, 8), Some(0));
        assert_eq!(align_up(1, 8), Some(8));
        assert_eq!(align_up(8, 8), Some(8));
        assert_eq!(align_up(9, 16), Some(16));
    }

    #[test]
    fn align_up_rejects_non_power_of_two() {
        assert_eq!(align_up(0, 0), None);
        assert_eq!(align_up(16, 3), None);
        assert_eq!(align_up(16, 6), None);
        assert_eq!(align_up(16, 12), None);
    }

    #[test]
    fn align_up_saturates_at_the_address_space_ceiling() {
        assert_eq!(align_up(usize::MAX - 32, 64), None);
    }

    #[test]
    fn arena_high_address_request_returns_null_not_wild_pointer() {
        let base = core::ptr::without_provenance_mut::<u8>(usize::MAX - 32);
        let arena = ProcessArena::new(base, 32);
        let p = arena.alloc_raw(Layout::from_size_align(16, 64).unwrap());
        assert!(p.is_null());
    }

    #[test]
    fn arena_hands_out_aligned_disjoint_ranges() {
        let mut backing = vec![0u8; 4096];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        assert_eq!(arena.len(), 4096);
        assert!(!arena.is_empty());
        assert_eq!(arena.used_bytes(), 0);
        assert_eq!(arena.remaining_bytes(), 4096);

        let a = arena.alloc_raw(Layout::from_size_align(16, 16).unwrap());
        let b = arena.alloc_raw(Layout::from_size_align(16, 16).unwrap());
        assert!(!a.is_null() && !b.is_null());
        assert_eq!(a.addr() % 16, 0);
        assert_eq!(b.addr() % 16, 0);
        assert_ne!(a, b);
        assert!(b.addr() >= a.addr() + 16);
        assert_eq!(arena.used_bytes() + arena.remaining_bytes(), arena.len());
        assert!(arena.used_bytes() >= 32);
    }

    #[test]
    fn arena_returns_null_on_exhaustion() {
        let mut backing = vec![0u8; 64];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        assert!(
            !arena
                .alloc_raw(Layout::from_size_align(64, 1).unwrap())
                .is_null()
        );
        assert_eq!(arena.used_bytes(), 64);
        assert_eq!(arena.remaining_bytes(), 0);
        assert!(
            arena
                .alloc_raw(Layout::from_size_align(1, 1).unwrap())
                .is_null()
        );
    }

    #[test]
    fn arena_alloc_zeroed_clears_dirty_memory() {
        let mut backing = vec![0xAAu8; 256];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        let p = arena.alloc_zeroed(Layout::from_size_align(64, 16).unwrap());
        assert!(!p.is_null());
        assert_eq!(p.addr() % 16, 0);
        for off in 0..64 {
            // SAFETY: `off < 64` lies inside `p`.
            let byte_ptr = unsafe { p.add(off) };
            // SAFETY: `byte_ptr` was zero-initialized by `alloc_zeroed`.
            let byte = unsafe { *byte_ptr };
            assert_eq!(byte, 0, "byte {off} must be zeroed");
        }
    }

    #[test]
    #[should_panic(expected = "zero-size allocation is a caller error")]
    fn arena_alloc_raw_rejects_zero_size() {
        let mut backing = vec![0u8; 64];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        let _ = arena.alloc_raw(Layout::from_size_align(0, 8).unwrap());
    }

    #[test]
    #[should_panic(expected = "zero-size allocation is a caller error")]
    fn arena_alloc_zeroed_rejects_zero_size() {
        let mut backing = vec![0u8; 64];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        let _ = arena.alloc_zeroed(Layout::from_size_align(0, 8).unwrap());
    }

    #[test]
    fn arena_exhaustion_is_not_monotone() {
        let mut backing = vec![0u8; 256];
        let base_ptr = backing.as_mut_ptr();
        let base_addr = base_ptr.addr();
        let aligned64 = (base_addr + 63) & !63;
        let pad = aligned64 - base_addr;

        let arena = ProcessArena::new(base_ptr, pad + 32);
        let first = arena.alloc_raw(Layout::from_size_align(pad + 8, 1).unwrap());
        assert!(!first.is_null());

        let used_before = arena.used_bytes();
        let big = arena.alloc_raw(Layout::from_size_align(8, 64).unwrap());
        assert!(big.is_null(), "alignment padding crosses end -> null");
        assert_eq!(arena.used_bytes(), used_before);

        let small = arena.alloc_raw(Layout::from_size_align(16, 8).unwrap());
        assert!(!small.is_null(), "exhaustion is not monotone");
    }

    #[test]
    fn arena_is_correct_under_concurrency() {
        #[cfg(miri)]
        const WORKERS: usize = 4;
        #[cfg(not(miri))]
        const WORKERS: usize = 8;

        #[cfg(miri)]
        const PER_WORKER: usize = 16;
        #[cfg(not(miri))]
        const PER_WORKER: usize = 256;

        const SLOT: usize = 16;

        let mut backing = vec![0u8; WORKERS * PER_WORKER * SLOT * 2];
        let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
        let base = arena.base_addr();
        let end = base + backing.len();
        let arena = &arena;

        let mut ranges: Vec<(usize, u8)> = thread::scope(|s| {
            let workers: Vec<_> = (0..WORKERS)
                .map(|w| {
                    let id = u8::try_from(w).unwrap() + 1;
                    s.spawn(move || {
                        let mut mine = Vec::new();
                        for _ in 0..PER_WORKER {
                            let p = arena.alloc_raw(Layout::from_size_align(SLOT, 8).unwrap());
                            assert!(!p.is_null(), "sized to never exhaust");
                            // SAFETY: `p` points to `SLOT` exclusively claimed writable bytes.
                            unsafe { core::ptr::write_bytes(p, id, SLOT) };
                            mine.push((p.addr(), id));
                        }
                        mine
                    })
                })
                .collect();
            workers.into_iter().flat_map(|w| w.join().unwrap()).collect()
        });

        ranges.sort_unstable_by_key(|&(addr, _)| addr);
        for &(addr, _) in &ranges {
            assert_eq!(addr % 8, 0, "alignment honored");
            assert!(addr >= base && addr + SLOT <= end, "in bounds");
        }
        for pair in ranges.windows(2) {
            assert!(pair[0].0 + SLOT <= pair[1].0, "ranges disjoint by address");
        }

        for &(addr, id) in &ranges {
            let p = arena.base.wrapping_add(addr - base);
            for off in 0..SLOT {
                // SAFETY: `off < SLOT` lies inside the claimed range `[addr, addr + SLOT)`.
                let byte_ptr = unsafe { p.add(off) };
                // SAFETY: Worker thread initialized all `SLOT` bytes before joining.
                assert_eq!(unsafe { *byte_ptr }, id, "no aliasing in memory");
            }
        }
    }
}
