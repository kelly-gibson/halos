//! Bounded recycling arena allocator (`ArenaRecycler`) for long-running
//! Rune VM processes (`Sentinel-Logic`, `HalosRune`).
//!
//! Solves Roadmap R10 & M3 Exit Gate #5:
//! - Maintains 9 segregated power-of-two size-class freelists (`16, 32, 64,
//!   128, 256, 512, 1024, 2048, 4096` bytes) plus a monotonic bump fallback
//!   strictly bounded within `[heap_start, heap_start + heap_len)`.
//! - Never escapes outside the backing `HEAP` region; memory is still
//!   bulk-reclaimed on process death.
//! - Preserves strict provenance under Miri: freelist links are stored as
//!   arena-relative `usize` byte offsets (`FREE_NONE = usize::MAX`), and every
//!   returned or linked pointer is derived directly from the arena's single
//!   provenance-carrying `base: *mut u8`.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::alloc::ArenaAlreadyInitialized;
use crate::arena::align_up;

/// Number of segregated power-of-two size classes (`16 ..= 4096` bytes).
pub const NUM_SIZE_CLASSES: usize = 9;

/// Minimum recyclable size class in bytes (`1 << 4`).
pub const MIN_CLASS_SIZE: usize = 16;

/// Maximum recyclable size class in bytes (`1 << 12`).
pub const MAX_CLASS_SIZE: usize = 4096;

/// Exact segregated size-class table in bytes.
pub const SIZE_CLASSES: [usize; NUM_SIZE_CLASSES] =
    [16, 32, 64, 128, 256, 512, 1024, 2048, 4096];

/// Sentinel offset indicating an empty freelist tail.
const FREE_NONE: usize = usize::MAX;

/// Map `(size, align)` to `(class_index, class_size)` if the request fits in
/// one of the 9 segregated size classes (`16..=4096`).
///
/// Every block carved for class `C` is aligned to `C` and has size `C`, so any
/// layout with `size <= C && align <= C` is satisfied without additional padding.
#[inline]
pub const fn size_class_for(layout: Layout) -> Option<(usize, usize)> {
    let size = layout.size();
    let align = layout.align();
    if size == 0 || size > MAX_CLASS_SIZE || align > MAX_CLASS_SIZE {
        return None;
    }
    let req = if size > align { size } else { align };
    let eff = if req < MIN_CLASS_SIZE {
        MIN_CLASS_SIZE
    } else {
        req
    };
    // `eff` is in `16..=4096`, so `next_power_of_two()` cannot overflow.
    let class_size = eff.next_power_of_two();
    let idx = (class_size.trailing_zeros() as usize) - 4;
    Some((idx, class_size))
}

struct RecyclerState {
    /// Arena-relative byte offset of the monotonic bump cursor (`<= len`).
    bump_offset: usize,
    /// Segregated freelist head offsets (`FREE_NONE` when empty).
    heads: [usize; NUM_SIZE_CLASSES],
    /// Currently live allocated bytes (class-rounded for recyclable blocks,
    /// exact layout size for oversized bump-only blocks).
    used_bytes: usize,
    /// Bytes currently cached across all freelists awaiting reuse.
    free_list_bytes: usize,
    /// Cumulative bytes served by popping from a freelist (proving reuse).
    recycled_bytes: usize,
}

impl RecyclerState {
    const fn new() -> Self {
        Self {
            bump_offset: 0,
            heads: [FREE_NONE; NUM_SIZE_CLASSES],
            used_bytes: 0,
            free_list_bytes: 0,
            recycled_bytes: 0,
        }
    }
}

/// Minimal `#![no_std]` atomic spinlock guard for [`ArenaRecycler`].
struct SpinGuard<'a> {
    lock: &'a AtomicBool,
}

impl<'a> SpinGuard<'a> {
    #[inline]
    fn acquire(lock: &'a AtomicBool) -> Self {
        while lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self { lock }
    }
}

impl Drop for SpinGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.lock.store(false, Ordering::Release);
    }
}

/// Bounded recycling allocator strictly confined to `[base, base + len)`.
///
/// Combines 9 segregated power-of-two size-class freelists (`16..=4096` bytes)
/// with a monotonic bump fallback for fresh blocks and oversized requests.
pub struct ArenaRecycler {
    base: *mut u8,
    len: usize,
    lock: AtomicBool,
    state: UnsafeCell<RecyclerState>,
}

// SAFETY: All interior state access and freelist link reads/writes inside the
// backing `[base, base + len)` region are serialized by `self.lock` with
// `Acquire`/`Release` ordering. Returned blocks are disjoint while live.
unsafe impl Sync for ArenaRecycler {}
unsafe impl Send for ArenaRecycler {}

impl ArenaRecycler {
    /// Create a bounded recycling allocator over `[base, base + len)`.
    ///
    /// Panics if `(base as usize) + len` overflows `usize`.
    pub fn new(base: *mut u8, len: usize) -> Self {
        let base_addr = base as usize;
        assert!(
            base_addr.checked_add(len).is_some(),
            "recycler range must not wrap the address space"
        );
        Self {
            base,
            len,
            lock: AtomicBool::new(false),
            state: UnsafeCell::new(RecyclerState::new()),
        }
    }

    /// Base virtual address of the backing region.
    #[inline]
    pub fn base_addr(&self) -> usize {
        self.base as usize
    }

    /// Total capacity of the backing region in bytes.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.len
    }

    /// Bytes currently live (allocated and not yet returned via `dealloc_raw`).
    #[inline]
    pub fn used_bytes(&self) -> usize {
        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Serialized by `self.lock`.
        unsafe { (*self.state.get()).used_bytes }
    }

    /// Cumulative bytes served from segregated freelists rather than advancing
    /// the bump cursor.
    #[inline]
    pub fn recycled_bytes(&self) -> usize {
        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Serialized by `self.lock`.
        unsafe { (*self.state.get()).recycled_bytes }
    }

    /// Bytes currently sitting in segregated freelists ready for reuse.
    #[inline]
    pub fn free_list_bytes(&self) -> usize {
        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Serialized by `self.lock`.
        unsafe { (*self.state.get()).free_list_bytes }
    }

    /// High-water mark in bytes carved from the backing region (`bump - base`).
    #[inline]
    pub fn high_water_bytes(&self) -> usize {
        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Serialized by `self.lock`.
        unsafe { (*self.state.get()).bump_offset }
    }

    /// Bump-allocate `size` bytes aligned to `align` strictly within
    /// `[base, base + len)`, returning the arena-relative offset on success.
    #[inline]
    fn bump_locked(&self, state: &mut RecyclerState, size: usize, align: usize) -> Option<usize> {
        let base_addr = self.base as usize;
        let current_addr = base_addr.checked_add(state.bump_offset)?;
        let aligned_addr = align_up(current_addr, align)?;
        let aligned_offset = aligned_addr - base_addr;
        let next_offset = aligned_offset.checked_add(size)?;
        if next_offset > self.len {
            return None;
        }
        state.bump_offset = next_offset;
        Some(aligned_offset)
    }

    /// Allocate memory matching `layout`, or return null on OOM.
    ///
    /// Zero-sized layouts succeed without touching the backing region and
    /// return an aligned non-null dangling pointer (`without_provenance_mut`).
    pub fn alloc_raw(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return core::ptr::without_provenance_mut::<u8>(layout.align());
        }

        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Exclusive access to `self.state` is guaranteed by `self.lock`.
        let state = unsafe { &mut *self.state.get() };

        if let Some((class_idx, class_size)) = size_class_for(layout) {
            let head = state.heads[class_idx];
            if head != FREE_NONE {
                // SAFETY: `head` was validated to be in bounds and aligned to
                // `class_size >= 16 >= align_of::<usize>()` when pushed.
                // Deriving from `self.base` preserves full arena provenance.
                let block_ptr = unsafe { self.base.add(head) };
                let next = unsafe { core::ptr::read(block_ptr.cast::<usize>()) };
                let next_valid = next == FREE_NONE
                    || (next
                        .checked_add(class_size)
                        .is_some_and(|end| end <= state.bump_offset)
                        && (self.base as usize + next).is_multiple_of(class_size));
                state.heads[class_idx] = if next_valid { next } else { FREE_NONE };
                state.free_list_bytes = state.free_list_bytes.saturating_sub(class_size);
                state.used_bytes = state.used_bytes.saturating_add(class_size);
                state.recycled_bytes = state.recycled_bytes.saturating_add(class_size);
                return block_ptr;
            }

            // Freelist empty: carve a fresh block aligned to `class_size`.
            let Some(offset) = self.bump_locked(state, class_size, class_size) else {
                return core::ptr::null_mut();
            };
            state.used_bytes = state.used_bytes.saturating_add(class_size);
            // SAFETY: `offset + class_size <= self.len` was verified by `bump_locked`.
            return unsafe { self.base.add(offset) };
        }

        // Oversized size or alignment (> 4096): monotonic bump fallback inside HEAP.
        let Some(offset) = self.bump_locked(state, layout.size(), layout.align()) else {
            return core::ptr::null_mut();
        };
        state.used_bytes = state.used_bytes.saturating_add(layout.size());
        // SAFETY: `offset + layout.size() <= self.len` was verified by `bump_locked`.
        unsafe { self.base.add(offset) }
    }

    /// Allocate zero-initialized memory matching `layout`, or return null on OOM.
    pub fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return core::ptr::without_provenance_mut::<u8>(layout.align());
        }
        let ptr = self.alloc_raw(layout);
        if !ptr.is_null() {
            // SAFETY: `alloc_raw` returned a non-null, exclusively owned,
            // provenance-carrying pointer to at least `layout.size()` writable bytes.
            unsafe { core::ptr::write_bytes(ptr, 0, layout.size()) };
        }
        ptr
    }

    /// Return a previously allocated block to its matching segregated freelist.
    ///
    /// Zero-sized layouts and oversized allocations (`size > 4096 || align > 4096`)
    /// are safe no-ops (oversized blocks are bulk-reclaimed on process death).
    ///
    /// # Safety
    /// - `ptr` must have been returned by `self.alloc_raw(layout)` or
    ///   `self.alloc_zeroed(layout)` (or `layout.size() == 0`).
    /// - `ptr` must not be accessed after this call or freed twice.
    pub unsafe fn dealloc_raw(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }
        let base_addr = self.base as usize;
        let ptr_addr = ptr as usize;
        let Some(offset) = ptr_addr.checked_sub(base_addr) else {
            return;
        };

        let Some((class_idx, class_size)) = size_class_for(layout) else {
            // Oversized bump-only allocation: memory is bulk-reclaimed on process
            // death, but live `used_bytes` is accurately decremented after bounds
            // and alignment validation.
            if !ptr_addr.is_multiple_of(layout.align()) {
                return;
            }
            let Some(block_end) = offset.checked_add(layout.size()) else {
                return;
            };
            if block_end > self.len {
                return;
            }
            let _guard = SpinGuard::acquire(&self.lock);
            // SAFETY: Exclusive access to `self.state` is guaranteed by `self.lock`.
            let state = unsafe { &mut *self.state.get() };
            if block_end > state.bump_offset {
                return;
            }
            state.used_bytes = state.used_bytes.saturating_sub(layout.size());
            return;
        };

        // Enforce strict confinement inside `[base, base + len)` and class alignment.
        if !ptr_addr.is_multiple_of(class_size) {
            return;
        }
        let Some(block_end) = offset.checked_add(class_size) else {
            return;
        };
        if block_end > self.len {
            return;
        }

        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Exclusive access to `self.state` is guaranteed by `self.lock`.
        let state = unsafe { &mut *self.state.get() };
        if block_end > state.bump_offset {
            return;
        }
        // Guard against an immediate double-free forming a 1-node self-cycle.
        let prev_head = state.heads[class_idx];
        if prev_head == offset {
            return;
        }

        // Derive the block pointer from `self.base` so writing the freelist
        // `usize` link carries full arena provenance even if the caller narrowed
        // `ptr`'s provenance to a smaller sub-layout (e.g., 1-byte `Box<u8>`).
        let block_ptr = unsafe { self.base.add(offset) };
        // SAFETY: Caller transferred exclusive ownership of this class-sized,
        // `class_size`-aligned (`>= 16 >= align_of::<usize>()`) block back to
        // the recycler, and `block_ptr` lies strictly inside `[base, base + len)`.
        unsafe { core::ptr::write(block_ptr.cast::<usize>(), prev_head) };
        state.heads[class_idx] = offset;
        state.used_bytes = state.used_bytes.saturating_sub(class_size);
        state.free_list_bytes = state.free_list_bytes.saturating_add(class_size);
    }
}

/// Process-local recycling arena published once at startup via
/// [`init_process_recycler`].
static PROCESS_RECYCLER: AtomicPtr<ArenaRecycler> = AtomicPtr::new(core::ptr::null_mut());

/// Publish the process-local [`ArenaRecycler`] backing [`RecyclerGlobal`].
///
/// Uses `Ordering::Release` on store to pair with `Ordering::Acquire` in
/// [`process_recycler`]. Returns `Err(ArenaAlreadyInitialized)` if already set.
pub fn init_process_recycler(
    recycler: &'static ArenaRecycler,
) -> Result<(), ArenaAlreadyInitialized> {
    let ptr = (recycler as *const ArenaRecycler).cast_mut();
    PROCESS_RECYCLER
        .compare_exchange(
            core::ptr::null_mut(),
            ptr,
            Ordering::Release,
            Ordering::Relaxed,
        )
        .map(|_| ())
        .map_err(|_| ArenaAlreadyInitialized)
}

/// Return the published process-local [`ArenaRecycler`], if initialized.
#[inline]
pub fn process_recycler() -> Option<&'static ArenaRecycler> {
    let ptr = PROCESS_RECYCLER.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `init_process_recycler` only publishes non-null pointers
        // derived from `&'static ArenaRecycler` with `Release` ordering.
        Some(unsafe { &*ptr })
    }
}

/// Process-local `#[global_allocator]` adapter backed by the published
/// [`ArenaRecycler`].
#[derive(Copy, Clone, Debug, Default)]
pub struct RecyclerGlobal;

unsafe impl GlobalAlloc for RecyclerGlobal {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match process_recycler() {
            Some(recycler) => recycler.alloc_raw(layout),
            None => core::ptr::null_mut(),
        }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        match process_recycler() {
            Some(recycler) => recycler.alloc_zeroed(layout),
            None => core::ptr::null_mut(),
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Some(recycler) = process_recycler() {
            // SAFETY: Upheld by `GlobalAlloc::dealloc` contract.
            unsafe { recycler.dealloc_raw(ptr, layout) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::UnsafeCell;
    use std::sync::OnceLock;
    use std::vec;

    #[repr(align(4096))]
    struct PageAlignedBacking<const N: usize>(UnsafeCell<[u8; N]>);

    // SAFETY: Used by a single `ArenaRecycler` inside one sequenced test.
    unsafe impl<const N: usize> Sync for PageAlignedBacking<N> {}

    #[test]
    fn recycler_all_size_classes_alloc_dealloc_reuse_strict_provenance() {
        let mut backing = vec![0xAAu8; 64 * 1024];
        let base = backing.as_mut_ptr();
        let recycler = ArenaRecycler::new(base, backing.len());
        assert_eq!(recycler.capacity(), 64 * 1024);
        assert_eq!(recycler.used_bytes(), 0);
        assert_eq!(recycler.recycled_bytes(), 0);
        assert_eq!(recycler.high_water_bytes(), 0);

        let mut prev_free = 0usize;
        for (i, &class_size) in SIZE_CLASSES.iter().enumerate() {
            // Request an unrounded size that maps to this exact size class.
            let req_size = if i == 0 { 1 } else { SIZE_CLASSES[i - 1] + 1 };
            let layout = Layout::from_size_align(req_size, 1).unwrap();
            assert_eq!(size_class_for(layout), Some((i, class_size)));

            let p1 = recycler.alloc_raw(layout);
            assert!(!p1.is_null(), "class {class_size} first alloc");
            assert_eq!(p1 as usize % class_size, 0);
            // Narrow write using exact request size (tests strict provenance on 1-byte alloc too).
            unsafe { core::ptr::write_bytes(p1, (i as u8) + 1, req_size) };
            for off in 0..req_size {
                assert_eq!(unsafe { *p1.add(off) }, (i as u8) + 1);
            }

            let hwm_after_first = recycler.high_water_bytes();
            assert_eq!(recycler.used_bytes(), class_size);

            unsafe { recycler.dealloc_raw(p1, layout) };
            assert_eq!(recycler.used_bytes(), 0);
            assert_eq!(recycler.free_list_bytes(), prev_free + class_size);

            // Second alloc must recycle the exact same block without moving bump!
            let p2 = recycler.alloc_zeroed(layout);
            assert_eq!(p2, p1, "class {class_size} must reuse freed block");
            assert_eq!(recycler.high_water_bytes(), hwm_after_first);
            assert_eq!(recycler.free_list_bytes(), prev_free);
            for off in 0..req_size {
                assert_eq!(unsafe { *p2.add(off) }, 0, "alloc_zeroed must clear block");
            }

            unsafe { recycler.dealloc_raw(p2, layout) };
            prev_free += class_size;
        }

        let expected_recycled: usize = SIZE_CLASSES.iter().sum();
        assert_eq!(recycler.recycled_bytes(), expected_recycled);
        assert_eq!(recycler.used_bytes(), 0);
    }

    #[test]
    fn recycler_zst_oversized_alignment_and_oom() {
        let mut backing = vec![0u8; 16 * 1024];
        let recycler = ArenaRecycler::new(backing.as_mut_ptr(), backing.len());

        // 1. ZST allocations consume zero bytes and return aligned dangling pointers.
        for align in [1usize, 8, 64, 4096] {
            let zst = Layout::from_size_align(0, align).unwrap();
            let p = recycler.alloc_raw(zst);
            assert!(!p.is_null());
            assert_eq!(p as usize % align, 0);
            unsafe { recycler.dealloc_raw(p, zst) };
        }
        assert_eq!(recycler.high_water_bytes(), 0);
        assert_eq!(recycler.used_bytes(), 0);

        // 2. Oversized block (> 4096) falls back cleanly to bump strictly inside HEAP.
        let big_layout = Layout::from_size_align(5000, 64).unwrap();
        assert_eq!(size_class_for(big_layout), None);
        let big = recycler.alloc_zeroed(big_layout);
        assert!(!big.is_null());
        assert_eq!(big as usize % 64, 0);
        assert!((big as usize) >= recycler.base_addr());
        assert!((big as usize) + 5000 <= recycler.base_addr() + recycler.capacity());
        assert_eq!(recycler.used_bytes(), 5000);
        unsafe { core::ptr::write_bytes(big, 0x5A, 5000) };
        unsafe { recycler.dealloc_raw(big, big_layout) };
        assert_eq!(
            recycler.used_bytes(),
            0,
            "oversized dealloc must decrement live used_bytes"
        );

        // 3. Oversized alignment (> 4096) falls back to bump and returns null on OOM.
        let huge_align = Layout::from_size_align(64, 8192).unwrap();
        assert_eq!(size_class_for(huge_align), None);
        let p_align = recycler.alloc_raw(huge_align);
        if !p_align.is_null() {
            assert_eq!(p_align as usize % 8192, 0);
            assert!((p_align as usize) + 64 <= recycler.base_addr() + recycler.capacity());
        }

        // 4. Request exceeding total capacity must return null (OOM).
        let oom = recycler.alloc_raw(Layout::from_size_align(32 * 1024, 16).unwrap());
        assert!(oom.is_null());
    }

    #[test]
    fn recycler_10000_cycle_churn_flat_high_water() {
        // Under Miri we still run the full 10,000 cycles — it is O(1) per cycle!
        const CYCLES: usize = 10_000;
        let mut backing = vec![0u8; 8192];
        let recycler = ArenaRecycler::new(backing.as_mut_ptr(), backing.len());

        let l16 = Layout::from_size_align(16, 8).unwrap();
        let l64 = Layout::from_size_align(64, 16).unwrap();
        let l256 = Layout::from_size_align(200, 32).unwrap();
        let l1024 = Layout::from_size_align(900, 64).unwrap();

        // Warm-up cycle establishes the steady-state high-water mark.
        let p0 = recycler.alloc_raw(l16);
        let p1 = recycler.alloc_raw(l64);
        let p2 = recycler.alloc_raw(l256);
        let p3 = recycler.alloc_raw(l1024);
        assert!(!p0.is_null() && !p1.is_null() && !p2.is_null() && !p3.is_null());
        unsafe {
            recycler.dealloc_raw(p0, l16);
            recycler.dealloc_raw(p1, l64);
            recycler.dealloc_raw(p2, l256);
            recycler.dealloc_raw(p3, l1024);
        }
        let steady_hwm = recycler.high_water_bytes();
        assert!(steady_hwm <= 4096, "steady high-water must stay tiny");

        for cycle in 0..CYCLES {
            let tag = (cycle & 0xFF) as u8;
            let a = recycler.alloc_raw(l16);
            let b = recycler.alloc_raw(l64);
            let c = recycler.alloc_raw(l256);
            let d = recycler.alloc_raw(l1024);
            assert!(!a.is_null() && !b.is_null() && !c.is_null() && !d.is_null());

            // Touch first and last byte of every block to verify provenance under Miri.
            unsafe {
                *a = tag;
                *a.add(15) = tag;
                *b = tag;
                *b.add(63) = tag;
                *c = tag;
                *c.add(199) = tag;
                *d = tag;
                *d.add(899) = tag;
                recycler.dealloc_raw(d, l1024);
                recycler.dealloc_raw(c, l256);
                recycler.dealloc_raw(b, l64);
                recycler.dealloc_raw(a, l16);
            }
        }

        // Flat steady-state memory: ZERO bump growth across 10,000 cycles!
        assert_eq!(recycler.high_water_bytes(), steady_hwm);
        assert_eq!(recycler.used_bytes(), 0);
        assert_eq!(
            recycler.recycled_bytes(),
            CYCLES * (16 + 64 + 256 + 1024)
        );
    }

    #[test]
    fn recycler_global_lifecycle_and_reuse() {
        static BACKING: PageAlignedBacking<8192> =
            PageAlignedBacking(UnsafeCell::new([0xDDu8; 8192]));
        static RECYCLER: OnceLock<ArenaRecycler> = OnceLock::new();

        // Uninitialized returns null.
        assert!(process_recycler().is_none());
        let l32 = Layout::from_size_align(32, 16).unwrap();
        assert!(unsafe { RecyclerGlobal.alloc(l32) }.is_null());
        assert!(unsafe { RecyclerGlobal.alloc_zeroed(l32) }.is_null());

        let rec: &'static ArenaRecycler =
            RECYCLER.get_or_init(|| ArenaRecycler::new(BACKING.0.get().cast::<u8>(), 8192));
        assert_eq!(init_process_recycler(rec), Ok(()));
        assert_eq!(init_process_recycler(rec), Err(ArenaAlreadyInitialized));

        let p1 = unsafe { RecyclerGlobal.alloc_zeroed(l32) };
        assert!(!p1.is_null());
        for off in 0..32 {
            assert_eq!(unsafe { *p1.add(off) }, 0);
        }
        let hwm = rec.high_water_bytes();
        unsafe { RecyclerGlobal.dealloc(p1, l32) };

        let p2 = unsafe { RecyclerGlobal.alloc(l32) };
        assert_eq!(p2, p1);
        assert_eq!(rec.high_water_bytes(), hwm);
        assert_eq!(rec.recycled_bytes(), 32);
        unsafe { RecyclerGlobal.dealloc(p2, l32) };
        assert_eq!(rec.used_bytes(), 0);
    }

    #[test]
    fn recycler_guards_immediate_double_free_and_corrupted_freelist_tail() {
        let mut backing = vec![0u8; 4096];
        let recycler = ArenaRecycler::new(backing.as_mut_ptr(), backing.len());
        let l64 = Layout::from_size_align(64, 16).unwrap();

        let a = recycler.alloc_raw(l64);
        let b = recycler.alloc_raw(l64);
        assert!(!a.is_null() && !b.is_null());

        // Immediate double-free of `a` must not create a self-cycle.
        unsafe {
            recycler.dealloc_raw(a, l64);
            recycler.dealloc_raw(a, l64);
        }
        let r1 = recycler.alloc_raw(l64);
        assert_eq!(r1, a);
        let r2 = recycler.alloc_raw(l64);
        assert_ne!(r2, a, "double-free guard prevented self-cycle reuse");

        // Free `b`, then corrupt its intrusive `next` link with an out-of-bounds offset.
        unsafe {
            recycler.dealloc_raw(b, l64);
            core::ptr::write(b.cast::<usize>(), 0xDEAD_BEEF);
        }
        let popped = recycler.alloc_raw(l64);
        assert_eq!(popped, b);
        // Next allocation must NOT dereference 0xDEAD_BEEF — tail was safely dropped!
        let fresh = recycler.alloc_raw(l64);
        assert!(!fresh.is_null());
        assert!((fresh as usize) >= recycler.base_addr());
        assert!((fresh as usize) + 64 <= recycler.base_addr() + recycler.capacity());

        unsafe {
            recycler.dealloc_raw(r1, l64);
            recycler.dealloc_raw(r2, l64);
            recycler.dealloc_raw(popped, l64);
            recycler.dealloc_raw(fresh, l64);
        }
        assert_eq!(recycler.used_bytes(), 0);
    }

    #[test]
    fn recycler_multithreaded_alloc_write_dealloc_reuse_miri() {
        let mut backing = vec![0u8; 64 * 1024];
        let recycler = ArenaRecycler::new(backing.as_mut_ptr(), backing.len());

        let layouts = [
            Layout::from_size_align(16, 8).unwrap(),
            Layout::from_size_align(48, 16).unwrap(),
            Layout::from_size_align(128, 32).unwrap(),
        ];

        std::thread::scope(|scope| {
            for tid in 0..4u8 {
                let rec = &recycler;
                scope.spawn(move || {
                    for iter in 0..24usize {
                        let layout = layouts[(iter + tid as usize) % layouts.len()];
                        let ptr = rec.alloc_raw(layout);
                        assert!(!ptr.is_null());
                        let tag = tid.wrapping_mul(31).wrapping_add(iter as u8);
                        // SAFETY: `ptr` is uniquely owned by this thread for `layout.size()` bytes.
                        unsafe {
                            core::ptr::write_bytes(ptr, tag, layout.size());
                            assert_eq!(*ptr, tag);
                            assert_eq!(*ptr.add(layout.size() - 1), tag);
                            rec.dealloc_raw(ptr, layout);
                        }
                    }
                });
            }
        });

        assert_eq!(recycler.used_bytes(), 0);
        assert!(recycler.recycled_bytes() > 0);
        assert!(recycler.high_water_bytes() <= recycler.capacity());
    }
}
