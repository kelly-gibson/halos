//! Out-of-band `u64` bitmap slab recycling allocator (`ArenaRecycler`) for
//! long-running Ring-3 services (`sentinel-logic`, `vfs-svc`, `trace-svc`,
//! `HalosRune`; `ADR-0001 Decision 4`, `HALOS-MEMORY-SPEC v0.6.0 §4.5`).
//!
//! Security & soundness invariants:
//! - **Zero in-band metadata:** `SlabDesc` and `chunk_to_slab` live strictly
//!   below `payload_base` (which is aligned to `MAX_CLASS_SIZE = 4096`).
//!   Neither `alloc_raw` nor `dealloc_raw` ever reads or writes freed payload
//!   memory, so use-after-free writes cannot corrupt allocator state.
//! - **Strict pointer provenance (`-Zmiri-strict-provenance`):** Every pointer
//!   (metadata and returned payloads) is derived from `self.base` via
//!   `wrapping_add`/`add`; offsets are computed exclusively via `.addr()`.
//! - **Partial-slab tail sealing:** Whenever a slab holds `slot_count < 64`
//!   slots (e.g., `512..=4096` B classes or tail-clipped slabs), bits
//!   `slot_count..64` in `occupied` are permanently sealed to `1` at slab
//!   initialization so `occupied == u64::MAX` uniformly detects full slabs.
//! - **Unconditional release-mode `assert!` in `dealloc_raw`:** Double-frees
//!   (both immediate `free(a); free(a)` and arbitrary `free(a); free(b); free(a)`),
//!   cross-class frees, interior-pointer frees, and out-of-bounds frees
//!   deterministically panic/abort in both debug and `--release` builds.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use halos_kmem::align_up;

use crate::alloc::ArenaAlreadyInitialized;

/// Number of segregated power-of-two size classes (`16 ..= 4096` bytes).
pub const NUM_SIZE_CLASSES: usize = 9;

/// Minimum recyclable size class in bytes (`1 << 4`).
pub const MIN_CLASS_SIZE: usize = 16;

/// Maximum recyclable size class in bytes (`1 << 12`).
pub const MAX_CLASS_SIZE: usize = 4096;

/// Exact segregated size-class table in bytes.
pub const SIZE_CLASSES: [usize; NUM_SIZE_CLASSES] =
    [16, 32, 64, 128, 256, 512, 1024, 2048, 4096];

/// Sentinel slab index indicating an empty partial list or unmapped quantum.
const SLAB_NONE: u16 = 0xFFFF;

/// Chunk-map tag for the leading quantum of a live oversized (> 4096 B) allocation.
const CHUNK_OVERSIZED_LIVE: u16 = 0xFFFE;

/// Chunk-map tag for trailing quanta (`1..num_chunks`) of a live oversized allocation.
const CHUNK_OVERSIZED_TAIL: u16 = 0xFFFD;

/// Chunk-map tag for quanta belonging to a freed oversized allocation (detects double-free).
const CHUNK_OVERSIZED_FREED: u16 = 0xFFFC;

/// Maximum slabs addressable by a `u16` index (`0..0xFFFC`; `0xFFFC..=0xFFFF` are reserved).
const MAX_SLABS: usize = CHUNK_OVERSIZED_FREED as usize;

/// Out-of-band descriptor for one contiguous slab run (`ADR-0001 Decision 4`).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
struct SlabDesc {
    /// Occupancy bitmap: `0` = free slot, `1` = allocated (or permanently sealed tail bit).
    /// `occupied == u64::MAX` means zero free slots remain.
    occupied: u64,
    /// Byte offset from `payload_base` to this slab's contiguous `slot_count * class_size` run.
    run_offset: u32,
    /// Next partial slab index in `partial_heads[class_idx]` (`SLAB_NONE` = tail).
    next_partial: u16,
    /// Segregated size class index (`0..NUM_SIZE_CLASSES`).
    class_idx: u8,
    /// Number of valid payload slots (`1..=64`). Bits `slot_count..64` in `occupied` are sealed `1`.
    slot_count: u8,
}

const _: () = {
    assert!(size_of::<SlabDesc>() == 16);
    assert!(align_of::<SlabDesc>() == 8);
};

impl SlabDesc {
    const EMPTY: Self = Self {
        occupied: u64::MAX,
        run_offset: 0,
        next_partial: SLAB_NONE,
        class_idx: 0,
        slot_count: 0,
    };
}

/// Map `(size, align)` to `(class_index, class_size)` if the request fits in
/// one of the 9 segregated size classes (`16..=4096`).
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
    /// Payload-relative byte offset of the monotonic slab/oversized bump cursor (`<= payload_len`).
    bump_offset: usize,
    /// Number of initialized [`SlabDesc`] entries in `slabs[..slab_count]`.
    slab_count: usize,
    /// Singly-linked partial-slab list heads per size class (`SLAB_NONE` when empty).
    partial_heads: [u16; NUM_SIZE_CLASSES],
    /// Currently live allocated bytes (class-rounded for slab slots, exact size for oversized).
    used_bytes: usize,
    /// Exact count of previously-freed slots currently awaiting reuse per size class.
    free_slots: [u32; NUM_SIZE_CLASSES],
    /// Cumulative bytes served from previously freed slab slots (proving steady-state reuse).
    recycled_bytes: usize,
}

impl RecyclerState {
    const fn new() -> Self {
        Self {
            bump_offset: 0,
            slab_count: 0,
            partial_heads: [SLAB_NONE; NUM_SIZE_CLASSES],
            used_bytes: 0,
            free_slots: [0; NUM_SIZE_CLASSES],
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

/// Bounded out-of-band `u64` bitmap slab recycling allocator strictly confined
/// to `[base, base + len)`.
pub struct ArenaRecycler {
    /// Original region base pointer (provenance root for metadata + payload).
    base: *mut u8,
    /// Total byte length of the backing region (`[base, base + len)`).
    len: usize,
    /// Payload start pointer derived from `base`, strictly above out-of-band
    /// metadata and aligned to `MAX_CLASS_SIZE` (`4096` B).
    payload_base: *mut u8,
    /// Usable payload length in bytes (`<= len`).
    payload_len: usize,
    /// Out-of-band `SlabDesc` table pointer derived from `base` (strictly below `payload_base`).
    slabs_ptr: *mut SlabDesc,
    /// Out-of-band `chunk_to_slab` table pointer derived from `base` (strictly below `payload_base`).
    chunk_map_ptr: *mut u16,
    /// Number of valid entries in `slabs_ptr[..max_slabs]` and `chunk_map_ptr[..max_chunks]`.
    max_chunks: usize,
    /// `log2(quantum)` where `quantum` is `1024` B (small heaps `< 64 KiB`) or `4096` B (`>= 64 KiB`).
    quantum_shift: u32,
    lock: AtomicBool,
    state: UnsafeCell<RecyclerState>,
}

// SAFETY: All interior state, `SlabDesc` array, and `chunk_to_slab` table
// accesses are strictly serialized by `self.lock` with `Acquire`/`Release`
// ordering. Returned payload slots are pairwise disjoint while live.
unsafe impl Sync for ArenaRecycler {}
// SAFETY: `ArenaRecycler` exclusively owns its `[base, base + len)` backing
// region and serializes all metadata access under `self.lock`.
unsafe impl Send for ArenaRecycler {}

impl ArenaRecycler {
    /// Create a bounded out-of-band bitmap slab recycling allocator over
    /// `[base, base + len)`.
    ///
    /// Reserves `SlabDesc` and `chunk_to_slab` strictly below `payload_base`
    /// (aligned to `MAX_CLASS_SIZE = 4096`). If `len` is too small to hold
    /// out-of-band metadata plus a 4 KiB-aligned payload, initializes cleanly
    /// with `payload_len == 0` so allocations return null (OOM).
    ///
    /// Panics if `base.addr() + len` overflows `usize`.
    pub fn new(base: *mut u8, len: usize) -> Self {
        let base_addr = base.addr();
        let Some(end_addr) = base_addr.checked_add(len) else {
            panic!("recycler range must not wrap the address space");
        };

        // Use 4 KiB quanta for production heaps (>= 64 KiB, scaling to ~256 MiB
        // within u16 slab indices) and 1 KiB quanta for compact test heaps.
        let quantum_shift: u32 = if len >= 64 * 1024 { 12 } else { 10 };

        let est_chunks = (len >> quantum_shift).min(MAX_SLABS);

        let layout_ok = (|| -> Option<(usize, usize, usize, usize)> {
            if est_chunks == 0 {
                return None;
            }
            let slabs_addr = align_up(base_addr, align_of::<SlabDesc>())?;
            let slabs_bytes = est_chunks.checked_mul(size_of::<SlabDesc>())?;
            let slabs_end = slabs_addr.checked_add(slabs_bytes)?;

            let map_addr = align_up(slabs_end, align_of::<u16>())?;
            let map_bytes = est_chunks.checked_mul(size_of::<u16>())?;
            let map_end = map_addr.checked_add(map_bytes)?;

            let payload_addr = align_up(map_end, MAX_CLASS_SIZE)?;
            if payload_addr >= end_addr {
                return None;
            }
            let payload_len = end_addr - payload_addr;
            let actual_chunks = (payload_len >> quantum_shift).min(est_chunks);
            if actual_chunks == 0 {
                return None;
            }
            Some((
                slabs_addr - base_addr,
                map_addr - base_addr,
                payload_addr - base_addr,
                actual_chunks,
            ))
        })();

        let Some((slabs_off, map_off, payload_off, actual_chunks)) = layout_ok else {
            return Self {
                base,
                len,
                payload_base: base,
                payload_len: 0,
                slabs_ptr: core::ptr::null_mut(),
                chunk_map_ptr: core::ptr::null_mut(),
                max_chunks: 0,
                quantum_shift,
                lock: AtomicBool::new(false),
                state: UnsafeCell::new(RecyclerState::new()),
            };
        };

        let payload_len = len - payload_off;
        // Derive every metadata & payload pointer directly from `base` so
        // strict provenance (`-Zmiri-strict-provenance`) is preserved 100%,
        // using `align_to_mut::<MaybeUninit<T>>` so every cast has equal alignment.
        let slabs_byte_len = actual_chunks * size_of::<SlabDesc>();
        let map_byte_len = actual_chunks * size_of::<u16>();
        let slabs_ptr = {
            let raw_ptr = base
                .wrapping_add(slabs_off)
                .cast::<core::mem::MaybeUninit<u8>>();
            // SAFETY: `[slabs_off, slabs_off + slabs_byte_len)` is disjoint from
            // `chunk_map` and `payload`, exclusively owned by `self`, and valid for writes.
            let raw_slice = unsafe { core::slice::from_raw_parts_mut(raw_ptr, slabs_byte_len) };
            // SAFETY: `MaybeUninit<SlabDesc>` imposes no validity invariants on raw bytes.
            let (prefix, middle, _suffix) =
                unsafe { raw_slice.align_to_mut::<core::mem::MaybeUninit<SlabDesc>>() };
            assert!(prefix.is_empty() && middle.len() == actual_chunks);
            for slot in middle.iter_mut() {
                slot.write(SlabDesc::EMPTY);
            }
            middle.as_mut_ptr().cast::<SlabDesc>()
        };
        let chunk_map_ptr = {
            let raw_ptr = base
                .wrapping_add(map_off)
                .cast::<core::mem::MaybeUninit<u8>>();
            // SAFETY: `[map_off, map_off + map_byte_len)` is disjoint from
            // `slabs` and `payload`, exclusively owned by `self`, and valid for writes.
            let raw_slice = unsafe { core::slice::from_raw_parts_mut(raw_ptr, map_byte_len) };
            // SAFETY: `MaybeUninit<u16>` imposes no validity invariants on raw bytes.
            let (prefix, middle, _suffix) =
                unsafe { raw_slice.align_to_mut::<core::mem::MaybeUninit<u16>>() };
            assert!(prefix.is_empty() && middle.len() == actual_chunks);
            for slot in middle.iter_mut() {
                slot.write(SLAB_NONE);
            }
            middle.as_mut_ptr().cast::<u16>()
        };
        let payload_base = base.wrapping_add(payload_off);

        Self {
            base,
            len,
            payload_base,
            payload_len,
            slabs_ptr,
            chunk_map_ptr,
            max_chunks: actual_chunks,
            quantum_shift,
            lock: AtomicBool::new(false),
            state: UnsafeCell::new(RecyclerState::new()),
        }
    }

    /// Base virtual address of the backing region.
    #[inline]
    pub fn base_addr(&self) -> usize {
        self.base.addr()
    }

    /// Base virtual address of the payload region (strictly above out-of-band metadata,
    /// aligned to `MAX_CLASS_SIZE = 4096` when non-empty).
    #[inline]
    pub fn payload_base_addr(&self) -> usize {
        self.payload_base.addr()
    }

    /// Total capacity of the backing region in bytes.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.len
    }

    /// Usable payload capacity in bytes (excluding out-of-band metadata).
    #[inline]
    pub fn payload_capacity(&self) -> usize {
        self.payload_len
    }

    #[inline]
    const fn quantum(&self) -> usize {
        1usize << self.quantum_shift
    }

    /// Bytes currently live (allocated and not yet returned via `dealloc_raw`).
    #[inline]
    pub fn used_bytes(&self) -> usize {
        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Serialized by `self.lock`.
        unsafe { (*self.state.get()).used_bytes }
    }

    /// Cumulative bytes served from previously freed slab slots rather than
    /// advancing the bump cursor.
    #[inline]
    pub fn recycled_bytes(&self) -> usize {
        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Serialized by `self.lock`.
        unsafe { (*self.state.get()).recycled_bytes }
    }

    /// Exact bytes currently sitting free (previously freed) inside allocated slabs ready for reuse.
    #[inline]
    pub fn free_list_bytes(&self) -> usize {
        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Serialized by `self.lock`.
        let state = unsafe { &*self.state.get() };
        let mut total = 0usize;
        for (idx, &slots) in state.free_slots.iter().enumerate() {
            total = total.saturating_add((slots as usize) * SIZE_CLASSES[idx]);
        }
        total
    }

    /// High-water mark in bytes carved from the payload region (`bump_offset`).
    #[inline]
    pub fn high_water_bytes(&self) -> usize {
        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Serialized by `self.lock`.
        unsafe { (*self.state.get()).bump_offset }
    }

    #[inline]
    unsafe fn slab_ptr(&self, idx: u16) -> *mut SlabDesc {
        assert!((idx as usize) < self.max_chunks);
        // SAFETY: Caller holds `self.lock` and `idx < self.max_chunks`.
        unsafe { self.slabs_ptr.add(idx as usize) }
    }

    #[inline]
    unsafe fn chunk_map_get(&self, chunk: usize) -> u16 {
        assert!(chunk < self.max_chunks);
        // SAFETY: Caller holds `self.lock` and `chunk < self.max_chunks`.
        let ptr = unsafe { self.chunk_map_ptr.add(chunk) };
        // SAFETY: `ptr` points to an initialized `chunk_map` entry.
        unsafe { ptr.read() }
    }

    #[inline]
    unsafe fn chunk_map_set(&self, chunk: usize, slab_idx: u16) {
        assert!(chunk < self.max_chunks);
        // SAFETY: Caller holds `self.lock` and `chunk < self.max_chunks`.
        let ptr = unsafe { self.chunk_map_ptr.add(chunk) };
        // SAFETY: `ptr` points to an exclusively locked `chunk_map` entry.
        unsafe { ptr.write(slab_idx) };
    }

    /// Carve a fresh out-of-band slab for `(class_idx, class_size)` from `bump_offset`,
    /// sealing unused tail bits `slot_count..64` in `occupied` to `1`.
    fn carve_slab_locked(
        &self,
        state: &mut RecyclerState,
        class_idx: usize,
        class_size: usize,
    ) -> Option<u16> {
        if state.slab_count >= self.max_chunks {
            return None;
        }
        let quantum = self.quantum();
        let slab_limit = self.max_chunks << self.quantum_shift;
        // Every slab starts on a boundary aligned to `max(quantum, class_size)`.
        // Since `payload_base` is aligned to `MAX_CLASS_SIZE = 4096 >= max(quantum, class_size)`,
        // aligning the payload-relative offset guarantees exact alignment of every slot!
        let slab_align = quantum.max(class_size);
        let aligned_offset = align_up(state.bump_offset, slab_align)?;
        if aligned_offset > slab_limit {
            return None;
        }
        let avail = slab_limit - aligned_offset;
        if avail < slab_align {
            return None;
        }

        // Target run size: up to 64 slots, capped at 4 quanta (16 KiB on 4 KiB
        // quanta or 4 KiB on 1 KiB quanta) and at least one `slab_align` run.
        let ideal_run = (64usize * class_size)
            .min(4usize * quantum)
            .max(slab_align);
        let run_bytes = if avail >= ideal_run {
            ideal_run
        } else {
            (avail / quantum) * quantum
        };
        let slot_count = (run_bytes / class_size).min(64);
        if slot_count == 0 {
            return None;
        }
        let run_offset_u32 = u32::try_from(aligned_offset).ok()?;

        let slab_idx = u16::try_from(state.slab_count).ok()?;
        state.slab_count += 1;
        state.bump_offset = aligned_offset + run_bytes;

        // Partial-slab tail sealing: permanently seal bits `slot_count..64` to `1`
        // so `occupied == u64::MAX` uniformly detects full slabs!
        let initial_occupied: u64 = if slot_count >= 64 {
            0u64
        } else {
            let shift = u32::try_from(slot_count).ok()?;
            !0u64 << shift
        };

        let start_chunk = aligned_offset >> self.quantum_shift;
        let num_chunks = run_bytes >> self.quantum_shift;
        let class_idx_u8 = u8::try_from(class_idx).ok()?;
        let slot_count_u8 = u8::try_from(slot_count).ok()?;

        // SAFETY: `self.lock` is held and `slab_idx < self.max_chunks`.
        let slab_entry_ptr = unsafe { self.slab_ptr(slab_idx) };
        // SAFETY: `slab_entry_ptr` points to an exclusively locked `SlabDesc` slot.
        unsafe {
            slab_entry_ptr.write(SlabDesc {
                occupied: initial_occupied,
                run_offset: run_offset_u32,
                next_partial: state.partial_heads[class_idx],
                class_idx: class_idx_u8,
                slot_count: slot_count_u8,
            });
        }
        for c in start_chunk..(start_chunk + num_chunks) {
            // SAFETY: `self.lock` is held and `start_chunk + num_chunks <= self.max_chunks`.
            unsafe { self.chunk_map_set(c, slab_idx) };
        }
        state.partial_heads[class_idx] = slab_idx;
        Some(slab_idx)
    }

    /// Allocate memory matching `layout`, or return null on OOM.
    ///
    /// Zero-sized layouts succeed without touching the backing region and
    /// return an aligned non-null dangling pointer (`without_provenance_mut`).
    /// Never reads or writes freed payload bytes.
    pub fn alloc_raw(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return core::ptr::without_provenance_mut::<u8>(layout.align());
        }
        if self.payload_len == 0 {
            return core::ptr::null_mut();
        }

        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Exclusive access to `self.state` and metadata tables is guaranteed by `self.lock`.
        let state = unsafe { &mut *self.state.get() };

        if let Some((class_idx, class_size)) = size_class_for(layout) {
            let slab_idx = if state.partial_heads[class_idx] == SLAB_NONE {
                match self.carve_slab_locked(state, class_idx, class_size) {
                    Some(idx) => idx,
                    None => return core::ptr::null_mut(),
                }
            } else {
                state.partial_heads[class_idx]
            };

            // SAFETY: `slab_idx < state.slab_count <= self.max_chunks` and `self.lock` is held.
            let slab_entry_ptr = unsafe { self.slab_ptr(slab_idx) };
            // SAFETY: `self.lock` guarantees exclusive access to this initialized `SlabDesc`.
            let slab = unsafe { &mut *slab_entry_ptr };
            let slot = slab.occupied.trailing_ones() as usize;
            assert!(
                slot < slab.slot_count as usize,
                "ArenaRecycler: partial slab {slab_idx} had no free slot"
            );

            slab.occupied |= 1u64 << slot;
            if slab.occupied == u64::MAX {
                state.partial_heads[class_idx] = slab.next_partial;
                slab.next_partial = SLAB_NONE;
            }

            let byte_offset = (slab.run_offset as usize) + slot * class_size;
            state.used_bytes = state.used_bytes.saturating_add(class_size);
            if state.free_slots[class_idx] > 0 {
                // Exact per-class reuse tracking: only count when this class
                // actually has previously freed slots awaiting reuse.
                state.free_slots[class_idx] -= 1;
                state.recycled_bytes = state.recycled_bytes.saturating_add(class_size);
            }

            // Derive strictly from `self.payload_base` (which derives from `self.base`).
            return self.payload_base.wrapping_add(byte_offset);
        }

        let quantum = self.quantum();
        let slab_limit = self.max_chunks << self.quantum_shift;
        let payload_addr = self.payload_base.addr();
        let Some(current_addr) = payload_addr.checked_add(state.bump_offset) else {
            return core::ptr::null_mut();
        };
        let eff_align = layout.align().max(quantum);
        let Some(aligned_addr) = align_up(current_addr, eff_align) else {
            return core::ptr::null_mut();
        };
        let aligned_offset = aligned_addr - payload_addr;
        let Some(num_chunks) = layout.size().checked_add(quantum - 1).map(|n| n >> self.quantum_shift) else {
            return core::ptr::null_mut();
        };
        let Some(alloc_bytes) = num_chunks.checked_mul(quantum) else {
            return core::ptr::null_mut();
        };
        let next_offset = match aligned_offset.checked_add(alloc_bytes) {
            Some(n) if n <= slab_limit => n,
            _ => return core::ptr::null_mut(),
        };
        let start_chunk = aligned_offset >> self.quantum_shift;
        let end_chunk = start_chunk + num_chunks;
        // SAFETY: `self.lock` is held and `start_chunk < end_chunk <= self.max_chunks`.
        unsafe { self.chunk_map_set(start_chunk, CHUNK_OVERSIZED_LIVE) };
        for c in (start_chunk + 1)..end_chunk {
            // SAFETY: `self.lock` is held and `c < end_chunk <= self.max_chunks`.
            unsafe { self.chunk_map_set(c, CHUNK_OVERSIZED_TAIL) };
        }
        state.bump_offset = next_offset;
        state.used_bytes = state.used_bytes.saturating_add(layout.size());
        self.payload_base.wrapping_add(aligned_offset)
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

    fn dealloc_oversized(&self, ptr_addr: usize, offset: usize, slab_limit: usize, layout: Layout) {
        let quantum = self.quantum();
        assert!(
            ptr_addr.is_multiple_of(layout.align()),
            "ArenaRecycler: misaligned oversized pointer at offset {offset:#x}"
        );
        assert!(
            offset.is_multiple_of(quantum),
            "ArenaRecycler: oversized interior-pointer free at offset {offset:#x} (quantum {quantum})"
        );
        assert!(
            offset < slab_limit,
            "ArenaRecycler: oversized pointer outside payload bounds at offset {offset:#x}"
        );
        let Some(rounded) = layout.size().checked_add(quantum - 1) else {
            panic!("ArenaRecycler: oversized dealloc length overflow");
        };
        let num_chunks = rounded >> self.quantum_shift;
        let Some(alloc_bytes) = num_chunks.checked_mul(quantum) else {
            panic!("ArenaRecycler: oversized dealloc length overflow");
        };
        let Some(block_end) = offset.checked_add(alloc_bytes) else {
            panic!("ArenaRecycler: oversized dealloc length overflow");
        };

        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Exclusive access guaranteed by `self.lock`.
        let state = unsafe { &mut *self.state.get() };

        let start_chunk = offset >> self.quantum_shift;
        // SAFETY: `offset < slab_limit` implies `start_chunk < self.max_chunks` and `self.lock` is held.
        let head_tag = unsafe { self.chunk_map_get(start_chunk) };
        assert!(
            head_tag != CHUNK_OVERSIZED_FREED,
            "ArenaRecycler: oversized double-free at offset {offset:#x}"
        );
        assert!(
            head_tag != CHUNK_OVERSIZED_TAIL,
            "ArenaRecycler: oversized interior-pointer free at offset {offset:#x}"
        );
        assert!(
            head_tag == CHUNK_OVERSIZED_LIVE,
            "ArenaRecycler: oversized dealloc targeted non-oversized quantum at offset {offset:#x}"
        );
        assert!(
            block_end <= slab_limit,
            "ArenaRecycler: oversized pointer outside payload bounds"
        );
        assert!(
            block_end <= state.bump_offset,
            "ArenaRecycler: oversized pointer beyond bump cursor"
        );
        let end_chunk = start_chunk + num_chunks;
        for c in (start_chunk + 1)..end_chunk {
            // SAFETY: `block_end <= slab_limit` implies `c < end_chunk <= self.max_chunks`.
            let tail_tag = unsafe { self.chunk_map_get(c) };
            assert!(
                tail_tag == CHUNK_OVERSIZED_TAIL,
                "ArenaRecycler: oversized dealloc size mismatch at chunk {c}"
            );
        }
        if end_chunk < self.max_chunks {
            // SAFETY: `end_chunk < self.max_chunks` and `self.lock` is held.
            let next_tag = unsafe { self.chunk_map_get(end_chunk) };
            assert!(
                next_tag != CHUNK_OVERSIZED_TAIL,
                "ArenaRecycler: oversized dealloc truncated layout at offset {offset:#x}"
            );
        }
        for c in start_chunk..end_chunk {
            // SAFETY: `c < end_chunk <= self.max_chunks` and `self.lock` is held.
            unsafe { self.chunk_map_set(c, CHUNK_OVERSIZED_FREED) };
        }
        state.used_bytes = state.used_bytes.saturating_sub(layout.size());
    }

    /// Return a previously allocated block to its out-of-band bitmap slab.
    ///
    /// Executes **unconditional release-mode `assert!`** checks on bounds,
    /// slab ownership, size-class match, slot alignment, and occupancy bit so
    /// every double-free (`free(a); free(a)` and `free(a); free(b); free(a)`),
    /// cross-class free, or interior-pointer free deterministically panics/aborts
    /// in both debug and `--release` builds (`ADR-0001 Decision 4`).
    ///
    /// Never reads or writes payload memory.
    ///
    /// # Safety
    /// - `ptr` must have been returned by `self.alloc_raw(layout)` or
    ///   `self.alloc_zeroed(layout)` (or `layout.size() == 0`).
    /// - `ptr` must not be accessed after this call or freed twice.
    pub unsafe fn dealloc_raw(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 {
            return;
        }
        assert!(!ptr.is_null(), "ArenaRecycler: dealloc of null pointer");

        let ptr_addr = ptr.addr();
        let payload_addr = self.payload_base.addr();
        let Some(offset) = ptr_addr.checked_sub(payload_addr) else {
            panic!("ArenaRecycler: pointer below payload_base");
        };

        let slab_limit = self.max_chunks << self.quantum_shift;

        let Some((expected_class_idx, class_size)) = size_class_for(layout) else {
            self.dealloc_oversized(ptr_addr, offset, slab_limit, layout);
            return;
        };

        assert!(
            offset < slab_limit,
            "ArenaRecycler: pointer outside slab payload bounds at offset {offset:#x}"
        );

        let _guard = SpinGuard::acquire(&self.lock);
        // SAFETY: Exclusive access to `self.state`, `slabs_ptr`, and `chunk_map_ptr`
        // is guaranteed by `self.lock`.
        let state = unsafe { &mut *self.state.get() };

        let chunk = offset >> self.quantum_shift;
        // SAFETY: `offset < (self.max_chunks << self.quantum_shift)` implies `chunk < self.max_chunks`.
        let slab_idx = unsafe { self.chunk_map_get(chunk) };
        assert!(
            slab_idx < CHUNK_OVERSIZED_FREED && (slab_idx as usize) < state.slab_count,
            "ArenaRecycler: free of unallocated or non-slab pointer at offset {offset:#x}"
        );

        // SAFETY: `slab_idx < state.slab_count <= self.max_chunks` and `self.lock` is held.
        let slab_entry_ptr = unsafe { self.slab_ptr(slab_idx) };
        // SAFETY: `self.lock` guarantees exclusive access to this initialized `SlabDesc`.
        let slab = unsafe { &mut *slab_entry_ptr };
        assert!(
            slab.class_idx as usize == expected_class_idx,
            "ArenaRecycler: cross-class free at offset {offset:#x} (slab class {}, layout class {expected_class_idx})",
            slab.class_idx
        );
        let Some(rel) = offset.checked_sub(slab.run_offset as usize) else {
            panic!("ArenaRecycler: pointer precedes slab run_offset");
        };
        assert!(
            rel.is_multiple_of(class_size),
            "ArenaRecycler: interior-pointer free at offset {offset:#x} (class_size {class_size})"
        );
        let slot = rel / class_size;
        assert!(
            slot < slab.slot_count as usize,
            "ArenaRecycler: slot {slot} out of slab bounds ({}) at offset {offset:#x}",
            slab.slot_count
        );

        let mask = 1u64 << slot;
        assert!(
            (slab.occupied & mask) != 0,
            "ArenaRecycler: double-free or unallocated pointer free at offset {offset:#x}"
        );

        let was_full = slab.occupied == u64::MAX;
        slab.occupied &= !mask;
        if was_full {
            slab.next_partial = state.partial_heads[expected_class_idx];
            state.partial_heads[expected_class_idx] = slab_idx;
        }

        state.used_bytes = state.used_bytes.saturating_sub(class_size);
        state.free_slots[expected_class_idx] = state.free_slots[expected_class_idx].saturating_add(1);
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
    let ptr = core::ptr::from_ref::<ArenaRecycler>(recycler).cast_mut();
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

// SAFETY: `RecyclerGlobal` delegates directly to the thread-safe `ArenaRecycler`
// published via `init_process_recycler`, which upholds all `GlobalAlloc` alignment,
// disjointness, and reclamation invariants.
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

    // SAFETY: Used by a single `ArenaRecycler` inside one test.
    unsafe impl<const N: usize> Sync for PageAlignedBacking<N> {}

    fn aligned_box<const N: usize>(fill: u8) -> std::boxed::Box<PageAlignedBacking<N>> {
        std::boxed::Box::new(PageAlignedBacking(UnsafeCell::new([fill; N])))
    }

    #[test]
    fn recycler_all_size_classes_alloc_dealloc_reuse_strict_provenance() {
        let backing = aligned_box::<{ 128 * 1024 }>(0xAA);
        let base = backing.0.get().cast::<u8>();
        let recycler = ArenaRecycler::new(base, 128 * 1024);
        assert_eq!(recycler.capacity(), 128 * 1024);
        assert_eq!(recycler.payload_base_addr() % MAX_CLASS_SIZE, 0);
        assert!(recycler.payload_base_addr() > recycler.base_addr());
        assert_eq!(recycler.used_bytes(), 0);
        assert_eq!(recycler.recycled_bytes(), 0);
        assert_eq!(recycler.high_water_bytes(), 0);

        let mut prev_free = 0usize;
        for (i, &class_size) in SIZE_CLASSES.iter().enumerate() {
            let req_size = if i == 0 { 1 } else { SIZE_CLASSES[i - 1] + 1 };
            let layout = Layout::from_size_align(req_size, 1).unwrap();
            assert_eq!(size_class_for(layout), Some((i, class_size)));

            let p1 = recycler.alloc_raw(layout);
            assert!(!p1.is_null(), "class {class_size} first alloc");
            assert_eq!(p1.addr() % class_size, 0);
            assert!(p1.addr() >= recycler.payload_base_addr());
            let fill_byte = u8::try_from(i).unwrap() + 1;
            // SAFETY: `p1` is a live, exclusively allocated buffer of at least `req_size` bytes.
            unsafe { core::ptr::write_bytes(p1, fill_byte, req_size) };
            for off in 0..req_size {
                // SAFETY: `off < req_size` is within the allocated block `p1`.
                let byte_ptr = unsafe { p1.add(off) };
                // SAFETY: `byte_ptr` was initialized above.
                assert_eq!(unsafe { *byte_ptr }, fill_byte);
            }

            let hwm_after_first = recycler.high_water_bytes();
            assert_eq!(recycler.used_bytes(), class_size);

            // SAFETY: `p1` was allocated from `recycler` with `layout` and is not used after free.
            unsafe { recycler.dealloc_raw(p1, layout) };
            assert_eq!(recycler.used_bytes(), 0);
            assert_eq!(recycler.free_list_bytes(), prev_free + class_size);

            // Second alloc MUST recycle the exact same slot 0 without moving bump!
            let p2 = recycler.alloc_zeroed(layout);
            assert_eq!(p2, p1, "class {class_size} must reuse freed slot 0");
            assert_eq!(recycler.high_water_bytes(), hwm_after_first);
            assert_eq!(recycler.free_list_bytes(), prev_free);
            for off in 0..req_size {
                // SAFETY: `off < req_size` is within the zeroed block `p2`.
                let byte_ptr = unsafe { p2.add(off) };
                // SAFETY: `byte_ptr` was zero-initialized by `alloc_zeroed`.
                assert_eq!(unsafe { *byte_ptr }, 0, "alloc_zeroed must clear block");
            }

            // SAFETY: `p2` was allocated from `recycler` with `layout` and is not used after free.
            unsafe { recycler.dealloc_raw(p2, layout) };
            prev_free += class_size;
        }

        let expected_recycled: usize = SIZE_CLASSES.iter().sum();
        assert_eq!(recycler.recycled_bytes(), expected_recycled);
        assert_eq!(recycler.used_bytes(), 0);
    }

    #[test]
    fn recycler_out_of_band_metadata_immune_to_payload_corruption() {
        let backing = aligned_box::<{ 32 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 32 * 1024);
        let l64 = Layout::from_size_align(64, 16).unwrap();

        let a = recycler.alloc_raw(l64);
        let b = recycler.alloc_raw(l64);
        assert!(!a.is_null() && !b.is_null());

        // SAFETY: `a` was allocated from `recycler` with `l64`.
        unsafe { recycler.dealloc_raw(a, l64) };
        // SAFETY: `b` was allocated from `recycler` with `l64`.
        unsafe { recycler.dealloc_raw(b, l64) };
        // Simulate a buggy process overwriting freed payload memory: metadata lives
        // out-of-band below `payload_base`, so allocator state is 100% immune.
        // SAFETY: `a` points to 64 writable bytes inside the live test backing buffer.
        unsafe { core::ptr::write_bytes(a, 0xFF, 64) };
        // SAFETY: `b` points to 64 writable bytes inside the live test backing buffer.
        unsafe { core::ptr::write_bytes(b, 0xDE, 64) };

        let r1 = recycler.alloc_raw(l64);
        let r2 = recycler.alloc_raw(l64);
        assert_eq!(r1, a);
        assert_eq!(r2, b);
        // SAFETY: `r1` was allocated from `recycler` with `l64`.
        unsafe { recycler.dealloc_raw(r1, l64) };
        // SAFETY: `r2` was allocated from `recycler` with `l64`.
        unsafe { recycler.dealloc_raw(r2, l64) };
        assert_eq!(recycler.used_bytes(), 0);
    }

    #[test]
    fn recycler_partial_slab_tail_sealing_for_4096_class() {
        // Exactly 2 payload pages (8 KiB payload + 4 KiB metadata page = 12 KiB total).
        let backing = aligned_box::<{ 12 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 12 * 1024);
        assert_eq!(recycler.payload_capacity(), 8 * 1024);

        let l4k = Layout::from_size_align(4096, 4096).unwrap();
        let p0 = recycler.alloc_raw(l4k);
        let p1 = recycler.alloc_raw(l4k);
        assert!(!p0.is_null() && !p1.is_null());
        assert_ne!(p0, p1);
        // 3rd 4 KiB allocation must OOM cleanly (sealed tail bits 2..64 prevent overrun!).
        assert!(recycler.alloc_raw(l4k).is_null());

        // Free p0: full slab returns to partial_heads and re-hands out p0.
        // SAFETY: `p0` was allocated from `recycler` with `l4k`.
        unsafe { recycler.dealloc_raw(p0, l4k) };
        let p0_again = recycler.alloc_raw(l4k);
        assert_eq!(p0_again, p0);
        assert!(recycler.alloc_raw(l4k).is_null());

        // SAFETY: `p0_again` was allocated from `recycler` with `l4k`.
        unsafe { recycler.dealloc_raw(p0_again, l4k) };
        // SAFETY: `p1` was allocated from `recycler` with `l4k`.
        unsafe { recycler.dealloc_raw(p1, l4k) };
        assert_eq!(recycler.used_bytes(), 0);
    }

    #[test]
    fn recycler_zst_oversized_alignment_and_oom() {
        let backing = aligned_box::<{ 32 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 32 * 1024);

        // 1. ZST allocations consume zero bytes and return aligned dangling pointers.
        for align in [1usize, 8, 64, 4096] {
            let zst = Layout::from_size_align(0, align).unwrap();
            let p = recycler.alloc_raw(zst);
            assert!(!p.is_null());
            assert_eq!(p.addr() % align, 0);
            // SAFETY: Zero-sized deallocation is a documented no-op.
            unsafe { recycler.dealloc_raw(p, zst) };
        }
        assert_eq!(recycler.high_water_bytes(), 0);
        assert_eq!(recycler.used_bytes(), 0);

        // 2. Oversized block (> 4096) falls back cleanly to bump strictly inside payload.
        let big_layout = Layout::from_size_align(5000, 64).unwrap();
        assert_eq!(size_class_for(big_layout), None);
        let big = recycler.alloc_zeroed(big_layout);
        assert!(!big.is_null());
        assert_eq!(big.addr() % 64, 0);
        assert!(big.addr() >= recycler.payload_base_addr());
        assert!(big.addr() + 5000 <= recycler.payload_base_addr() + recycler.payload_capacity());
        assert_eq!(recycler.used_bytes(), 5000);
        // SAFETY: `big` is a live 5000-byte allocation from `recycler`.
        unsafe { core::ptr::write_bytes(big, 0x5A, 5000) };
        // SAFETY: `big` was allocated from `recycler` with `big_layout`.
        unsafe { recycler.dealloc_raw(big, big_layout) };
        assert_eq!(recycler.used_bytes(), 0);

        // 3. Oversized alignment (> 4096) falls back to bump and returns null on OOM.
        let huge_align = Layout::from_size_align(64, 8192).unwrap();
        assert_eq!(size_class_for(huge_align), None);
        let p_align = recycler.alloc_raw(huge_align);
        if !p_align.is_null() {
            assert_eq!(p_align.addr() % 8192, 0);
            assert!(p_align.addr() + 64 <= recycler.payload_base_addr() + recycler.payload_capacity());
        }

        // 4. Request exceeding total capacity returns null (OOM).
        let oom = recycler.alloc_raw(Layout::from_size_align(64 * 1024, 16).unwrap());
        assert!(oom.is_null());

        // 5. Tiny buffer below 4 KiB gracefully produces empty recycler returning null.
        let mut tiny = vec![0u8; 512];
        let empty_rec = ArenaRecycler::new(tiny.as_mut_ptr(), tiny.len());
        assert_eq!(empty_rec.payload_capacity(), 0);
        assert!(
            empty_rec
                .alloc_raw(Layout::from_size_align(16, 8).unwrap())
                .is_null()
        );
    }

    #[test]
    fn recycler_10000_cycle_churn_flat_high_water() {
        const CYCLES: usize = 10_000;
        let backing = aligned_box::<{ 32 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 32 * 1024);

        let l16 = Layout::from_size_align(16, 8).unwrap();
        let l64 = Layout::from_size_align(64, 16).unwrap();
        let l256 = Layout::from_size_align(200, 32).unwrap();
        let l1024 = Layout::from_size_align(900, 64).unwrap();

        // Warm-up cycle establishes the steady-state high-water mark (4 slabs).
        let p0 = recycler.alloc_raw(l16);
        let p1 = recycler.alloc_raw(l64);
        let p2 = recycler.alloc_raw(l256);
        let p3 = recycler.alloc_raw(l1024);
        assert!(!p0.is_null() && !p1.is_null() && !p2.is_null() && !p3.is_null());
        // SAFETY: `p0..p3` were allocated from `recycler` with matching layouts.
        unsafe { recycler.dealloc_raw(p0, l16) };
        // SAFETY: `p1` was allocated from `recycler` with `l64`.
        unsafe { recycler.dealloc_raw(p1, l64) };
        // SAFETY: `p2` was allocated from `recycler` with `l256`.
        unsafe { recycler.dealloc_raw(p2, l256) };
        // SAFETY: `p3` was allocated from `recycler` with `l1024`.
        unsafe { recycler.dealloc_raw(p3, l1024) };
        let steady_hwm = recycler.high_water_bytes();
        assert!(steady_hwm <= 16 * 1024);

        for cycle in 0..CYCLES {
            let tag = u8::try_from(cycle & 0xFF).unwrap();
            let a = recycler.alloc_raw(l16);
            let b = recycler.alloc_raw(l64);
            let c = recycler.alloc_raw(l256);
            let d = recycler.alloc_raw(l1024);
            assert!(!a.is_null() && !b.is_null() && !c.is_null() && !d.is_null());

            // SAFETY: Each pointer owns its full layout-sized slot exclusively.
            unsafe { core::ptr::write_bytes(a, tag, 16) };
            // SAFETY: `b` owns 64 writable bytes.
            unsafe { core::ptr::write_bytes(b, tag, 64) };
            // SAFETY: `c` owns 200 writable bytes.
            unsafe { core::ptr::write_bytes(c, tag, 200) };
            // SAFETY: `d` owns 900 writable bytes.
            unsafe { core::ptr::write_bytes(d, tag, 900) };
            // SAFETY: `d` was allocated with `l1024`.
            unsafe { recycler.dealloc_raw(d, l1024) };
            // SAFETY: `c` was allocated with `l256`.
            unsafe { recycler.dealloc_raw(c, l256) };
            // SAFETY: `b` was allocated with `l64`.
            unsafe { recycler.dealloc_raw(b, l64) };
            // SAFETY: `a` was allocated with `l16`.
            unsafe { recycler.dealloc_raw(a, l16) };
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
        static BACKING: PageAlignedBacking<{ 16 * 1024 }> =
            PageAlignedBacking(UnsafeCell::new([0xDDu8; 16 * 1024]));
        static RECYCLER: OnceLock<ArenaRecycler> = OnceLock::new();

        assert!(process_recycler().is_none());
        let l32 = Layout::from_size_align(32, 16).unwrap();
        // SAFETY: `l32` has non-zero size; uninitialized `RecyclerGlobal` returns null.
        assert!(unsafe { RecyclerGlobal.alloc(l32) }.is_null());
        // SAFETY: `l32` has non-zero size; uninitialized `RecyclerGlobal` returns null.
        assert!(unsafe { RecyclerGlobal.alloc_zeroed(l32) }.is_null());

        let rec: &'static ArenaRecycler =
            RECYCLER.get_or_init(|| ArenaRecycler::new(BACKING.0.get().cast::<u8>(), 16 * 1024));
        assert_eq!(init_process_recycler(rec), Ok(()));
        assert_eq!(init_process_recycler(rec), Err(ArenaAlreadyInitialized));

        // SAFETY: `l32` is a valid non-zero layout backed by `RECYCLER`.
        let p1 = unsafe { RecyclerGlobal.alloc_zeroed(l32) };
        assert!(!p1.is_null());
        for off in 0..32 {
            // SAFETY: `off < 32` is within `p1`.
            let byte_ptr = unsafe { p1.add(off) };
            // SAFETY: `byte_ptr` was zero-initialized by `alloc_zeroed`.
            assert_eq!(unsafe { *byte_ptr }, 0);
        }
        let hwm = rec.high_water_bytes();
        // SAFETY: `p1` was allocated by `RecyclerGlobal` with `l32`.
        unsafe { RecyclerGlobal.dealloc(p1, l32) };

        // SAFETY: `l32` is a valid non-zero layout backed by `RECYCLER`.
        let p2 = unsafe { RecyclerGlobal.alloc(l32) };
        assert_eq!(p2, p1);
        assert_eq!(rec.high_water_bytes(), hwm);
        assert_eq!(rec.recycled_bytes(), 32);
        // SAFETY: `p2` was allocated by `RecyclerGlobal` with `l32`.
        unsafe { RecyclerGlobal.dealloc(p2, l32) };
        assert_eq!(rec.used_bytes(), 0);
    }

    // ── Unconditional Release-Mode Negative Panic Tests (`ADR-0001 Gate 4`) ──

    #[test]
    #[should_panic(expected = "double-free")]
    fn recycler_panics_on_immediate_double_free_even_in_release() {
        let backing = aligned_box::<{ 16 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 16 * 1024);
        let l64 = Layout::from_size_align(64, 16).unwrap();
        let a = recycler.alloc_raw(l64);
        assert!(!a.is_null());
        // SAFETY: First free of valid allocation `a`.
        unsafe { recycler.dealloc_raw(a, l64) };
        // SAFETY: Intentional double-free tested for unconditional release panic.
        unsafe { recycler.dealloc_raw(a, l64) };
    }

    #[test]
    #[should_panic(expected = "double-free")]
    fn recycler_panics_on_aba_double_free_even_in_release() {
        let backing = aligned_box::<{ 16 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 16 * 1024);
        let l64 = Layout::from_size_align(64, 16).unwrap();
        let a = recycler.alloc_raw(l64);
        let b = recycler.alloc_raw(l64);
        assert!(!a.is_null() && !b.is_null());
        // SAFETY: First free of `a`.
        unsafe { recycler.dealloc_raw(a, l64) };
        // SAFETY: First free of `b`.
        unsafe { recycler.dealloc_raw(b, l64) };
        // SAFETY: Intentional ABA double-free tested for unconditional release panic.
        unsafe { recycler.dealloc_raw(a, l64) };
    }

    #[test]
    #[should_panic(expected = "cross-class free")]
    fn recycler_panics_on_cross_class_free_even_in_release() {
        let backing = aligned_box::<{ 16 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 16 * 1024);
        let l64 = Layout::from_size_align(64, 16).unwrap();
        let l128 = Layout::from_size_align(128, 16).unwrap();
        let a = recycler.alloc_raw(l64);
        assert!(!a.is_null());
        // SAFETY: Intentional cross-class free tested for unconditional release panic.
        unsafe { recycler.dealloc_raw(a, l128) };
    }

    #[test]
    #[should_panic(expected = "interior-pointer free")]
    fn recycler_panics_on_interior_pointer_free_even_in_release() {
        let backing = aligned_box::<{ 16 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 16 * 1024);
        let l64 = Layout::from_size_align(64, 16).unwrap();
        let a = recycler.alloc_raw(l64);
        assert!(!a.is_null());
        // SAFETY: Offset 8 lies strictly within the 64-byte allocation `a`.
        let interior = unsafe { a.add(8) };
        // SAFETY: Intentional interior-pointer free tested for unconditional release panic.
        unsafe { recycler.dealloc_raw(interior, l64) };
    }

    #[test]
    #[should_panic(expected = "oversized double-free")]
    fn recycler_panics_on_oversized_immediate_double_free_even_in_release() {
        let backing = aligned_box::<{ 128 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 128 * 1024);
        let big_layout = Layout::from_size_align(8192, 64).unwrap();
        let big = recycler.alloc_raw(big_layout);
        assert!(!big.is_null());
        // SAFETY: First free of `big`.
        unsafe { recycler.dealloc_raw(big, big_layout) };
        // SAFETY: Intentional oversized double-free tested for unconditional release panic.
        unsafe { recycler.dealloc_raw(big, big_layout) };
    }

    #[test]
    #[should_panic(expected = "oversized double-free")]
    fn recycler_panics_on_oversized_aba_double_free_even_in_release() {
        let backing = aligned_box::<{ 128 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 128 * 1024);
        let big_layout = Layout::from_size_align(8192, 64).unwrap();
        let big_a = recycler.alloc_raw(big_layout);
        let big_b = recycler.alloc_raw(big_layout);
        assert!(!big_a.is_null() && !big_b.is_null());
        // SAFETY: First free of `big_a`.
        unsafe { recycler.dealloc_raw(big_a, big_layout) };
        // SAFETY: First free of `big_b`.
        unsafe { recycler.dealloc_raw(big_b, big_layout) };
        // SAFETY: Intentional oversized ABA double-free tested for release panic.
        unsafe { recycler.dealloc_raw(big_a, big_layout) };
    }

    #[test]
    #[should_panic(expected = "oversized interior-pointer free")]
    fn recycler_panics_on_oversized_interior_pointer_free_even_in_release() {
        let backing = aligned_box::<{ 128 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 128 * 1024);
        let big_layout = Layout::from_size_align(8192, 64).unwrap();
        let big = recycler.alloc_raw(big_layout);
        assert!(!big.is_null());
        // SAFETY: Offset 4096 lies strictly inside the 8192-byte allocation `big`.
        let interior = unsafe { big.add(4096) };
        // SAFETY: Intentional oversized interior-pointer free tested for release panic.
        unsafe { recycler.dealloc_raw(interior, big_layout) };
    }

    #[test]
    fn recycler_exact_cross_class_free_list_and_recycled_bytes() {
        let backing = aligned_box::<{ 128 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 128 * 1024);
        let l4k = Layout::from_size_align(4096, 4096).unwrap();
        let l64 = Layout::from_size_align(64, 16).unwrap();

        let p4k = recycler.alloc_raw(l4k);
        assert!(!p4k.is_null());
        // SAFETY: `p4k` was allocated from `recycler` with `l4k`.
        unsafe { recycler.dealloc_raw(p4k, l4k) };
        assert_eq!(recycler.free_list_bytes(), 4096);
        assert_eq!(recycler.recycled_bytes(), 0);

        let a64 = recycler.alloc_raw(l64);
        let b64 = recycler.alloc_raw(l64);
        assert!(!a64.is_null() && !b64.is_null());
        assert_eq!(recycler.free_list_bytes(), 4096);
        assert_eq!(recycler.recycled_bytes(), 0);

        // SAFETY: `a64` was allocated from `recycler` with `l64`.
        unsafe { recycler.dealloc_raw(a64, l64) };
        assert_eq!(recycler.free_list_bytes(), 4096 + 64);

        let c64 = recycler.alloc_raw(l64);
        assert_eq!(c64, a64);
        assert_eq!(recycler.free_list_bytes(), 4096);
        assert_eq!(recycler.recycled_bytes(), 64);

        let q4k = recycler.alloc_raw(l4k);
        assert_eq!(q4k, p4k);
        assert_eq!(recycler.free_list_bytes(), 0);
        assert_eq!(recycler.recycled_bytes(), 4096 + 64);

        // SAFETY: `b64` was allocated with `l64`.
        unsafe { recycler.dealloc_raw(b64, l64) };
        // SAFETY: `c64` was allocated with `l64`.
        unsafe { recycler.dealloc_raw(c64, l64) };
        // SAFETY: `q4k` was allocated with `l4k`.
        unsafe { recycler.dealloc_raw(q4k, l4k) };
        assert_eq!(recycler.used_bytes(), 0);
        assert_eq!(recycler.free_list_bytes(), 4096 + 128);
    }

    #[test]
    fn recycler_multithreaded_alloc_write_dealloc_reuse_miri() {
        let backing = aligned_box::<{ 128 * 1024 }>(0);
        let recycler = ArenaRecycler::new(backing.0.get().cast::<u8>(), 128 * 1024);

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
                        let tag = tid.wrapping_mul(31).wrapping_add(u8::try_from(iter).unwrap());
                        // SAFETY: `ptr` owns `layout.size()` writable bytes exclusively.
                        unsafe { core::ptr::write_bytes(ptr, tag, layout.size()) };
                        // SAFETY: First byte of `ptr` was initialized above.
                        assert_eq!(unsafe { *ptr }, tag);
                        // SAFETY: `layout.size() - 1` lies within `ptr`.
                        let last_ptr = unsafe { ptr.add(layout.size() - 1) };
                        // SAFETY: Last byte of `ptr` was initialized above.
                        assert_eq!(unsafe { *last_ptr }, tag);
                        // SAFETY: `ptr` was allocated from `rec` with `layout`.
                        unsafe { rec.dealloc_raw(ptr, layout) };
                    }
                });
            }
        });

        assert_eq!(recycler.used_bytes(), 0);
        assert!(recycler.recycled_bytes() > 0);
        assert!(recycler.high_water_bytes() <= recycler.payload_capacity());
    }
}
