//! Exhaustive `loom` concurrency proofs for HALOS v0.6-M1 (`ADR-0001 §3`, `MF-6`):
//! 1. `OnceInit` 3-state atomic publication (`UNINIT -> RUNNING -> READY`, `Release`/`Acquire`)
//! 2. `OnceInit::try_init` single-winner + concurrent reader visibility
//! 3. `FrameAllocator::free_frame` (`Release`) -> `alloc_frame_from` (`Acquire`)
//!    `FrameMeta` + physical page payload handoff (zero data race across all interleavings!)
//! 4. Multi-core disjoint allocation + sealed phantom tail immutability
//! 5. BSP `FrameAllocator` init + `OnceInit` publication -> AP `Acquire` allocation

#![cfg(loom)]

use halos_loom_kmem::{FrameAllocator, FrameState, OnceInit, PhysFrameId};
use loom::cell::UnsafeCell;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

#[test]
fn loom_once_init_concurrent_publication_and_acquire_visibility() {
    loom::model(|| {
        let cell = Arc::new(OnceInit::<u64>::new());
        let init_calls = Arc::new(AtomicUsize::new(0));

        let c1 = Arc::clone(&cell);
        let calls1 = Arc::clone(&init_calls);
        let t1 = thread::spawn(move || {
            *c1.init(|| {
                calls1.fetch_add(1, Ordering::Relaxed);
                0xCAFE_BABE_1111
            })
        });

        let c2 = Arc::clone(&cell);
        let calls2 = Arc::clone(&init_calls);
        let t2 = thread::spawn(move || {
            *c2.init(|| {
                calls2.fetch_add(1, Ordering::Relaxed);
                0xCAFE_BABE_2222
            })
        });

        // Concurrent reader via `get()` must either see None or the fully published value.
        let seen = cell.get().copied();

        let v1 = t1.join().unwrap();
        let v2 = t2.join().unwrap();

        assert_eq!(init_calls.load(Ordering::Acquire), 1);
        assert_eq!(v1, v2);
        assert!(v1 == 0xCAFE_BABE_1111 || v1 == 0xCAFE_BABE_2222);
        if let Some(s) = seen {
            assert_eq!(s, v1);
        }
        assert_eq!(cell.get().copied(), Some(v1));
    });
}

#[test]
fn loom_once_init_try_init_single_winner_and_get_visibility() {
    loom::model(|| {
        let cell = Arc::new(OnceInit::<u64>::new());

        let c1 = Arc::clone(&cell);
        let t1 = thread::spawn(move || c1.try_init(111).is_ok());

        let c2 = Arc::clone(&cell);
        let t2 = thread::spawn(move || c2.try_init(222).is_ok());

        let r = cell.get().copied();

        let w1 = t1.join().unwrap();
        let w2 = t2.join().unwrap();

        // Exactly one publisher wins; the published value matches the winner.
        assert_ne!(w1, w2);
        let expected = if w1 { 111 } else { 222 };
        assert_eq!(cell.get().copied(), Some(expected));
        if let Some(v) = r {
            assert_eq!(v, expected);
        }
    });
}

#[test]
fn loom_frame_allocator_free_release_to_alloc_acquire_meta_and_page_handoff() {
    // Proves `ADR-0001 §3.2`:
    // Thread 0 owns frame 0, mutates simulated 4 KiB page payload + FrameMeta
    // (`owner_tag`, `flags`), and calls `free_frame(f, UserRam)` (which resets
    // `FrameMeta[0]` BEFORE `bitmap[0].fetch_and(!1, Release)`).
    // Thread 1 concurrently calls `alloc_frame_from(1, PageTable)` (which wins
    // `bitmap[0].compare_exchange_weak(..., Acquire, Relaxed)` BEFORE reading/mutating
    // `FrameMeta[0]` and the simulated page payload!).
    // Loom's causal `UnsafeCell` proves ZERO data race on BOTH `FrameMeta[0]` AND the page!
    loom::model(|| {
        let alloc = FrameAllocator::new_loom(1, 2);
        let page = Arc::new(UnsafeCell::new(0u64));

        // Thread 0 starts holding the sole physical frame (frame 0).
        let f0 = alloc.alloc_frame_from(0, FrameState::UserRam).unwrap();
        assert_eq!(f0.id(), PhysFrameId(0));

        let a1 = alloc.clone();
        let p1 = Arc::clone(&page);
        let producer = thread::spawn(move || {
            // Mutate simulated 4 KiB physical page + FrameMeta metadata while owning f0.
            p1.with_mut(|ptr| unsafe {
                *ptr = 0xDEAD_BEEF_1234_5678;
            });
            a1.set_owner_tag(&f0, 42);
            a1.set_flags(&f0, 0x5A);
            // Release handoff: resets FrameMeta -> clears bitmap bit with Ordering::Release.
            a1.free_frame(f0, FrameState::UserRam);
        });

        let a2 = alloc.clone();
        let p2 = Arc::clone(&page);
        let consumer = thread::spawn(move || {
            // Attempt to acquire frame 0 concurrently via Acquire CAS.
            if let Some(f_reclaimed) = a2.alloc_frame_from(1, FrameState::PageTable) {
                assert_eq!(f_reclaimed.id(), PhysFrameId(0));
                // Verify FrameMeta was cleanly reset and transitioned to PageTable.
                let meta = a2.frame_meta(PhysFrameId(0)).unwrap();
                assert_eq!(meta.state(), Some(FrameState::PageTable));
                assert_eq!(meta.owner_tag(), 0);
                assert_eq!(meta.flags(), 0);
                // Mutate the simulated physical page through loom's causal UnsafeCell:
                // any missing Release/Acquire edge triggers an immediate loom data-race panic!
                p2.with_mut(|ptr| unsafe {
                    assert_eq!(*ptr, 0xDEAD_BEEF_1234_5678);
                    *ptr = 0xACED_CAFE_8765_4321;
                });
                a2.free_frame(f_reclaimed, FrameState::PageTable);
                true
            } else {
                false
            }
        });

        producer.join().unwrap();
        let reclaimed_by_consumer = consumer.join().unwrap();
        assert_eq!(alloc.free_frame_count(), 1);
        let final_val = page.with(|ptr| unsafe { *ptr });
        if reclaimed_by_consumer {
            assert_eq!(final_val, 0xACED_CAFE_8765_4321);
        } else {
            assert_eq!(final_val, 0xDEAD_BEEF_1234_5678);
        }
    });
}

#[test]
fn loom_frame_allocator_two_cores_disjoint_alloc_and_sealed_tail() {
    // 2 valid frames + 62 sealed phantom tail bits; 2 cores concurrently race alloc & free.
    loom::model(|| {
        let alloc = FrameAllocator::new_loom(2, 2);

        let a1 = alloc.clone();
        let t1 = thread::spawn(move || {
            let f = a1.alloc_frame_from(0, FrameState::UserRam).unwrap();
            let id = f.id();
            assert!(id.0 < 2, "phantom tail frame allocated: {:?}", id);
            a1.free_frame(f, FrameState::UserRam);
            id
        });

        let a2 = alloc.clone();
        let t2 = thread::spawn(move || {
            let f = a2.alloc_frame_from(1, FrameState::IpcBulk).unwrap();
            let id = f.id();
            assert!(id.0 < 2, "phantom tail frame allocated: {:?}", id);
            a2.free_frame(f, FrameState::IpcBulk);
            id
        });

        let _id1 = t1.join().unwrap();
        let _id2 = t2.join().unwrap();
        assert_eq!(alloc.free_frame_count(), 2);
    });
}

#[test]
fn loom_frame_allocator_bsp_once_init_publication_to_ap() {
    // Proves `ADR-0001 §3.1`: BSP constructs `FrameAllocator` (sealing phantom tail +
    // reserving frame 0), publishes it via `OnceInit::init` (`Release`), and AP loads it
    // via `OnceInit::get` (`Acquire`) and safely allocates frame 1 (never frame 0 or tail).
    loom::model(|| {
        let published = Arc::new(OnceInit::<FrameAllocator>::new());

        let pub_bsp = Arc::clone(&published);
        let bsp = thread::spawn(move || {
            pub_bsp.init(|| {
                let fa = FrameAllocator::new_loom(2, 2);
                fa.reserve_frame(PhysFrameId(0));
                fa
            });
        });

        let pub_ap = Arc::clone(&published);
        let ap = thread::spawn(move || {
            if let Some(fa) = pub_ap.get() {
                let f = fa.alloc_frame_from(1, FrameState::UserRam).unwrap();
                assert_eq!(f.id(), PhysFrameId(1));
                fa.free_frame(f, FrameState::UserRam);
            }
        });

        bsp.join().unwrap();
        ap.join().unwrap();

        let fa = published.get().expect("BSP published FrameAllocator");
        assert_eq!(fa.free_frame_count(), 1);
        assert_eq!(
            fa.frame_meta(PhysFrameId(0)).unwrap().state(),
            Some(FrameState::Reserved)
        );
    });
}
