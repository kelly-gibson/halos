//! Live terminal visualization of the frame-allocator bitmap under contention.
//!
//! Run: `cargo run --release --example bitmap_viz`
//! (any terminal with ANSI escapes and a Unicode font; 110+ columns is comfortable)
//!
//! What you are looking at
//! -----------------------
//! A sampler thread reads the same `&'static [AtomicU64]` the allocator scans,
//! one `Relaxed` load per word, ~60 times a second, while worker threads claim
//! and free frames. This is legal and lock-free precisely because each read is
//! a per-word atomic load — the lawful version of the "scan words while others
//! CAS them" that a SIMD vector load could not soundly perform. The snapshot is
//! per-word consistent but is NOT a globally consistent cut: adjacent words are
//! read microseconds apart. For a visualization that smear is not a defect; it
//! is what "the current state" actually means under concurrency.
//!
//! Phases: DRAIN (workers claim until exhaustion), then CHURN (each worker
//! frees a random frame it holds and claims a replacement, endlessly), then a
//! final invariant check. Claims are paced with a small sleep purely so the
//! drain is watchable — by ADR-0001 Decision 1 correctness is timing-
//! independent, so the pacing perturbs nothing the spike relies on.
//!
//! Choose FRAME_COUNT not a multiple of 64 and the sealed tail (ADR-0001
//! Decision 3) is visible: the phantom region at the end renders born-full at
//! t=0 and never drains.

use halos_rt::{FrameAllocator, PhysFrame};
use std::io::Write;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const FRAME_COUNT: usize = 4_000; // 62.5 words -> 63 words, 32 sealed phantom bits
const CORES: usize = 8;
const PACE: Duration = Duration::from_micros(400); // time dilation for the eye
const CHURN_FOR: Duration = Duration::from_secs(8);
const FPS: Duration = Duration::from_millis(16);
const FINE_COLS: usize = 100; // braille chars per line (800 frames per line)

/// Phase flag shared with the sampler, for the header line only.
const PHASE_DRAIN: usize = 0;
const PHASE_CHURN: usize = 1;
const PHASE_DONE: usize = 2;

fn main() {
    // Leak everything to &'static, as the kernel carves these from reserved
    // physical memory. The example keeps its own reference to the bitmap
    // slice — the injection in `new` is what makes an external observer free.
    let words = FRAME_COUNT.div_ceil(64);
    let bitmap: &'static [AtomicU64] =
        Box::leak((0..words).map(|_| AtomicU64::new(0)).collect::<Vec<_>>().into_boxed_slice());
    let hints: &'static [AtomicUsize] =
        Box::leak((0..CORES).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>().into_boxed_slice());
    let alloc: &'static FrameAllocator =
        Box::leak(Box::new(FrameAllocator::new(bitmap, FRAME_COUNT, hints)));

    // Per-core held-frame counters (claim: +1, free: -1) and the phase flag.
    let held_per_core: &'static [AtomicUsize] =
        Box::leak((0..CORES).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>().into_boxed_slice());
    let phase: &'static AtomicUsize = Box::leak(Box::new(AtomicUsize::new(PHASE_DRAIN)));

    let t0 = Instant::now();

    // ANSI setup: clear once, hide cursor. Restored before exit.
    print!("\x1b[2J\x1b[?25l");

    // The sampler: a third concurrent observer, one Relaxed load per word.
    let sampler = thread::spawn(move || {
        while phase.load(Ordering::Relaxed) != PHASE_DONE {
            render(bitmap, held_per_core, phase, t0);
            thread::sleep(FPS);
        }
        render(bitmap, held_per_core, phase, t0); // final frame
    });

    // PHASE 1 — DRAIN: every core claims until exhaustion.
    let mut holdings: Vec<Vec<u64>> = thread::scope(|s| {
        let workers: Vec<_> = (0..CORES)
            .map(|core| {
                s.spawn(move || {
                    let mut held = Vec::new();
                    while let Some(f) = alloc.alloc_frame_from(core) {
                        held.push(f.0);
                        held_per_core[core].fetch_add(1, Ordering::Relaxed);
                        thread::sleep(PACE);
                    }
                    held
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });

    // PHASE 2 — CHURN: free a random held frame, claim a replacement.
    phase.store(PHASE_CHURN, Ordering::Relaxed);
    let deadline = Instant::now() + CHURN_FOR;
    holdings = thread::scope(|s| {
        let workers: Vec<_> = holdings
            .into_iter()
            .enumerate()
            .map(|(core, mut held)| {
                s.spawn(move || {
                    let mut rng: u64 = 0x9E3779B97F4A7C15 ^ (core as u64 + 1);
                    while Instant::now() < deadline {
                        if !held.is_empty() {
                            let i = (xorshift(&mut rng) as usize) % held.len();
                            alloc.free_frame(PhysFrame(held.swap_remove(i)));
                            held_per_core[core].fetch_sub(1, Ordering::Relaxed);
                        }
                        thread::sleep(PACE);
                        // The freed bit is up for grabs; another core may take
                        // it first, and this claim may return a different one.
                        if let Some(f) = alloc.alloc_frame_from(core) {
                            held.push(f.0);
                            held_per_core[core].fetch_add(1, Ordering::Relaxed);
                        }
                        thread::sleep(PACE);
                    }
                    held
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });

    phase.store(PHASE_DONE, Ordering::Relaxed);
    sampler.join().unwrap();

    // Invariant check, same discipline as the stress test: everything held by
    // workers, plus everything still free, must be exactly the frame set.
    let mut all: Vec<u64> = holdings.into_iter().flatten().collect();
    while let Some(f) = alloc.alloc_frame_from(0) {
        all.push(f.0);
    }
    all.sort_unstable();
    let before = all.len();
    all.dedup();
    let ok = all.len() == before && all.len() == FRAME_COUNT && all.iter().all(|&n| (n as usize) < FRAME_COUNT);

    // Restore terminal state, report.
    println!("\x1b[?25h");
    println!(
        "invariant check: {} ({} distinct frames, {} duplicates, phantoms {})",
        if ok { "PASS" } else { "FAIL" },
        all.len(),
        before - all.len(),
        if all.iter().all(|&n| (n as usize) < FRAME_COUNT) { "none" } else { "PRESENT" },
    );
}

/// One frame of the display. String-buffered, then a single write: cheaper
/// and flicker-free versus per-line prints.
fn render(bitmap: &[AtomicU64], held: &[AtomicUsize], phase: &AtomicUsize, t0: Instant) {
    // Snapshot: one Relaxed load per word. Per-word consistent, globally a smear.
    let snap: Vec<u64> = bitmap.iter().map(|w| w.load(Ordering::Relaxed)).collect();

    let total_set: u32 = snap.iter().map(|w| w.count_ones()).sum();
    let phase_name = match phase.load(Ordering::Relaxed) {
        PHASE_DRAIN => "DRAIN",
        PHASE_CHURN => "CHURN",
        _ => "DONE ",
    };

    let mut out = String::with_capacity(8 * 1024);
    out.push_str("\x1b[H"); // cursor home; overwrite in place
    out.push_str(&format!(
        "HALOS frame-allocator bitmap — {} frames, {} words  phase {}  t={:5.1}s  bits set {:5}\x1b[K\n\x1b[K\n",
        FRAME_COUNT,
        snap.len(),
        phase_name,
        t0.elapsed().as_secs_f32(),
        total_set,
    ));

    // Coarse panel: one glyph per word, shaded by popcount (0..=64 -> 5 levels).
    // The sealed tail word reads near-full from t=0 — Decision 3, visibly.
    const SHADES: [char; 5] = [' ', '\u{2591}', '\u{2592}', '\u{2593}', '\u{2588}'];
    out.push_str("density  ");
    for w in &snap {
        let ones = w.count_ones() as usize;
        out.push(SHADES[(ones * 4 + 32) / 64]);
    }
    out.push_str("\x1b[K\n\x1b[K\n");

    // Fine panel: bit-exact, braille — 8 frames per character. Bit k of the
    // word is frame k, and to_le_bytes puts frames 0..8 in byte 0, so byte
    // order equals frame order. The dot table maps byte bit i to a braille
    // dot; the intra-glyph arrangement is cosmetic, density is exact.
    const DOTS: [u32; 8] = [0x01, 0x08, 0x02, 0x10, 0x04, 0x20, 0x40, 0x80];
    out.push_str("bitmap (1 dot = 1 frame; raised = allocated)\x1b[K\n");
    let mut col = 0;
    for byte in snap.iter().flat_map(|w| w.to_le_bytes()) {
        let mut pat = 0u32;
        for (i, dot) in DOTS.iter().enumerate() {
            if byte & (1 << i) != 0 {
                pat |= dot;
            }
        }
        out.push(char::from_u32(0x2800 + pat).unwrap());
        col += 1;
        if col == FINE_COLS {
            out.push_str("\x1b[K\n");
            col = 0;
        }
    }
    if col != 0 {
        out.push_str("\x1b[K\n");
    }
    out.push_str("\x1b[K\n");

    // Per-core equilibrium: claims minus frees, live.
    out.push_str("held per core  ");
    for (core, h) in held.iter().enumerate() {
        out.push_str(&format!("[{core}] {:<5} ", h.load(Ordering::Relaxed)));
    }
    out.push_str("\x1b[K\n");

    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(out.as_bytes());
    let _ = stdout.flush();
}

/// Hand-rolled xorshift64 — deterministic per core, no dependency.
fn xorshift(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}
