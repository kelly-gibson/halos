//! Wait-free / lock-free, `#![forbid(unsafe_code)]`, non-destructive
//! multi-consumer per-CPU seqlock ring buffer (`PerCpuTraceRing<SLOTS>`).
//!
//! # Concurrency Model
//! - **Single producer per ring** (the owning CPU core with local IRQs masked
//!   in Ring 0 so nested IRQ probes cannot interleave on the same core).
//! - **Arbitrary concurrent readers** on any CPU core, each maintaining its own
//!   monotonic `cursor: u64`. Readers never mutate ring state and therefore
//!   never steal events from one another (e.g., a `Process(pid)` reader and a
//!   `System`-scoped `trace-svc` reader observe independent non-destructive
//!   streams).
//! - **Memory ordering (C++11/Rust atomics & Miri verified):**
//!   - Writer marks `slot.seq = odd` (`(s << 1) | 1`), executes `fence(Release)`,
//!     writes the 8 payload `AtomicU64` words (`Relaxed`), publishes
//!     `slot.seq = even` (`(s + 1) << 1`) with `Release`, and advances
//!     `write_seq = s + 1` with `Release`.
//!   - Reader loads `write_seq` (`Acquire`), checks `slot.seq == expected_even`
//!     (`Acquire`), reads the 8 payload words (`Relaxed`), executes
//!     `fence(Acquire)`, and re-checks `slot.seq == expected_even` (`Relaxed`).
//!   - Because `fence(Release)` precedes every newer lap's payload stores and
//!     `fence(Acquire)` follows every payload load, any torn/overwritten read
//!     is guaranteed to observe a mismatching `slot.seq` and be accounted in
//!     `DrainStats::overwritten_missed`.

use core::sync::atomic::{AtomicU64, Ordering, fence};

use halos_abi::TraceScope;

use crate::event::ProbeEvent;

/// Summary returned by a single ring drain call.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct DrainStats {
    /// Number of scope-matching [`ProbeEvent`] records written into `out`.
    pub read: usize,
    /// Number of ring sequence slots overwritten before this consumer read them.
    pub overwritten_missed: u64,
}

#[repr(align(64))]
struct RingSlot {
    /// Even `(s + 1) << 1` when sequence `s` is quiescently published;
    /// Odd `(s << 1) | 1` while sequence `s` is actively being written;
    /// `0` prior to first write.
    seq: AtomicU64,
    words: [AtomicU64; 8],
}

impl RingSlot {
    const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            words: [const { AtomicU64::new(0) }; 8],
        }
    }
}

/// Cache-line-aligned, `#![forbid(unsafe_code)]`, wait-free SPMC per-CPU
/// seqlock trace ring buffer of `SLOTS` entries (`SLOTS` must be a power of 2).
#[repr(align(64))]
pub struct PerCpuTraceRing<const SLOTS: usize> {
    write_seq: AtomicU64,
    slots: [RingSlot; SLOTS],
}

impl<const SLOTS: usize> Default for PerCpuTraceRing<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize> PerCpuTraceRing<SLOTS> {
    /// Construct an empty ring suitable for zero-initialized `.bss` static storage.
    #[inline]
    pub const fn new() -> Self {
        const {
            assert!(SLOTS > 0 && SLOTS.is_power_of_two());
        }
        Self {
            write_seq: AtomicU64::new(0),
            slots: [const { RingSlot::new() }; SLOTS],
        }
    }

    /// Fixed ring slot capacity.
    #[inline]
    pub const fn capacity(&self) -> usize {
        SLOTS
    }

    /// Total monotonic sequence count of events published to this ring.
    #[inline]
    pub fn write_seq(&self) -> u64 {
        self.write_seq.load(Ordering::Acquire)
    }

    /// Wait-free single-producer publication of one [`ProbeEvent`].
    ///
    /// In Ring 0, callers must mask local IRQs around `push` so an interrupt
    /// handler on the same core cannot nest into the same CPU's ring.
    #[inline]
    pub fn push(&self, event: ProbeEvent) {
        const {
            assert!(SLOTS > 0 && SLOTS.is_power_of_two());
        }
        let s = self.write_seq.load(Ordering::Relaxed);
        let slot_idx = usize::from_le_bytes(s.to_le_bytes()) & (SLOTS - 1);
        let slot = &self.slots[slot_idx];
        let odd_seq = (s << 1) | 1;
        let even_seq = (s + 1) << 1;

        slot.seq.store(odd_seq, Ordering::Release);
        fence(Ordering::Release);

        let words = event.to_words();
        for (dst, &val) in slot.words.iter().zip(words.iter()) {
            dst.store(val, Ordering::Relaxed);
        }

        slot.seq.store(even_seq, Ordering::Release);
        self.write_seq.store(s + 1, Ordering::Release);
    }

    #[inline]
    fn advance_on_contention(
        &self,
        s: u64,
        head: &mut u64,
        cursor: &mut u64,
        stats: &mut DrainStats,
    ) {
        let cap = SLOTS as u64;
        *head = self.write_seq.load(Ordering::Acquire);
        if head.saturating_sub(s) > cap {
            let jump = *head - cap;
            stats.overwritten_missed = stats.overwritten_missed.saturating_add(jump - s);
            *cursor = jump;
        } else {
            stats.overwritten_missed = stats.overwritten_missed.saturating_add(1);
            *cursor = s + 1;
        }
    }

    /// Non-destructively drain up to `max_events` events matching `filter`
    /// starting from caller-owned monotonic `*cursor`, invoking `on_event` for
    /// each matching [`ProbeEvent`].
    ///
    /// Advances `*cursor` past every inspected or overwritten slot and reports
    /// exact `overwritten_missed` count if the writer lapped `*cursor`.
    pub fn drain_filtered_with(
        &self,
        cursor: &mut u64,
        filter: TraceScope,
        max_events: usize,
        mut on_event: impl FnMut(ProbeEvent),
    ) -> DrainStats {
        const {
            assert!(SLOTS > 0 && SLOTS.is_power_of_two());
        }
        if max_events == 0 {
            return DrainStats::default();
        }

        let mut head = self.write_seq.load(Ordering::Acquire);
        let mut stats = DrainStats::default();

        if head <= *cursor {
            return stats;
        }

        let cap = SLOTS as u64;
        if head - *cursor > cap {
            let new_cursor = head - cap;
            stats.overwritten_missed = stats.overwritten_missed.saturating_add(new_cursor - *cursor);
            *cursor = new_cursor;
        }

        while *cursor < head && stats.read < max_events {
            let s = *cursor;
            let slot_idx = usize::from_le_bytes(s.to_le_bytes()) & (SLOTS - 1);
            let slot = &self.slots[slot_idx];
            let expected_even = (s + 1) << 1;

            let s1 = slot.seq.load(Ordering::Acquire);
            if s1 != expected_even {
                self.advance_on_contention(s, &mut head, cursor, &mut stats);
                continue;
            }

            let mut words = [0u64; 8];
            for (dst, src) in words.iter_mut().zip(slot.words.iter()) {
                *dst = src.load(Ordering::Relaxed);
            }

            fence(Ordering::Acquire);
            let s2 = slot.seq.load(Ordering::Relaxed);
            if s2 != expected_even {
                self.advance_on_contention(s, &mut head, cursor, &mut stats);
                continue;
            }

            *cursor = s + 1;
            let event = ProbeEvent::from_words(words);
            if event.matches_scope(filter) {
                on_event(event);
                stats.read += 1;
            }
        }

        stats
    }

    /// Non-destructively drain up to `out.len()` events matching `filter`
    /// starting from caller-owned monotonic `*cursor`.
    ///
    /// Advances `*cursor` past every inspected or overwritten slot and reports
    /// exact `overwritten_missed` count if the writer lapped `*cursor`.
    pub fn drain_filtered(
        &self,
        cursor: &mut u64,
        filter: TraceScope,
        out: &mut [ProbeEvent],
    ) -> DrainStats {
        let mut idx = 0usize;
        self.drain_filtered_with(cursor, filter, out.len(), |event| {
            out[idx] = event;
            idx += 1;
        })
    }

    /// Convenience wrapper draining all events (`TraceScope::System`).
    #[inline]
    pub fn drain_all(&self, cursor: &mut u64, out: &mut [ProbeEvent]) -> DrainStats {
        self.drain_filtered(cursor, TraceScope::System, out)
    }
}
