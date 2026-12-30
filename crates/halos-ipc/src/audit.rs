//! Bounded, zero-allocation overwriting audit ring buffer.
//!
//! Backs kernel [`halos_abi::TraceRecord`] and auditable replay logs
//! (`SENTINEL-SPEC v0.5.0 §4.4, §8`).
//!
//! Design properties:
//! - Compile-time enforced power-of-two non-zero capacity (`CAP > 0 && CAP.is_power_of_two()`).
//! - Power-of-two bitmask wrap-around (`& (CAP - 1)`) without division or modulo.
//! - Hardened `u64` monotonic counters (`total_logged`, `dropped_count`) with
//!   no `u64 as usize` truncation hazards.
//! - Deterministic oldest-to-newest inspection (`get_oldest`) and draining
//!   (`drain_oldest`).

/// Fixed-capacity overwriting ring buffer of `CAP` entries.
///
/// `CAP` MUST be a non-zero power of two; violating this fails at compile time
/// when [`AuditRing::new`] is evaluated.
#[derive(Clone, Debug)]
pub struct AuditRing<T, const CAP: usize> {
    buf: [Option<T>; CAP],
    head: usize,
    len: usize,
    total_logged: u64,
    dropped: u64,
}

impl<T, const CAP: usize> Default for AuditRing<T, CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const CAP: usize> AuditRing<T, CAP> {
    const VALID_CAP: () = assert!(
        CAP > 0 && CAP.is_power_of_two(),
        "AuditRing CAP must be a non-zero power of two"
    );

    const MASK: usize = CAP - 1;

    /// Construct an empty [`AuditRing`] in a `const` context.
    ///
    /// Fails to compile if `CAP == 0` or `!CAP.is_power_of_two()`.
    #[inline]
    pub const fn new() -> Self {
        let () = Self::VALID_CAP;
        Self {
            buf: [const { None }; CAP],
            head: 0,
            len: 0,
            total_logged: 0,
            dropped: 0,
        }
    }

    /// Static slot capacity of this ring.
    #[inline]
    pub const fn capacity() -> usize {
        let () = Self::VALID_CAP;
        CAP
    }

    /// Append `item` to the ring, overwriting the oldest resident entry if full.
    pub fn push(&mut self, item: T) {
        if self.len == CAP {
            self.buf[self.head] = Some(item);
            self.head = (self.head + 1) & Self::MASK;
            self.dropped = self.dropped.saturating_add(1);
        } else {
            let tail = (self.head + self.len) & Self::MASK;
            self.buf[tail] = Some(item);
            self.len += 1;
        }
        self.total_logged = self.total_logged.saturating_add(1);
    }

    /// Total number of items ever pushed into this ring (including overwritten
    /// and drained items).
    #[inline]
    pub const fn total_logged(&self) -> u64 {
        self.total_logged
    }

    /// Total number of resident items overwritten due to ring wrap-around.
    #[inline]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped
    }

    /// Number of items currently resident in the ring (`0..=CAP`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no items are currently resident.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns a reference to the `index`-th oldest resident item
    /// (`index == 0` is the oldest; `index == self.len() - 1` is the newest).
    #[inline]
    pub fn get_oldest(&self, index: usize) -> Option<&T> {
        if index >= self.len {
            return None;
        }
        let slot = (self.head + index) & Self::MASK;
        self.buf[slot].as_ref()
    }

    /// Returns a reference to the most recently pushed resident item.
    #[inline]
    pub fn latest(&self) -> Option<&T> {
        if self.len == 0 {
            return None;
        }
        let slot = (self.head + self.len - 1) & Self::MASK;
        self.buf[slot].as_ref()
    }

    /// Drain up to `out.len()` resident items from oldest to newest into `out`,
    /// returning the exact number of items written.
    ///
    /// Preserves `total_logged()` and `dropped_count()` monotonic history.
    pub fn drain_oldest(&mut self, out: &mut [T]) -> usize {
        let count = self.len.min(out.len());
        let mut written = 0usize;
        while written < count {
            if let Some(item) = self.buf[self.head].take() {
                out[written] = item;
                written += 1;
            }
            self.head = (self.head + 1) & Self::MASK;
            self.len -= 1;
        }
        written
    }

    /// Non-destructively copy up to `out.len()` resident items from oldest to
    /// newest into `out`, returning the number of items copied.
    pub fn snapshot_oldest(&self, out: &mut [T]) -> usize
    where
        T: Copy,
    {
        let count = self.len.min(out.len());
        let mut copied = 0usize;
        while copied < count {
            if let Some(item) = self.get_oldest(copied) {
                out[copied] = *item;
                copied += 1;
            } else {
                break;
            }
        }
        copied
    }

    /// Clear all resident entries while preserving monotonic counters.
    pub fn clear(&mut self) {
        while self.len > 0 {
            self.buf[self.head] = None;
            self.head = (self.head + 1) & Self::MASK;
            self.len -= 1;
        }
        self.head = 0;
    }

    /// Internal structural self-check used by the kernel invariant auditor.
    pub(crate) fn is_structurally_valid(&self) -> bool {
        if self.len > CAP || self.head >= CAP || self.dropped > self.total_logged {
            return false;
        }
        let mut occupied = 0usize;
        for slot in &self.buf {
            if slot.is_some() {
                occupied += 1;
            }
        }
        if occupied != self.len {
            return false;
        }
        for i in 0..self.len {
            let idx = (self.head + i) & Self::MASK;
            if self.buf[idx].is_none() {
                return false;
            }
        }
        true
    }
}
