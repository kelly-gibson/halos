//! Classic DTrace-style `#![no_std]`, `#![forbid(unsafe_code)]`,
//! fixed-capacity [`AggregationTable`] with 64-bucket power-of-2 log2
//! `quantize` histograms.
//!
//! Designed for Ring-3 `trace-svc` and host `halos-trace-replay` to aggregate
//! drained [`crate::ProbeEvent`] streams with zero heap allocation.

/// Maximum distinct aggregation keys retained per [`AggregationTable`].
pub const MAX_AGG_KEYS: usize = 32;

/// Number of log2 `quantize` histogram buckets per aggregation key.
pub const QUANTIZE_BUCKETS: usize = 64;

/// Fixed little-endian byte size of an encoded summary record (`key, count, sum, min, max`).
pub const AGG_SUMMARY_WIRE_SIZE: usize = 40;

/// Fixed little-endian byte size of a full [`AggEntry`] wire record (`40 + 64 * 8 = 552`).
pub const AGG_ENTRY_WIRE_SIZE: usize = AGG_SUMMARY_WIRE_SIZE + QUANTIZE_BUCKETS * 8;

/// Map a `u64` sample value into its 64-bucket DTrace `quantize` log2 bucket index:
/// - Bucket `0`: `value == 0`
/// - Bucket `k` (`1..=62`): `2^(k-1) <= value < 2^k`
/// - Bucket `63`: `value >= 2^62` (saturates up through `u64::MAX`)
#[inline]
pub const fn quantize_bucket(value: u64) -> usize {
    if value == 0 {
        0
    } else {
        let idx = (64 - value.leading_zeros()) as usize;
        if idx >= QUANTIZE_BUCKETS {
            QUANTIZE_BUCKETS - 1
        } else {
            idx
        }
    }
}

/// Return the inclusive `(lo, hi)` value range represented by `quantize` bucket `idx`.
///
/// Returns `None` if `idx >= QUANTIZE_BUCKETS`.
#[inline]
pub const fn quantize_bucket_bounds(idx: usize) -> Option<(u64, u64)> {
    if idx >= QUANTIZE_BUCKETS {
        None
    } else if idx == 0 {
        Some((0, 0))
    } else if idx == QUANTIZE_BUCKETS - 1 {
        Some((1u64 << (idx - 1), u64::MAX))
    } else {
        Some((1u64 << (idx - 1), (1u64 << idx) - 1))
    }
}

/// Per-key scalar summary + 64-bucket log2 `quantize` histogram.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct AggStats {
    pub count: u64,
    pub sum: u64,
    pub min: u64,
    pub max: u64,
    pub buckets: [u64; QUANTIZE_BUCKETS],
}

impl Default for AggStats {
    fn default() -> Self {
        Self::new()
    }
}

impl AggStats {
    /// Construct empty statistics with zero recorded samples.
    #[inline]
    pub const fn new() -> Self {
        Self {
            count: 0,
            sum: 0,
            min: 0,
            max: 0,
            buckets: [0u64; QUANTIZE_BUCKETS],
        }
    }

    /// Record a single sample value into count/sum/min/max and `quantize` buckets.
    #[inline]
    pub fn record(&mut self, value: u64) {
        if self.count == 0 {
            self.min = value;
            self.max = value;
        } else {
            if value < self.min {
                self.min = value;
            }
            if value > self.max {
                self.max = value;
            }
        }
        self.count = self.count.saturating_add(1);
        self.sum = self.sum.saturating_add(value);
        let b = quantize_bucket(value);
        self.buckets[b] = self.buckets[b].saturating_add(1);
    }

    /// Integer mean (`sum / count`), or `0` when empty.
    #[inline]
    pub const fn mean(&self) -> u64 {
        match self.sum.checked_div(self.count) {
            Some(v) => v,
            None => 0,
        }
    }

    /// Deterministically merge `other` into `self` (associative & commutative).
    pub fn merge(&mut self, other: &Self) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            *self = *other;
            return;
        }
        self.count = self.count.saturating_add(other.count);
        self.sum = self.sum.saturating_add(other.sum);
        if other.min < self.min {
            self.min = other.min;
        }
        if other.max > self.max {
            self.max = other.max;
        }
        for (dst, &src) in self.buckets.iter_mut().zip(other.buckets.iter()) {
            *dst = dst.saturating_add(src);
        }
    }

    /// Clear all counters and histogram buckets.
    #[inline]
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

/// Keyed entry inside an [`AggregationTable`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct AggEntry {
    pub key: u64,
    pub stats: AggStats,
}

impl AggEntry {
    /// Encode compact 40-byte scalar summary (`key, count, sum, min, max`) in little-endian.
    pub fn encode_summary(&self, dst: &mut [u8]) -> Option<usize> {
        if dst.len() < AGG_SUMMARY_WIRE_SIZE {
            return None;
        }
        dst[0..8].copy_from_slice(&self.key.to_le_bytes());
        dst[8..16].copy_from_slice(&self.stats.count.to_le_bytes());
        dst[16..24].copy_from_slice(&self.stats.sum.to_le_bytes());
        dst[24..32].copy_from_slice(&self.stats.min.to_le_bytes());
        dst[32..40].copy_from_slice(&self.stats.max.to_le_bytes());
        Some(AGG_SUMMARY_WIRE_SIZE)
    }

    /// Decode compact 40-byte scalar summary (with zeroed histogram buckets),
    /// rejecting structurally inconsistent wire records.
    pub fn decode_summary(src: &[u8]) -> Option<Self> {
        if src.len() < AGG_SUMMARY_WIRE_SIZE {
            return None;
        }
        let read_u64 = |off: usize| -> u64 {
            u64::from_le_bytes([
                src[off],
                src[off + 1],
                src[off + 2],
                src[off + 3],
                src[off + 4],
                src[off + 5],
                src[off + 6],
                src[off + 7],
            ])
        };
        let key = read_u64(0);
        let mut stats = AggStats::new();
        stats.count = read_u64(8);
        stats.sum = read_u64(16);
        stats.min = read_u64(24);
        stats.max = read_u64(32);
        if stats.count == 0 {
            if stats.sum != 0 || stats.min != 0 || stats.max != 0 {
                return None;
            }
        } else {
            if stats.min > stats.max || stats.sum < stats.max {
                return None;
            }
            if stats.count == 1 && (stats.min != stats.max || stats.sum != stats.min) {
                return None;
            }
        }
        Some(Self { key, stats })
    }

    /// Encode full 552-byte entry (summary + all 64 `quantize` buckets) in little-endian.
    pub fn encode_full(&self, dst: &mut [u8]) -> Option<usize> {
        if dst.len() < AGG_ENTRY_WIRE_SIZE {
            return None;
        }
        self.encode_summary(dst)?;
        for (i, &b) in self.stats.buckets.iter().enumerate() {
            let off = AGG_SUMMARY_WIRE_SIZE + i * 8;
            dst[off..off + 8].copy_from_slice(&b.to_le_bytes());
        }
        Some(AGG_ENTRY_WIRE_SIZE)
    }

    /// Decode full 552-byte entry (summary + all 64 `quantize` buckets),
    /// enforcing strict count/sum/min/max and histogram bucket invariants.
    pub fn decode_full(src: &[u8]) -> Option<Self> {
        if src.len() < AGG_ENTRY_WIRE_SIZE {
            return None;
        }
        let mut entry = Self::decode_summary(src)?;
        let mut bucket_sum = 0u64;
        for (i, b) in entry.stats.buckets.iter_mut().enumerate() {
            let off = AGG_SUMMARY_WIRE_SIZE + i * 8;
            *b = u64::from_le_bytes([
                src[off],
                src[off + 1],
                src[off + 2],
                src[off + 3],
                src[off + 4],
                src[off + 5],
                src[off + 6],
                src[off + 7],
            ]);
            bucket_sum = bucket_sum.checked_add(*b)?;
        }
        if bucket_sum != entry.stats.count {
            return None;
        }
        if entry.stats.count > 0 {
            let min_b = quantize_bucket(entry.stats.min);
            let max_b = quantize_bucket(entry.stats.max);
            if entry.stats.buckets[min_b] == 0 || entry.stats.buckets[max_b] == 0 {
                return None;
            }
            for (i, &cnt) in entry.stats.buckets.iter().enumerate() {
                if cnt > 0 && (i < min_b || i > max_b) {
                    return None;
                }
            }
        }
        Some(entry)
    }
}

/// Fixed-capacity (`MAX_AGG_KEYS = 32`) DTrace-style aggregation table.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct AggregationTable {
    entries: [Option<AggEntry>; MAX_AGG_KEYS],
    len: usize,
    dropped_keys: u64,
}

impl Default for AggregationTable {
    fn default() -> Self {
        Self::new()
    }
}

impl AggregationTable {
    /// Construct an empty [`AggregationTable`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_AGG_KEYS],
            len: 0,
            dropped_keys: 0,
        }
    }

    /// Maximum number of distinct keys held by this table.
    #[inline]
    pub const fn capacity() -> usize {
        MAX_AGG_KEYS
    }

    /// Number of currently occupied distinct keys.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no keys have been recorded.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of sample updates dropped because the table reached [`MAX_AGG_KEYS`].
    #[inline]
    pub const fn dropped_keys(&self) -> u64 {
        self.dropped_keys
    }

    /// Record `(key, value)` into the table.
    ///
    /// Returns `true` if recorded, or `false` (incrementing `dropped_keys`) if
    /// `key` is new and the table is already at `MAX_AGG_KEYS`.
    pub fn record(&mut self, key: u64, value: u64) -> bool {
        let mut free_idx = None;
        for (idx, slot) in self.entries.iter_mut().enumerate() {
            match slot {
                Some(entry) if entry.key == key => {
                    entry.stats.record(value);
                    return true;
                }
                None if free_idx.is_none() => {
                    free_idx = Some(idx);
                }
                _ => {}
            }
        }
        if let Some(idx) = free_idx {
            let mut stats = AggStats::new();
            stats.record(value);
            self.entries[idx] = Some(AggEntry { key, stats });
            self.len += 1;
            true
        } else {
            self.dropped_keys = self.dropped_keys.saturating_add(1);
            false
        }
    }

    /// Look up accumulated [`AggStats`] for `key`.
    pub fn get(&self, key: u64) -> Option<&AggStats> {
        for entry in self.entries.iter().flatten() {
            if entry.key == key {
                return Some(&entry.stats);
            }
        }
        None
    }

    /// Deterministically merge every entry from `other` into `self`.
    pub fn merge(&mut self, other: &Self) {
        self.dropped_keys = self.dropped_keys.saturating_add(other.dropped_keys);
        for other_entry in other.entries.iter().flatten() {
            let mut merged = false;
            let mut free_idx = None;
            for (idx, slot) in self.entries.iter_mut().enumerate() {
                match slot {
                    Some(entry) if entry.key == other_entry.key => {
                        entry.stats.merge(&other_entry.stats);
                        merged = true;
                        break;
                    }
                    None if free_idx.is_none() => {
                        free_idx = Some(idx);
                    }
                    _ => {}
                }
            }
            if !merged {
                if let Some(idx) = free_idx {
                    self.entries[idx] = Some(*other_entry);
                    self.len += 1;
                } else {
                    self.dropped_keys = self.dropped_keys.saturating_add(other_entry.stats.count);
                }
            }
        }
    }

    /// Reset all entries and drop counters.
    #[inline]
    pub fn reset(&mut self) {
        self.entries = [None; MAX_AGG_KEYS];
        self.len = 0;
        self.dropped_keys = 0;
    }

    /// Iterate over all active [`AggEntry`] records in deterministic slot order.
    pub fn iter(&self) -> impl Iterator<Item = &AggEntry> {
        self.entries.iter().flatten()
    }
}
