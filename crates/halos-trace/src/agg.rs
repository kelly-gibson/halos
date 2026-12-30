//! Classic DTrace-style `#![no_std]`, `#![forbid(unsafe_code)]`,
//! fixed-capacity [`AggregationTableV2`] with multi-dimensional 128-bit
//! [`AggKey`] (`Count`, `ScalarStats`, 64-bucket log2 `QuantizeLog2`, and
//! linear `LquantizeLinear`) histograms (`HTRACE-SPEC-v0_6_0.md §5.3`,
//! `ARCH-QA-LOG QA-019, QA-031, QA-033`).
//!
//! Legacy v0.5.0 single-key v1 aggregation types are permanently deleted.

/// Number of log2 `quantize` / linear `lquantize` histogram buckets per entry.
pub const QUANTIZE_BUCKETS: usize = 64;

/// Map a `u64` sample value into its 64-bucket `DTrace` `quantize` log2 bucket index:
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

// ── v0.6.0 Multi-Dimensional AggregationTableV2 (`HTRACE-SPEC §5.3`, `QA-019 §1–§2`) ──

use core::num::NonZeroU64;

/// Maximum distinct `(agg_id, AggKey)` entries retained per [`AggregationTableV2`]
/// (`HTRACE-SPEC §5.3`).
pub const MAX_AGG_ENTRIES: usize = 128;

/// Maximum linear histogram interior step count (`1 <= levels <= 62`; bucket 0 is
/// underflow `< base` and bucket `1 + levels` is overflow `>= base + levels * step`).
pub const MAX_LQUANTIZE_LEVELS: u16 = 62;

/// Fixed little-endian byte size of an encoded [`AggEntryV2`] summary header (`80` B,
/// `HTRACE-SPEC §5.3`).
pub const AGG_V2_SUMMARY_WIRE_SIZE: usize = 80;

/// Fixed little-endian byte size of a full [`AggEntryV2`] wire record
/// (`80 + 64 * 8 = 592` B, `HTRACE-SPEC §5.3`).
pub const AGG_V2_FULL_WIRE_SIZE: usize = AGG_V2_SUMMARY_WIRE_SIZE + QUANTIZE_BUCKETS * 8;

/// Lossless 128-bit two-dimensional aggregation key (`HTRACE-SPEC §5.2`,
/// `SENTINELPROC-CONTRACT §4.1`). 1-D aggregations set `k1 = 0`.
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct AggKey {
    pub k0: u64,
    pub k1: u64,
}

impl AggKey {
    /// Construct a 2-D [`AggKey`].
    #[inline]
    pub const fn new(k0: u64, k1: u64) -> Self {
        Self { k0, k1 }
    }

    /// Construct a 1-D [`AggKey`] (`k1 = 0`).
    #[inline]
    pub const fn one_d(k0: u64) -> Self {
        Self { k0, k1: 0 }
    }
}

/// Aggregation kind discriminant (`HTRACE-SPEC §5.3`, `ARCH-QA-LOG QA-019 §2`).
#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum AggKind {
    Count = 1,
    ScalarStats = 2,
    QuantizeLog2 = 3,
    LquantizeLinear = 4,
}

impl AggKind {
    /// Decode a raw `u8` discriminant (`1..=4`) into an [`AggKind`].
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Count),
            2 => Some(Self::ScalarStats),
            3 => Some(Self::QuantizeLog2),
            4 => Some(Self::LquantizeLinear),
            _ => None,
        }
    }
}

/// Map a `u64` sample value into its 64-bucket `DTrace` `lquantize` linear bucket
/// index (`HTRACE-SPEC §5.3`):
/// - Bucket `0` (underflow): `value < base`
/// - Bucket `1 + b` (`0 <= b < levels`): `base + b * step <= value < base + (b + 1) * step`
/// - Bucket `1 + levels` (overflow): `value >= base + levels * step`
///
/// Overflow-safe even when `base + levels * step` exceeds `u64::MAX`.
#[inline]
pub const fn lquantize_bucket(value: u64, base: u64, step: NonZeroU64, levels: u16) -> usize {
    if value < base {
        0
    } else {
        let diff = value - base;
        let b = diff / step.get();
        let lv = levels as u64;
        if b >= lv {
            (1 + levels) as usize
        } else {
            usize::from_le_bytes((1 + b).to_le_bytes())
        }
    }
}

/// Canonical v0.6.0 keyed entry inside [`AggregationTableV2`] (`HTRACE-SPEC §5.3`,
/// `ARCH-QA-LOG QA-019 §2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct AggEntryV2 {
    pub agg_id: u16,
    pub agg_kind: AggKind,
    pub lq_levels: u16,
    pub key: AggKey,
    pub lq_base: u64,
    pub lq_step: u64,
    pub count: u64,
    pub sum: u64,
    pub min: u64,
    pub max: u64,
    pub buckets: [u64; QUANTIZE_BUCKETS],
}

impl AggEntryV2 {
    /// Create a fresh empty entry for `(agg_id, agg_kind, key)`.
    #[inline]
    pub const fn new(agg_id: u16, agg_kind: AggKind, key: AggKey) -> Self {
        Self {
            agg_id,
            agg_kind,
            lq_levels: 0,
            key,
            lq_base: 0,
            lq_step: 0,
            count: 0,
            sum: 0,
            min: 0,
            max: 0,
            buckets: [0u64; QUANTIZE_BUCKETS],
        }
    }

    /// Create a fresh empty `LquantizeLinear` entry (`1 <= levels <= 62`, `step > 0`).
    #[inline]
    pub const fn new_lquantize(
        agg_id: u16,
        key: AggKey,
        base: u64,
        step: NonZeroU64,
        levels: u16,
    ) -> Option<Self> {
        if levels == 0 || levels > MAX_LQUANTIZE_LEVELS {
            return None;
        }
        Some(Self {
            agg_id,
            agg_kind: AggKind::LquantizeLinear,
            lq_levels: levels,
            key,
            lq_base: base,
            lq_step: step.get(),
            count: 0,
            sum: 0,
            min: 0,
            max: 0,
            buckets: [0u64; QUANTIZE_BUCKETS],
        })
    }

    /// Integer mean (`sum / count`), or `0` when empty.
    #[inline]
    pub const fn mean(&self) -> u64 {
        match self.sum.checked_div(self.count) {
            Some(v) => v,
            None => 0,
        }
    }

    /// Record a `Count` delta (`QA-019 §2`).
    #[inline]
    pub fn record_count(&mut self, delta: u64) {
        self.count = self.count.saturating_add(delta);
        self.sum = self.count;
        self.min = u64::from(self.count != 0);
        self.max = self.count;
    }

    /// Record a scalar sample (`count, sum, min, max`; `buckets` remain all `0`).
    #[inline]
    pub fn record_scalar(&mut self, value: u64) {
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
    }

    /// Record a log2 `quantize` sample (`count, sum, min, max` + 64-bucket log2 histogram).
    #[inline]
    pub fn record_quantize(&mut self, value: u64) {
        self.record_scalar(value);
        let b = quantize_bucket(value);
        self.buckets[b] = self.buckets[b].saturating_add(1);
    }

    /// Record a linear `lquantize` sample.
    #[inline]
    pub fn record_lquantize(&mut self, value: u64) {
        if let Some(step) = NonZeroU64::new(self.lq_step)
            && self.lq_levels >= 1
            && self.lq_levels <= MAX_LQUANTIZE_LEVELS
        {
            self.record_scalar(value);
            let b = lquantize_bucket(value, self.lq_base, step, self.lq_levels);
            self.buckets[b] = self.buckets[b].saturating_add(1);
        }
    }

    /// Check whether `other` has compatible `agg_kind` and `lquantize` parameters.
    #[inline]
    pub const fn is_compatible_with(&self, other: &Self) -> bool {
        self.agg_kind as u8 == other.agg_kind as u8
            && self.lq_levels == other.lq_levels
            && self.lq_base == other.lq_base
            && self.lq_step == other.lq_step
    }

    /// Merge `other` into `self` iff compatible (`QA-019 §2`), returning `true` on merge
    /// or `false` on kind/parameter conflict without mutating `self`.
    pub fn merge(&mut self, other: &Self) -> bool {
        if !self.is_compatible_with(other) {
            return false;
        }
        if other.count == 0 {
            return true;
        }
        if self.agg_kind == AggKind::Count {
            self.record_count(other.count);
            return true;
        }
        if self.count == 0 {
            self.count = other.count;
            self.sum = other.sum;
            self.min = other.min;
            self.max = other.max;
            self.buckets = other.buckets;
            return true;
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
        true
    }

    /// Encode the canonical 80-byte little-endian summary header (`HTRACE-SPEC §5.3`).
    pub fn encode_summary(&self, dst: &mut [u8]) -> Option<usize> {
        if dst.len() < AGG_V2_SUMMARY_WIRE_SIZE {
            return None;
        }
        dst[0x00..0x02].copy_from_slice(&self.agg_id.to_le_bytes());
        dst[0x02] = self.agg_kind as u8;
        dst[0x03] = 0; // reserved0
        dst[0x04..0x06].copy_from_slice(&self.lq_levels.to_le_bytes());
        dst[0x06..0x08].copy_from_slice(&0u16.to_le_bytes()); // reserved1
        dst[0x08..0x10].copy_from_slice(&self.key.k0.to_le_bytes());
        dst[0x10..0x18].copy_from_slice(&self.key.k1.to_le_bytes());
        dst[0x18..0x20].copy_from_slice(&self.lq_base.to_le_bytes());
        dst[0x20..0x28].copy_from_slice(&self.lq_step.to_le_bytes());
        dst[0x28..0x30].copy_from_slice(&self.count.to_le_bytes());
        dst[0x30..0x38].copy_from_slice(&self.sum.to_le_bytes());
        dst[0x38..0x40].copy_from_slice(&self.min.to_le_bytes());
        dst[0x40..0x48].copy_from_slice(&self.max.to_le_bytes());
        dst[0x48..0x50].copy_from_slice(&0u64.to_le_bytes()); // reserved2
        Some(AGG_V2_SUMMARY_WIRE_SIZE)
    }

    /// Decode an 80-byte little-endian summary header fail-closed (`HTRACE-SPEC §5.3`,
    /// `QA-019 §2`).
    pub fn decode_summary(src: &[u8]) -> Option<Self> {
        if src.len() < AGG_V2_SUMMARY_WIRE_SIZE {
            return None;
        }
        let read_u16 = |off: usize| -> u16 { u16::from_le_bytes([src[off], src[off + 1]]) };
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

        let agg_id = read_u16(0x00);
        let agg_kind = AggKind::from_u8(src[0x02])?;
        let reserved0 = src[0x03];
        let lq_levels = read_u16(0x04);
        let reserved1 = read_u16(0x06);
        let key_0 = read_u64(0x08);
        let key_1 = read_u64(0x10);
        let lq_base = read_u64(0x18);
        let lq_step = read_u64(0x20);
        let count = read_u64(0x28);
        let sum = read_u64(0x30);
        let min = read_u64(0x38);
        let max = read_u64(0x40);
        let reserved2 = read_u64(0x48);

        if reserved0 != 0 || reserved1 != 0 || reserved2 != 0 {
            return None;
        }

        match agg_kind {
            AggKind::LquantizeLinear => {
                if lq_levels == 0 || lq_levels > MAX_LQUANTIZE_LEVELS || lq_step == 0 {
                    return None;
                }
            }
            AggKind::Count | AggKind::ScalarStats | AggKind::QuantizeLog2 => {
                if lq_levels != 0 || lq_base != 0 || lq_step != 0 {
                    return None;
                }
            }
        }

        if count == 0 {
            if sum != 0 || min != 0 || max != 0 {
                return None;
            }
        } else if agg_kind == AggKind::Count {
            if sum != count || min != 1 || max != count {
                return None;
            }
        } else {
            if min > max || sum < max {
                return None;
            }
            if count == 1 && (min != max || sum != min) {
                return None;
            }
        }

        Some(Self {
            agg_id,
            agg_kind,
            lq_levels,
            key: AggKey { k0: key_0, k1: key_1 },
            lq_base,
            lq_step,
            count,
            sum,
            min,
            max,
            buckets: [0u64; QUANTIZE_BUCKETS],
        })
    }

    /// Encode the canonical 592-byte full entry (`80 B` header + `64 × u64` LE buckets).
    pub fn encode_full(&self, dst: &mut [u8]) -> Option<usize> {
        if dst.len() < AGG_V2_FULL_WIRE_SIZE {
            return None;
        }
        self.encode_summary(dst)?;
        for (i, &b) in self.buckets.iter().enumerate() {
            let off = AGG_V2_SUMMARY_WIRE_SIZE + i * 8;
            dst[off..off + 8].copy_from_slice(&b.to_le_bytes());
        }
        Some(AGG_V2_FULL_WIRE_SIZE)
    }

    /// Decode a canonical 592-byte full entry fail-closed (`HTRACE-SPEC §5.3`, `QA-019 §2`):
    /// validates `sum(buckets) == 0` for `Count`/`ScalarStats`, `sum(buckets) == count` +
    /// exact min/max bucket occupancy for `QuantizeLog2`/`LquantizeLinear`, and zero trailing
    /// buckets `(2 + lq_levels)..64` for `LquantizeLinear`.
    pub fn decode_full(src: &[u8]) -> Option<Self> {
        if src.len() < AGG_V2_FULL_WIRE_SIZE {
            return None;
        }
        let mut entry = Self::decode_summary(src)?;
        let mut bucket_sum = 0u64;
        for (i, b) in entry.buckets.iter_mut().enumerate() {
            let off = AGG_V2_SUMMARY_WIRE_SIZE + i * 8;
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

        match entry.agg_kind {
            AggKind::Count | AggKind::ScalarStats => {
                if bucket_sum != 0 {
                    return None;
                }
            }
            AggKind::QuantizeLog2 => {
                if bucket_sum != entry.count {
                    return None;
                }
                if entry.count > 0 {
                    let min_b = quantize_bucket(entry.min);
                    let max_b = quantize_bucket(entry.max);
                    if entry.buckets[min_b] == 0 || entry.buckets[max_b] == 0 {
                        return None;
                    }
                    for (i, &cnt) in entry.buckets.iter().enumerate() {
                        if cnt > 0 && (i < min_b || i > max_b) {
                            return None;
                        }
                    }
                }
            }
            AggKind::LquantizeLinear => {
                if bucket_sum != entry.count {
                    return None;
                }
                let used_buckets = (2 + entry.lq_levels) as usize;
                for &trailing in &entry.buckets[used_buckets..] {
                    if trailing != 0 {
                        return None;
                    }
                }
                if entry.count > 0 {
                    let step = NonZeroU64::new(entry.lq_step)?;
                    let min_b = lquantize_bucket(entry.min, entry.lq_base, step, entry.lq_levels);
                    let max_b = lquantize_bucket(entry.max, entry.lq_base, step, entry.lq_levels);
                    if entry.buckets[min_b] == 0 || entry.buckets[max_b] == 0 {
                        return None;
                    }
                    for (i, &cnt) in entry.buckets.iter().enumerate() {
                        if cnt > 0 && (i < min_b || i > max_b) {
                            return None;
                        }
                    }
                }
            }
        }
        Some(entry)
    }
}

/// Fixed-capacity (`MAX_AGG_ENTRIES = 128`) backing storage partitioned into 8
/// 16-entry banks (`~9.3 KiB` each) so compile-time initialization never
/// constructs a single `> 16 KiB` array expression on the stack.
#[derive(Clone, Eq, PartialEq, Debug)]
struct AggEntryStorage {
    b0: [Option<AggEntryV2>; 16],
    b1: [Option<AggEntryV2>; 16],
    b2: [Option<AggEntryV2>; 16],
    b3: [Option<AggEntryV2>; 16],
    b4: [Option<AggEntryV2>; 16],
    b5: [Option<AggEntryV2>; 16],
    b6: [Option<AggEntryV2>; 16],
    b7: [Option<AggEntryV2>; 16],
}

impl AggEntryStorage {
    const EMPTY: Self = Self {
        b0: [None; 16],
        b1: [None; 16],
        b2: [None; 16],
        b3: [None; 16],
        b4: [None; 16],
        b5: [None; 16],
        b6: [None; 16],
        b7: [None; 16],
    };

    #[inline]
    fn banks(&self) -> [&[Option<AggEntryV2>; 16]; 8] {
        [
            &self.b0, &self.b1, &self.b2, &self.b3, &self.b4, &self.b5, &self.b6, &self.b7,
        ]
    }

    #[inline]
    fn iter(&self) -> impl Iterator<Item = &Option<AggEntryV2>> {
        self.banks().into_iter().flat_map(|bank| bank.iter())
    }

    #[inline]
    fn slot_mut(&mut self, idx: usize) -> &mut Option<AggEntryV2> {
        let off = idx & 15;
        match idx >> 4 {
            0 => &mut self.b0[off],
            1 => &mut self.b1[off],
            2 => &mut self.b2[off],
            3 => &mut self.b3[off],
            4 => &mut self.b4[off],
            5 => &mut self.b5[off],
            6 => &mut self.b6[off],
            _ => &mut self.b7[off],
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.b0.fill(None);
        self.b1.fill(None);
        self.b2.fill(None);
        self.b3.fill(None);
        self.b4.fill(None);
        self.b5.fill(None);
        self.b6.fill(None);
        self.b7.fill(None);
    }
}

/// Fixed-capacity (`MAX_AGG_ENTRIES = 128`) multi-dimensional `DTrace` aggregation
/// table supporting `Count`, `ScalarStats`, log2 `QuantizeLog2`, and linear
/// `LquantizeLinear` keyed by `(agg_id, AggKey)` (`HTRACE-SPEC §5.3`, `QA-019`).
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct AggregationTableV2 {
    entries: AggEntryStorage,
    len: usize,
    dropped_keys: u64,
}

impl Default for AggregationTableV2 {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl AggregationTableV2 {
    /// Constant empty [`AggregationTableV2`] suitable for zero-stack `.bss` static initialization.
    pub const EMPTY: Self = Self {
        entries: AggEntryStorage::EMPTY,
        len: 0,
        dropped_keys: 0,
    };

    /// Construct an empty [`AggregationTableV2`].
    #[inline]
    pub const fn new() -> Self {
        Self::EMPTY
    }

    /// Maximum distinct `(agg_id, AggKey)` entries held by this table.
    #[inline]
    pub const fn capacity() -> usize {
        MAX_AGG_ENTRIES
    }

    /// Number of currently occupied distinct `(agg_id, AggKey)` entries.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no entries have been recorded.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Cumulative number of emissions dropped due to table capacity or kind/parameter conflicts.
    #[inline]
    pub const fn dropped_keys(&self) -> u64 {
        self.dropped_keys
    }

    fn find_or_insert_slot(&mut self, agg_id: u16, key: AggKey) -> Result<(usize, bool), ()> {
        let mut free_idx = None;
        for (idx, slot) in self.entries.iter().enumerate() {
            match slot {
                Some(entry) if entry.agg_id == agg_id && entry.key == key => {
                    return Ok((idx, true));
                }
                None if free_idx.is_none() => {
                    free_idx = Some(idx);
                }
                _ => {}
            }
        }
        match free_idx {
            Some(idx) => Ok((idx, false)),
            None => Err(()),
        }
    }

    /// Record a `Count` emission for `(agg_id, key)`.
    pub fn record_count(&mut self, agg_id: u16, key: AggKey, delta: u64) -> bool {
        let Ok((idx, exists)) = self.find_or_insert_slot(agg_id, key) else {
            self.dropped_keys = self.dropped_keys.saturating_add(1);
            return false;
        };
        if exists {
            let Some(entry) = self.entries.slot_mut(idx).as_mut() else {
                unreachable!("existing slot must be occupied");
            };
            if entry.agg_kind != AggKind::Count {
                self.dropped_keys = self.dropped_keys.saturating_add(1);
                return false;
            }
            entry.record_count(delta);
            true
        } else {
            let mut entry = AggEntryV2::new(agg_id, AggKind::Count, key);
            entry.record_count(delta);
            *self.entries.slot_mut(idx) = Some(entry);
            self.len += 1;
            true
        }
    }

    /// Record a `ScalarStats` emission for `(agg_id, key)`.
    pub fn record_scalar(&mut self, agg_id: u16, key: AggKey, value: u64) -> bool {
        let Ok((idx, exists)) = self.find_or_insert_slot(agg_id, key) else {
            self.dropped_keys = self.dropped_keys.saturating_add(1);
            return false;
        };
        if exists {
            let Some(entry) = self.entries.slot_mut(idx).as_mut() else {
                unreachable!("existing slot must be occupied");
            };
            if entry.agg_kind != AggKind::ScalarStats {
                self.dropped_keys = self.dropped_keys.saturating_add(1);
                return false;
            }
            entry.record_scalar(value);
            true
        } else {
            let mut entry = AggEntryV2::new(agg_id, AggKind::ScalarStats, key);
            entry.record_scalar(value);
            *self.entries.slot_mut(idx) = Some(entry);
            self.len += 1;
            true
        }
    }

    /// Record a log2 `QuantizeLog2` sample for `(agg_id, key)`.
    pub fn record_quantize(&mut self, agg_id: u16, key: AggKey, value: u64) -> bool {
        let Ok((idx, exists)) = self.find_or_insert_slot(agg_id, key) else {
            self.dropped_keys = self.dropped_keys.saturating_add(1);
            return false;
        };
        if exists {
            let Some(entry) = self.entries.slot_mut(idx).as_mut() else {
                unreachable!("existing slot must be occupied");
            };
            if entry.agg_kind != AggKind::QuantizeLog2 {
                self.dropped_keys = self.dropped_keys.saturating_add(1);
                return false;
            }
            entry.record_quantize(value);
            true
        } else {
            let mut entry = AggEntryV2::new(agg_id, AggKind::QuantizeLog2, key);
            entry.record_quantize(value);
            *self.entries.slot_mut(idx) = Some(entry);
            self.len += 1;
            true
        }
    }

    /// Record a linear `LquantizeLinear` sample for `(agg_id, key)` with `1 <= levels <= 62`.
    pub fn record_lquantize(
        &mut self,
        agg_id: u16,
        key: AggKey,
        value: u64,
        base: u64,
        step: NonZeroU64,
        levels: u16,
    ) -> bool {
        if levels == 0 || levels > MAX_LQUANTIZE_LEVELS {
            self.dropped_keys = self.dropped_keys.saturating_add(1);
            return false;
        }
        let Ok((idx, exists)) = self.find_or_insert_slot(agg_id, key) else {
            self.dropped_keys = self.dropped_keys.saturating_add(1);
            return false;
        };
        if exists {
            let Some(entry) = self.entries.slot_mut(idx).as_mut() else {
                unreachable!("existing slot must be occupied");
            };
            if entry.agg_kind != AggKind::LquantizeLinear
                || entry.lq_base != base
                || entry.lq_step != step.get()
                || entry.lq_levels != levels
            {
                self.dropped_keys = self.dropped_keys.saturating_add(1);
                return false;
            }
            entry.record_lquantize(value);
            true
        } else {
            let Some(mut entry) = AggEntryV2::new_lquantize(agg_id, key, base, step, levels) else {
                self.dropped_keys = self.dropped_keys.saturating_add(1);
                return false;
            };
            entry.record_lquantize(value);
            *self.entries.slot_mut(idx) = Some(entry);
            self.len += 1;
            true
        }
    }

    /// Look up the [`AggEntryV2`] for `(agg_id, key)`.
    pub fn get(&self, agg_id: u16, key: AggKey) -> Option<&AggEntryV2> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.agg_id == agg_id && entry.key == key)
    }

    /// Deterministically merge every entry from `other` into `self`.
    pub fn merge(&mut self, other: &Self) {
        self.dropped_keys = self.dropped_keys.saturating_add(other.dropped_keys);
        for other_entry in other.entries.iter().flatten() {
            match self.find_or_insert_slot(other_entry.agg_id, other_entry.key) {
                Ok((idx, true)) => {
                    let Some(entry) = self.entries.slot_mut(idx).as_mut() else {
                        unreachable!("existing slot must be occupied");
                    };
                    if !entry.merge(other_entry) {
                        self.dropped_keys = self.dropped_keys.saturating_add(1);
                    }
                }
                Ok((idx, false)) => {
                    *self.entries.slot_mut(idx) = Some(*other_entry);
                    self.len += 1;
                }
                Err(()) => {
                    self.dropped_keys = self.dropped_keys.saturating_add(other_entry.count.max(1));
                }
            }
        }
    }

    /// Clear all entries and reset the drop counter in place (zero large stack copy).
    #[inline]
    pub fn reset(&mut self) {
        self.entries.clear();
        self.len = 0;
        self.dropped_keys = 0;
    }

    /// Iterate over all active [`AggEntryV2`] records in deterministic slot order.
    pub fn iter(&self) -> impl Iterator<Item = &AggEntryV2> {
        self.entries.iter().flatten()
    }
}
