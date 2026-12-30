//! Bounded, zero-allocation `#![no_std]` `#![forbid(unsafe_code)]` associative
//! scratch maps (`[ScratchMap<256>; 4]`) for paired DTrace-style entry/exit
//! correlation in `UnitKind::TraceProbe` (`SENTINELPROC-CONTRACT §3.5`,
//! `HTRACE-SPEC §5.2`, `ARCH-QA-LOG QA-019 §1`).

/// Default entry capacity of one [`ScratchMap`].
pub const DEFAULT_SCRATCH_MAP_CAP: usize = 256;

/// Number of per-engine scratch maps owned by `TraceProbeEngine` (`map_id` in `0..=3`).
pub const NUM_SCRATCH_MAPS: usize = 4;

/// Fixed-capacity `u64 -> u64` associative scratch table with deterministic
/// drop accounting and zero heap allocation.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct ScratchMap<const CAP: usize = DEFAULT_SCRATCH_MAP_CAP> {
    entries: [Option<(u64, u64)>; CAP],
    len: usize,
    drops: u64,
}

impl<const CAP: usize> Default for ScratchMap<CAP> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> ScratchMap<CAP> {
    /// Construct an empty [`ScratchMap`].
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: [None; CAP],
            len: 0,
            drops: 0,
        }
    }

    /// Maximum distinct keys this map can hold.
    #[inline]
    pub const fn capacity() -> usize {
        CAP
    }

    /// Number of currently live key-value entries.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when zero entries are stored.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Cumulative number of [`Self::set`] calls dropped because the map was full.
    #[inline]
    pub const fn drops(&self) -> u64 {
        self.drops
    }

    /// Record one capacity-exhaustion drop without mutating stored entries
    /// (used by transactional VM commit for staged full-map `ScratchSet` drops).
    #[inline]
    pub fn record_drop(&mut self) {
        self.drops = self.drops.saturating_add(1);
    }

    /// Look up the value stored for `key`.
    #[inline]
    pub fn get(&self, key: u64) -> Option<u64> {
        for &(k, v) in self.entries.iter().flatten() {
            if k == key {
                return Some(v);
            }
        }
        None
    }

    /// Returns `true` if `key` is currently present in the map.
    #[inline]
    pub fn contains_key(&self, key: u64) -> bool {
        self.get(key).is_some()
    }

    /// Insert or overwrite `(key, val)`.
    ///
    /// Returns `true` on success, or `false` (incrementing [`Self::drops`]) if
    /// `key` is absent and the map is already at capacity `CAP`.
    pub fn set(&mut self, key: u64, val: u64) -> bool {
        let mut free_idx = None;
        for (idx, slot) in self.entries.iter_mut().enumerate() {
            match slot {
                Some((k, v)) if *k == key => {
                    *v = val;
                    return true;
                }
                None if free_idx.is_none() => {
                    free_idx = Some(idx);
                }
                _ => {}
            }
        }
        if let Some(idx) = free_idx {
            self.entries[idx] = Some((key, val));
            self.len += 1;
            true
        } else {
            self.drops = self.drops.saturating_add(1);
            false
        }
    }

    /// Remove `key` if present, returning `true` iff an entry was removed.
    pub fn delete(&mut self, key: u64) -> bool {
        for slot in &mut self.entries {
            if let Some((k, _)) = slot
                && *k == key
            {
                *slot = None;
                self.len -= 1;
                return true;
            }
        }
        false
    }

    /// Atomically look up and remove `key`, returning its prior value if present.
    pub fn take(&mut self, key: u64) -> Option<u64> {
        for slot in &mut self.entries {
            if let Some((k, v)) = *slot
                && k == key
            {
                *slot = None;
                self.len -= 1;
                return Some(v);
            }
        }
        None
    }

    /// Clear all entries and reset the drop counter.
    #[inline]
    pub fn reset(&mut self) {
        self.entries = [None; CAP];
        self.len = 0;
        self.drops = 0;
    }

    /// Iterate over all live `(key, val)` pairs in deterministic slot order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.entries.iter().flatten().copied()
    }
}
