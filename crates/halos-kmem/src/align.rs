//! Overflow-checked power-of-two address alignment (`ADR-0001 §3.3`).

/// Round `addr` up to a multiple of `align` (which must be a power of two),
/// returning `None` if `align` is not a power of two or if the round-up would
/// overflow `usize`.
#[inline]
pub const fn align_up(addr: usize, align: usize) -> Option<usize> {
    if !align.is_power_of_two() {
        return None;
    }
    // `align` is a power of two (>= 1), so `align - 1` cannot underflow.
    match addr.checked_add(align - 1) {
        Some(s) => Some(s & !(align - 1)),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_up_rounds_to_power_of_two() {
        assert_eq!(align_up(0, 1), Some(0));
        assert_eq!(align_up(0, 8), Some(0));
        assert_eq!(align_up(1, 8), Some(8));
        assert_eq!(align_up(8, 8), Some(8));
        assert_eq!(align_up(9, 16), Some(16));
        assert_eq!(align_up(4095, 4096), Some(4096));
        assert_eq!(align_up(4096, 4096), Some(4096));
        assert_eq!(align_up(4097, 4096), Some(8192));
    }

    #[test]
    fn align_up_rejects_non_power_of_two() {
        assert_eq!(align_up(0, 0), None);
        assert_eq!(align_up(16, 3), None);
        assert_eq!(align_up(16, 6), None);
        assert_eq!(align_up(16, 12), None);
        assert_eq!(align_up(16, usize::MAX), None);
    }

    #[test]
    fn align_up_detects_address_space_overflow() {
        assert_eq!(align_up(usize::MAX - 32, 64), None);
        assert_eq!(align_up(usize::MAX, 2), None);
        assert_eq!(align_up(usize::MAX, 1), Some(usize::MAX));
    }
}
