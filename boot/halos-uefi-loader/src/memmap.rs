//! Pure `#![forbid(unsafe_code)]` usable physical RAM region coalescer for
//! [`UefiBootHandoff`] (`ARCH-QA-LOG QA-036 §3(5)`).

use halos_abi::{MAX_BOOT_MEMORY_REGIONS, UefiMemoryRegion};

/// Append or coalesce a contiguous usable physical RAM region `[start, start + len)`,
/// failing closed if more than [`MAX_BOOT_MEMORY_REGIONS`] disjoint regions remain.
pub fn push_usable_region(
    regions: &mut [UefiMemoryRegion; MAX_BOOT_MEMORY_REGIONS],
    out_len: &mut usize,
    start: u64,
    len: u64,
) -> Result<(), &'static str> {
    if len == 0 {
        return Ok(());
    }
    let _end = start
        .checked_add(len)
        .ok_or("UEFI usable RAM region address overflow")?;
    if *out_len > 0 {
        let prev = &mut regions[*out_len - 1];
        if prev.phys_start.checked_add(prev.len) == Some(start) {
            prev.len = prev
                .len
                .checked_add(len)
                .ok_or("UEFI coalesced RAM region length overflow")?;
            return Ok(());
        }
    }
    if *out_len >= MAX_BOOT_MEMORY_REGIONS {
        return Err("UEFI usable RAM region count exceeds MAX_BOOT_MEMORY_REGIONS");
    }
    regions[*out_len] = UefiMemoryRegion {
        phys_start: start,
        len,
    };
    *out_len += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_adjacent_regions_and_fails_closed_above_cap() {
        let mut regions = [UefiMemoryRegion::default(); MAX_BOOT_MEMORY_REGIONS];
        let mut len = 0usize;

        // Fill all 256 slots with disjoint 4 KiB regions separated by 4 KiB holes.
        for i in 0..MAX_BOOT_MEMORY_REGIONS {
            let base = (i as u64) * 0x2000 + 0x10_0000;
            push_usable_region(&mut regions, &mut len, base, 0x1000).unwrap();
        }
        assert_eq!(len, MAX_BOOT_MEMORY_REGIONS);

        // Adjacent continuation of the last region MUST coalesce cleanly even when full.
        let last_end = regions[len - 1].phys_start + regions[len - 1].len;
        push_usable_region(&mut regions, &mut len, last_end, 0x3000).unwrap();
        assert_eq!(len, MAX_BOOT_MEMORY_REGIONS);
        assert_eq!(regions[len - 1].len, 0x4000);

        // A 257th disjoint region MUST fail closed rather than silently truncating.
        assert!(push_usable_region(&mut regions, &mut len, last_end + 0x10000, 0x1000).is_err());
    }
}
