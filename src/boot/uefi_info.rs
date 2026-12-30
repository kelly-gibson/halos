//! Validated Ring-0 reader for the canonical `#[repr(C)] UefiBootHandoff`
//! passed from `boot/halos-uefi-loader` in `RDI` (`BOOT-SUPPLY-CHAIN-SPEC §5.2`,
//! `ARCH-QA-LOG QA-036 §3`).
//!
//! All physical dereferences occur strictly through the higher-half physical
//! direct-map (`PHYS_MAP_BASE + handoff_phys`) after alignment, direct-map
//! bounds, magic, version, struct-size, and region-count validation.

use core::mem::{align_of, size_of};

use halos_abi::{
    FRAME_SIZE, MAX_BOOT_MEMORY_REGIONS, UEFI_HANDOFF_FLAG_BUNDLE_SIGNED,
    UEFI_HANDOFF_FLAG_KERNEL_SIGNED, UEFI_HANDOFF_FLAG_NV_SVN_ACTIVE,
    UEFI_HANDOFF_FLAG_TCG2_MEASURED, UEFI_HANDOFF_FLAGS_KNOWN_MASK, UEFI_HANDOFF_MAGIC,
    UEFI_HANDOFF_VERSION, UefiBootHandoff, UefiMemoryRegion,
};

use crate::arch::paging::{KERNEL_VMA_BASE, direct_map_limit, phys_to_virt};

/// Validation errors returned when inspecting a loader-provided [`UefiBootHandoff`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum UefiInfoError {
    NullPointer,
    Misaligned(u64),
    OutOfDirectMap(u64),
    InvalidHeader,
    InvalidFlags(u32),
    UnsignedBootRejected,
    InvalidRollbackSvn,
    InvalidKernelWindow,
    InvalidBundleRange,
}

fn validate_handoff(
    handoff: &UefiBootHandoff,
    limit: u64,
    require_signed: bool,
) -> Result<(), UefiInfoError> {
    const REQUIRED_SIGNED_FLAGS: u32 =
        UEFI_HANDOFF_FLAG_KERNEL_SIGNED | UEFI_HANDOFF_FLAG_BUNDLE_SIGNED;

    if handoff.magic != UEFI_HANDOFF_MAGIC
        || handoff.version != UEFI_HANDOFF_VERSION
        || usize::try_from(handoff.struct_size).ok() != Some(size_of::<UefiBootHandoff>())
        || (handoff.usable_region_count as usize) > MAX_BOOT_MEMORY_REGIONS
    {
        return Err(UefiInfoError::InvalidHeader);
    }
    if (handoff.flags & !UEFI_HANDOFF_FLAGS_KNOWN_MASK) != 0 {
        return Err(UefiInfoError::InvalidFlags(handoff.flags));
    }
    if !handoff.has_valid_header() {
        return Err(UefiInfoError::InvalidHeader);
    }
    if require_signed && (handoff.flags & REQUIRED_SIGNED_FLAGS) != REQUIRED_SIGNED_FLAGS {
        return Err(UefiInfoError::UnsignedBootRejected);
    }
    if (handoff.flags & UEFI_HANDOFF_FLAG_NV_SVN_ACTIVE) != 0
        && (handoff.stored_nv_svn == 0 || handoff.verified_rollback_svn < handoff.stored_nv_svn)
    {
        return Err(UefiInfoError::InvalidRollbackSvn);
    }

    let page = FRAME_SIZE as u64;
    if handoff.kernel_vma_base < KERNEL_VMA_BASE
        || !handoff.kernel_vma_base.is_multiple_of(page)
        || handoff.kernel_phys_base < 0x0010_0000
        || !handoff.kernel_phys_base.is_multiple_of(page)
        || handoff.kernel_phys_size == 0
        || !handoff.kernel_phys_size.is_multiple_of(page)
        || handoff
            .kernel_phys_base
            .checked_add(handoff.kernel_phys_size)
            .is_none_or(|k_end| k_end > limit)
    {
        return Err(UefiInfoError::InvalidKernelWindow);
    }

    if handoff.bundle_len > 0 {
        let b_end = handoff
            .bundle_phys
            .checked_add(handoff.bundle_len)
            .ok_or(UefiInfoError::InvalidBundleRange)?;
        if handoff.bundle_phys == 0 || b_end > limit {
            return Err(UefiInfoError::InvalidBundleRange);
        }
    }
    Ok(())
}

/// Validated, read-only view over the UEFI handoff block passed to `_uefi_start64`.
#[derive(Copy, Clone, Debug)]
pub struct UefiBootInfo {
    handoff: &'static UefiBootHandoff,
}

impl UefiBootInfo {
    /// Validate a physical pointer to [`UefiBootHandoff`] via `PHYS_MAP_BASE`.
    ///
    /// # Safety
    /// `handoff_phys` must point to a valid, immutable, page-reserved
    /// [`UefiBootHandoff`] allocated below `direct_map_limit()` by `boot/halos-uefi-loader`.
    pub unsafe fn from_phys_addr(handoff_phys: u64) -> Result<Self, UefiInfoError> {
        if handoff_phys == 0 {
            return Err(UefiInfoError::NullPointer);
        }
        if !handoff_phys.is_multiple_of(align_of::<UefiBootHandoff>() as u64) {
            return Err(UefiInfoError::Misaligned(handoff_phys));
        }
        let limit = direct_map_limit();
        let end = handoff_phys
            .checked_add(size_of::<UefiBootHandoff>() as u64)
            .ok_or(UefiInfoError::OutOfDirectMap(handoff_phys))?;
        if end > limit {
            return Err(UefiInfoError::OutOfDirectMap(handoff_phys));
        }
        let va = usize::try_from(phys_to_virt(handoff_phys))
            .map_err(|_| UefiInfoError::OutOfDirectMap(handoff_phys))?;
        let ptr = va as *const UefiBootHandoff;
        // SAFETY: Alignment and direct-map bounds for `[handoff_phys, end)` were checked above,
        // and caller guarantees the loader initialized and reserved the handoff block.
        let handoff = unsafe { &*ptr };
        let require_signed = cfg!(all(feature = "require-signed-boot", not(test)));
        validate_handoff(handoff, limit, require_signed)?;
        Ok(Self { handoff })
    }

    #[cfg(test)]
    pub(crate) fn from_static_for_test(
        handoff: &'static UefiBootHandoff,
        require_signed: bool,
    ) -> Result<Self, UefiInfoError> {
        validate_handoff(handoff, direct_map_limit(), require_signed)?;
        Ok(Self { handoff })
    }

    #[inline]
    pub fn version(&self) -> u32 {
        self.handoff.version
    }

    #[inline]
    pub fn flags(&self) -> u32 {
        self.handoff.flags
    }

    #[inline]
    pub fn rsdp_paddr(&self) -> Option<u64> {
        (self.handoff.rsdp_phys != 0).then_some(self.handoff.rsdp_phys)
    }

    #[inline]
    pub fn kernel_vma_base(&self) -> u64 {
        self.handoff.kernel_vma_base
    }

    #[inline]
    pub fn kernel_phys_base(&self) -> u64 {
        self.handoff.kernel_phys_base
    }

    #[inline]
    pub fn kernel_phys_size(&self) -> u64 {
        self.handoff.kernel_phys_size
    }

    #[inline]
    pub fn bundle_range(&self) -> Option<(u64, u64)> {
        (self.handoff.bundle_phys != 0 && self.handoff.bundle_len > 0)
            .then_some((self.handoff.bundle_phys, self.handoff.bundle_len))
    }

    #[inline]
    pub fn verified_rollback_svn(&self) -> u64 {
        self.handoff.verified_rollback_svn
    }

    #[inline]
    pub fn stored_nv_svn(&self) -> u64 {
        self.handoff.stored_nv_svn
    }

    #[inline]
    pub fn tcg2_measured(&self) -> bool {
        (self.handoff.flags & UEFI_HANDOFF_FLAG_TCG2_MEASURED) != 0
    }

    #[inline]
    pub fn usable_regions(&self) -> &'static [UefiMemoryRegion] {
        self.handoff.usable_regions()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::boot_info::BootInfo;
    use crate::serial::IrqSpinLock;
    use crate::{serial_print, serial_println};

    static TEST_HANDOFF_SCRATCH: IrqSpinLock<UefiBootHandoff> =
        IrqSpinLock::new(UefiBootHandoff::EMPTY);
    static TEST_BOOT_INFO_SCRATCH: IrqSpinLock<BootInfo> =
        IrqSpinLock::new(BootInfo::empty_for_test());
    static VALID_SIGNED_HANDOFF: UefiBootHandoff = {
        let mut h = UefiBootHandoff::EMPTY;
        h.flags = UEFI_HANDOFF_FLAG_KERNEL_SIGNED
            | UEFI_HANDOFF_FLAG_BUNDLE_SIGNED
            | UEFI_HANDOFF_FLAG_NV_SVN_ACTIVE;
        h.kernel_vma_base = KERNEL_VMA_BASE + 0x0010_0000;
        h.kernel_phys_base = 0x0020_0000;
        h.kernel_phys_size = 0x0010_0000;
        h.bundle_phys = 0x0040_0000;
        h.bundle_len = 0x1000;
        h.stored_nv_svn = 3;
        h.verified_rollback_svn = 5;
        h
    };

    fn reset_valid_scratch(h: &mut UefiBootHandoff) {
        *h = VALID_SIGNED_HANDOFF;
    }

    #[test_case]
    fn uefi_info_rejects_invalid_flags_unsigned_and_svn_downgrade() {
        serial_print!("uefi_info_rejects_invalid_flags_unsigned_and_svn_downgrade... ");
        // SAFETY: Null pointer is rejected prior to any memory dereference.
        let null_res = unsafe { UefiBootInfo::from_phys_addr(0) };
        assert_eq!(null_res.unwrap_err(), UefiInfoError::NullPointer);
        // SAFETY: Misaligned pointer is rejected prior to any memory dereference.
        let misalign_res = unsafe { UefiBootInfo::from_phys_addr(0x1004) };
        assert_eq!(misalign_res.unwrap_err(), UefiInfoError::Misaligned(0x1004));
        // SAFETY: Out-of-direct-map pointer is rejected prior to any memory dereference.
        let oob_res = unsafe { UefiBootInfo::from_phys_addr(u64::MAX - 7) };
        assert!(matches!(oob_res, Err(UefiInfoError::OutOfDirectMap(_))));

        let limit = direct_map_limit();
        let mut h = TEST_HANDOFF_SCRATCH.lock();
        reset_valid_scratch(&mut h);
        assert_eq!(validate_handoff(&h, limit, true), Ok(()));
        assert_eq!(validate_handoff(&h, limit, false), Ok(()));

        // Unknown flags bit MUST fail closed.
        h.flags |= 1 << 4;
        assert_eq!(
            validate_handoff(&h, limit, false),
            Err(UefiInfoError::InvalidFlags(h.flags))
        );

        // Missing either KERNEL_SIGNED or BUNDLE_SIGNED MUST fail under require_signed.
        reset_valid_scratch(&mut h);
        h.flags = UEFI_HANDOFF_FLAG_KERNEL_SIGNED;
        assert_eq!(
            validate_handoff(&h, limit, true),
            Err(UefiInfoError::UnsignedBootRejected)
        );
        h.flags = UEFI_HANDOFF_FLAG_BUNDLE_SIGNED;
        assert_eq!(
            validate_handoff(&h, limit, true),
            Err(UefiInfoError::UnsignedBootRejected)
        );

        // NV_SVN_ACTIVE with verified_rollback_svn < stored_nv_svn MUST fail closed.
        reset_valid_scratch(&mut h);
        h.stored_nv_svn = 4;
        h.verified_rollback_svn = 3;
        assert_eq!(
            validate_handoff(&h, limit, false),
            Err(UefiInfoError::InvalidRollbackSvn)
        );

        // NV_SVN_ACTIVE with stored_nv_svn == 0 MUST fail closed.
        reset_valid_scratch(&mut h);
        h.stored_nv_svn = 0;
        h.verified_rollback_svn = 2;
        assert_eq!(
            validate_handoff(&h, limit, false),
            Err(UefiInfoError::InvalidRollbackSvn)
        );
        drop(h);

        // Valid signed UEFI handoff propagates max(stored_nv_svn, verified_rollback_svn) into BootInfo.
        let info = UefiBootInfo::from_static_for_test(&VALID_SIGNED_HANDOFF, true).unwrap();
        let mut boot = TEST_BOOT_INFO_SCRATCH.lock();
        boot.populate_from_uefi(&info, 0x0018_0000);
        assert_eq!(boot.min_rollback_svn(), 5);
        serial_println!("[ok]");
    }
}
