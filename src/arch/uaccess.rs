//! Safe Ring-0 ↔ Ring-3 user-memory copy helpers (`copy_from_user` / `copy_to_user`)
//! backed by a deterministic Ring-0 `#PF` instruction fixup table.
//!
//! Every user pointer is validated against `[USER_VA_MIN, halos_abi::USER_VA_LIMIT)`
//! with overflow-safe arithmetic BEFORE touching memory. If an in-bounds user page
//! is unmapped or read-only, the exact faulting load/store instruction address in
//! `_halos_uaccess_copy` is matched by [`lookup_fixup`] inside
//! `arch::idt::page_fault_handler`, which redirects `IRETQ` to `_halos_uaccess_fixup`.
//! `_halos_uaccess_copy` returns the remaining uncopied byte count in `RAX`, allowing
//! the caller to derive the exact faulting virtual address statelessly from registers
//! (`user_va + (len - uncopied)`).

use core::arch::global_asm;
use halos_abi::{RegionBacking, USER_SPACE_VA_LIMIT};
use halos_mem::{ProcessMemory, USER_VA_MIN};

use crate::arch::IrqSavedGuard;
use crate::arch::paging;

/// Error returned by [`copy_from_user`] / [`copy_to_user`] and their `*_in_cr3` variants.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum UaccessError {
    /// User range violated `[USER_VA_MIN, USER_VA_LIMIT)`, overlapped `MmioBar`/`Guard`, or overflowed `u64`.
    OutOfUserRange,
    /// Hardware `#PF` caught by the Ring-0 fixup table at faulting virtual address `CR2`.
    Fault(u64),
}

/// Private-field proof witness that `[base, base + len)` lies within canonical
/// Ring-3 user space `[USER_VA_MIN, USER_SPACE_VA_LIMIT)` and does NOT overlap
/// any `MmioBar` or `Guard` region in the caller's `ProcessMemory.regions`.
///
/// Constructible exclusively via [`ValidatedCallerRange::validate`], enforcing
/// non-MMIO/non-Guard validation structurally across all Ring-0 `uaccess` copy paths.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ValidatedCallerRange {
    base: u64,
    len: usize,
}

impl ValidatedCallerRange {
    /// Validate `[user_va, user_va + len)` against `mem.regions` (`validate_non_mmio_region`)
    /// and mint a [`ValidatedCallerRange`] witness.
    #[inline]
    pub fn validate<Root>(
        mem: &ProcessMemory<Root>,
        user_va: u64,
        len: usize,
    ) -> Result<Self, UaccessError> {
        validate_non_mmio_region(mem, user_va, len)?;
        Ok(Self { base: user_va, len })
    }

    /// Validated starting user virtual address.
    #[inline]
    pub const fn base(self) -> u64 {
        self.base
    }

    /// Validated byte length.
    #[inline]
    pub const fn len(self) -> usize {
        self.len
    }

    /// Returns `true` if `len == 0`.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Derive a checked sub-range `[base + offset, base + offset + sub_len)`
    /// wholly within this validated witness.
    #[inline]
    pub fn subrange(self, offset: usize, sub_len: usize) -> Result<Self, UaccessError> {
        let end = offset
            .checked_add(sub_len)
            .ok_or(UaccessError::OutOfUserRange)?;
        if end > self.len {
            return Err(UaccessError::OutOfUserRange);
        }
        let base = self
            .base
            .checked_add(offset as u64)
            .ok_or(UaccessError::OutOfUserRange)?;
        Ok(Self { base, len: sub_len })
    }
}

unsafe extern "C" {
    fn _halos_uaccess_copy(dst: *mut u8, src: *const u8, len: usize) -> usize;
    static _halos_uaccess_fault_load: u8;
    static _halos_uaccess_fault_store: u8;
    static _halos_uaccess_fixup: u8;
}

global_asm!(
    r#"
.section .text
.global _halos_uaccess_copy
.global _halos_uaccess_fault_load
.global _halos_uaccess_fault_store
.global _halos_uaccess_fixup
.balign 16
_halos_uaccess_copy:
    mov rax, rdx
    test rax, rax
    jz _halos_uaccess_done
    cmp qword ptr [rip + HALOS_SMAP_ENABLED], 0
    je 1f
    stac
1:
_halos_uaccess_fault_load:
    mov cl, byte ptr [rsi]
_halos_uaccess_fault_store:
    mov byte ptr [rdi], cl
    inc rsi
    inc rdi
    dec rax
    jnz 1b
_halos_uaccess_fixup:
    cmp qword ptr [rip + HALOS_SMAP_ENABLED], 0
    je _halos_uaccess_done
    clac
_halos_uaccess_done:
    ret
"#
);

/// Look up a Ring-0 `#PF` recovery landing pad for `fault_rip`.
///
/// Returns `Some(fixup_rip)` iff `fault_rip` is one of the exact byte load/store
/// instructions inside `_halos_uaccess_copy`.
#[inline]
pub fn lookup_fixup(fault_rip: u64) -> Option<u64> {
    let load_rip = (&raw const _halos_uaccess_fault_load) as u64;
    let store_rip = (&raw const _halos_uaccess_fault_store) as u64;
    if fault_rip == load_rip || fault_rip == store_rip {
        Some((&raw const _halos_uaccess_fixup) as u64)
    } else {
        None
    }
}

/// Strictly validate `[user_va, user_va + len)` against canonical user bounds
/// `[USER_VA_MIN, halos_abi::USER_SPACE_VA_LIMIT)` with overflow checking.
#[inline]
pub fn validate_user_range(user_va: u64, len: usize) -> Result<(), UaccessError> {
    let len_u64 = len as u64;
    let end = user_va
        .checked_add(len_u64)
        .ok_or(UaccessError::OutOfUserRange)?;
    if user_va < USER_VA_MIN as u64
        || user_va >= USER_SPACE_VA_LIMIT as u64
        || end > USER_SPACE_VA_LIMIT as u64
    {
        return Err(UaccessError::OutOfUserRange);
    }
    Ok(())
}

/// Reject any `[user_va, user_va + len)` range overlapping an `MmioBar` or
/// `Guard` region tracked in `mem.regions` (`ARCH-QA-LOG QA-008`).
pub fn validate_non_mmio_region<Root>(
    mem: &ProcessMemory<Root>,
    user_va: u64,
    len: usize,
) -> Result<(), UaccessError> {
    validate_user_range(user_va, len)?;
    let end = user_va
        .checked_add(len as u64)
        .ok_or(UaccessError::OutOfUserRange)?;
    for region in mem.regions_iter() {
        if !matches!(
            region.backing,
            RegionBacking::MmioBar { .. } | RegionBacking::Guard
        ) {
            continue;
        }
        let r_start = region.pages.start.as_usize() as u64;
        let r_end = region.pages.end().as_usize() as u64;
        let overlaps = if len == 0 {
            user_va >= r_start && user_va < r_end
        } else {
            user_va < r_end && end > r_start
        };
        if overlaps {
            return Err(UaccessError::OutOfUserRange);
        }
    }
    Ok(())
}

fn copy_from_user_unchecked_irq(user_va: u64, dst: &mut [u8]) -> Result<(), UaccessError> {
    if dst.is_empty() {
        return Ok(());
    }
    let uncopied =
        unsafe { _halos_uaccess_copy(dst.as_mut_ptr(), user_va as usize as *const u8, dst.len()) };
    if uncopied == 0 {
        Ok(())
    } else {
        let fault_va = user_va + (dst.len() - uncopied) as u64;
        Err(UaccessError::Fault(fault_va))
    }
}

fn copy_to_user_unchecked_irq(user_va: u64, src: &[u8]) -> Result<(), UaccessError> {
    if src.is_empty() {
        return Ok(());
    }
    let uncopied =
        unsafe { _halos_uaccess_copy(user_va as usize as *mut u8, src.as_ptr(), src.len()) };
    if uncopied == 0 {
        Ok(())
    } else {
        let fault_va = user_va + (src.len() - uncopied) as u64;
        Err(UaccessError::Fault(fault_va))
    }
}

/// Copy `dst.len()` bytes from a validated non-MMIO/non-Guard Ring-3 user range
/// into kernel slice `dst`.
pub fn copy_from_user(range: ValidatedCallerRange, dst: &mut [u8]) -> Result<(), UaccessError> {
    if dst.len() > range.len {
        return Err(UaccessError::OutOfUserRange);
    }
    let _irq = IrqSavedGuard::new();
    copy_from_user_unchecked_irq(range.base, dst)
}

/// Copy `src.len()` bytes from kernel slice `src` into a validated non-MMIO/non-Guard
/// Ring-3 user range.
pub fn copy_to_user(range: ValidatedCallerRange, src: &[u8]) -> Result<(), UaccessError> {
    if src.len() > range.len {
        return Err(UaccessError::OutOfUserRange);
    }
    let _irq = IrqSavedGuard::new();
    copy_to_user_unchecked_irq(range.base, src)
}

/// Test-only fallback for standalone Ring-3 `SYSCALL` smoke tests that execute
/// without an attached `LiveKernelSession` / `ProcessMemory`.
#[cfg(test)]
pub(crate) fn copy_from_user_standalone_test(
    user_va: u64,
    dst: &mut [u8],
) -> Result<(), UaccessError> {
    validate_user_range(user_va, dst.len())?;
    let _irq = IrqSavedGuard::new();
    copy_from_user_unchecked_irq(user_va, dst)
}

struct Cr3IrqGuard {
    prev_cr3: u64,
    switched: bool,
    _irq: IrqSavedGuard,
}

impl Cr3IrqGuard {
    /// Mask local IRQs and switch `CR3` to `target_cr3` until drop.
    unsafe fn enter(target_cr3: u64) -> Self {
        let irq = IrqSavedGuard::new();
        let prev_cr3 = paging::active_cr3_phys();
        let switched = target_cr3 != prev_cr3;
        if switched {
            unsafe {
                paging::write_cr3_phys(target_cr3);
            }
        }
        Self {
            prev_cr3,
            switched,
            _irq: irq,
        }
    }
}

impl Drop for Cr3IrqGuard {
    fn drop(&mut self) {
        if self.switched {
            unsafe {
                paging::write_cr3_phys(self.prev_cr3);
            }
        }
        // `_irq` drops immediately after `Drop::drop`, restoring `RFLAGS.IF`.
    }
}

/// Copy `dst.len()` bytes from `user_va` inside `user_cr3` into kernel slice `dst`,
/// temporarily switching `CR3` with IRQs masked and unconditionally restoring `CR3`.
///
/// # Safety
/// `user_cr3` must be a valid 4-level PML4 physical address sharing the higher-half
/// kernel mappings (`PML4[256..512]`).
pub unsafe fn copy_from_user_in_cr3(
    user_cr3: u64,
    user_va: u64,
    dst: &mut [u8],
) -> Result<(), UaccessError> {
    validate_user_range(user_va, dst.len())?;
    let _guard = unsafe { Cr3IrqGuard::enter(user_cr3) };
    copy_from_user_unchecked_irq(user_va, dst)
}

/// Copy `src.len()` bytes from kernel slice `src` into `user_va` inside `user_cr3`,
/// temporarily switching `CR3` with IRQs masked and unconditionally restoring `CR3`.
///
/// # Safety
/// `user_cr3` must be a valid 4-level PML4 physical address sharing the higher-half
/// kernel mappings (`PML4[256..512]`).
pub unsafe fn copy_to_user_in_cr3(
    user_cr3: u64,
    user_va: u64,
    src: &[u8],
) -> Result<(), UaccessError> {
    validate_user_range(user_va, src.len())?;
    let _guard = unsafe { Cr3IrqGuard::enter(user_cr3) };
    copy_to_user_unchecked_irq(user_va, src)
}
