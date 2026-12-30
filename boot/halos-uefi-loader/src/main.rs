//! Standalone zero-external-crate `HALOS-P10` x86_64 UEFI Boot Loader
//! (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §5.2`, `ARCH-QA-LOG QA-036`).
//!
//! Pre-`ExitBootServices` execution order (strictly fail-closed):
//! 1. Disable UEFI watchdog timer and initialize dual COM1 + `ConOut` logging.
//! 2. Open the boot ESP via `EFI_LOADED_IMAGE_PROTOCOL` + `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`
//!    and read `\HALOS\KERNEL.ELF`, `\HALOS\KERNEL.SIG` (mandatory under `require-signed-boot`),
//!    and `\HALOS\BUNDLE.IMG`.
//! 3. Read monotonic `HalosRollbackSvn` from UEFI NVRAM (`GetVariable`).
//! 4. Cryptographically verify BOTH `\HALOS\KERNEL.ELF` (`\HALOS\KERNEL.SIG`) and
//!    `\HALOS\BUNDLE.IMG` via `HLOSSIG2` against compile-time `TRUSTED_BOOT_PUBKEY`
//!    and `effective_min_svn = TRUSTED_MIN_ROLLBACK_SVN.max(stored_nv_svn).max(1)`.
//! 5. Validate ELF64 higher-half `PT_LOAD` W^X segments and `.note.HalosBoot`
//!    (`HALOS_ELFNOTE_UEFI64_ENTRY` + `HALOS_ELFNOTE_BOOT_STACK_GUARD`).
//! 6. Measure kernel ELF into TCG2 PCR `4` and signed bundle into PCR `8` if TPM 2.0 is present.
//! 7. Advance & read-back-confirm UEFI NVRAM `HalosRollbackSvn` strictly AFTER full
//!    cryptographic + structural ELF64 verification and strictly BEFORE `ExitBootServices`.
//! 8. Reserve `AP_TRAMPOLINE_PHYS` (`0x8000`), load kernel segments `< 2 GiB`, build
//!    `UefiBootHandoff` (including ACPI RSDP), execute bounded `<= 4`-attempt
//!    `GetMemoryMap` + `ExitBootServices`, build 4-level W^X handoff page tables
//!    (leaving `_boot_stack_guard` `NOT PRESENT`), and jump via `< 2 GiB` trampoline
//!    to Ring-0 `_uefi_start64(handoff_phys)`.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

mod efi;
#[forbid(unsafe_code)]
mod elf;
mod handoff;
#[forbid(unsafe_code)]
mod memmap;
#[forbid(unsafe_code)]
mod verify;

use core::arch::asm;
use core::cell::UnsafeCell;
use core::panic::PanicInfo;

use halos_abi::BundleView;

use crate::efi::{
    EFI_BOOT_SERVICES_DATA, EFI_LOADER_DATA, EFI_NOT_FOUND, EfiBootServices, EfiHandle,
    EfiRuntimeServices, EfiStatus, EfiSystemTable, LoadedFile, UefiLog,
};
use crate::handoff::{HandoffBuildInput, LOADER_MAX_PHYS_ADDR};

/// UTF-16LE ESP paths (`\HALOS\KERNEL.ELF`, `\HALOS\KERNEL.SIG`, `\HALOS\BUNDLE.IMG`).
const PATH_KERNEL_ELF: [u16; 18] = [
    b'\\' as u16,
    b'H' as u16,
    b'A' as u16,
    b'L' as u16,
    b'O' as u16,
    b'S' as u16,
    b'\\' as u16,
    b'K' as u16,
    b'E' as u16,
    b'R' as u16,
    b'N' as u16,
    b'E' as u16,
    b'L' as u16,
    b'.' as u16,
    b'E' as u16,
    b'L' as u16,
    b'F' as u16,
    0,
];

const PATH_KERNEL_SIG: [u16; 18] = [
    b'\\' as u16,
    b'H' as u16,
    b'A' as u16,
    b'L' as u16,
    b'O' as u16,
    b'S' as u16,
    b'\\' as u16,
    b'K' as u16,
    b'E' as u16,
    b'R' as u16,
    b'N' as u16,
    b'E' as u16,
    b'L' as u16,
    b'.' as u16,
    b'S' as u16,
    b'I' as u16,
    b'G' as u16,
    0,
];

const PATH_BUNDLE_IMG: [u16; 18] = [
    b'\\' as u16,
    b'H' as u16,
    b'A' as u16,
    b'L' as u16,
    b'O' as u16,
    b'S' as u16,
    b'\\' as u16,
    b'B' as u16,
    b'U' as u16,
    b'N' as u16,
    b'D' as u16,
    b'L' as u16,
    b'E' as u16,
    b'.' as u16,
    b'I' as u16,
    b'M' as u16,
    b'G' as u16,
    0,
];

struct StaticBundleScratch(UnsafeCell<BundleView<'static>>);

// SAFETY: UEFI boot loader executes single-threaded on BSP before `ExitBootServices`.
unsafe impl Sync for StaticBundleScratch {}

static BUNDLE_VIEW_SCRATCH: StaticBundleScratch =
    StaticBundleScratch(UnsafeCell::new(BundleView::EMPTY));

fn reject_and_shutdown(log: &mut UefiLog, rs: *mut EfiRuntimeServices, reason: &str) -> ! {
    log.write_line(format_args!("[HALOS-UEFI] REJECT: {reason}"));
    efi::fail_closed_shutdown(rs)
}

fn load_esp_artifacts(
    bs: *mut EfiBootServices,
    image_handle: EfiHandle,
) -> Result<(LoadedFile, Option<LoadedFile>, LoadedFile), &'static str> {
    let root = efi::open_boot_esp_root(bs, image_handle)
        .map_err(|_| "failed to open boot EFI System Partition")?;

    let kernel_file = efi::read_esp_file(
        bs,
        root,
        &PATH_KERNEL_ELF,
        EFI_BOOT_SERVICES_DATA,
        LOADER_MAX_PHYS_ADDR,
    )
    .map_err(|_| "failed to read \\HALOS\\KERNEL.ELF")?;

    let kernel_sig = match efi::read_esp_file(
        bs,
        root,
        &PATH_KERNEL_SIG,
        EFI_BOOT_SERVICES_DATA,
        LOADER_MAX_PHYS_ADDR,
    ) {
        Ok(file) => Some(file),
        Err(EFI_NOT_FOUND) => None,
        Err(_) => return Err("failed to read \\HALOS\\KERNEL.SIG"),
    };

    // Keep `\HALOS\BUNDLE.IMG` in `EfiLoaderData` below 2 GiB so Ring-0 reads it directly via
    // `PHYS_MAP_BASE` while excluding its frames from `usable_regions`.
    let bundle_file = efi::read_esp_file(
        bs,
        root,
        &PATH_BUNDLE_IMG,
        EFI_LOADER_DATA,
        LOADER_MAX_PHYS_ADDR,
    )
    .map_err(|_| "failed to read \\HALOS\\BUNDLE.IMG")?;

    Ok((kernel_file, kernel_sig, bundle_file))
}

fn format_verify_failure(err: verify::VerifyFailure) -> &'static str {
    match err {
        verify::VerifyFailure::MissingKernelSignature => "MissingKernelSignature",
        verify::VerifyFailure::KernelSignatureFailed(e) => match e {
            halos_sign::SignError::RollbackSvnTooLow => "KernelRollbackSvnTooLow",
            halos_sign::SignError::PublicKeyMismatch => "KernelPublicKeyMismatch",
            halos_sign::SignError::InvalidSignature => "KernelInvalidSignature",
            _ => "KernelSignatureFailed",
        },
        verify::VerifyFailure::UnsignedBundleRejected => "UnsignedBundleRejected",
        verify::VerifyFailure::BundleSignatureFailed(e) => match e {
            halos_sign::SignError::RollbackSvnTooLow => "BundleRollbackSvnTooLow",
            halos_sign::SignError::PublicKeyMismatch => "BundlePublicKeyMismatch",
            halos_sign::SignError::DigestMismatch
            | halos_sign::SignError::EntryDigestMismatch(_) => "BundleDigestMismatch",
            halos_sign::SignError::InvalidSignature => "BundleInvalidSignature",
            _ => "BundleSignatureFailed",
        },
        #[cfg(not(feature = "require-signed-boot"))]
        verify::VerifyFailure::BundleParseOrDigestFailed => "BundleParseOrDigestFailed",
        verify::VerifyFailure::BootableBundleInvalid => "BootableBundleInvalid",
        verify::VerifyFailure::SignerKeyMismatch => "SignerKeyMismatch",
    }
}

fn run_loader(
    image_handle: EfiHandle,
    st: *mut EfiSystemTable,
    bs: *mut EfiBootServices,
    rs: *mut EfiRuntimeServices,
    log: &mut UefiLog,
) -> ! {
    efi::disable_watchdog(bs);
    log.write_line(format_args!(
        "[HALOS-UEFI] HALOS v0.6.0 zero-crate UEFI loader starting..."
    ));

    let (kernel_file, kernel_sig_file, bundle_file) =
        match load_esp_artifacts(bs, image_handle) {
            Ok(files) => files,
            Err(msg) => reject_and_shutdown(log, rs, msg),
        };
    log.write_line(format_args!(
        "[HALOS-UEFI] ESP loaded: KERNEL.ELF={} B, KERNEL.SIG={} B, BUNDLE.IMG={} B",
        kernel_file.len,
        kernel_sig_file.map_or(0, |f| f.len),
        bundle_file.len,
    ));

    let stored_nv_svn = match efi::read_nv_rollback_svn(rs) {
        Ok(svn) => svn,
        Err(msg) => reject_and_shutdown(log, rs, msg),
    };
    log.write_line(format_args!(
        "[HALOS-UEFI] NVRAM HalosRollbackSvn={stored_nv_svn} (compile_min_svn={})",
        verify::TRUSTED_MIN_ROLLBACK_SVN,
    ));

    let kernel_bytes = kernel_file.as_static_slice();
    let kernel_sig_bytes = kernel_sig_file.map(LoadedFile::as_static_slice);
    let bundle_bytes = bundle_file.as_static_slice();

    // SAFETY: Single-threaded BSP loader owns `BUNDLE_VIEW_SCRATCH` exclusively for this verification call.
    let view_scratch = unsafe { &mut *BUNDLE_VIEW_SCRATCH.0.get() };
    let verified = match verify::verify_boot_artifacts(
        kernel_bytes,
        kernel_sig_bytes,
        bundle_bytes,
        stored_nv_svn,
        view_scratch,
    ) {
        Ok(v) => v,
        Err(err) => reject_and_shutdown(log, rs, format_verify_failure(err)),
    };
    *view_scratch = BundleView::EMPTY;

    let parsed = match elf::parse_kernel_elf(kernel_bytes) {
        Ok(p) => p,
        Err(msg) => reject_and_shutdown(log, rs, msg),
    };

    let tcg2_measured = match efi::maybe_measure_tcg2(bs, kernel_file, bundle_file) {
        Ok(measured) => measured,
        Err(msg) => reject_and_shutdown(log, rs, msg),
    };
    log.write_line(format_args!(
        "[HALOS-UEFI] Verified HLOSSIG2 (kernel_signed={}, bundle_signed={}, svn={}, arch_flags={:#x}, tcg2_pcr4_8={})",
        verified.kernel_signed,
        verified.bundle_signed,
        verified.verified_rollback_svn,
        verified.target_arch_flags,
        tcg2_measured,
    ));

    // QA-036 §2: Advance NVRAM `HalosRollbackSvn` strictly AFTER full cryptographic +
    // structural ELF64 validation and strictly BEFORE `ExitBootServices`.
    let final_nv_svn = if (verified.kernel_signed || verified.bundle_signed)
        && verified.verified_rollback_svn > stored_nv_svn
    {
        if let Err(msg) = efi::write_and_confirm_nv_rollback_svn(rs, verified.verified_rollback_svn)
        {
            reject_and_shutdown(log, rs, msg);
        }
        log.write_line(format_args!(
            "[HALOS-UEFI] NVRAM HalosRollbackSvn ratcheted {} -> {}",
            stored_nv_svn, verified.verified_rollback_svn,
        ));
        verified.verified_rollback_svn
    } else {
        stored_nv_svn
    };

    let rsdp_phys = efi::find_acpi_rsdp(st).unwrap_or(0);
    let build_input = HandoffBuildInput {
        kernel_elf_bytes: kernel_bytes,
        parsed: &parsed,
        bundle_file,
        verified: &verified,
        stored_nv_svn: final_nv_svn,
        tcg2_measured,
        rsdp_phys,
    };
    let prepared = match handoff::prepare_kernel_and_handoff(bs, &build_input) {
        Ok(p) => p,
        Err(msg) => reject_and_shutdown(log, rs, msg),
    };
    log.write_line(format_args!(
        "[HALOS-UEFI] Handoff prepared (entry={:#x}, kernel_phys={:#x}, size={:#x}, rsdp={:#x}, bundle_phys={:#x}); calling ExitBootServices...",
        parsed.entry_va,
        prepared.kernel_phys_base,
        parsed.kernel_span_bytes,
        rsdp_phys,
        bundle_file.phys_addr,
    ));

    if let Err(msg) = handoff::exit_boot_services_and_populate_memmap(bs, image_handle, &prepared) {
        reject_and_shutdown(log, rs, msg);
    }

    handoff::activate_page_tables_and_jump(&prepared, &parsed)
}

/// UEFI PE32+ image entry point (`x86_64-unknown-uefi`).
///
/// # Safety
/// Firmware must pass a valid `image_handle` and non-null `system_table` adhering to UEFI 2.10.
#[unsafe(no_mangle)]
pub unsafe extern "efiapi" fn efi_main(
    image_handle: EfiHandle,
    system_table: *mut EfiSystemTable,
) -> EfiStatus {
    if system_table.is_null() {
        return efi::EFI_SECURITY_VIOLATION;
    }
    // SAFETY: UEFI firmware passes a valid non-null `EFI_SYSTEM_TABLE` pointer to `efi_main`.
    let con_out = unsafe { (*system_table).con_out };
    // SAFETY: UEFI firmware passes a valid non-null `EFI_SYSTEM_TABLE` pointer to `efi_main`.
    let bs = unsafe { (*system_table).boot_services };
    // SAFETY: UEFI firmware passes a valid non-null `EFI_SYSTEM_TABLE` pointer to `efi_main`.
    let rs = unsafe { (*system_table).runtime_services };

    let mut log = UefiLog::new(con_out);
    if bs.is_null() || rs.is_null() {
        reject_and_shutdown(&mut log, rs, "null BootServices or RuntimeServices");
    }
    run_loader(image_handle, system_table, bs, rs, &mut log)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // SAFETY: Unrecoverable panic inside UEFI loader masks interrupts before halting.
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
    loop {
        // SAFETY: Unrecoverable panic halt loop.
        unsafe {
            asm!("hlt", options(nomem, nostack));
        }
    }
}
