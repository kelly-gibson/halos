//! Pure `#![forbid(unsafe_code)]` dual-artifact `HLOSSIG2` cryptographic verification
//! and anti-rollback SVN policy enforcement (`BOOT-SUPPLY-CHAIN-SPEC §2 & §5.2`,
//! `ARCH-QA-LOG QA-036 §2`).

use halos_abi::BundleView;
#[cfg(not(feature = "require-signed-boot"))]
use halos_sign::verify_bundle_digests;
use halos_sign::{
    SignError, ct_eq_32, has_sig_trailer, verify_detached_kernel_v2, verify_signed_bundle_v2_into,
};

include!(concat!(env!("OUT_DIR"), "/uefi_trust_anchor.rs"));

#[derive(Copy, Clone, Debug)]
pub struct VerifiedBootArtifacts {
    pub kernel_signed: bool,
    pub bundle_signed: bool,
    pub kernel_blake3: [u8; 32],
    pub bundle_blake3: [u8; 32],
    pub verified_rollback_svn: u64,
    pub target_arch_flags: u32,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VerifyFailure {
    MissingKernelSignature,
    KernelSignatureFailed(SignError),
    UnsignedBundleRejected,
    BundleSignatureFailed(SignError),
    #[cfg(not(feature = "require-signed-boot"))]
    BundleParseOrDigestFailed,
    BootableBundleInvalid,
    SignerKeyMismatch,
}

struct VerifiedKernel {
    signed: bool,
    blake3: [u8; 32],
    pubkey: Option<[u8; 32]>,
    rollback_svn: u64,
}

struct VerifiedBundle {
    signed: bool,
    blake3: [u8; 32],
    pubkey: Option<[u8; 32]>,
    rollback_svn: u64,
    target_arch_flags: u32,
}

#[inline]
pub const fn pinned_boot_pubkey() -> Option<&'static [u8; 32]> {
    TRUSTED_BOOT_PUBKEY.as_ref()
}

/// Anchor the `.rdata` test-key audit marker in live code whenever
/// `insecure-ci-test-signing-key` is active so LLD `/OPT:REF` never discards it.
#[inline]
pub fn anchor_test_key_marker() {
    #[cfg(feature = "insecure-ci-test-signing-key")]
    let _ = core::hint::black_box(&__HALOS_INSECURE_CI_TEST_KEY_ACTIVE);
}

fn verify_kernel_artifact(
    kernel_elf: &[u8],
    kernel_sig: Option<&[u8]>,
    expected_pubkey: Option<&[u8; 32]>,
    effective_min_svn: u64,
) -> Result<VerifiedKernel, VerifyFailure> {
    if let Some(sig_bytes) = kernel_sig {
        let (trailer, digest) =
            verify_detached_kernel_v2(kernel_elf, sig_bytes, expected_pubkey, effective_min_svn)
                .map_err(VerifyFailure::KernelSignatureFailed)?;
        return Ok(VerifiedKernel {
            signed: true,
            blake3: digest,
            pubkey: Some(trailer.pubkey),
            rollback_svn: trailer.rollback_svn,
        });
    }

    #[cfg(feature = "require-signed-boot")]
    {
        let _ = (kernel_elf, expected_pubkey, effective_min_svn);
        Err(VerifyFailure::MissingKernelSignature)
    }

    #[cfg(not(feature = "require-signed-boot"))]
    {
        if expected_pubkey.is_some() {
            return Err(VerifyFailure::MissingKernelSignature);
        }
        Ok(VerifiedKernel {
            signed: false,
            blake3: halos_hash::hash(kernel_elf),
            pubkey: None,
            rollback_svn: 0,
        })
    }
}

fn verify_bundle_artifact<'a>(
    bundle_bytes: &'a [u8],
    expected_pubkey: Option<&[u8; 32]>,
    effective_min_svn: u64,
    view_scratch: &mut BundleView<'a>,
) -> Result<VerifiedBundle, VerifyFailure> {
    if has_sig_trailer(bundle_bytes) {
        let trailer = verify_signed_bundle_v2_into(
            bundle_bytes,
            expected_pubkey,
            effective_min_svn,
            view_scratch,
        )
        .map_err(VerifyFailure::BundleSignatureFailed)?;
        view_scratch
            .validate_bootable_v2()
            .map_err(|_| VerifyFailure::BootableBundleInvalid)?;
        return Ok(VerifiedBundle {
            signed: true,
            blake3: view_scratch.header().bundle_blake3,
            pubkey: Some(trailer.pubkey),
            rollback_svn: trailer.rollback_svn,
            target_arch_flags: trailer.target_arch_flags,
        });
    }

    #[cfg(feature = "require-signed-boot")]
    {
        let _ = (expected_pubkey, effective_min_svn, view_scratch);
        Err(VerifyFailure::UnsignedBundleRejected)
    }

    #[cfg(not(feature = "require-signed-boot"))]
    {
        if expected_pubkey.is_some() {
            return Err(VerifyFailure::UnsignedBundleRejected);
        }
        view_scratch
            .parse_into(bundle_bytes)
            .map_err(|_| VerifyFailure::BundleParseOrDigestFailed)?;
        let digest = verify_bundle_digests(view_scratch)
            .map_err(|_| VerifyFailure::BundleParseOrDigestFailed)?;
        view_scratch
            .validate_bootable_v2()
            .map_err(|_| VerifyFailure::BootableBundleInvalid)?;
        Ok(VerifiedBundle {
            signed: false,
            blake3: digest,
            pubkey: None,
            rollback_svn: 0,
            target_arch_flags: 0,
        })
    }
}

/// Cryptographically verify BOTH `\HALOS\KERNEL.ELF` (`\HALOS\KERNEL.SIG`) and
/// `\HALOS\BUNDLE.IMG` against [`pinned_boot_pubkey()`] and
/// `effective_min_svn = TRUSTED_MIN_ROLLBACK_SVN.max(stored_nv_svn).max(1)`.
pub fn verify_boot_artifacts<'a>(
    kernel_elf: &[u8],
    kernel_sig: Option<&[u8]>,
    bundle_bytes: &'a [u8],
    stored_nv_svn: u64,
    view_scratch: &mut BundleView<'a>,
) -> Result<VerifiedBootArtifacts, VerifyFailure> {
    anchor_test_key_marker();

    let expected_pk = pinned_boot_pubkey();
    let effective_min_svn = TRUSTED_MIN_ROLLBACK_SVN.max(stored_nv_svn).max(1);

    let k = verify_kernel_artifact(kernel_elf, kernel_sig, expected_pk, effective_min_svn)?;
    let b = verify_bundle_artifact(bundle_bytes, expected_pk, effective_min_svn, view_scratch)?;

    if let (Some(kpk), Some(bpk)) = (k.pubkey, b.pubkey)
        && !ct_eq_32(&kpk, &bpk)
    {
        return Err(VerifyFailure::SignerKeyMismatch);
    }

    let verified_rollback_svn = if k.signed && b.signed {
        k.rollback_svn.min(b.rollback_svn)
    } else if b.signed {
        b.rollback_svn
    } else {
        k.rollback_svn
    };

    Ok(VerifiedBootArtifacts {
        kernel_signed: k.signed,
        bundle_signed: b.signed,
        kernel_blake3: k.blake3,
        bundle_blake3: b.blake3,
        verified_rollback_svn,
        target_arch_flags: b.target_arch_flags,
    })
}
