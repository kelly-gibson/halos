//! Zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` RFC 8032 Ed25519
//! signing, RFC 8032 / test-seed public-key blocklist, and canonical 136-byte
//! `HLOSSIG2` `HALOS_BUNDLE` v2 verification for HALOS v0.6.0
//! (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §2.1–§2.2`, `ARCH-QA-LOG QA-022 §1`).
//!
//! # Canonical 136-Byte Signed Bundle Trailer (`HLOSSIG2`)
//!
//! Appended immediately after a complete `HALOS_BUNDLE` v2 archive
//! (`bytes.len() == hdr.total_size as usize + 136`):
//! - `0..8`:   `magic` (`b"HLOSSIG2"`, [`SIG_TRAILER_MAGIC_V2`])
//! - `8..16`:  `key_id` (`BLAKE3_derive("HALOS-v0.6.0-SIGN-KEYID-v2", pubkey)[0..8]`)
//! - `16..24`: `rollback_svn` (`u64` LE, `>= 1`)
//! - `24..28`: `target_arch_flags` (`u32` LE, [`ARCH_FLAG_X86_64`] mandatory, bits `4..32 == 0`)
//! - `28..32`: `reserved` (`u32` LE, MUST equal `0`)
//! - `32..40`: `build_epoch` (`u64` LE, UTC `SOURCE_DATE_EPOCH`)
//! - `40..72`: `pubkey` (`[u8; 32]`, compressed canonical torsion-free Ed25519 key)
//! - `72..136`: `signature` (`[u8; 64]`, canonical RFC 8032 Ed25519 signature over the
//!   90-byte [`BUNDLE_SIG_DOMAIN_V2`] transcript)

#![no_std]
#![forbid(unsafe_code)]

pub mod ed25519;
pub mod sha512;

use core::hint::black_box;
use halos_abi::{BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BundleView, parse_bundle_header};
use halos_hash::Hasher;

pub use ed25519::{SignError, Signature, SigningKey, VerifyingKey, ct_eq_8, ct_eq_32, verify};

/// 8-byte canonical magic prefix of a HALOS v0.6.0 `HLOSSIG2` signed-bundle trailer.
pub const SIG_TRAILER_MAGIC_V2: [u8; 8] = *b"HLOSSIG2";

/// Alias for [`SIG_TRAILER_MAGIC_V2`].
pub const SIG_TRAILER_MAGIC: [u8; 8] = SIG_TRAILER_MAGIC_V2;

/// Exact byte length of the `HLOSSIG2` trailer (`136` bytes; `BOOT-SUPPLY-CHAIN-SPEC §2.2`).
pub const SIG_TRAILER_SIZE: usize = 136;

/// Domain-separation prefix for the exact 90-byte `HLOSSIG2` Ed25519 signing transcript.
pub const BUNDLE_SIG_DOMAIN_V2: &[u8; 26] = b"HALOS-v0.6.0-BUNDLE-SIG-v2";

/// Domain-separation prefix for detached 136-byte `HLOSSIG2` Ring-0 kernel ELF
/// signatures (`\HALOS\KERNEL.SIG`, `QA-036 §2`; disjoint from [`BUNDLE_SIG_DOMAIN_V2`]).
pub const KERNEL_SIG_DOMAIN_V2: &[u8; 26] = b"HALOS-v0.6.0-KERNEL-SIG-v2";

/// Domain-separation context string for deriving 8-byte `HLOSSIG2.key_id` from `pubkey`.
pub const SIGN_KEYID_DOMAIN_V2: &str = "HALOS-v0.6.0-SIGN-KEYID-v2";

/// Exact byte length of the `HLOSSIG2` Ed25519 signing transcript (`90` bytes).
pub const SIG_TRANSCRIPT_V2_SIZE: usize = 90;

// ── `target_arch_flags` Bitmask Definitions (`BOOT-SUPPLY-CHAIN-SPEC §2.2`, `QA-022 §1`) ──

/// Bit 0 (`0x01`): Mandatory (`1`) on all x86_64 HALOS kernels.
pub const ARCH_FLAG_X86_64: u32 = 1 << 0;

/// Bit 1 (`0x02`): Kernel MUST verify active hardware IOMMU (`DMAR`/`IVRS`/`virtio-iommu`)
/// before launching `sentinel-core`.
pub const ARCH_FLAG_REQ_HARDWARE_IOMMU: u32 = 1 << 1;

/// Bit 2 (`0x04`): Permits `MintIoQueue` (`ExpectedCapKind::IoQueue`) for vIOMMU-less
/// microVMs (Firecracker `--enable-pci`).
pub const ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE: u32 = 1 << 2;

/// Bit 3 (`0x08`): Permits `SystemBootManifest` to grant `BootGrantKind::SystemShutdown`
/// to `apps/qual-runner`. Forbidden (`0`) in production images!
pub const ARCH_FLAG_QUALIFICATION_IMAGE: u32 = 1 << 3;

/// Mask of all defined `target_arch_flags` bits (`bits 0..4`; bits `4..32` MUST be `0`).
pub const ARCH_FLAGS_KNOWN_MASK: u32 = ARCH_FLAG_X86_64
    | ARCH_FLAG_REQ_HARDWARE_IOMMU
    | ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE
    | ARCH_FLAG_QUALIFICATION_IMAGE;

/// Hardcoded blocklist of publicly known / degenerate / RFC 8032 / repository
/// unit-test Ed25519 public keys (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §2.1`).
///
/// Includes:
/// - `[0x00; 32]` (all-zeros) and `[0x01, 0, ..]` (Ed25519 identity point)
/// - All 4 RFC 8032 §7.1 test vector public keys (Test 1, Test 2, Test 3, SHA(abc))
/// - Exact public keys derived from repository unit-test seeds `[0x24; 32]`,
///   `[0x42; 32]`, `[0x77; 32]`, `[0x88; 32]`, and `[0xAB; 32]`
pub const BLOCKLISTED_PUBKEYS: [[u8; 32]; 11] = [
    // All-zeros
    [0x00; 32],
    // Ed25519 identity point (y = 1, x = 0)
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    // RFC 8032 §7.1 Test 1 (retired v0.5.0 default)
    [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ],
    // RFC 8032 §7.1 Test 2
    [
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e,
        0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4,
        0x66, 0x0c,
    ],
    // RFC 8032 §7.1 Test 3
    [
        0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3, 0x8d, 0xa4, 0x7e, 0xd0, 0x02, 0x30, 0xf0,
        0x58, 0x08, 0x16, 0xed, 0x13, 0xba, 0x33, 0x03, 0xac, 0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90,
        0x80, 0x25,
    ],
    // RFC 8032 §7.1 SHA(abc)
    [
        0xec, 0x17, 0x2b, 0x93, 0xad, 0x5e, 0x56, 0x3b, 0xf4, 0x93, 0x2c, 0x70, 0xe1, 0x24, 0x50,
        0x34, 0xc3, 0x54, 0x67, 0xef, 0x2e, 0xfd, 0x4d, 0x64, 0xeb, 0xf8, 0x19, 0x68, 0x34, 0x67,
        0xe2, 0xbf,
    ],
    // Repo test seed [0x24; 32]
    [
        0x58, 0x93, 0x66, 0x04, 0xab, 0xda, 0x11, 0x2b, 0xc9, 0x49, 0x33, 0x56, 0x9c, 0x82, 0xf8,
        0xd0, 0xcc, 0x0d, 0xdf, 0x92, 0xa3, 0xf8, 0x32, 0x9f, 0x2f, 0x44, 0x8f, 0x7f, 0x48, 0x4a,
        0x59, 0x4c,
    ],
    // Repo test seed [0x42; 32]
    [
        0x21, 0x52, 0xf8, 0xd1, 0x9b, 0x79, 0x1d, 0x24, 0x45, 0x32, 0x42, 0xe1, 0x5f, 0x2e, 0xab,
        0x6c, 0xb7, 0xcf, 0xfa, 0x7b, 0x6a, 0x5e, 0xd3, 0x00, 0x97, 0x96, 0x0e, 0x06, 0x98, 0x81,
        0xdb, 0x12,
    ],
    // Repo test seed [0x77; 32]
    [
        0xc8, 0x53, 0xad, 0x0f, 0x0c, 0xd2, 0xb6, 0x19, 0xae, 0xa9, 0x2c, 0xee, 0xc4, 0xfd, 0x56,
        0xa2, 0x4d, 0x64, 0x99, 0xd5, 0x84, 0xce, 0x79, 0x25, 0x7e, 0x45, 0xcf, 0xd8, 0x13, 0x9b,
        0x60, 0xa7,
    ],
    // Repo test seed [0x88; 32]
    [
        0xb2, 0x49, 0x1d, 0x95, 0x02, 0xae, 0x28, 0x63, 0x0a, 0x2b, 0xac, 0xb2, 0xe0, 0xc7, 0x45,
        0x10, 0xff, 0xcd, 0xd3, 0x28, 0xc3, 0x34, 0xff, 0x3e, 0x13, 0x93, 0xe7, 0x5b, 0x2d, 0x31,
        0xe7, 0xdc,
    ],
    // Repo test seed [0xAB; 32]
    [
        0x24, 0x8a, 0xcb, 0xdb, 0xaf, 0x9e, 0x05, 0x01, 0x96, 0xde, 0x70, 0x4b, 0xea, 0x2d, 0x68,
        0x77, 0x0e, 0x51, 0x91, 0x50, 0xd1, 0x03, 0xb5, 0x87, 0xda, 0xe2, 0xd9, 0xca, 0xd5, 0x3d,
        0xd9, 0x30,
    ],
];

/// Returns `true` if `pubkey` matches any entry in [`BLOCKLISTED_PUBKEYS`]
/// using constant-time comparison across all entries (`BOOT-SUPPLY-CHAIN-SPEC §2.1`).
pub fn is_blocklisted_pubkey(pubkey: &[u8; 32]) -> bool {
    let mut matched = false;
    for banned in &BLOCKLISTED_PUBKEYS {
        matched |= ct_eq_32(pubkey, banned);
    }
    matched
}

/// Validate a production Ed25519 verifying key: must be a canonical torsion-free
/// Edwards point AND absent from [`BLOCKLISTED_PUBKEYS`].
pub fn validate_production_pubkey(pubkey: &[u8; 32]) -> Result<VerifyingKey, SignError> {
    if is_blocklisted_pubkey(pubkey) {
        return Err(SignError::BlocklistedPublicKey);
    }
    VerifyingKey::from_bytes(pubkey)
}

/// Validate `target_arch_flags` bitmask (`ARCH_FLAG_X86_64` mandatory, undefined
/// upper bits `4..32` strictly `0`; `QA-022 §1`).
#[inline]
pub const fn validate_arch_flags(flags: u32) -> Result<u32, SignError> {
    if (flags & !ARCH_FLAGS_KNOWN_MASK) != 0 || (flags & ARCH_FLAG_X86_64) == 0 {
        return Err(SignError::InvalidArchFlags);
    }
    Ok(flags)
}

/// Compute the deterministic 8-byte `HLOSSIG2.key_id` for a 32-byte Ed25519 public key:
/// `BLAKE3_derive("HALOS-v0.6.0-SIGN-KEYID-v2", pubkey)[0..8]`.
#[inline(never)]
pub fn derive_key_id(pubkey: &[u8; 32]) -> [u8; 8] {
    let mut h = Hasher::new_derive_key(SIGN_KEYID_DOMAIN_V2);
    h.update(pubkey);
    let digest = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[0..8]);
    out
}

/// Scrub a byte buffer in place without `unsafe` code, inhibiting dead-store elimination.
#[inline(never)]
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = black_box(0u8);
    }
    black_box(buf);
}

/// Scrub a `u64` buffer in place without `unsafe` code, inhibiting dead-store elimination.
#[inline(never)]
pub(crate) fn zeroize_u64s(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        *w = black_box(0u64);
    }
    black_box(buf);
}

/// Parameters supplied when signing a `HALOS_BUNDLE` v2 with `HLOSSIG2`.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct SignBundleParams {
    /// Monotonic anti-rollback Security Version Number (`>= 1`).
    pub rollback_svn: u64,
    /// Platform/security profile bitmask (`ARCH_FLAG_*`; `ARCH_FLAG_X86_64` mandatory).
    pub target_arch_flags: u32,
    /// Deterministic UTC `SOURCE_DATE_EPOCH` build timestamp.
    pub build_epoch: u64,
}

impl SignBundleParams {
    /// Validate `rollback_svn >= 1` and `target_arch_flags`.
    #[inline]
    pub const fn validate(&self) -> Result<(), SignError> {
        if self.rollback_svn == 0 {
            return Err(SignError::RollbackSvnTooLow);
        }
        if validate_arch_flags(self.target_arch_flags).is_err() {
            return Err(SignError::InvalidArchFlags);
        }
        Ok(())
    }
}

/// Decoded 136-byte `HLOSSIG2` signed-bundle trailer (`BOOT-SUPPLY-CHAIN-SPEC §2.2`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct SignedBundleTrailerV2 {
    pub magic: [u8; 8],
    pub key_id: [u8; 8],
    pub rollback_svn: u64,
    pub target_arch_flags: u32,
    pub reserved: u32,
    pub build_epoch: u64,
    pub pubkey: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedBundleTrailerV2 {
    /// Serialize into the exact canonical 136-byte little-endian `HLOSSIG2` trailer.
    pub fn to_bytes(&self) -> [u8; SIG_TRAILER_SIZE] {
        let mut out = [0u8; SIG_TRAILER_SIZE];
        out[0..8].copy_from_slice(&self.magic);
        out[8..16].copy_from_slice(&self.key_id);
        out[16..24].copy_from_slice(&self.rollback_svn.to_le_bytes());
        out[24..28].copy_from_slice(&self.target_arch_flags.to_le_bytes());
        out[28..32].copy_from_slice(&self.reserved.to_le_bytes());
        out[32..40].copy_from_slice(&self.build_epoch.to_le_bytes());
        out[40..72].copy_from_slice(&self.pubkey);
        out[72..136].copy_from_slice(&self.signature);
        out
    }

    /// Parse and validate structural envelope fields (`magic`, `reserved == 0`,
    /// `target_arch_flags`, `rollback_svn >= min_rollback_svn.max(1)`).
    pub fn parse_and_check_envelope(
        raw: &[u8; SIG_TRAILER_SIZE],
        min_rollback_svn: u64,
    ) -> Result<Self, SignError> {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&raw[0..8]);
        if magic != SIG_TRAILER_MAGIC_V2 {
            return Err(SignError::BadTrailerMagic);
        }

        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&raw[8..16]);

        let rollback_svn = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let target_arch_flags = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
        let reserved = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        let build_epoch = u64::from_le_bytes([
            raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
        ]);

        if reserved != 0 {
            return Err(SignError::NonZeroReserved);
        }
        validate_arch_flags(target_arch_flags)?;
        let required_svn = min_rollback_svn.max(1);
        if rollback_svn < required_svn {
            return Err(SignError::RollbackSvnTooLow);
        }

        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&raw[40..72]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&raw[72..136]);

        Ok(Self {
            magic,
            key_id,
            rollback_svn,
            target_arch_flags,
            reserved,
            build_epoch,
            pubkey,
            signature,
        })
    }

    /// Returns `true` iff `ARCH_FLAG_QUALIFICATION_IMAGE` is set in `target_arch_flags`.
    #[inline]
    pub const fn is_qualification_image(&self) -> bool {
        (self.target_arch_flags & ARCH_FLAG_QUALIFICATION_IMAGE) != 0
    }

    /// Returns `true` iff `ARCH_FLAG_REQ_HARDWARE_IOMMU` is set in `target_arch_flags`.
    #[inline]
    pub const fn requires_hardware_iommu(&self) -> bool {
        (self.target_arch_flags & ARCH_FLAG_REQ_HARDWARE_IOMMU) != 0
    }

    /// Returns `true` iff `ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE` is set in `target_arch_flags`.
    #[inline]
    pub const fn allows_paravirt_ioqueue(&self) -> bool {
        (self.target_arch_flags & ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE) != 0
    }
}

/// Construct the exact 90-byte `HLOSSIG2` Ed25519 signing transcript
/// (`BOOT-SUPPLY-CHAIN-SPEC §2.2`, `QA-022 §1`):
///
/// ```text
/// msg[0..26]  = b"HALOS-v0.6.0-BUNDLE-SIG-v2"
/// msg[26..34] = key_id[0..8]
/// msg[34..42] = rollback_svn.to_le_bytes()
/// msg[42..46] = target_arch_flags.to_le_bytes()
/// msg[46..50] = [0, 0, 0, 0] // reserved
/// msg[50..58] = build_epoch.to_le_bytes()
/// msg[58..90] = bundle_blake3[0..32]
/// ```
#[inline]
pub fn bundle_sig_transcript_v2(
    key_id: &[u8; 8],
    rollback_svn: u64,
    target_arch_flags: u32,
    build_epoch: u64,
    bundle_blake3: &[u8; 32],
) -> [u8; SIG_TRANSCRIPT_V2_SIZE] {
    build_sig_transcript_v2(
        BUNDLE_SIG_DOMAIN_V2,
        *key_id,
        rollback_svn,
        target_arch_flags,
        build_epoch,
        bundle_blake3,
    )
}

/// Construct the exact 90-byte detached `HLOSSIG2` Ed25519 signing transcript for
/// a Ring-0 kernel ELF image (`QA-036 §2`):
///
/// ```text
/// msg[0..26]  = b"HALOS-v0.6.0-KERNEL-SIG-v2"
/// msg[26..34] = key_id[0..8]
/// msg[34..42] = rollback_svn.to_le_bytes()
/// msg[42..46] = target_arch_flags.to_le_bytes()
/// msg[46..50] = [0, 0, 0, 0] // reserved
/// msg[50..58] = build_epoch.to_le_bytes()
/// msg[58..90] = kernel_blake3[0..32]
/// ```
#[inline]
pub fn kernel_sig_transcript_v2(
    key_id: &[u8; 8],
    rollback_svn: u64,
    target_arch_flags: u32,
    build_epoch: u64,
    kernel_blake3: &[u8; 32],
) -> [u8; SIG_TRANSCRIPT_V2_SIZE] {
    build_sig_transcript_v2(
        KERNEL_SIG_DOMAIN_V2,
        *key_id,
        rollback_svn,
        target_arch_flags,
        build_epoch,
        kernel_blake3,
    )
}

#[inline]
fn build_sig_transcript_v2(
    domain: &[u8; 26],
    key_id: [u8; 8],
    rollback_svn: u64,
    target_arch_flags: u32,
    build_epoch: u64,
    payload_blake3: &[u8; 32],
) -> [u8; SIG_TRANSCRIPT_V2_SIZE] {
    let mut msg = [0u8; SIG_TRANSCRIPT_V2_SIZE];
    msg[0..26].copy_from_slice(domain);
    msg[26..34].copy_from_slice(&key_id);
    msg[34..42].copy_from_slice(&rollback_svn.to_le_bytes());
    msg[42..46].copy_from_slice(&target_arch_flags.to_le_bytes());
    msg[46..50].copy_from_slice(&0u32.to_le_bytes());
    msg[50..58].copy_from_slice(&build_epoch.to_le_bytes());
    msg[58..90].copy_from_slice(payload_blake3);
    msg
}

/// Returns `true` if `bytes` ends with a 136-byte `HLOSSIG2` trailer positioned
/// immediately after the `HALOS_BUNDLE` v2 payload.
#[inline]
pub fn has_sig_trailer(bytes: &[u8]) -> bool {
    if bytes.len() < BUNDLE_HEADER_SIZE + SIG_TRAILER_SIZE {
        return false;
    }
    let payload_len = bytes.len() - SIG_TRAILER_SIZE;
    if bytes[payload_len..payload_len + SIG_TRAILER_MAGIC_V2.len()] != SIG_TRAILER_MAGIC_V2 {
        return false;
    }
    parse_bundle_header(bytes).is_ok_and(|hdr| hdr.total_size == payload_len as u64)
}

/// Verify BOTH the whole-bundle domain-separated BLAKE3 digest AND every
/// per-entry BLAKE3 digest of `view` in constant time in a single pass.
///
/// Returns the verified 32-byte `bundle_blake3` on success.
#[inline(never)]
pub fn verify_bundle_digests(view: &BundleView<'_>) -> Result<[u8; 32], SignError> {
    let mut hasher = Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
    hasher.update(view.header_prefix_bytes());
    hasher.update(view.body_bytes());
    let actual_bundle = hasher.finalize();
    if !ct_eq_32(&actual_bundle, &view.header().bundle_blake3) {
        return Err(SignError::DigestMismatch);
    }

    for (idx, entry) in view.entries().iter().enumerate() {
        let actual_entry = halos_hash::hash(view.entry_data(entry));
        if !ct_eq_32(&actual_entry, &entry.entry_blake3) {
            return Err(SignError::EntryDigestMismatch(idx));
        }
    }
    Ok(actual_bundle)
}

/// Sign a 32-byte `HALOS_BUNDLE` v2 domain-separated BLAKE3 digest with
/// `HLOSSIG2` envelope metadata (`SignBundleParams`) and encode the canonical
/// 136-byte `HLOSSIG2` trailer (`BOOT-SUPPLY-CHAIN-SPEC §2.2`, `QA-022 §1`).
pub fn sign_bundle_trailer_v2(
    signing_key: &SigningKey,
    bundle_blake3: &[u8; 32],
    params: SignBundleParams,
) -> Result<[u8; SIG_TRAILER_SIZE], SignError> {
    params.validate()?;
    let pubkey = signing_key.verifying_key().to_bytes();
    let key_id = derive_key_id(&pubkey);
    let sig_msg = bundle_sig_transcript_v2(
        &key_id,
        params.rollback_svn,
        params.target_arch_flags,
        params.build_epoch,
        bundle_blake3,
    );
    let signature = signing_key.sign(&sig_msg).to_bytes();

    let trailer = SignedBundleTrailerV2 {
        magic: SIG_TRAILER_MAGIC_V2,
        key_id,
        rollback_svn: params.rollback_svn,
        target_arch_flags: params.target_arch_flags,
        reserved: 0,
        build_epoch: params.build_epoch,
        pubkey,
        signature,
    };
    Ok(trailer.to_bytes())
}

/// Split and cryptographically verify a signed `HALOS_BUNDLE` v2
/// (`payload || 136-byte HLOSSIG2 trailer`) in a single pass
/// (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §2.2`, `QA-022 §1`):
///
/// 1. Validate total slice length, `b"HLOSSIG2"` magic, `reserved == 0`,
///    valid `target_arch_flags` (`ARCH_FLAG_X86_64` set, bits `4..32 == 0`),
///    and `rollback_svn >= min_rollback_svn.max(1)`.
/// 2. Recompute `expected_key_id = derive_key_id(&trailer.pubkey)` and verify
///    `ct_eq_8(&trailer.key_id, &expected_key_id)` and, when `expected_pubkey`
///    is `Some`, `ct_eq_32(&trailer.pubkey, expected_pubkey)`.
/// 3. Parse `BundleView` (`version == 2`) over `bytes[..payload_len]` and verify
///    whole-bundle keyed BLAKE3 + every per-entry BLAKE3 in constant time.
/// 4. Verify canonical RFC 8032 Ed25519 signature (`S < L`, non-small-order
///    `pubkey` and `R`) over the exact 90-byte [`BUNDLE_SIG_DOMAIN_V2`] transcript.
///
/// Stack-lean variant of [`verify_signed_bundle_v2`] parsing the validated
/// [`BundleView`] directly into caller-provided storage `view_out` (avoiding
/// returning a multi-KiB [`BundleView`] on Ring-0 boot stacks).
#[inline(never)]
pub fn verify_signed_bundle_v2_into<'a>(
    bytes: &'a [u8],
    expected_pubkey: Option<&[u8; 32]>,
    min_rollback_svn: u64,
    view_out: &mut BundleView<'a>,
) -> Result<SignedBundleTrailerV2, SignError> {
    if bytes.len() < SIG_TRAILER_SIZE + BUNDLE_HEADER_SIZE {
        return Err(SignError::TruncatedTrailer);
    }

    let payload_len = bytes.len() - SIG_TRAILER_SIZE;
    let (payload, raw_trailer) = bytes.split_at(payload_len);
    let mut trailer_arr = [0u8; SIG_TRAILER_SIZE];
    trailer_arr.copy_from_slice(raw_trailer);

    let trailer = SignedBundleTrailerV2::parse_and_check_envelope(&trailer_arr, min_rollback_svn)?;

    let expected_key_id = derive_key_id(&trailer.pubkey);
    if !ct_eq_8(&trailer.key_id, &expected_key_id) {
        return Err(SignError::KeyIdMismatch);
    }

    if let Some(expected) = expected_pubkey
        && !ct_eq_32(&trailer.pubkey, expected)
    {
        return Err(SignError::PublicKeyMismatch);
    }

    view_out
        .parse_into(payload)
        .map_err(|_| SignError::InvalidBundle)?;
    let actual_blake3 = verify_bundle_digests(view_out)?;

    let sig_msg = bundle_sig_transcript_v2(
        &trailer.key_id,
        trailer.rollback_svn,
        trailer.target_arch_flags,
        trailer.build_epoch,
        &actual_blake3,
    );
    verify(&trailer.pubkey, &sig_msg, &trailer.signature)?;
    Ok(trailer)
}

pub fn verify_signed_bundle_v2<'a>(
    bytes: &'a [u8],
    expected_pubkey: Option<&[u8; 32]>,
    min_rollback_svn: u64,
) -> Result<(BundleView<'a>, SignedBundleTrailerV2), SignError> {
    let mut view = BundleView::EMPTY;
    let trailer = verify_signed_bundle_v2_into(bytes, expected_pubkey, min_rollback_svn, &mut view)?;
    Ok((view, trailer))
}

/// Sign raw Ring-0 kernel ELF bytes (via unkeyed BLAKE3) into a detached 136-byte
/// `HLOSSIG2` trailer using [`KERNEL_SIG_DOMAIN_V2`] (`QA-036 §2`).
pub fn sign_kernel_v2(
    signing_key: &SigningKey,
    kernel_elf_bytes: &[u8],
    params: SignBundleParams,
) -> Result<([u8; SIG_TRAILER_SIZE], [u8; 32]), SignError> {
    params.validate()?;
    let kernel_blake3 = halos_hash::hash(kernel_elf_bytes);
    let pubkey = signing_key.verifying_key().to_bytes();
    let key_id = derive_key_id(&pubkey);
    let sig_msg = kernel_sig_transcript_v2(
        &key_id,
        params.rollback_svn,
        params.target_arch_flags,
        params.build_epoch,
        &kernel_blake3,
    );
    let signature = signing_key.sign(&sig_msg).to_bytes();
    let trailer = SignedBundleTrailerV2 {
        magic: SIG_TRAILER_MAGIC_V2,
        key_id,
        rollback_svn: params.rollback_svn,
        target_arch_flags: params.target_arch_flags,
        reserved: 0,
        build_epoch: params.build_epoch,
        pubkey,
        signature,
    };
    Ok((trailer.to_bytes(), kernel_blake3))
}

/// Verify a detached 136-byte `HLOSSIG2` kernel signature (`\HALOS\KERNEL.SIG`)
/// against `kernel_elf_bytes` under [`KERNEL_SIG_DOMAIN_V2`] (`QA-036 §2`).
///
/// Returns `(trailer, kernel_blake3)` on success.
#[inline(never)]
pub fn verify_detached_kernel_v2(
    kernel_elf_bytes: &[u8],
    detached_sig_bytes: &[u8],
    expected_pubkey: Option<&[u8; 32]>,
    min_rollback_svn: u64,
) -> Result<(SignedBundleTrailerV2, [u8; 32]), SignError> {
    if detached_sig_bytes.len() != SIG_TRAILER_SIZE {
        return Err(SignError::TruncatedTrailer);
    }
    let mut raw_trailer = [0u8; SIG_TRAILER_SIZE];
    raw_trailer.copy_from_slice(detached_sig_bytes);

    let trailer = SignedBundleTrailerV2::parse_and_check_envelope(&raw_trailer, min_rollback_svn)?;
    let expected_key_id = derive_key_id(&trailer.pubkey);
    if !ct_eq_8(&trailer.key_id, &expected_key_id) {
        return Err(SignError::KeyIdMismatch);
    }
    if let Some(expected) = expected_pubkey
        && !ct_eq_32(&trailer.pubkey, expected)
    {
        return Err(SignError::PublicKeyMismatch);
    }

    let kernel_blake3 = halos_hash::hash(kernel_elf_bytes);
    let sig_msg = kernel_sig_transcript_v2(
        &trailer.key_id,
        trailer.rollback_svn,
        trailer.target_arch_flags,
        trailer.build_epoch,
        &kernel_blake3,
    );
    verify(&trailer.pubkey, &sig_msg, &trailer.signature)?;
    Ok((trailer, kernel_blake3))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed25519::scalar_is_canonical;
    use crate::sha512::sha512;
    use halos_abi::{
        BUNDLE_ENTRY_SIZE, BUNDLE_MAGIC, BUNDLE_VERSION, BundleEntry, BundleHeader, BundleKind,
        encode_name, write_entry, write_header,
    };

    fn from_hex<const N: usize>(hex: &str) -> [u8; N] {
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len(), N * 2);
        let mut out = [0u8; N];
        let hex_val = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex char"),
        };
        for i in 0..N {
            out[i] = (hex_val(bytes[2 * i]) << 4) | hex_val(bytes[2 * i + 1]);
        }
        out
    }

    #[test]
    fn sha512_rfc6234_vectors() {
        let empty = sha512(b"");
        let expected_empty: [u8; 64] = from_hex(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        );
        assert_eq!(empty, expected_empty);

        let abc = sha512(b"abc");
        let expected_abc: [u8; 64] = from_hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        );
        assert_eq!(abc, expected_abc);

        let long = sha512(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
              ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        );
        let expected_long: [u8; 64] = from_hex(
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        );
        assert_eq!(long, expected_long);
    }

    #[test]
    fn sha512_block_boundaries_and_streaming_equivalence() {
        use crate::sha512::Sha512;

        let mut buf = [0u8; 256];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = u8::try_from((i * 37 + 13) & 0xFF).unwrap();
        }

        for &len in &[111usize, 112, 113, 127, 128, 129, 256] {
            let slice = &buf[..len];
            let single = sha512(slice);
            for &chunk in &[1usize, 7, 63, 128] {
                let mut h = Sha512::new();
                for part in slice.chunks(chunk) {
                    h.update(part);
                }
                assert_eq!(
                    h.finalize(),
                    single,
                    "streaming SHA-512 mismatch for len={len}, chunk={chunk}"
                );
            }
        }
    }

    #[test]
    fn rfc8032_section_7_1_vectors_and_blocklist_integrity() {
        let vectors: [(&str, &str, &[u8], &str); 4] = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                &[0x72],
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                &[0xaf, 0x82],
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                 18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
            (
                "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
                "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
                &[
                    0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae,
                    0x20, 0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e,
                    0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1,
                    0xa8, 0x36, 0xba, 0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23,
                    0x64, 0x3c, 0xe8, 0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
                ],
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589\
                 09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
            ),
        ];

        for (sk_hex, pk_hex, msg, sig_hex) in vectors {
            let sk = SigningKey::from_bytes(from_hex(sk_hex));
            let pk = from_hex(pk_hex);
            let expected_sig: [u8; 64] = from_hex(sig_hex);
            assert_eq!(sk.verifying_key().to_bytes(), pk);
            assert_eq!(sk.sign(msg).to_bytes(), expected_sig);
            assert_eq!(verify(&pk, msg, &expected_sig), Ok(()));
            assert!(is_blocklisted_pubkey(&pk));
            assert_eq!(
                validate_production_pubkey(&pk),
                Err(SignError::BlocklistedPublicKey)
            );
        }

        // Verify all-zeros, identity point, and all 5 repo unit-test seed pubkeys are blocklisted.
        assert!(is_blocklisted_pubkey(&[0u8; 32]));
        let mut id = [0u8; 32];
        id[0] = 1;
        assert!(is_blocklisted_pubkey(&id));
        for seed_byte in [0x24u8, 0x42, 0x77, 0x88, 0xAB] {
            let pk = SigningKey::from_bytes([seed_byte; 32])
                .verifying_key()
                .to_bytes();
            assert!(
                is_blocklisted_pubkey(&pk),
                "seed 0x{seed_byte:02x} pubkey must be blocklisted"
            );
            assert_eq!(
                validate_production_pubkey(&pk),
                Err(SignError::BlocklistedPublicKey)
            );
        }

        // Ephemeral non-blocklisted production key passes `validate_production_pubkey`.
        let prod_pk = SigningKey::from_bytes([0x5D; 32])
            .verifying_key()
            .to_bytes();
        assert!(!is_blocklisted_pubkey(&prod_pk));
        assert!(validate_production_pubkey(&prod_pk).is_ok());
    }

    #[test]
    fn rejects_forged_wrong_key_non_canonical_s_and_small_order() {
        let sk = SigningKey::from_bytes([0x5D; 32]);
        let pk = sk.verifying_key().to_bytes();
        let msg = b"HALOS v0.6.0 production signed boot bundle";
        let sig = sk.sign(msg).to_bytes();
        assert_eq!(verify(&pk, msg, &sig), Ok(()));

        let mut bad_s = sig;
        bad_s[32] ^= 0x01;
        assert_eq!(verify(&pk, msg, &bad_s), Err(SignError::InvalidSignature));

        let mut bad_r = sig;
        bad_r[0] ^= 0x01;
        assert!(verify(&pk, msg, &bad_r).is_err());

        assert_eq!(
            verify(&pk, b"HALOS v0.6.0 production signed boot bundlf", &sig),
            Err(SignError::InvalidSignature)
        );

        let other_pk = SigningKey::from_bytes([0x5E; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            verify(&other_pk, msg, &sig),
            Err(SignError::InvalidSignature)
        );

        let l_bytes: [u8; 32] =
            from_hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        assert!(!scalar_is_canonical(&l_bytes));

        let mut s_eq_l = sig;
        s_eq_l[32..64].copy_from_slice(&l_bytes);
        assert_eq!(
            verify(&pk, msg, &s_eq_l),
            Err(SignError::NonCanonicalScalar)
        );

        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 1;
        assert_eq!(
            VerifyingKey::from_bytes(&identity_pk),
            Err(SignError::SmallOrderKey)
        );
    }

    #[test]
    fn signing_key_debug_is_redacted() {
        use core::fmt::Write;

        struct SmallBuf {
            data: [u8; 64],
            len: usize,
        }
        impl Write for SmallBuf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let bytes = s.as_bytes();
                self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
                self.len += bytes.len();
                Ok(())
            }
        }

        let sk = SigningKey::from_bytes([0x5D; 32]);
        let mut buf = SmallBuf {
            data: [0u8; 64],
            len: 0,
        };
        write!(&mut buf, "{sk:?}").unwrap();
        let text = core::str::from_utf8(&buf.data[..buf.len]).unwrap();
        assert_eq!(text, "SigningKey([REDACTED])");
    }

    fn build_test_v2_bundle(buf: &mut [u8], payload_data: &[u8]) -> (usize, [u8; 32]) {
        let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
        let total = data_start + payload_data.len();

        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 1,
            total_size: total as u64,
            bundle_blake3: [0u8; 32],
        };
        let entry = BundleEntry {
            name: encode_name("sentinel-core.elf").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: payload_data.len() as u64,
            entry_blake3: halos_hash::hash(payload_data),
        };
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut buf[BUNDLE_HEADER_SIZE..data_start], &entry).unwrap();
        buf[data_start..total].copy_from_slice(payload_data);

        let mut h = Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..total]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        (total, hdr.bundle_blake3)
    }

    fn assert_hlossig2_tamper_rejections(
        signed: &[u8; 512],
        total: usize,
        signed_len: usize,
        pk: &[u8; 32],
    ) {
        assert_eq!(
            verify_signed_bundle_v2(&signed[..signed_len], Some(pk), 4).err(),
            Some(SignError::RollbackSvnTooLow)
        );
        let mut bad_magic = *signed;
        bad_magic[total + 7] = b'1';
        assert_eq!(
            verify_signed_bundle_v2(&bad_magic[..signed_len], Some(pk), 1).err(),
            Some(SignError::BadTrailerMagic)
        );
        let mut bad_rsv = *signed;
        bad_rsv[total + 28] = 1;
        assert_eq!(
            verify_signed_bundle_v2(&bad_rsv[..signed_len], Some(pk), 1).err(),
            Some(SignError::NonZeroReserved)
        );
        let mut bad_flags = *signed;
        bad_flags[total + 24] |= 0x10;
        assert_eq!(
            verify_signed_bundle_v2(&bad_flags[..signed_len], Some(pk), 1).err(),
            Some(SignError::InvalidArchFlags)
        );
        let mut no_x86 = *signed;
        no_x86[total + 24] &= !u8::try_from(ARCH_FLAG_X86_64).unwrap();
        assert_eq!(
            verify_signed_bundle_v2(&no_x86[..signed_len], Some(pk), 1).err(),
            Some(SignError::InvalidArchFlags)
        );
        let mut flipped_qual = *signed;
        flipped_qual[total + 24] |= u8::try_from(ARCH_FLAG_QUALIFICATION_IMAGE).unwrap();
        assert_eq!(
            verify_signed_bundle_v2(&flipped_qual[..signed_len], Some(pk), 1).err(),
            Some(SignError::InvalidSignature)
        );
        let mut bad_kid = *signed;
        bad_kid[total + 8] ^= 0xFF;
        assert_eq!(
            verify_signed_bundle_v2(&bad_kid[..signed_len], Some(pk), 1).err(),
            Some(SignError::KeyIdMismatch)
        );
        let mut bad_epoch = *signed;
        bad_epoch[total + 32] ^= 0x01;
        assert_eq!(
            verify_signed_bundle_v2(&bad_epoch[..signed_len], Some(pk), 1).err(),
            Some(SignError::InvalidSignature)
        );
        let wrong_pk = SigningKey::from_bytes([0x5E; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            verify_signed_bundle_v2(&signed[..signed_len], Some(&wrong_pk), 1).err(),
            Some(SignError::PublicKeyMismatch)
        );
    }

    #[test]
    fn hlossig2_sign_verify_tamper_downgrade_and_flag_rejection() {
        let payload_data = b"\x7fELF-halos-v06-m4-hlossig2-unit-test";
        let mut bundle = [0u8; 512];
        let (total, bundle_blake3) = build_test_v2_bundle(&mut bundle, payload_data);

        let sk = SigningKey::from_bytes([0x5D; 32]);
        let pk = sk.verifying_key().to_bytes();
        let params = SignBundleParams {
            rollback_svn: 3,
            target_arch_flags: ARCH_FLAG_X86_64 | ARCH_FLAG_REQ_HARDWARE_IOMMU,
            build_epoch: 1_700_000_000,
        };
        let trailer = sign_bundle_trailer_v2(&sk, &bundle_blake3, params).expect("sign v2");
        assert_eq!(trailer.len(), 136);
        assert_eq!(&trailer[0..8], b"HLOSSIG2");

        let signed_len = total + SIG_TRAILER_SIZE;
        let mut signed = [0u8; 512];
        signed[..total].copy_from_slice(&bundle[..total]);
        signed[total..signed_len].copy_from_slice(&trailer);

        assert!(has_sig_trailer(&signed[..signed_len]));
        assert!(!has_sig_trailer(&bundle[..total]));

        let (view, verified_trailer) =
            verify_signed_bundle_v2(&signed[..signed_len], Some(&pk), 3)
                .expect("valid HLOSSIG2 bundle");
        assert_eq!(view.header().bundle_blake3, bundle_blake3);
        assert_eq!(verified_trailer.pubkey, pk);
        assert_eq!(verified_trailer.key_id, derive_key_id(&pk));
        assert_eq!(verified_trailer.rollback_svn, 3);
        assert_eq!(
            verified_trailer.target_arch_flags,
            ARCH_FLAG_X86_64 | ARCH_FLAG_REQ_HARDWARE_IOMMU
        );
        assert_eq!(verified_trailer.build_epoch, 1_700_000_000);
        assert!(verified_trailer.requires_hardware_iommu());
        assert!(!verified_trailer.is_qualification_image());

        assert_hlossig2_tamper_rejections(&signed, total, signed_len, &pk);

        // 10. Payload bit flip rejected fail-closed (`DigestMismatch`)!
        let mut bad_payload = signed;
        bad_payload[BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE] ^= 0x01;
        assert_eq!(
            verify_signed_bundle_v2(&bad_payload[..signed_len], Some(&pk), 1).err(),
            Some(SignError::DigestMismatch)
        );

        // 11. Truncated trailer rejected fail-closed!
        assert_eq!(
            verify_signed_bundle_v2(&signed[..signed_len - 1], Some(&pk), 1).err(),
            Some(SignError::BadTrailerMagic)
        );

        // 12. Signing with `rollback_svn == 0` or invalid flags fails upfront!
        assert_eq!(
            sign_bundle_trailer_v2(
                &sk,
                &bundle_blake3,
                SignBundleParams {
                    rollback_svn: 0,
                    target_arch_flags: ARCH_FLAG_X86_64,
                    build_epoch: 0,
                }
            ),
            Err(SignError::RollbackSvnTooLow)
        );
        assert_eq!(
            sign_bundle_trailer_v2(
                &sk,
                &bundle_blake3,
                SignBundleParams {
                    rollback_svn: 1,
                    target_arch_flags: ARCH_FLAG_X86_64 | (1 << 5),
                    build_epoch: 0,
                }
            ),
            Err(SignError::InvalidArchFlags)
        );
    }

    #[test]
    fn unsigned_bundle_containing_trailer_magic_at_eof_minus_136_is_not_signed() {
        let mut payload_data = [0x41u8; 160];
        let magic_off = payload_data.len() - SIG_TRAILER_SIZE;
        payload_data[magic_off..magic_off + 8].copy_from_slice(&SIG_TRAILER_MAGIC_V2);

        let mut bundle = [0u8; 512];
        let (total, _) = build_test_v2_bundle(&mut bundle, &payload_data);
        assert_eq!(
            &bundle[total - SIG_TRAILER_SIZE..total - SIG_TRAILER_SIZE + 8],
            &SIG_TRAILER_MAGIC_V2
        );
        assert!(!has_sig_trailer(&bundle[..total]));

        // Non-bundle garbage with `HLOSSIG2` magic at EOF - 136 fails closed.
        let mut garbage = [0xAAu8; BUNDLE_HEADER_SIZE + SIG_TRAILER_SIZE + 16];
        let g_payload_len = garbage.len() - SIG_TRAILER_SIZE;
        garbage[g_payload_len..g_payload_len + 8].copy_from_slice(&SIG_TRAILER_MAGIC_V2);
        assert!(!has_sig_trailer(&garbage));
    }

    #[test]
    fn detached_kernel_v2_sign_verify_and_cross_domain_separation() {
        let kernel_elf = b"\x7fELF\x02\x01\x01\x00halos-ring0-kernel-test-payload";
        let sk = SigningKey::from_bytes([0x5D; 32]);
        let pk = sk.verifying_key().to_bytes();
        let params = SignBundleParams {
            rollback_svn: 4,
            target_arch_flags: ARCH_FLAG_X86_64 | ARCH_FLAG_REQ_HARDWARE_IOMMU,
            build_epoch: 1_700_000_000,
        };
        let (sig, expected_digest) = sign_kernel_v2(&sk, kernel_elf, params).expect("sign kernel");
        assert_eq!(expected_digest, halos_hash::hash(kernel_elf));

        let (trailer, digest) =
            verify_detached_kernel_v2(kernel_elf, &sig, Some(&pk), 4).expect("verify kernel");
        assert_eq!(digest, expected_digest);
        assert_eq!(trailer.rollback_svn, 4);

        // Downgrade rejected (`min_svn = 5 > 4`)
        assert_eq!(
            verify_detached_kernel_v2(kernel_elf, &sig, Some(&pk), 5),
            Err(SignError::RollbackSvnTooLow)
        );
        // 1-bit kernel flip rejected
        let mut bad_kernel = *kernel_elf;
        bad_kernel[8] ^= 0x01;
        assert_eq!(
            verify_detached_kernel_v2(&bad_kernel, &sig, Some(&pk), 1),
            Err(SignError::InvalidSignature)
        );
        // Cross-domain confusion: bundle-signed trailer over identical digest MUST fail kernel verify!
        let bundle_trailer =
            sign_bundle_trailer_v2(&sk, &expected_digest, params).expect("bundle trailer");
        assert_eq!(
            verify_detached_kernel_v2(kernel_elf, &bundle_trailer, Some(&pk), 1),
            Err(SignError::InvalidSignature)
        );
    }
}
