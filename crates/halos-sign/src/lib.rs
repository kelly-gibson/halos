//! Zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` RFC 8032 Ed25519
//! signing and canonical `HALOS_BUNDLE` signed-trailer verification for HALOS v0.5.0.
//!
//! # Canonical 104-Byte Signed Bundle Trailer (`HLOSSIG1`)
//!
//! Appended immediately after a complete `HALOS_BUNDLE` archive:
//! - `0..8`:   `SIG_TRAILER_MAGIC` (`b"HLOSSIG1"`)
//! - `8..40`:  32-byte compressed Ed25519 signer public key
//! - `40..104`: 64-byte RFC 8032 Ed25519 signature over `BUNDLE_SIG_DOMAIN || bundle_blake3`

#![no_std]
#![forbid(unsafe_code)]

pub mod ed25519;
pub mod sha512;

use core::hint::black_box;
use halos_abi::{BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BundleView, parse_bundle_header};
use halos_hash::Hasher;

pub use ed25519::{SignError, Signature, SigningKey, VerifyingKey, ct_eq_32, verify};

/// 8-byte canonical magic prefix of a HALOS signed-bundle trailer.
pub const SIG_TRAILER_MAGIC: [u8; 8] = *b"HLOSSIG1";

/// Exact byte length of the signed-bundle trailer (`magic(8) | pubkey(32) | signature(64)`).
pub const SIG_TRAILER_SIZE: usize = 104;

/// Domain-separation prefix signed ahead of `BundleHeader::bundle_blake3`
/// (`BUNDLE_SIG_DOMAIN || bundle_blake3`, exact 58-byte Ed25519 signing input).
pub const BUNDLE_SIG_DOMAIN: &[u8; 26] = b"HALOS-v0.5.0-BUNDLE-SIG-v1";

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

#[inline]
fn bundle_sig_message(bundle_blake3: &[u8; 32]) -> [u8; 58] {
    let mut msg = [0u8; 58];
    msg[0..26].copy_from_slice(BUNDLE_SIG_DOMAIN);
    msg[26..58].copy_from_slice(bundle_blake3);
    msg
}

/// Returns `true` if `bytes` ends with a 104-byte `HLOSSIG1` trailer positioned
/// immediately after the `HALOS_BUNDLE` payload.
#[inline]
pub fn has_sig_trailer(bytes: &[u8]) -> bool {
    if bytes.len() < BUNDLE_HEADER_SIZE + SIG_TRAILER_SIZE {
        return false;
    }
    let payload_len = bytes.len() - SIG_TRAILER_SIZE;
    if bytes[payload_len..payload_len + SIG_TRAILER_MAGIC.len()] != SIG_TRAILER_MAGIC {
        return false;
    }
    if let Ok(hdr) = parse_bundle_header(bytes) {
        return hdr.total_size == payload_len as u64;
    }
    true
}

/// Verify BOTH the whole-bundle domain-separated BLAKE3 digest AND every
/// per-entry BLAKE3 digest of `view` in constant time in a single pass.
///
/// Returns the verified 32-byte `bundle_blake3` on success.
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

/// Sign a 32-byte `HALOS_BUNDLE` domain-separated BLAKE3 digest (prefixed with
/// [`BUNDLE_SIG_DOMAIN`]) and encode the canonical 104-byte `HLOSSIG1` trailer
/// (`magic(8) | pubkey(32) | signature(64)`).
pub fn sign_bundle_trailer(
    signing_key: &SigningKey,
    bundle_blake3: &[u8; 32],
) -> [u8; SIG_TRAILER_SIZE] {
    let pubkey = signing_key.verifying_key().to_bytes();
    let sig_msg = bundle_sig_message(bundle_blake3);
    let sig = signing_key.sign(&sig_msg).to_bytes();

    let mut trailer = [0u8; SIG_TRAILER_SIZE];
    trailer[0..8].copy_from_slice(&SIG_TRAILER_MAGIC);
    trailer[8..40].copy_from_slice(&pubkey);
    trailer[40..104].copy_from_slice(&sig);
    trailer
}

/// Split and cryptographically verify a signed `HALOS_BUNDLE` (`payload || HLOSSIG1 trailer`).
///
/// Verification order (fail-closed, single-pass):
/// 1. Validates trailer length and `HLOSSIG1` magic.
/// 2. Enforces `expected_pubkey` in constant time when provided.
/// 3. Parses `BundleView` over the stripped `payload` and runs
///    [`verify_bundle_digests`] ONCE (whole-bundle + every per-entry BLAKE3).
/// 4. Verifies the RFC 8032 Ed25519 signature over `BUNDLE_SIG_DOMAIN || bundle_blake3`
///    using the signer public key.
///
/// Returns `Ok((bundle_view, signer_pubkey))` on success.
pub fn verify_signed_bundle<'a>(
    bytes: &'a [u8],
    expected_pubkey: Option<&[u8; 32]>,
) -> Result<(BundleView<'a>, [u8; 32]), SignError> {
    if bytes.len() < SIG_TRAILER_SIZE + BUNDLE_HEADER_SIZE {
        return Err(SignError::TruncatedTrailer);
    }

    let payload_len = bytes.len() - SIG_TRAILER_SIZE;
    let (payload, trailer) = bytes.split_at(payload_len);

    if trailer[0..8] != SIG_TRAILER_MAGIC {
        return Err(SignError::BadTrailerMagic);
    }

    let mut pubkey = [0u8; 32];
    let mut sig = [0u8; 64];
    pubkey.copy_from_slice(&trailer[8..40]);
    sig.copy_from_slice(&trailer[40..104]);

    if let Some(expected) = expected_pubkey
        && !ct_eq_32(&pubkey, expected)
    {
        return Err(SignError::PublicKeyMismatch);
    }

    let view = BundleView::parse(payload).map_err(|_| SignError::InvalidBundle)?;
    let actual_blake3 = verify_bundle_digests(&view)?;

    let sig_msg = bundle_sig_message(&actual_blake3);
    verify(&pubkey, &sig_msg, &sig)?;
    Ok((view, pubkey))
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

        // Two-block RFC 6234 vector (112 bytes)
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
            *b = ((i * 37 + 13) & 0xFF) as u8;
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
    fn rfc8032_section_7_1_test_1_empty_msg() {
        let sk_bytes: [u8; 32] =
            from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let expected_pk: [u8; 32] =
            from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let expected_sig: [u8; 64] = from_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );

        let sk = SigningKey::from_bytes(sk_bytes);
        let pk = sk.verifying_key();
        assert_eq!(pk.to_bytes(), expected_pk);

        let sig = sk.sign(b"");
        assert_eq!(sig.to_bytes(), expected_sig);
        assert_eq!(verify(&expected_pk, b"", &expected_sig), Ok(()));
        assert_eq!(pk.verify(b"", &sig), Ok(()));
    }

    #[test]
    fn rfc8032_section_7_1_test_2_single_byte_72() {
        let sk_bytes: [u8; 32] =
            from_hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let expected_pk: [u8; 32] =
            from_hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let expected_sig: [u8; 64] = from_hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );

        let sk = SigningKey::from_bytes(sk_bytes);
        assert_eq!(sk.verifying_key().to_bytes(), expected_pk);
        let sig = sk.sign(&[0x72]);
        assert_eq!(sig.to_bytes(), expected_sig);
        assert_eq!(verify(&expected_pk, &[0x72], &expected_sig), Ok(()));
    }

    #[test]
    fn rfc8032_section_7_1_test_3_two_bytes_af82() {
        let sk_bytes: [u8; 32] =
            from_hex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let expected_pk: [u8; 32] =
            from_hex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        let expected_sig: [u8; 64] = from_hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );

        let sk = SigningKey::from_bytes(sk_bytes);
        assert_eq!(sk.verifying_key().to_bytes(), expected_pk);
        let sig = sk.sign(&[0xaf, 0x82]);
        assert_eq!(sig.to_bytes(), expected_sig);
        assert_eq!(verify(&expected_pk, &[0xaf, 0x82], &expected_sig), Ok(()));
    }

    #[test]
    fn rfc8032_section_7_1_test_sha_abc() {
        let sk_bytes: [u8; 32] =
            from_hex("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
        let expected_pk: [u8; 32] =
            from_hex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
        let msg: [u8; 64] = from_hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        );
        let expected_sig: [u8; 64] = from_hex(
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589\
             09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
        );

        assert_eq!(msg, sha512(b"abc"));
        let sk = SigningKey::from_bytes(sk_bytes);
        assert_eq!(sk.verifying_key().to_bytes(), expected_pk);
        let sig = sk.sign(&msg);
        assert_eq!(sig.to_bytes(), expected_sig);
        assert_eq!(verify(&expected_pk, &msg, &expected_sig), Ok(()));
    }

    #[test]
    fn rejects_forged_wrong_key_non_canonical_s_and_small_order() {
        let sk = SigningKey::from_bytes([0x42; 32]);
        let pk = sk.verifying_key().to_bytes();
        let msg = b"HALOS v0.5.0 production signed boot bundle";
        let sig = sk.sign(msg).to_bytes();
        assert_eq!(verify(&pk, msg, &sig), Ok(()));

        // 1. Forged signature (bit flip in S and in R)
        let mut bad_s = sig;
        bad_s[32] ^= 0x01;
        assert_eq!(verify(&pk, msg, &bad_s), Err(SignError::InvalidSignature));

        let mut bad_r = sig;
        bad_r[0] ^= 0x01;
        assert!(verify(&pk, msg, &bad_r).is_err());

        // 2. Modified message
        assert_eq!(
            verify(&pk, b"HALOS v0.5.0 production signed boot bundlf", &sig),
            Err(SignError::InvalidSignature)
        );

        // 3. Wrong public key
        let other_pk = SigningKey::from_bytes([0x24; 32]).verifying_key().to_bytes();
        assert_eq!(verify(&other_pk, msg, &sig), Err(SignError::InvalidSignature));

        // 4. Non-canonical S >= L (exact L, and S + L malleation)
        let l_bytes: [u8; 32] =
            from_hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        assert!(!scalar_is_canonical(&l_bytes));

        let mut s_eq_l = sig;
        s_eq_l[32..64].copy_from_slice(&l_bytes);
        assert_eq!(verify(&pk, msg, &s_eq_l), Err(SignError::NonCanonicalScalar));

        // Malleated S' = S + L (still satisfies [S']B == [S]B mathematically!)
        let mut s_plus_l = [0u8; 32];
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = (sig[32 + i] as u16) + (l_bytes[i] as u16) + carry;
            s_plus_l[i] = sum as u8;
            carry = sum >> 8;
        }
        let mut malleated = sig;
        malleated[32..64].copy_from_slice(&s_plus_l);
        assert_eq!(
            verify(&pk, msg, &malleated),
            Err(SignError::NonCanonicalScalar)
        );

        // 5. Low-order torsion public key (identity point y = 1, x = 0)
        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 1;
        assert_eq!(
            VerifyingKey::from_bytes(&identity_pk),
            Err(SignError::SmallOrderKey)
        );
        assert_eq!(
            verify(&identity_pk, msg, &sig),
            Err(SignError::SmallOrderKey)
        );

        // 6. Non-canonical field element y = p = 2^255 - 19
        let mut non_canon_y = [0xFFu8; 32];
        non_canon_y[0] = 0xED; // 2^255 - 19
        non_canon_y[31] = 0x7F;
        assert_eq!(
            VerifyingKey::from_bytes(&non_canon_y),
            Err(SignError::InvalidPoint)
        );

        // 7. Non-canonical zero point x == 0 && sign == 1 ([1, 0, .., 0x80])
        let mut non_canon_zero = [0u8; 32];
        non_canon_zero[0] = 1;
        non_canon_zero[31] = 0x80;
        assert_eq!(
            VerifyingKey::from_bytes(&non_canon_zero),
            Err(SignError::InvalidPoint)
        );
        assert_eq!(
            verify(&non_canon_zero, msg, &sig),
            Err(SignError::InvalidPoint)
        );
        let mut sig_bad_zero_r = sig;
        sig_bad_zero_r[0..32].copy_from_slice(&non_canon_zero);
        assert_eq!(
            verify(&pk, msg, &sig_bad_zero_r),
            Err(SignError::InvalidSignature)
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

        let sk = SigningKey::from_bytes([0xAB; 32]);
        let mut buf = SmallBuf {
            data: [0u8; 64],
            len: 0,
        };
        write!(&mut buf, "{:?}", sk).unwrap();
        let text = core::str::from_utf8(&buf.data[..buf.len]).unwrap();
        assert_eq!(text, "SigningKey([REDACTED])");
    }

    #[test]
    fn signed_bundle_trailer_round_trip_and_tamper_rejection() {
        let payload_data = b"\x7fELF-halos-m6-signed-bundle-unit-test";
        let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
        let total = data_start + payload_data.len();

        let mut bundle = [0u8; 512];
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
        write_header(&mut bundle[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut bundle[BUNDLE_HEADER_SIZE..data_start], &entry).unwrap();
        bundle[data_start..total].copy_from_slice(payload_data);

        let mut h = Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&bundle[0..24]);
        h.update(&bundle[BUNDLE_HEADER_SIZE..total]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut bundle[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();

        let sk = SigningKey::from_bytes([0x77; 32]);
        let pk = sk.verifying_key().to_bytes();
        let trailer = sign_bundle_trailer(&sk, &hdr.bundle_blake3);

        let signed_len = total + SIG_TRAILER_SIZE;
        let mut signed = [0u8; 512];
        signed[..total].copy_from_slice(&bundle[..total]);
        signed[total..signed_len].copy_from_slice(&trailer);

        assert!(has_sig_trailer(&signed[..signed_len]));
        assert!(!has_sig_trailer(&bundle[..total]));

        let (verified_view, verified_pk) =
            verify_signed_bundle(&signed[..signed_len], Some(&pk)).expect("valid signed bundle");
        assert_eq!(verified_view.header().bundle_blake3, hdr.bundle_blake3);
        assert_eq!(verified_view.entries().len(), 1);
        assert_eq!(verified_view.entry_data(&verified_view.entries()[0]), payload_data);
        assert_eq!(verified_pk, pk);

        // Domain separation check: signing raw bundle_blake3 without BUNDLE_SIG_DOMAIN must fail!
        let mut undomained = signed;
        let raw_sig = sk.sign(&hdr.bundle_blake3).to_bytes();
        undomained[total + 40..signed_len].copy_from_slice(&raw_sig);
        assert_eq!(
            verify_signed_bundle(&undomained[..signed_len], Some(&pk)).err(),
            Some(SignError::InvalidSignature)
        );

        // Wrong expected pubkey fails closed
        let wrong_pk = SigningKey::from_bytes([0x88; 32]).verifying_key().to_bytes();
        assert_eq!(
            verify_signed_bundle(&signed[..signed_len], Some(&wrong_pk)).err(),
            Some(SignError::PublicKeyMismatch)
        );

        // Payload bit flip fails closed
        let mut bad_payload = signed;
        bad_payload[data_start] ^= 0x01;
        assert_eq!(
            verify_signed_bundle(&bad_payload[..signed_len], Some(&pk)).err(),
            Some(SignError::DigestMismatch)
        );

        // Recomputing whole-bundle BLAKE3 without updating entry_blake3 fails with EntryDigestMismatch(0)
        let mut bad_entry = bad_payload;
        let mut h2 = Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h2.update(&bad_entry[0..24]);
        h2.update(&bad_entry[BUNDLE_HEADER_SIZE..total]);
        bad_entry[24..56].copy_from_slice(&h2.finalize());
        assert_eq!(
            verify_signed_bundle(&bad_entry[..signed_len], Some(&pk)).err(),
            Some(SignError::EntryDigestMismatch(0))
        );

        // Signature bit flip fails closed
        let mut bad_sig = signed;
        bad_sig[signed_len - 1] ^= 0x01;
        assert!(verify_signed_bundle(&bad_sig[..signed_len], Some(&pk)).is_err());

        // Truncated trailer fails closed
        assert!(verify_signed_bundle(&signed[..signed_len - 1], Some(&pk)).is_err());
    }

    #[test]
    fn unsigned_bundle_containing_trailer_magic_at_eof_minus_104_is_not_signed() {
        let mut payload_data = [0x41u8; 128];
        // Place b"HLOSSIG1" at exact offset `payload_len - 104` (i.e. `EOF - 104` of bundle).
        let magic_off = payload_data.len() - SIG_TRAILER_SIZE;
        payload_data[magic_off..magic_off + 8].copy_from_slice(&SIG_TRAILER_MAGIC);

        let data_start = BUNDLE_HEADER_SIZE + BUNDLE_ENTRY_SIZE;
        let total = data_start + payload_data.len();

        let mut bundle = [0u8; 512];
        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 1,
            total_size: total as u64,
            bundle_blake3: [0u8; 32],
        };
        let entry = BundleEntry {
            name: encode_name("payload.bin").unwrap(),
            kind: BundleKind::ElfImage,
            offset: data_start as u64,
            len: payload_data.len() as u64,
            entry_blake3: halos_hash::hash(&payload_data),
        };
        write_header(&mut bundle[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        write_entry(&mut bundle[BUNDLE_HEADER_SIZE..data_start], &entry).unwrap();
        bundle[data_start..total].copy_from_slice(&payload_data);

        let mut h = Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&bundle[0..24]);
        h.update(&bundle[BUNDLE_HEADER_SIZE..total]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut bundle[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();

        // Confirm magic bytes truly sit at EOF - 104, yet has_sig_trailer() returns false!
        assert_eq!(
            &bundle[total - SIG_TRAILER_SIZE..total - SIG_TRAILER_SIZE + 8],
            &SIG_TRAILER_MAGIC
        );
        assert!(!has_sig_trailer(&bundle[..total]));
    }
}
