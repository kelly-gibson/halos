#![no_main]

use halos_abi::{
    BUNDLE_ENTRY_SIZE, BUNDLE_HASH_DOMAIN, BUNDLE_HEADER_SIZE, BUNDLE_MAGIC, BUNDLE_VERSION,
    BundleView, MAX_BUNDLE_ENTRIES, parse_bundle_header,
};
use halos_hash::Hasher;
use halos_sign::{
    SIG_TRAILER_SIZE, Signature, SignedBundleTrailerV2, VerifyingKey, is_blocklisted_pubkey,
    validate_production_pubkey, verify, verify_bundle_digests, verify_signed_bundle_v2,
};
use libfuzzer_sys::fuzz_target;

fn reseal_bundle_blake3(buf: &mut [u8]) {
    if buf.len() < BUNDLE_HEADER_SIZE {
        return;
    }
    let mut h = Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
    h.update(&buf[0..24]);
    h.update(&buf[BUNDLE_HEADER_SIZE..]);
    let digest = h.finalize();
    buf[24..56].copy_from_slice(&digest);
}

fuzz_target!(|data: &[u8]| {
    // 1. Raw HALOS_BUNDLE v2 header & directory parser
    let _ = parse_bundle_header(data);
    let _ = BundleView::parse(data);

    // 2. BLAKE3-resealed HALOS_BUNDLE v2 (penetrates into entry bounds/overlap/alignment)
    if data.len() >= BUNDLE_HEADER_SIZE && data.len() <= 32 * 1024 {
        let mut resealed = data.to_vec();
        let total = resealed.len() as u64;
        let max_entries = ((resealed.len() - BUNDLE_HEADER_SIZE) / BUNDLE_ENTRY_SIZE)
            .min(MAX_BUNDLE_ENTRIES);
        let raw_count =
            u32::from_le_bytes([resealed[12], resealed[13], resealed[14], resealed[15]]);
        let entry_count = if max_entries == 0 {
            0u32
        } else if (raw_count as usize) <= max_entries {
            raw_count
        } else {
            raw_count % (max_entries as u32 + 1)
        };
        resealed[0..8].copy_from_slice(&BUNDLE_MAGIC);
        resealed[8..12].copy_from_slice(&BUNDLE_VERSION.to_le_bytes());
        resealed[12..16].copy_from_slice(&entry_count.to_le_bytes());
        resealed[16..24].copy_from_slice(&total.to_le_bytes());
        reseal_bundle_blake3(&mut resealed);
        if let Ok(view) = BundleView::parse(&resealed) {
            let _ = verify_bundle_digests(&view);
            let _ = view.validate_bootable_v2();
        }
    }

    // 3. Direct 136-byte HLOSSIG2 trailer envelope parser
    if data.len() >= SIG_TRAILER_SIZE {
        let mut trailer_raw = [0u8; SIG_TRAILER_SIZE];
        trailer_raw.copy_from_slice(&data[data.len() - SIG_TRAILER_SIZE..]);
        let _ = SignedBundleTrailerV2::parse_and_check_envelope(&trailer_raw, 1);
        let _ = SignedBundleTrailerV2::parse_and_check_envelope(&trailer_raw, 5);
    }

    // 4. Ed25519 verifying key / torsion / blocklist / signature decode & verification
    if data.len() >= 32 {
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&data[0..32]);
        let blocked = is_blocklisted_pubkey(&pk_bytes);
        let prod_res = validate_production_pubkey(&pk_bytes);
        if blocked {
            assert!(prod_res.is_err(), "blocklisted key must never validate");
        }
        let _ = VerifyingKey::from_bytes(&pk_bytes);
        if data.len() >= 96 {
            let mut sig_bytes = [0u8; 64];
            sig_bytes.copy_from_slice(&data[32..96]);
            let sig = Signature::from_bytes(sig_bytes);
            let _ = verify(&pk_bytes, &data[96..], &sig.to_bytes());
        }
    }

    // 5. Full end-to-end signed bundle v2 verification (unpinned + pinned key)
    let _ = verify_signed_bundle_v2(data, None, 1);
    if data.len() >= 32 {
        let mut pin = [0u8; 32];
        pin.copy_from_slice(&data[0..32]);
        let _ = verify_signed_bundle_v2(data, Some(&pin), 1);
    }
});
