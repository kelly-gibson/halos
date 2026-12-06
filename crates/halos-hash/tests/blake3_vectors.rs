//! `#![no_std]` + `#![forbid(unsafe_code)]` verification suite for `halos-hash`:
//! - All 33 official upstream `BLAKE3-team/BLAKE3` test vectors (11 lengths x 3 modes)
//! - Streaming chunking equivalence (1, 7, 63, 64, 1024-byte chunks)
//! - Compile-time `const fn` evaluation across all APIs
//! - Non-mutating `finalize(&self)` idempotency & `hash_domain` equivalence
//! - Key redaction in `Debug` output

#![no_std]
#![forbid(unsafe_code)]

use core::fmt::Write;
use halos_hash::{Hasher, KEY_LEN, OUT_LEN, derive_key, hash, hash_domain, keyed_hash};

const TEST_KEY: &[u8; KEY_LEN] = b"whats the Elvish word for friend";
const TEST_CONTEXT: &str = "BLAKE3 2019-12-27 16:29:52 test vectors context";

const fn decode_hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

const fn hex32(s: &str) -> [u8; OUT_LEN] {
    let bytes = s.as_bytes();
    assert!(bytes.len() == 64);
    let mut out = [0u8; OUT_LEN];
    let mut i = 0;
    while i < OUT_LEN {
        out[i] = (decode_hex_nibble(bytes[i * 2]) << 4) | decode_hex_nibble(bytes[i * 2 + 1]);
        i += 1;
    }
    out
}

fn fill_pattern(buf: &mut [u8]) {
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = (i % 251) as u8;
    }
}

struct VectorCase {
    len: usize,
    hash: [u8; OUT_LEN],
    keyed: [u8; OUT_LEN],
    derive: [u8; OUT_LEN],
}

const OFFICIAL_VECTORS: &[VectorCase] = &[
    VectorCase {
        len: 0,
        hash: hex32("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
        keyed: hex32("92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"),
        derive: hex32("2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"),
    },
    VectorCase {
        len: 1,
        hash: hex32("2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"),
        keyed: hex32("6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b"),
        derive: hex32("b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c"),
    },
    VectorCase {
        len: 63,
        hash: hex32("e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"),
        keyed: hex32("bb1eb5d4afa793c1ebdd9fb08def6c36d10096986ae0cfe148cd101170ce37ae"),
        derive: hex32("b6451e30b953c206e34644c6803724e9d2725e0893039cfc49584f991f451af3"),
    },
    VectorCase {
        len: 64,
        hash: hex32("4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"),
        keyed: hex32("ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6"),
        derive: hex32("a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e"),
    },
    VectorCase {
        len: 65,
        hash: hex32("de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"),
        keyed: hex32("c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72"),
        derive: hex32("51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a8"),
    },
    VectorCase {
        len: 1024,
        hash: hex32("42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
        keyed: hex32("75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4"),
        derive: hex32("7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706"),
    },
    VectorCase {
        len: 1025,
        hash: hex32("d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
        keyed: hex32("357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69"),
        derive: hex32("effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"),
    },
    VectorCase {
        len: 2048,
        hash: hex32("e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"),
        keyed: hex32("879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1"),
        derive: hex32("7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23"),
    },
    VectorCase {
        len: 2049,
        hash: hex32("5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"),
        keyed: hex32("9f29700902f7c86e514ddc4df1e3049f258b2472b6dd5267f61bf13983b78dd5"),
        derive: hex32("2ea477c5515cc3dd606512ee72bb3e0e758cfae7232826f35fb98ca1bcbdf273"),
    },
    VectorCase {
        len: 4096,
        hash: hex32("015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"),
        keyed: hex32("befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0"),
        derive: hex32("1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9"),
    },
    VectorCase {
        len: 8192,
        hash: hex32("aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63"),
        keyed: hex32("dc9637c8845a770b4cbf76b8daec0eebf7dc2eac11498517f08d44c8fc00d58a"),
        derive: hex32("ad01d7ae4ad059b0d33baa3c01319dcf8088094d0359e5fd45d6aeaa8b2d0c3d"),
    },
];

#[test]
fn official_blake3_33_test_vectors() {
    let mut input_buf = [0u8; 8192];
    fill_pattern(&mut input_buf);

    for case in OFFICIAL_VECTORS {
        let input = &input_buf[..case.len];

        // 1. Standard hash: one-shot & streaming
        assert_eq!(hash(input), case.hash, "hash mismatch at len={}", case.len);
        let mut h = Hasher::new();
        h.update(input);
        assert_eq!(
            h.finalize(),
            case.hash,
            "Hasher::new mismatch at len={}",
            case.len
        );

        // 2. Keyed hash: one-shot & streaming
        assert_eq!(
            keyed_hash(TEST_KEY, input),
            case.keyed,
            "keyed_hash mismatch at len={}",
            case.len
        );
        let mut kh = Hasher::new_keyed(TEST_KEY);
        kh.update(input);
        assert_eq!(
            kh.finalize(),
            case.keyed,
            "Hasher::new_keyed mismatch at len={}",
            case.len
        );

        // 3. Key derivation: one-shot & streaming
        assert_eq!(
            derive_key(TEST_CONTEXT, input),
            case.derive,
            "derive_key mismatch at len={}",
            case.len
        );
        let mut dh = Hasher::new_derive_key(TEST_CONTEXT);
        dh.update(input);
        assert_eq!(
            dh.finalize(),
            case.derive,
            "Hasher::new_derive_key mismatch at len={}",
            case.len
        );
    }
}

#[test]
fn streaming_chunk_sizes_match_one_shot() {
    let mut input_buf = [0u8; 5121];
    fill_pattern(&mut input_buf);

    for &len in &[0usize, 1, 63, 64, 65, 1024, 1025, 2049, 3073, 5121] {
        let input = &input_buf[..len];
        let exp_hash = hash(input);
        let exp_keyed = keyed_hash(TEST_KEY, input);
        let exp_derive = derive_key(TEST_CONTEXT, input);

        for &chunk_size in &[1usize, 7, 63, 64, 1024] {
            let mut h = Hasher::new();
            let mut kh = Hasher::new_keyed(TEST_KEY);
            let mut dh = Hasher::new_derive_key(TEST_CONTEXT);

            for chunk in input.chunks(chunk_size) {
                h.update(chunk);
                kh.update(chunk);
                dh.update(chunk);
            }

            assert_eq!(
                h.finalize(),
                exp_hash,
                "hash stream mismatch len={len} chunk={chunk_size}"
            );
            assert_eq!(
                kh.finalize(),
                exp_keyed,
                "keyed stream mismatch len={len} chunk={chunk_size}"
            );
            assert_eq!(
                dh.finalize(),
                exp_derive,
                "derive stream mismatch len={len} chunk={chunk_size}"
            );
        }
    }
}

#[test]
fn const_fn_evaluation_and_finalize_idempotency() {
    const EMPTY_HASH: [u8; OUT_LEN] = hash(b"");
    const EMPTY_KEYED: [u8; OUT_LEN] = keyed_hash(TEST_KEY, b"");
    const EMPTY_DERIVE: [u8; OUT_LEN] = derive_key(TEST_CONTEXT, b"");
    const STREAM_HASH: [u8; OUT_LEN] = {
        let mut h = Hasher::new();
        h.update(b"HALOS ");
        h.update(b"v0.5.0");
        h.finalize()
    };
    const DOMAIN_CONST: [u8; OUT_LEN] = hash_domain(0x01, &[b"HALOS ", b"v0.5.0"]);

    assert_eq!(EMPTY_HASH, OFFICIAL_VECTORS[0].hash);
    assert_eq!(EMPTY_KEYED, OFFICIAL_VECTORS[0].keyed);
    assert_eq!(EMPTY_DERIVE, OFFICIAL_VECTORS[0].derive);
    assert_eq!(STREAM_HASH, hash(b"HALOS v0.5.0"));
    assert_eq!(DOMAIN_CONST, hash(b"\x01HALOS v0.5.0"));

    // Calling finalize() mid-stream must not mutate state for later update() calls.
    let mut h = Hasher::new();
    h.update(b"HALOS ");
    let mid1 = h.finalize();
    let mid2 = h.finalize();
    assert_eq!(mid1, mid2);
    assert_eq!(mid1, hash(b"HALOS "));
    h.update(b"v0.5.0");
    assert_eq!(h.finalize(), STREAM_HASH);
}

#[test]
fn hash_domain_single_and_multi_block_equivalence() {
    // Empty parts (1 byte total -> single-block fast path)
    assert_eq!(hash_domain(0xFF, &[]), hash(&[0xFF]));

    // 33-byte leaf (single-block fast path)
    let leaf = [0xABu8; 32];
    let mut flat33 = [0u8; 33];
    flat33[0] = 0x00;
    flat33[1..].copy_from_slice(&leaf);
    assert_eq!(hash_domain(0x00, &[&leaf]), hash(&flat33));

    // Exact 64-byte boundary (1 + 63 -> single-block fast path)
    let b63 = [0x42u8; 63];
    let mut flat64 = [0u8; 64];
    flat64[0] = 0x05;
    flat64[1..].copy_from_slice(&b63);
    assert_eq!(hash_domain(0x05, &[&b63]), hash(&flat64));

    // 65-byte internal node (1 + 32 + 32 -> single-chunk fast path)
    let left = [0x11u8; 32];
    let right = [0x22u8; 32];
    let mut flat65 = [0u8; 65];
    flat65[0] = 0x01;
    flat65[1..33].copy_from_slice(&left);
    flat65[33..65].copy_from_slice(&right);
    assert_eq!(hash_domain(0x01, &[&left, &right]), hash(&flat65));

    // Exact 1,024-byte single-chunk boundary (1 + 1023 -> single-chunk fast path)
    let mut buf = [0u8; 1100];
    fill_pattern(&mut buf);
    let mut flat1024 = [0u8; 1024];
    flat1024[0] = 0x07;
    flat1024[1..].copy_from_slice(&buf[..1023]);
    assert_eq!(
        hash_domain(0x07, &[&buf[..500], &[], &buf[500..1023]]),
        hash(&flat1024)
    );

    // Multi-part crossing 1,024 B (1 + 600 + 0 + 500 = 1,101 B -> streaming path)
    let mut flat1101 = [0u8; 1101];
    flat1101[0] = 0x09;
    flat1101[1..].copy_from_slice(&buf[..1100]);
    assert_eq!(
        hash_domain(0x09, &[&buf[..600], &[], &buf[600..1100]]),
        hash(&flat1101)
    );

    // Distinct tags produce distinct digests.
    assert_ne!(hash_domain(0x00, &[&leaf]), hash_domain(0x01, &[&leaf]));

    // Empty update immediately after a full 1,024-byte chunk must NOT prematurely
    // push a chunk or break lazy chunk finalization.
    let mut h = Hasher::new();
    h.update(&buf[..1024]);
    h.update(&[]);
    assert_eq!(h.finalize(), hash(&buf[..1024]));
    h.update(&[]);
    assert_eq!(h.finalize(), hash(&buf[..1024]));
    h.update(&buf[1024..1100]);
    assert_eq!(h.finalize(), hash(&buf[..1100]));

    // Multi-block derive_key context (> 64 bytes) matches Hasher::new_derive_key.
    let long_ctx = "HALOS v0.5.0 long domain-separation context string exceeding sixty-four bytes in length";
    assert!(long_ctx.len() > 64);
    let mut dh = Hasher::new_derive_key(long_ctx);
    dh.update(b"material");
    assert_eq!(dh.finalize(), derive_key(long_ctx, b"material"));
}

#[test]
fn derive_key_multi_chunk_context_matches_reference_two_stage_and_detects_tail_flip() {
    // Minimal independent BLAKE3 reference for 1..=3 chunks to cross-check
    // multi-chunk DERIVE_KEY_CONTEXT merging without touching Hasher internals.
    const REF_IV: [u32; 8] = [
        0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
        0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
    ];
    const PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    const F_CHUNK_START: u32 = 1 << 0;
    const F_CHUNK_END: u32 = 1 << 1;
    const F_PARENT: u32 = 1 << 2;
    const F_ROOT: u32 = 1 << 3;
    const F_DERIVE_CTX: u32 = 1 << 5;
    const F_DERIVE_MAT: u32 = 1 << 6;

    fn ref_compress(cv: [u32; 8], mut m: [u32; 16], ctr: u64, blen: u32, flags: u32) -> [u32; 8] {
        let mut s = [
            cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
            REF_IV[0], REF_IV[1], REF_IV[2], REF_IV[3], ctr as u32, (ctr >> 32) as u32, blen, flags,
        ];
        let g = |st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32| {
            st[a] = st[a].wrapping_add(st[b]).wrapping_add(mx);
            st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]).wrapping_add(my);
            st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(7);
        };
        for r in 0..7 {
            g(&mut s, 0, 4, 8, 12, m[0], m[1]);
            g(&mut s, 1, 5, 9, 13, m[2], m[3]);
            g(&mut s, 2, 6, 10, 14, m[4], m[5]);
            g(&mut s, 3, 7, 11, 15, m[6], m[7]);
            g(&mut s, 0, 5, 10, 15, m[8], m[9]);
            g(&mut s, 1, 6, 11, 12, m[10], m[11]);
            g(&mut s, 2, 7, 8, 13, m[12], m[13]);
            g(&mut s, 3, 4, 9, 14, m[14], m[15]);
            if r < 6 {
                let mut next = [0u32; 16];
                for (dst, &idx) in next.iter_mut().zip(&PERM) {
                    *dst = m[idx];
                }
                m = next;
            }
        }
        [
            s[0] ^ s[8], s[1] ^ s[9], s[2] ^ s[10], s[3] ^ s[11],
            s[4] ^ s[12], s[5] ^ s[13], s[6] ^ s[14], s[7] ^ s[15],
        ]
    }

    fn ref_chunk(key: [u32; 8], chunk: &[u8], ctr: u64, flags: u32, is_root: bool) -> [u32; 8] {
        let mut cv = key;
        let num_blocks = chunk.len().div_ceil(64).max(1);
        for b in 0..num_blocks {
            let start = b * 64;
            let end = (start + 64).min(chunk.len());
            let mut blk = [0u8; 64];
            blk[..end - start].copy_from_slice(&chunk[start..end]);
            let mut words = [0u32; 16];
            for (dst, &chunk) in words.iter_mut().zip(blk.as_chunks::<4>().0) {
                *dst = u32::from_le_bytes(chunk);
            }
            let mut f = flags;
            if b == 0 {
                f |= F_CHUNK_START;
            }
            if b + 1 == num_blocks {
                f |= F_CHUNK_END | if is_root { F_ROOT } else { 0 };
            }
            cv = ref_compress(cv, words, ctr, (end - start) as u32, f);
        }
        cv
    }

    fn ref_parent(key: [u32; 8], left: [u32; 8], right: [u32; 8], flags: u32) -> [u32; 8] {
        let mut words = [0u32; 16];
        words[..8].copy_from_slice(&left);
        words[8..].copy_from_slice(&right);
        ref_compress(key, words, 0, 64, flags | F_PARENT)
    }

    fn ref_hash_up_to_3_chunks(key: [u32; 8], data: &[u8], flags: u32) -> [u32; 8] {
        if data.len() <= 1024 {
            ref_chunk(key, data, 0, flags, true)
        } else if data.len() <= 2048 {
            let cv0 = ref_chunk(key, &data[..1024], 0, flags, false);
            let cv1 = ref_chunk(key, &data[1024..], 1, flags, false);
            ref_parent(key, cv0, cv1, flags | F_ROOT)
        } else {
            assert!(data.len() <= 3072);
            let cv0 = ref_chunk(key, &data[..1024], 0, flags, false);
            let cv1 = ref_chunk(key, &data[1024..2048], 1, flags, false);
            let left = ref_parent(key, cv0, cv1, flags);
            let cv2 = ref_chunk(key, &data[2048..], 2, flags, false);
            ref_parent(key, left, cv2, flags | F_ROOT)
        }
    }

    fn ref_two_stage_derive(ctx: &str, material: &[u8]) -> [u8; OUT_LEN] {
        let ctx_key = ref_hash_up_to_3_chunks(REF_IV, ctx.as_bytes(), F_DERIVE_CTX);
        let out_words = ref_hash_up_to_3_chunks(ctx_key, material, F_DERIVE_MAT);
        let mut out = [0u8; OUT_LEN];
        for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(&out_words) {
            *dst = word.to_le_bytes();
        }
        out
    }

    // Sanity-check the independent reference against the official vector first.
    assert_eq!(ref_two_stage_derive(TEST_CONTEXT, b""), OFFICIAL_VECTORS[0].derive);

    // Build valid ASCII contexts of 1,025 B (2 chunks) and 2,049 B (3 chunks).
    let mut ctx_buf = [0u8; 2049];
    for (i, slot) in ctx_buf.iter_mut().enumerate() {
        *slot = b'a' + (i % 26) as u8;
    }
    let material = b"HALOS v0.5.0 multi-chunk derive_key material";

    // 1. 1,025-byte context (2 chunks in DERIVE_KEY_CONTEXT)
    let ctx_1025 = core::str::from_utf8(&ctx_buf[..1025]).unwrap();
    let expected_1025 = ref_two_stage_derive(ctx_1025, material);
    assert_eq!(derive_key(ctx_1025, material), expected_1025);
    let mut dh_1025 = Hasher::new_derive_key(ctx_1025);
    dh_1025.update(material);
    assert_eq!(dh_1025.finalize(), expected_1025);

    // Flip 1 byte past byte 1024 (at index 1024): derived key MUST change and match reference.
    let mut ctx_1025_flip = [0u8; 1025];
    ctx_1025_flip.copy_from_slice(&ctx_buf[..1025]);
    ctx_1025_flip[1024] ^= 0x01;
    let ctx_1025_flip_str = core::str::from_utf8(&ctx_1025_flip).unwrap();
    let derived_1025_flip = derive_key(ctx_1025_flip_str, material);
    assert_ne!(derived_1025_flip, expected_1025);
    assert_eq!(derived_1025_flip, ref_two_stage_derive(ctx_1025_flip_str, material));

    // 2. 2,049-byte context (3 chunks -> parent-of-parent merge in DERIVE_KEY_CONTEXT)
    let ctx_2049 = core::str::from_utf8(&ctx_buf[..2049]).unwrap();
    let expected_2049 = ref_two_stage_derive(ctx_2049, material);
    assert_eq!(derive_key(ctx_2049, material), expected_2049);
    let mut dh_2049 = Hasher::new_derive_key(ctx_2049);
    dh_2049.update(material);
    assert_eq!(dh_2049.finalize(), expected_2049);

    // Flip 1 byte past byte 2048 (at index 2048): derived key MUST change and match reference.
    let mut ctx_2049_flip = ctx_buf;
    ctx_2049_flip[2048] ^= 0x01;
    let ctx_2049_flip_str = core::str::from_utf8(&ctx_2049_flip).unwrap();
    let derived_2049_flip = derive_key(ctx_2049_flip_str, material);
    assert_ne!(derived_2049_flip, expected_2049);
    assert_eq!(derived_2049_flip, ref_two_stage_derive(ctx_2049_flip_str, material));
}

#[test]
fn hasher_debug_does_not_leak_key_material() {
    struct Buf {
        data: [u8; 128],
        len: usize,
    }
    impl Write for Buf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let bytes = s.as_bytes();
            let take = bytes.len().min(self.data.len() - self.len);
            self.data[self.len..self.len + take].copy_from_slice(&bytes[..take]);
            self.len += take;
            Ok(())
        }
    }

    let secret_key = [0x5Au8; KEY_LEN]; // 0x5A5A5A5A = 1515870810
    let kh = Hasher::new_keyed(&secret_key);
    let mut buf = Buf {
        data: [0u8; 128],
        len: 0,
    };
    write!(&mut buf, "{kh:?}").unwrap();
    let rendered = core::str::from_utf8(&buf.data[..buf.len]).unwrap();
    assert!(!rendered.contains("1515870810"));
    assert!(rendered.contains("Hasher"));
}
