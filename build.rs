//! Zero-dependency Ring-0 compile-time signed-boot trust-anchor gate
//! (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §2.1`, `ARCH-QA-LOG QA-024 §1`).
//!
//! Enforces fail-closed `HALOS_BOOT_PUBKEY_HEX` and `HALOS_MIN_ROLLBACK_SVN`
//! validation at compile time with zero `[build-dependencies]`:
//! - Rejects unset/empty `HALOS_BOOT_PUBKEY_HEX` under `require-signed-boot`
//!   (even when `insecure-ci-test-signing-key` is enabled).
//! - Unconditionally validates exact 64 ASCII hex chars, canonical Edwards
//!   `y < p = 2^255 - 19`, curve equation `-x^2 + y^2 == 1 + d*x^2*y^2 mod p`,
//!   non-canonical zero rejection, and prime-order subgroup `[8]A != O` for
//!   any supplied `HALOS_BOOT_PUBKEY_HEX`.
//! - Rejects all 11 blocklisted RFC 8032 / repository test public keys unless
//!   `--features insecure-ci-test-signing-key` is explicitly enabled.
//! - Emits `#[used] #[unsafe(no_mangle)] #[unsafe(link_section = ".rodata")]
//!   pub static __HALOS_INSECURE_CI_TEST_KEY_ACTIVE: u8 = 1;` whenever
//!   `insecure-ci-test-signing-key` is active so `scripts/audit_tcb.sh --release`
//!   rejects tainted binaries unconditionally.

#![forbid(unsafe_code)]

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

/// Exact byte-for-byte mirror of `halos_sign::BLOCKLISTED_PUBKEYS` (11 keys).
const BLOCKLISTED_PUBKEYS: [[u8; 32]; 11] = [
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

// ---------------------------------------------------------------------------
// Minimal pure-Rust Ed25519 field & curve validation (`y < p`, on-curve,
// canonical zero, and `[8]A != O` torsion rejection; zero build-dependencies).
// ---------------------------------------------------------------------------

const MASK51: u64 = (1u64 << 51) - 1;
const MASK51_128: u128 = (1u128 << 51) - 1;

#[derive(Copy, Clone)]
struct Fe([u64; 5]);

const FE_ZERO: Fe = Fe([0, 0, 0, 0, 0]);
const FE_ONE: Fe = Fe([1, 0, 0, 0, 0]);
const ED_D: Fe = Fe([
    0x3_4dca_1359_78a3,
    0x1_a828_3b15_6ebd,
    0x5_e7a2_6001_c029,
    0x7_39c6_63a0_3cbb,
    0x5_2036_cee2_b6ff,
]);
const SQRT_M1: Fe = Fe([
    0x6_1b27_4a0e_a0b0,
    0x0_d5a5_fc8f_189d,
    0x7_ef5e_9cbd_0c60,
    0x7_8595_a680_4c9e,
    0x2_b832_4804_fc1d,
]);

impl Fe {
    fn reduce_u64(mut h: [u64; 5]) -> Self {
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        c = h[4] >> 51;
        h[4] &= MASK51;
        h[0] += c * 19;
        c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        Self(h)
    }

    fn reduce_u128(mut t: [u128; 5]) -> Self {
        let mut c = t[0] >> 51;
        t[0] &= MASK51_128;
        t[1] += c;
        c = t[1] >> 51;
        t[1] &= MASK51_128;
        t[2] += c;
        c = t[2] >> 51;
        t[2] &= MASK51_128;
        t[3] += c;
        c = t[3] >> 51;
        t[3] &= MASK51_128;
        t[4] += c;
        c = t[4] >> 51;
        t[4] &= MASK51_128;
        t[0] += c * 19;
        c = t[0] >> 51;
        t[0] &= MASK51_128;
        t[1] += c;
        c = t[1] >> 51;
        t[1] &= MASK51_128;
        t[2] += c;
        let limb = |v: u128| -> u64 {
            assert!(v <= u128::from(u64::MAX), "reduced 51-bit limb fits in u64");
            u64::from_le_bytes({
                let b = v.to_le_bytes();
                [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]
            })
        };
        Self([
            limb(t[0]),
            limb(t[1]),
            limb(t[2]),
            limb(t[3]),
            limb(t[4]),
        ])
    }

    fn add(self, rhs: Self) -> Self {
        Self::reduce_u64([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    fn sub(self, rhs: Self) -> Self {
        const TWO_P0: u64 = 2 * ((1u64 << 51) - 19);
        const TWO_PN: u64 = 2 * ((1u64 << 51) - 1);
        Self::reduce_u64([
            self.0[0] + TWO_P0 - rhs.0[0],
            self.0[1] + TWO_PN - rhs.0[1],
            self.0[2] + TWO_PN - rhs.0[2],
            self.0[3] + TWO_PN - rhs.0[3],
            self.0[4] + TWO_PN - rhs.0[4],
        ])
    }

    fn neg(self) -> Self {
        FE_ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let a0 = u128::from(self.0[0]);
        let a1 = u128::from(self.0[1]);
        let a2 = u128::from(self.0[2]);
        let a3 = u128::from(self.0[3]);
        let a4 = u128::from(self.0[4]);

        let b0 = u128::from(rhs.0[0]);
        let b1 = u128::from(rhs.0[1]);
        let b2 = u128::from(rhs.0[2]);
        let b3 = u128::from(rhs.0[3]);
        let b4 = u128::from(rhs.0[4]);

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let r0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let r1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let r2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        Self::reduce_u128([r0, r1, r2, r3, r4])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn sq_n(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.sq();
        }
        self
    }

    fn pow22523(self) -> Self {
        let t0 = self.sq();
        let t1 = t0.sq().sq();
        let t2 = self.mul(t1);
        let t3 = t0.mul(t2);
        let t4 = t3.sq();
        let t5 = t2.mul(t4);
        let t6 = t5.sq_n(5).mul(t5);
        let t7 = t6.sq_n(10).mul(t6);
        let t8 = t7.sq_n(20).mul(t7);
        let t9 = t8.sq_n(10).mul(t6);
        let t10 = t9.sq_n(50).mul(t9);
        let t11 = t10.sq_n(100).mul(t10);
        let t12 = t11.sq_n(50).mul(t9);
        t12.sq_n(2).mul(self)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce_u64(self.0).0;
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let mut c = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c;
        c = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c;
        c = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c;
        c = h[3] >> 51;
        h[3] &= MASK51;
        h[4] += c;
        h[4] &= MASK51;

        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    fn from_bytes_strict(bytes: &[u8; 32]) -> Option<Self> {
        let mut masked = *bytes;
        masked[31] &= 0x7F;

        let w0 = u64::from_le_bytes(masked[0..8].try_into().ok()?);
        let w1 = u64::from_le_bytes(masked[8..16].try_into().ok()?);
        let w2 = u64::from_le_bytes(masked[16..24].try_into().ok()?);
        let w3 = u64::from_le_bytes(masked[24..32].try_into().ok()?);

        let fe = Self([
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ]);

        if fe.to_bytes() == masked {
            Some(fe)
        } else {
            None
        }
    }

    fn eq_fe(self, rhs: Self) -> bool {
        self.to_bytes() == rhs.to_bytes()
    }

    fn is_zero(self) -> bool {
        self.to_bytes() == [0u8; 32]
    }

    fn is_negative(self) -> u8 {
        self.to_bytes()[0] & 1
    }
}

#[derive(Copy, Clone)]
struct ExtendedPoint {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl ExtendedPoint {
    fn double(self) -> Self {
        let xx = self.x.sq();
        let yy = self.y.sq();
        let zz = self.z.sq();
        let two_zz = zz.add(zz);
        let neg_xx = xx.neg();
        let xy_term = self.x.add(self.y).sq().sub(xx).sub(yy);
        let g_term = neg_xx.add(yy);
        let f_term = g_term.sub(two_zz);
        let h_term = neg_xx.sub(yy);
        Self {
            x: xy_term.mul(f_term),
            y: g_term.mul(h_term),
            z: f_term.mul(g_term),
        }
    }

    fn from_bytes_strict(bytes: &[u8; 32]) -> Result<Self, &'static str> {
        let sign_bit = bytes[31] >> 7;
        let y = Fe::from_bytes_strict(bytes)
            .ok_or("HALOS_BOOT_PUBKEY_HEX has non-canonical Edwards y >= 2^255 - 19")?;

        let y2 = y.sq();
        let u = y2.sub(FE_ONE);
        let v = ED_D.mul(y2).add(FE_ONE);
        let v3 = v.sq().mul(v);
        let v7 = v3.sq().mul(v);
        let mut x = u.mul(v3).mul(u.mul(v7).pow22523());

        let vx2 = v.mul(x.sq());
        if vx2.eq_fe(u) {
            // valid
        } else if vx2.eq_fe(u.neg()) {
            x = x.mul(SQRT_M1);
        } else {
            return Err("HALOS_BOOT_PUBKEY_HEX is not a valid Ed25519 curve point");
        }

        if x.is_zero() && sign_bit == 1 {
            return Err("HALOS_BOOT_PUBKEY_HEX has non-canonical zero sign bit");
        }
        if x.is_negative() != sign_bit {
            x = x.neg();
        }
        Ok(Self { x, y, z: FE_ONE })
    }

    fn is_small_order(self) -> bool {
        let p8 = self.double().double().double();
        p8.x.is_zero() && p8.y.eq_fe(p8.z)
    }
}

fn parse_hex_32(hex: &str) -> Result<[u8; 32], &'static str> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err("HALOS_BOOT_PUBKEY_HEX must be exactly 64 ASCII hex characters");
    }
    let hex_val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(bytes[2 * i]).ok_or("HALOS_BOOT_PUBKEY_HEX contains invalid hex")?;
        let lo = hex_val(bytes[2 * i + 1]).ok_or("HALOS_BOOT_PUBKEY_HEX contains invalid hex")?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn format_byte_array(bytes: &[u8; 32]) -> String {
    let mut s = String::from("[");
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        assert!(write!(&mut s, "0x{b:02x}").is_ok(), "String write is infallible");
    }
    s.push(']');
    s
}

fn emit_min_svn(generated: &mut String) {
    let min_svn_result: Result<u64, String> = match env::var("HALOS_MIN_ROLLBACK_SVN") {
        Err(env::VarError::NotPresent) => Ok(1u64),
        Err(env::VarError::NotUnicode(_)) => {
            Err("HALOS_MIN_ROLLBACK_SVN must be valid UTF-8 decimal integer >= 1.".to_string())
        }
        Ok(raw) if raw.is_empty() => Ok(1u64),
        Ok(raw) => match raw.parse::<u64>() {
            Ok(v) if v >= 1 => Ok(v),
            _ => Err(format!(
                "HALOS_MIN_ROLLBACK_SVN must be a decimal integer >= 1 (got {raw:?})."
            )),
        },
    };

    match min_svn_result {
        Ok(svn) => {
            assert!(
                writeln!(
                    generated,
                    "/// Minimum accepted `HLOSSIG2.rollback_svn` pinned at compile time (`HALOS_MIN_ROLLBACK_SVN`).\n\
                     pub const TRUSTED_MIN_ROLLBACK_SVN: u64 = {svn}u64;\n"
                )
                .is_ok(),
                "String write is infallible"
            );
        }
        Err(msg) => {
            assert!(
                writeln!(generated, "compile_error!({msg:?});").is_ok(),
                "String write is infallible"
            );
            generated.push_str("pub const TRUSTED_MIN_ROLLBACK_SVN: u64 = 1u64;\n\n");
        }
    }
}

fn emit_boot_pubkey(generated: &mut String, require_signed: bool, insecure_ci_key: bool) {
    let pubkey_env = match env::var("HALOS_BOOT_PUBKEY_HEX") {
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => {
            Err("HALOS_BOOT_PUBKEY_HEX must be valid UTF-8 (64 hex chars).")
        }
        Ok(raw) if raw.is_empty() => Ok(None),
        Ok(raw) => Ok(Some(raw)),
    };

    match pubkey_env {
        Err(msg) => {
            assert!(
                writeln!(generated, "compile_error!({msg:?});").is_ok(),
                "String write is infallible"
            );
            generated.push_str("pub const TRUSTED_BOOT_PUBKEY: Option<[u8; 32]> = None;\n");
        }
        Ok(None) => {
            if require_signed {
                generated.push_str(
                    "compile_error!(\"HALOS_BOOT_PUBKEY_HEX must be explicitly provided (64 hex chars) when building with `--features require-signed-boot`.\");\n",
                );
            }
            generated.push_str("pub const TRUSTED_BOOT_PUBKEY: Option<[u8; 32]> = None;\n");
        }
        Ok(Some(raw)) => emit_parsed_boot_pubkey(generated, &raw, insecure_ci_key),
    }
}

fn emit_parsed_boot_pubkey(generated: &mut String, raw: &str, insecure_ci_key: bool) {
    let pk = match parse_hex_32(raw) {
        Ok(pk) => pk,
        Err(msg) => {
            assert!(
                writeln!(generated, "compile_error!({msg:?});").is_ok(),
                "String write is infallible"
            );
            generated.push_str("pub const TRUSTED_BOOT_PUBKEY: Option<[u8; 32]> = None;\n");
            return;
        }
    };
    let pt = match ExtendedPoint::from_bytes_strict(&pk) {
        Ok(pt) => pt,
        Err(msg) => {
            assert!(
                writeln!(generated, "compile_error!({msg:?});").is_ok(),
                "String write is infallible"
            );
            generated.push_str("pub const TRUSTED_BOOT_PUBKEY: Option<[u8; 32]> = None;\n");
            return;
        }
    };
    if pt.is_small_order() {
        generated.push_str(
            "compile_error!(\"HALOS_BOOT_PUBKEY_HEX is a low-order Ed25519 torsion point.\");\n",
        );
        generated.push_str("pub const TRUSTED_BOOT_PUBKEY: Option<[u8; 32]> = None;\n");
        return;
    }
    if BLOCKLISTED_PUBKEYS.contains(&pk) && !insecure_ci_key {
        generated.push_str(
            "compile_error!(\"Refusing to embed blocklisted RFC 8032 / test public key under `require-signed-boot`.\");\n",
        );
        generated.push_str("pub const TRUSTED_BOOT_PUBKEY: Option<[u8; 32]> = None;\n");
        return;
    }
    let arr = format_byte_array(&pk);
    assert!(
        writeln!(
            generated,
            "/// Compile-time pinned RFC 8032 Ed25519 boot-bundle verifying key (`HALOS_BOOT_PUBKEY_HEX`).\n\
             pub const TRUSTED_BOOT_PUBKEY: Option<[u8; 32]> = Some({arr});"
        )
        .is_ok(),
        "String write is infallible"
    );
}

fn main() {
    println!("cargo:rerun-if-changed=linker/pvh.ld");
    println!("cargo:rerun-if-env-changed=HALOS_BOOT_PUBKEY_HEX");
    println!("cargo:rerun-if-env-changed=HALOS_MIN_ROLLBACK_SVN");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        let Ok(manifest_dir) = env::var("CARGO_MANIFEST_DIR") else {
            panic!("CARGO_MANIFEST_DIR must be set");
        };
        println!("cargo:rustc-link-arg=-T{manifest_dir}/linker/pvh.ld");
    }

    let require_signed = env::var_os("CARGO_FEATURE_REQUIRE_SIGNED_BOOT").is_some();
    let insecure_ci_key = env::var_os("CARGO_FEATURE_INSECURE_CI_TEST_SIGNING_KEY").is_some();

    let mut generated = String::new();
    generated.push_str("// @generated by root build.rs — DO NOT EDIT\n\n");

    // QA-024 §1: Emit `.rodata` audit sentinel whenever `insecure-ci-test-signing-key` is active.
    if insecure_ci_key {
        generated.push_str(
            "#[used]\n\
             #[unsafe(no_mangle)]\n\
             #[unsafe(link_section = \".rodata\")]\n\
             pub static __HALOS_INSECURE_CI_TEST_KEY_ACTIVE: u8 = 1;\n\n",
        );
    }

    emit_min_svn(&mut generated);
    emit_boot_pubkey(&mut generated, require_signed, insecure_ci_key);

    let Some(out_dir_os) = env::var_os("OUT_DIR") else {
        panic!("OUT_DIR must be set by Cargo");
    };
    let dest = PathBuf::from(out_dir_os).join("boot_trust_anchor.rs");
    if let Err(err) = fs::write(&dest, generated) {
        panic!("write OUT_DIR/boot_trust_anchor.rs failed: {err}");
    }
}
