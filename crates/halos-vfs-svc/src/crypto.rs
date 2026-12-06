//! Zero-dependency cryptographic primitives for `halos-vfs-svc`.
//!
//! - Branchless Castagnoli CRC-32C (`0x82F6_3B78`) for WAL frame integrity.
//! - Shared pure-Rust BLAKE3 (`halos-hash`) with domain-separated hashing helpers.

pub use halos_hash::{Hasher, hash, hash_domain};

/// 256-bit BLAKE3 digest.
pub type Digest = [u8; 32];

/// Zeroed 256-bit digest sentinel.
pub const ZERO_DIGEST: Digest = [0u8; 32];

/// Castagnoli CRC-32C reflected polynomial (`0x82F6_3B78`).
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Computes the Castagnoli CRC-32C checksum over `data` using a branchless
/// bit-serial loop.
///
/// Matches the standard iSCSI/Castagnoli check value:
/// `crc32c(b"123456789") == 0xE306_9283`.
#[must_use]
pub const fn crc32c(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}
