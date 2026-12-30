//! Zero-dependency cryptographic primitives for `halos-vfs-svc` (`VFS-SPEC §2`,
//! `ARCH-QA-LOG QA-031 §2`).
//!
//! - Fast table-driven Castagnoli CRC-32C (`0x82F6_3B78`) for `SuperblockV2` and `WalBlockV2`.
//! - Shared pure-Rust BLAKE3 (`halos-hash`) using canonical `Hasher::new_derive_key`
//!   domain-separation contexts (`QA-031 §2`) and constant-time `ct_eq_32`.

pub use halos_abi::ct_eq_32;
pub use halos_hash::{Hasher, derive_key, hash, hash_domain};

/// 256-bit BLAKE3 digest.
pub type Digest = [u8; 32];

/// Zeroed 256-bit digest sentinel.
pub const ZERO_DIGEST: Digest = [0u8; 32];

// ── Canonical `QA-031 §2` BLAKE3 `new_derive_key` Domain-Separation Contexts ──

pub const CTX_SB_V2: &str = "HALOS-VFS-SB-v2";
pub const CTX_WAL_V2: &str = "HALOS-VFS-WAL-v2";
pub const CTX_CATALOG_V2: &str = "HALOS-VFS-CATALOG-v2";
pub const CTX_DOMAIN_V2: &str = "HALOS-VFS-DOMAIN-v2";
pub const CTX_INODE_LEAF_V2: &str = "HALOS-VFS-INODE-LEAF-v2";
pub const CTX_INODE_INT_V2: &str = "HALOS-VFS-INODE-INT-v2";
pub const CTX_EXTENT_IDX_V2: &str = "HALOS-VFS-EXTENT-IDX-v2";
pub const CTX_SNAP_TBL_V2: &str = "HALOS-VFS-SNAP-TBL-v2";
pub const CTX_ALLOC_V2: &str = "HALOS-VFS-ALLOC-v2";
pub const CTX_DATA_V2: &str = "HALOS-VFS-DATA-v2";
pub const CTX_FREED_V2: &str = "HALOS-VFS-FREED-v2";
pub const CTX_FILE_V2: &str = "HALOS-VFS-FILE-v2";

/// Castagnoli CRC-32C reflected polynomial (`0x82F6_3B78`).
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Precomputed 256-entry Castagnoli CRC-32C lookup table (generated at compile time).
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut crc = i;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY & mask);
            bit += 1;
        }
        table[i as usize] = crc;
        i += 1;
    }
    table
};

/// Compute the Castagnoli CRC-32C checksum over a single byte slice.
///
/// Matches the standard iSCSI/Castagnoli check value:
/// `crc32c(b"123456789") == 0xE306_9283`.
#[must_use]
#[inline]
pub const fn crc32c(data: &[u8]) -> u32 {
    crc32c_parts(&[data])
}

/// Compute the Castagnoli CRC-32C checksum over multiple contiguous slices.
#[must_use]
pub const fn crc32c_parts(parts: &[&[u8]]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut p = 0;
    while p < parts.len() {
        let data = parts[p];
        let mut i = 0;
        while i < data.len() {
            let idx = ((crc ^ (data[i] as u32)) & 0xFF) as usize;
            crc = (crc >> 8) ^ CRC32C_TABLE[idx];
            i += 1;
        }
        p += 1;
    }
    !crc
}

/// Compute a canonical BLAKE3 derive-key digest over one or more slices (`QA-031 §2`).
#[must_use]
pub fn derive_digest(context: &str, parts: &[&[u8]]) -> Digest {
    let mut h = Hasher::new_derive_key(context);
    for part in parts {
        h.update(part);
    }
    h.finalize()
}

/// Compute the canonical BLAKE3 derive-key digest of a 4 `KiB` `CoW` data extent block.
#[must_use]
#[inline]
pub fn hash_data_block(block: &[u8; 4096]) -> Digest {
    derive_digest(CTX_DATA_V2, &[block])
}

/// Compute the canonical BLAKE3 derive-key digest of a 4 KiB metadata block whose
/// `block_blake3` field sits at bytes `32..64` (authenticating `bytes[0..32] || bytes[64..4096]`).
#[must_use]
#[inline]
pub fn hash_meta_block(context: &str, block: &[u8; 4096]) -> Digest {
    derive_digest(context, &[&block[0..32], &block[64..4096]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_iscsi_check_value_and_multipart() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_parts(&[b"1234", b"56789"]), 0xE306_9283);
    }
}
