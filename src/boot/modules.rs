//! Verified immutable PVH boot-module registry backed by `HALOS_BUNDLE` + BLAKE3
//! and optional RFC 8032 Ed25519 signed-bundle verification (`HLOSSIG1`).
//!
//! Reads the first PVH boot module (passed via QEMU `-initrd` or Firecracker/
//! Cloud Hypervisor PVH initrd) through the higher-half physical direct-map
//! (`PHYS_MAP_BASE`). When the module carries a trailing 104-byte `HLOSSIG1`
//! trailer, the domain-separated Ed25519 signature over `BUNDLE_SIG_DOMAIN ||
//! bundle_blake3` is verified in a single pass BEFORE any entry is trusted.
//! Under `--features require-signed-boot`, unsigned bundles, missing initrds,
//! and untrusted signing keys are rejected fail-closed against the compile-time
//! pinned [`TRUSTED_BOOT_PUBKEY`].

use halos_abi::{
    BUNDLE_HEADER_SIZE, BUNDLE_NAME_SIZE, BundleError, BundleKind, BundleView, MAX_BUNDLE_ENTRIES,
    ModuleId, NonZeroEpoch, parse_bundle_header,
};
use halos_cap::{BootImageHandle, BootImageTag, TableMinter};
use halos_kmem::OnceInit;
use halos_sign::{
    SIG_TRAILER_MAGIC, SignError, has_sig_trailer, verify_bundle_digests, verify_signed_bundle,
};

pub use halos_sign::ct_eq_32;

use crate::arch::paging::{direct_map_limit, phys_to_virt};
use crate::boot::boot_info::BootInfo;

/// Default HALOS v0.5.0 qualification release verifying key (RFC 8032 §7.1 Test-1
/// qualification seed). Override at compile time with `HALOS_BOOT_PUBKEY_HEX=<64-hex>`.
const DEFAULT_QUAL_BOOT_PUBKEY_HEX: &str =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

const fn hex_nibble_const(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("HALOS_BOOT_PUBKEY_HEX contains invalid hex character"),
    }
}

/// Parse a canonical 64-character hex string into a 32-byte key at compile time,
/// panicking during compilation if `s.len() != 64` or any byte is invalid hex.
const fn parse_hex_32_const(s: &str) -> [u8; 32] {
    let bytes = s.as_bytes();
    assert!(
        bytes.len() == 64,
        "HALOS_BOOT_PUBKEY_HEX must be exactly 64 hex characters"
    );
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let hi = hex_nibble_const(bytes[2 * i]);
        let lo = hex_nibble_const(bytes[2 * i + 1]);
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    out
}

/// Compile-time pinned Ed25519 boot-bundle verifying key.
///
/// Configured via `HALOS_BOOT_PUBKEY_HEX=<64-hex>` at build time, defaulting to
/// the HALOS v0.5.0 qualification release verifying key when unset.
pub const TRUSTED_BOOT_PUBKEY: [u8; 32] = parse_hex_32_const(
    match option_env!("HALOS_BOOT_PUBKEY_HEX") {
        Some(hex) => hex,
        None => DEFAULT_QUAL_BOOT_PUBKEY_HEX,
    },
);

/// Returns the compile-time pinned Ed25519 boot trust anchor whenever
/// `require-signed-boot` is compiled in or `HALOS_BOOT_PUBKEY_HEX` was provided.
#[inline]
pub fn pinned_boot_pubkey() -> Option<&'static [u8; 32]> {
    if cfg!(feature = "require-signed-boot") || option_env!("HALOS_BOOT_PUBKEY_HEX").is_some() {
        Some(&TRUSTED_BOOT_PUBKEY)
    } else {
        None
    }
}

/// Errors returned while loading or verifying a `HALOS_BUNDLE` boot module.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BootModuleError {
    /// Structural `HALOS_BUNDLE` parse error.
    Parse(BundleError),
    /// Boot module physical range fell outside the 4 GiB direct-map window or overflowed.
    OutOfDirectMap(u64),
    /// Whole-bundle BLAKE3 digest failed constant-time verification.
    BundleDigestMismatch,
    /// Per-entry BLAKE3 digest failed constant-time verification at `index`.
    EntryDigestMismatch(usize),
    /// RFC 8032 Ed25519 signature or `HLOSSIG1` trailer verification failed.
    InvalidSignature(SignError),
    /// Unsigned bundle rejected (either `require-signed-boot` enabled or expected pubkey pinned).
    UnsignedBundleRejected,
}

/// Alias for [`BootModuleError`] matching M6 release-verification terminology.
pub type BundleLoadError = BootModuleError;

impl From<BundleError> for BootModuleError {
    #[inline]
    fn from(err: BundleError) -> Self {
        Self::Parse(err)
    }
}

/// Verify BOTH the whole-bundle domain-separated BLAKE3 digest AND every
/// per-entry BLAKE3 digest of `view` in constant time in a single pass.
pub fn verify_bundle_blake3(view: &BundleView<'_>) -> Result<(), BootModuleError> {
    verify_bundle_digests(view)
        .map(|_| ())
        .map_err(|err| match err {
            SignError::DigestMismatch => BootModuleError::BundleDigestMismatch,
            SignError::EntryDigestMismatch(idx) => BootModuleError::EntryDigestMismatch(idx),
            other => BootModuleError::InvalidSignature(other),
        })
}

/// One verified immutable boot-module entry registered in [`BootModuleRegistry`].
#[derive(Copy, Clone, Debug)]
pub struct BootModuleRecord {
    /// Non-zero stable module identifier (`1..=MAX_BUNDLE_ENTRIES`).
    pub module_id: ModuleId,
    /// Unforgeable generational Ring-0 boot-image handle minted by [`BootModuleRegistry`].
    pub handle: BootImageHandle,
    pub name: [u8; BUNDLE_NAME_SIZE],
    pub name_len: usize,
    pub kind: BundleKind,
    pub bytes: &'static [u8],
    pub blake3: [u8; 32],
}

impl BootModuleRecord {
    /// UTF-8 name of this boot module.
    #[inline]
    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }
}

/// Immutable registry of BLAKE3-verified (and optionally Ed25519-signed)
/// `HALOS_BUNDLE` boot modules.
pub struct BootModuleRegistry {
    records: [Option<BootModuleRecord>; MAX_BUNDLE_ENTRIES],
    count: usize,
    minter: TableMinter<BootImageTag>,
    /// `true` iff the loaded bundle carried a verified RFC 8032 Ed25519 `HLOSSIG1` trailer.
    pub signed: bool,
    /// 32-byte compressed Ed25519 signer public key when [`Self::signed`] is `true`.
    pub signer_pubkey: Option<[u8; 32]>,
}

impl BootModuleRegistry {
    /// Construct an empty [`BootModuleRegistry`].
    #[inline]
    pub const fn empty() -> Self {
        Self {
            records: [None; MAX_BUNDLE_ENTRIES],
            count: 0,
            minter: TableMinter::new(),
            signed: false,
            signer_pubkey: None,
        }
    }

    /// Parse and cryptographically verify a `'static` `HALOS_BUNDLE` byte slice,
    /// enforcing an optional pinned Ed25519 `expected_pubkey`.
    ///
    /// If `bytes` carries a `HLOSSIG1` trailer, `verify_signed_bundle` parses,
    /// checks all BLAKE3 digests, and verifies the domain-separated RFC 8032
    /// Ed25519 signature in a single pass BEFORE any entry is trusted.
    pub fn parse_from_slice(
        bytes: &'static [u8],
        expected_pubkey: Option<&[u8; 32]>,
    ) -> Result<Self, BootModuleError> {
        let (view, signed, signer_pubkey) = if has_sig_trailer(bytes) {
            let (view, pubkey) = verify_signed_bundle(bytes, expected_pubkey)
                .map_err(BootModuleError::InvalidSignature)?;
            (view, true, Some(pubkey))
        } else {
            // Detect truncated `HLOSSIG1` trailer appended after a bundle header.
            if bytes.len() >= BUNDLE_HEADER_SIZE
                && let Ok(hdr) = parse_bundle_header(bytes)
                && let Ok(total) = usize::try_from(hdr.total_size)
                && total < bytes.len()
            {
                let trailing = &bytes[total..];
                if trailing.len() >= SIG_TRAILER_MAGIC.len()
                    && trailing[..SIG_TRAILER_MAGIC.len()] == SIG_TRAILER_MAGIC
                {
                    return Err(BootModuleError::InvalidSignature(
                        SignError::TruncatedTrailer,
                    ));
                }
            }

            #[cfg(feature = "require-signed-boot")]
            {
                let _ = expected_pubkey;
                return Err(BootModuleError::UnsignedBundleRejected);
            }

            #[cfg(not(feature = "require-signed-boot"))]
            {
                if expected_pubkey.is_some() {
                    return Err(BootModuleError::UnsignedBundleRejected);
                }
                let view = BundleView::parse(bytes)?;
                verify_bundle_blake3(&view)?;
                (view, false, None)
            }
        };

        let mut reg = Self::empty();
        reg.signed = signed;
        reg.signer_pubkey = signer_pubkey;
        for (idx, entry) in view.entries().iter().enumerate() {
            let name_str = entry.name_str()?;
            let data = view.entry_data(entry);
            let module_id = ModuleId::new((idx as u32) + 1)
                .expect("1-based boot module id must be non-zero");
            let handle = reg.minter.mint(idx as u16, NonZeroEpoch::INITIAL);
            reg.records[idx] = Some(BootModuleRecord {
                module_id,
                handle,
                name: entry.name,
                name_len: name_str.len(),
                kind: entry.kind,
                bytes: data,
                blake3: entry.entry_blake3,
            });
            reg.count += 1;
        }
        Ok(reg)
    }

    /// Parse and cryptographically verify a `'static` `HALOS_BUNDLE` byte slice
    /// without pinning a specific public key (still verifying any `HLOSSIG1`
    /// trailer present and enforcing `require-signed-boot` when compiled in).
    pub fn load_from_bundle_slice(bytes: &'static [u8]) -> Result<Self, BootModuleError> {
        Self::parse_from_slice(bytes, None)
    }

    /// Load and verify the first PVH boot module (if present) via `PHYS_MAP_BASE`.
    ///
    /// Under `--features require-signed-boot` (non-test builds), a missing PVH boot
    /// module is rejected fail-closed with [`BootModuleError::UnsignedBundleRejected`],
    /// and any present bundle is verified against [`pinned_boot_pubkey()`].
    /// Caller must have already sealed all boot-module frames in `init_phys_memory`.
    pub fn load_from_boot_info(boot: &BootInfo) -> Result<Self, BootModuleError> {
        let Some(first) = boot.modules().first() else {
            #[cfg(all(feature = "require-signed-boot", not(test)))]
            {
                return Err(BootModuleError::UnsignedBundleRejected);
            }
            #[cfg(not(all(feature = "require-signed-boot", not(test))))]
            {
                return Ok(Self::empty());
            }
        };
        if first.phys_start == 0 || first.len == 0 {
            return Err(BootModuleError::OutOfDirectMap(first.phys_start));
        }
        let end = first
            .phys_start
            .checked_add(first.len)
            .ok_or(BootModuleError::OutOfDirectMap(first.phys_start))?;
        if end > direct_map_limit() {
            return Err(BootModuleError::OutOfDirectMap(first.phys_start));
        }
        let len_usize = usize::try_from(first.len)
            .map_err(|_| BootModuleError::OutOfDirectMap(first.phys_start))?;
        let ptr = phys_to_virt(first.phys_start) as usize as *const u8;
        // SAFETY: `init_phys_memory` sealed all PVH boot module physical frames so
        // they remain immutable for the lifetime of the kernel.
        let slice = unsafe { core::slice::from_raw_parts(ptr, len_usize) };
        Self::parse_from_slice(slice, pinned_boot_pubkey())
    }

    /// Number of verified modules registered.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no modules are registered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Look up a module record by its 1-based non-zero `module_id`.
    #[inline]
    pub fn get(&self, module_id: ModuleId) -> Option<&BootModuleRecord> {
        let idx = (module_id.get() - 1) as usize;
        if idx >= self.count {
            return None;
        }
        self.records[idx].as_ref()
    }

    /// Look up a module record by its unforgeable [`BootImageHandle`].
    #[inline]
    pub fn get_by_handle(&self, handle: BootImageHandle) -> Option<&BootModuleRecord> {
        let idx = handle.slot_index();
        if idx >= self.count {
            return None;
        }
        self.records[idx]
            .as_ref()
            .filter(|rec| rec.handle == handle)
    }

    /// Look up a module record by exact UTF-8 name.
    pub fn find_by_name(&self, name: &str) -> Option<&BootModuleRecord> {
        self.records[..self.count]
            .iter()
            .flatten()
            .find(|rec| rec.name_str() == name)
    }

    /// Return a bounded slice `[offset..offset + actual_len)` of `module_id`'s
    /// immutable bytes, clamping `actual_len = dst_len.min(remaining)`.
    pub fn read_slice(
        &self,
        module_id: ModuleId,
        offset: u64,
        dst_len: usize,
    ) -> Option<&'static [u8]> {
        let rec = self.get(module_id)?;
        Self::slice_record(rec, offset, dst_len)
    }

    /// Return a bounded slice `[offset..offset + actual_len)` of `handle`'s
    /// immutable bytes, clamping `actual_len = dst_len.min(remaining)`.
    pub fn read_slice_by_handle(
        &self,
        handle: BootImageHandle,
        offset: u64,
        dst_len: usize,
    ) -> Option<&'static [u8]> {
        let rec = self.get_by_handle(handle)?;
        Self::slice_record(rec, offset, dst_len)
    }

    #[inline]
    fn slice_record(rec: &BootModuleRecord, offset: u64, dst_len: usize) -> Option<&'static [u8]> {
        let off = usize::try_from(offset).ok()?;
        if off > rec.bytes.len() {
            return None;
        }
        let remaining = rec.bytes.len() - off;
        let take = dst_len.min(remaining);
        Some(&rec.bytes[off..off + take])
    }
}

static BOOT_MODULES: OnceInit<BootModuleRegistry> = OnceInit::new();

/// Parse, BLAKE3-verify, and publish the immutable global [`BootModuleRegistry`] once at boot.
pub fn init_boot_modules(boot: &BootInfo) -> Result<&'static BootModuleRegistry, BootModuleError> {
    if let Some(existing) = BOOT_MODULES.get() {
        return Ok(existing);
    }
    let reg = BootModuleRegistry::load_from_boot_info(boot)?;
    Ok(match BOOT_MODULES.try_init(reg) {
        Ok(r) => r,
        Err(_) => BOOT_MODULES.get().expect("OnceInit already initialized"),
    })
}

/// Access the globally published immutable [`BootModuleRegistry`], if initialized.
#[inline]
pub fn boot_modules() -> Option<&'static BootModuleRegistry> {
    BOOT_MODULES.get()
}
