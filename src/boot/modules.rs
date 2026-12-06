//! Verified immutable PVH boot-module registry backed by `HALOS_BUNDLE` + BLAKE3.
//!
//! Reads the first PVH boot module (passed via QEMU `-initrd`) through the
//! higher-half physical direct-map (`PHYS_MAP_BASE`), parses its `BundleView`,
//! verifies BOTH the whole-bundle domain-separated BLAKE3 digest AND every
//! per-entry BLAKE3 digest in constant time, and exposes an immutable
//! `BootModuleRegistry` for `CAP_IMAGE_READ` syscalls and measured boot launch.

use core::hint::black_box;
use halos_abi::{
    BUNDLE_HASH_DOMAIN, BUNDLE_NAME_SIZE, BundleError, BundleKind, BundleView, MAX_BUNDLE_ENTRIES,
};
use halos_hash::Hasher;
use spin::Once;

use crate::arch::paging::{DIRECT_MAP_LIMIT, phys_to_virt};
use crate::boot::boot_info::BootInfo;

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
}

impl From<BundleError> for BootModuleError {
    #[inline]
    fn from(err: BundleError) -> Self {
        Self::Parse(err)
    }
}

/// Constant-time 32-byte digest comparison (no early exit on mismatch).
#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= black_box(a[i]) ^ black_box(b[i]);
    }
    black_box(diff) == 0
}

/// Verify BOTH the whole-bundle domain-separated BLAKE3 digest AND every
/// per-entry BLAKE3 digest of `view` in constant time.
pub fn verify_bundle_blake3(view: &BundleView<'_>) -> Result<(), BootModuleError> {
    let mut hasher = Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
    hasher.update(view.header_prefix_bytes());
    hasher.update(view.body_bytes());
    let actual_bundle = hasher.finalize();
    if !ct_eq_32(&actual_bundle, &view.header().bundle_blake3) {
        return Err(BootModuleError::BundleDigestMismatch);
    }

    for (idx, entry) in view.entries().iter().enumerate() {
        let actual_entry = halos_hash::hash(view.entry_data(entry));
        if !ct_eq_32(&actual_entry, &entry.entry_blake3) {
            return Err(BootModuleError::EntryDigestMismatch(idx));
        }
    }
    Ok(())
}

/// One verified immutable boot-module entry registered in [`BootModuleRegistry`].
#[derive(Copy, Clone, Debug)]
pub struct BootModuleRecord {
    /// Non-zero stable module identifier (`1..=MAX_BUNDLE_ENTRIES`) bound to `CAP_IMAGE_READ`.
    pub module_id: u64,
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

/// Immutable registry of BLAKE3-verified `HALOS_BUNDLE` boot modules.
#[derive(Copy, Clone, Debug)]
pub struct BootModuleRegistry {
    records: [Option<BootModuleRecord>; MAX_BUNDLE_ENTRIES],
    count: usize,
}

impl BootModuleRegistry {
    /// Construct an empty [`BootModuleRegistry`].
    #[inline]
    pub const fn empty() -> Self {
        Self {
            records: [None; MAX_BUNDLE_ENTRIES],
            count: 0,
        }
    }

    /// Parse and cryptographically verify a `'static` `HALOS_BUNDLE` byte slice.
    pub fn load_from_bundle_slice(bytes: &'static [u8]) -> Result<Self, BootModuleError> {
        let view = BundleView::parse(bytes)?;
        verify_bundle_blake3(&view)?;

        let mut reg = Self::empty();
        for (idx, entry) in view.entries().iter().enumerate() {
            let name_str = entry.name_str()?;
            let data = view.entry_data(entry);
            reg.records[idx] = Some(BootModuleRecord {
                module_id: (idx as u64) + 1,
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

    /// Load and verify the first PVH boot module (if present) via `PHYS_MAP_BASE`.
    ///
    /// Returns an empty registry when no PVH boot modules were provided.
    /// Caller must have already sealed all boot-module frames in `init_phys_memory`.
    pub fn load_from_boot_info(boot: &BootInfo) -> Result<Self, BootModuleError> {
        let Some(first) = boot.modules().first() else {
            return Ok(Self::empty());
        };
        if first.phys_start == 0 || first.len == 0 {
            return Err(BootModuleError::OutOfDirectMap(first.phys_start));
        }
        let end = first
            .phys_start
            .checked_add(first.len)
            .ok_or(BootModuleError::OutOfDirectMap(first.phys_start))?;
        if end > DIRECT_MAP_LIMIT {
            return Err(BootModuleError::OutOfDirectMap(first.phys_start));
        }
        let len_usize = usize::try_from(first.len)
            .map_err(|_| BootModuleError::OutOfDirectMap(first.phys_start))?;
        let ptr = phys_to_virt(first.phys_start) as usize as *const u8;
        // SAFETY: `init_phys_memory` sealed all PVH boot module physical frames so
        // they remain immutable for the lifetime of the kernel.
        let slice = unsafe { core::slice::from_raw_parts(ptr, len_usize) };
        Self::load_from_bundle_slice(slice)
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

    /// Look up a module record by its 1-based `module_id`.
    #[inline]
    pub fn get(&self, module_id: u64) -> Option<&BootModuleRecord> {
        if module_id == 0 {
            return None;
        }
        let idx = usize::try_from(module_id - 1).ok()?;
        if idx >= self.count {
            return None;
        }
        self.records[idx].as_ref()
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
    ///
    /// Returns `None` if `module_id` does not exist or `offset > bytes.len()`.
    pub fn read_slice(&self, module_id: u64, offset: u64, dst_len: usize) -> Option<&'static [u8]> {
        let rec = self.get(module_id)?;
        let off = usize::try_from(offset).ok()?;
        if off > rec.bytes.len() {
            return None;
        }
        let remaining = rec.bytes.len() - off;
        let take = dst_len.min(remaining);
        Some(&rec.bytes[off..off + take])
    }
}

static BOOT_MODULES: Once<BootModuleRegistry> = Once::new();

/// Parse, BLAKE3-verify, and publish the immutable global [`BootModuleRegistry`] once at boot.
pub fn init_boot_modules(boot: &BootInfo) -> Result<&'static BootModuleRegistry, BootModuleError> {
    let reg = BootModuleRegistry::load_from_boot_info(boot)?;
    Ok(BOOT_MODULES.call_once(|| reg))
}

/// Access the globally published immutable [`BootModuleRegistry`], if initialized.
#[inline]
pub fn boot_modules() -> Option<&'static BootModuleRegistry> {
    BOOT_MODULES.r#try()
}
