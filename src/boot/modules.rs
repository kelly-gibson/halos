//! Verified immutable PVH boot-module registry backed by `HALOS_BUNDLE` v2 +
//! BLAKE3 and canonical 136-byte RFC 8032 Ed25519 `HLOSSIG2` verification
//! (`BOOT-SUPPLY-CHAIN-SPEC-v0_6_0.md §1–§2`, `ARCH-QA-LOG QA-022 §1, QA-024 §1–§3`).
//!
//! Reads the first PVH boot module (passed via QEMU `-initrd` or Firecracker/
//! Cloud Hypervisor PVH initrd) through the higher-half physical direct-map
//! (`PHYS_MAP_BASE`). When the module carries a trailing 136-byte `HLOSSIG2`
//! trailer, `halos_sign::verify_signed_bundle_v2` verifies `key_id`, anti-rollback
//! `rollback_svn`, `target_arch_flags`, `reserved == 0`, whole-bundle + per-entry
//! BLAKE3 digests, and the canonical RFC 8032 Ed25519 signature over the 90-byte
//! `HALOS-v0.6.0-BUNDLE-SIG-v2` transcript BEFORE any entry is trusted.
//!
//! Under `--features require-signed-boot`, root `build.rs` enforces that
//! `HALOS_BOOT_PUBKEY_HEX` is explicitly provided, mathematically valid, and not
//! on the RFC 8032 / test-seed blocklist (zero default or fallback key exists in
//! this module), and unsigned bundles or missing initrds fail closed.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, Ordering};

use halos_abi::{
    BUNDLE_HEADER_SIZE, BUNDLE_NAME_SIZE, BundleError, BundleKind, BundleView, MAX_BUNDLE_ENTRIES,
    ModuleId, NonZeroEpoch, SYSTEM_TOPOLOGY_ENTRY_NAME, SystemBootManifest, parse_bundle_header,
};
use halos_cap::{BootImageHandle, BootImageTag, TableMinter};
use halos_sign::{
    ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE, ARCH_FLAG_QUALIFICATION_IMAGE, ARCH_FLAG_REQ_HARDWARE_IOMMU,
    SIG_TRAILER_MAGIC_V2, SIG_TRAILER_SIZE, SignError, has_sig_trailer, verify_bundle_digests,
    verify_signed_bundle_v2_into,
};

pub use halos_sign::ct_eq_32;

use crate::arch::paging::{direct_map_limit, phys_to_virt};
use crate::boot::boot_info::BootInfo;
use crate::serial::IrqSpinLock;

include!(concat!(env!("OUT_DIR"), "/boot_trust_anchor.rs"));

/// Static `.bss` scratch buffer for decoding `"system.topology"` during boot-time
/// Step-5 production-bundle verification without putting `SystemBootManifest` on
/// the kernel stack (`QA-024 §3`).
static TOPOLOGY_VERIFY_SCRATCH: IrqSpinLock<SystemBootManifest> = IrqSpinLock::new(
    SystemBootManifest::empty(
        match ModuleId::new(1) {
            Some(id) => id,
            None => unreachable!(),
        },
        match ModuleId::new(1) {
            Some(id) => id,
            None => unreachable!(),
        },
    ),
);

/// Static `.bss` scratch buffer for `BundleView<'static>` during boot-time
/// `HALOS_BUNDLE` v2 parsing and signature verification (keeps ~3 KiB `BundleView`
/// off `pvh_rust_entry` boot stacks).
static BUNDLE_VIEW_SCRATCH: IrqSpinLock<BundleView<'static>> = IrqSpinLock::new(BundleView::EMPTY);

/// Returns the compile-time pinned Ed25519 boot trust anchor (`HALOS_BOOT_PUBKEY_HEX`),
/// guaranteed `Some` when compiled with `--features require-signed-boot` and `None`
/// when unset in unsigned dev builds (`BOOT-SUPPLY-CHAIN-SPEC §2.1`, `QA-024 §1`).
#[inline]
pub const fn pinned_boot_pubkey() -> Option<&'static [u8; 32]> {
    TRUSTED_BOOT_PUBKEY.as_ref()
}

/// Errors returned while loading or verifying a `HALOS_BUNDLE` v2 boot module.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum BootModuleError {
    /// Structural `HALOS_BUNDLE` v2 parse or bootable-archive validation error.
    Parse(BundleError),
    /// Boot module physical range fell outside the 4 GiB direct-map window or overflowed.
    OutOfDirectMap(u64),
    /// Whole-bundle BLAKE3 digest failed constant-time verification.
    BundleDigestMismatch,
    /// Per-entry BLAKE3 digest failed constant-time verification at `index`.
    EntryDigestMismatch(usize),
    /// RFC 8032 Ed25519 signature or 136-byte `HLOSSIG2` trailer verification failed.
    InvalidSignature(SignError),
    /// Unsigned bundle rejected (`require-signed-boot` enabled or `expected_pubkey` pinned).
    UnsignedBundleRejected,
    /// `HLOSSIG2.target_arch_flags` requires active hardware IOMMU (`DMAR`/`IVRS`/`virtio-iommu`),
    /// which is not active on this host (`BOOT-SUPPLY-CHAIN-SPEC §2.2` Step 5, `QA-024 §3`).
    HardwareIommuRequired,
    /// Signed bundle declared `DeviceIsolationMode::ParavirtIoQueue` inside `"system.topology"`
    /// without `ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE` set in `HLOSSIG2` (`QA-037 §3`).
    ParavirtIoQueueNotAllowed,
    /// Production (`!ARCH_FLAG_QUALIFICATION_IMAGE`) bundle declared `allow_shutdown` or
    /// `BootGrantKind::SystemShutdown` inside `"system.topology"` (`QA-024 §3`).
    QualificationGrantInProductionBundle,
    /// `"system.topology"` payload failed `SystemBootManifest` decoding or validation.
    InvalidSystemTopology,
}

/// Alias for [`BootModuleError`] matching release-verification terminology.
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

/// Immutable registry of BLAKE3-verified (and `HLOSSIG2` Ed25519-authenticated)
/// `HALOS_BUNDLE` v2 boot modules.
pub struct BootModuleRegistry {
    records: [Option<BootModuleRecord>; MAX_BUNDLE_ENTRIES],
    count: usize,
    minter: TableMinter<BootImageTag>,
    /// `true` iff the loaded bundle carried a verified 136-byte `HLOSSIG2` trailer.
    pub signed: bool,
    /// 32-byte compressed Ed25519 signer public key when [`Self::signed`] is `true`.
    pub signer_pubkey: Option<[u8; 32]>,
    /// 8-byte `HLOSSIG2.key_id` when [`Self::signed`] is `true`.
    pub key_id: Option<[u8; 8]>,
    /// Authenticated `HLOSSIG2.rollback_svn` (`0` when unsigned).
    pub rollback_svn: u64,
    /// Authenticated `HLOSSIG2.target_arch_flags` (`0` when unsigned; `QA-024 §2`).
    pub target_arch_flags: u32,
    /// Authenticated `HLOSSIG2.build_epoch` (`0` when unsigned).
    pub build_epoch: u64,
}

impl core::fmt::Debug for BootModuleRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BootModuleRegistry")
            .field("count", &self.count)
            .field("signed", &self.signed)
            .field("rollback_svn", &self.rollback_svn)
            .field("target_arch_flags", &self.target_arch_flags)
            .finish_non_exhaustive()
    }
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
            key_id: None,
            rollback_svn: 0,
            target_arch_flags: 0,
            build_epoch: 0,
        }
    }

    /// Return the authenticated `HLOSSIG2.target_arch_flags` (`0` when unsigned).
    #[inline]
    pub const fn boot_bundle_arch_flags(&self) -> u32 {
        self.target_arch_flags
    }

    /// Returns `true` iff this registry was cryptographically verified via 136-byte
    /// `HLOSSIG2` AND carries `ARCH_FLAG_QUALIFICATION_IMAGE` (`QA-024 §2`).
    ///
    /// Unsigned bundles ALWAYS return `false` so unsigned images can never unlock
    /// `CapGrantSpec::MintShutdown` or `CapInvoke::SYSTEM_SHUTDOWN (0x30)`.
    #[inline]
    pub const fn is_qualification_image(&self) -> bool {
        self.signed && (self.target_arch_flags & ARCH_FLAG_QUALIFICATION_IMAGE) != 0
    }

    /// Returns `true` iff this registry was cryptographically verified via 136-byte
    /// `HLOSSIG2` AND carries `ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE` (`QA-037 §3`).
    #[inline]
    pub const fn allows_paravirt_ioqueue(&self) -> bool {
        self.signed && (self.target_arch_flags & ARCH_FLAG_ALLOW_PARAVIRT_IOQUEUE) != 0
    }

    /// Parse and cryptographically verify a `'static` `HALOS_BUNDLE` v2 slice with
    /// explicit `expected_pubkey` and `min_rollback_svn` (structural parse without
    /// requiring bootable `sentinel-core` + `system.topology` entries, for unit tests).
    pub fn parse_from_slice_with_min_svn(
        bytes: &'static [u8],
        expected_pubkey: Option<&[u8; 32]>,
        min_rollback_svn: u64,
    ) -> Result<Self, BootModuleError> {
        Self::parse_internal(bytes, expected_pubkey, min_rollback_svn, false)
    }

    /// Parse and cryptographically verify a `'static` `HALOS_BUNDLE` v2 slice against
    /// [`TRUSTED_MIN_ROLLBACK_SVN`] (structural parse; see [`Self::parse_bootable_from_slice`]
    /// for full boot-time `validate_bootable_v2` + Step-5 profile checks).
    pub fn parse_from_slice(
        bytes: &'static [u8],
        expected_pubkey: Option<&[u8; 32]>,
    ) -> Result<Self, BootModuleError> {
        Self::parse_internal(bytes, expected_pubkey, TRUSTED_MIN_ROLLBACK_SVN, false)
    }

    /// Parse, cryptographically verify, and enforce all bootable `HALOS_BUNDLE` v2
    /// and `BOOT-SUPPLY-CHAIN-SPEC §2.2` Step-5 invariants (`QA-024 §3`):
    ///
    /// 1. `HLOSSIG2` Ed25519 + keyed BLAKE3 verification (or fail-closed under
    ///    `require-signed-boot` / `expected_pubkey.is_some()`).
    /// 2. `BundleView::validate_bootable_v2()` (mandatory `"sentinel-core.elf"`,
    ///    `"sentinel-core.manifest"`, and unique `"system.topology"`).
    /// 3. Fail-closed hardware IOMMU check when `ARCH_FLAG_REQ_HARDWARE_IOMMU` is set
    ///    (until `v0.6-M5` activates VT-d / AMD-Vi / `virtio-iommu`).
    /// 4. When `!is_qualification_image()`, decode `"system.topology"` and reject
    ///    any `DomainPolicy.allow_shutdown` or `BootGrantKind::SystemShutdown`.
    pub fn parse_bootable_from_slice(
        bytes: &'static [u8],
        expected_pubkey: Option<&[u8; 32]>,
        min_rollback_svn: u64,
    ) -> Result<Self, BootModuleError> {
        Self::parse_internal(bytes, expected_pubkey, min_rollback_svn, true)
    }

    /// Parse and verify into a caller-supplied `&mut Self` in place (avoids moving
    /// 32-entry [`BootModuleRegistry`] by value on small Ring-0 stacks).
    #[inline(never)]
    pub fn parse_into(
        &mut self,
        bytes: &'static [u8],
        expected_pubkey: Option<&[u8; 32]>,
        min_rollback_svn: u64,
        require_bootable: bool,
    ) -> Result<(), BootModuleError> {
        *self = Self::empty();
        self.parse_and_populate(bytes, expected_pubkey, min_rollback_svn, require_bootable)?;
        if require_bootable {
            self.verify_bootable_profile()?;
        }
        Ok(())
    }

    #[inline(never)]
    fn parse_and_populate(
        &mut self,
        bytes: &'static [u8],
        expected_pubkey: Option<&[u8; 32]>,
        min_rollback_svn: u64,
        require_bootable: bool,
    ) -> Result<(), BootModuleError> {
        let mut view = BUNDLE_VIEW_SCRATCH.lock();
        let (signed, trailer_meta) = if has_sig_trailer(bytes) {
            let trailer = verify_signed_bundle_v2_into(
                bytes,
                expected_pubkey,
                min_rollback_svn,
                &mut view,
            )
            .map_err(BootModuleError::InvalidSignature)?;
            (true, Some(trailer))
        } else {
            // Detect truncated `HLOSSIG2` or legacy signature trailer appended after a valid v2 header.
            if bytes.len() >= BUNDLE_HEADER_SIZE
                && let Ok(hdr) = parse_bundle_header(bytes)
                && let Ok(total) = usize::try_from(hdr.total_size)
                && total < bytes.len()
            {
                let trailing = &bytes[total..];
                if trailing.len() >= SIG_TRAILER_MAGIC_V2.len()
                    && trailing[..SIG_TRAILER_MAGIC_V2.len()] == SIG_TRAILER_MAGIC_V2
                {
                    return Err(BootModuleError::InvalidSignature(
                        SignError::TruncatedTrailer,
                    ));
                }
                if trailing.len() >= 8 && &trailing[..7] == b"HLOSSIG" {
                    return Err(BootModuleError::InvalidSignature(
                        SignError::BadTrailerMagic,
                    ));
                }
                if trailing.len() == SIG_TRAILER_SIZE {
                    return Err(BootModuleError::InvalidSignature(
                        SignError::BadTrailerMagic,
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
                view.parse_into(bytes)?;
                verify_bundle_blake3(&view)?;
                (false, None)
            }
        };

        if require_bootable {
            view.validate_bootable_v2()?;
        }

        self.signed = signed;
        if let Some(trailer) = trailer_meta {
            self.signer_pubkey = Some(trailer.pubkey);
            self.key_id = Some(trailer.key_id);
            self.rollback_svn = trailer.rollback_svn;
            self.target_arch_flags = trailer.target_arch_flags;
            self.build_epoch = trailer.build_epoch;
        }

        for (idx, entry) in view.entries().iter().enumerate() {
            let name_str = entry.name_str()?;
            let data = view.entry_data(entry);
            let idx_u16 = u16::try_from(idx)
                .map_err(|_| BootModuleError::Parse(BundleError::TooManyEntries(u32::MAX)))?;
            let module_id = ModuleId::new(u32::from(idx_u16) + 1)
                .ok_or(BootModuleError::Parse(BundleError::TooManyEntries(u32::MAX)))?;
            let handle = self.minter.mint(idx_u16, NonZeroEpoch::INITIAL);
            self.records[idx] = Some(BootModuleRecord {
                module_id,
                handle,
                name: entry.name,
                name_len: name_str.len(),
                kind: entry.kind,
                bytes: data,
                blake3: entry.entry_blake3,
            });
            self.count += 1;
        }
        Ok(())
    }

    #[inline(never)]
    fn verify_bootable_profile(&self) -> Result<(), BootModuleError> {
        // BOOT-SUPPLY-CHAIN-SPEC §2.2 Step 5 (`QA-024 §3`, `QA-028 §1`):
        // Fail closed whenever a bundle demands active hardware IOMMU and no
        // hardware IOMMU (VT-d / AMD-Vi / virtio-iommu) initialized at boot.
        if (self.target_arch_flags & ARCH_FLAG_REQ_HARDWARE_IOMMU) != 0
            && !crate::arch::iommu::is_active()
        {
            return Err(BootModuleError::HardwareIommuRequired);
        }

        // Enforce production topology purity: any non-qualification image MUST
        // carry zero `allow_shutdown` domains and zero `BootGrantKind::SystemShutdown`.
        let topo_rec = self
            .system_topology()
            .ok_or(BootModuleError::Parse(
                BundleError::MissingOrDuplicateSystemTopology,
            ))?;
        let mut scratch = TOPOLOGY_VERIFY_SCRATCH.lock();
        scratch
            .decode_exact_into(topo_rec.bytes)
            .map_err(|_| BootModuleError::InvalidSystemTopology)?;
        scratch
            .validate()
            .map_err(|_| BootModuleError::InvalidSystemTopology)?;
        if !self.is_qualification_image()
            && (scratch.has_shutdown_domain() || scratch.has_shutdown_grant())
        {
            return Err(BootModuleError::QualificationGrantInProductionBundle);
        }
        if self.signed
            && !self.allows_paravirt_ioqueue()
            && scratch.has_paravirt_ioqueue_binding()
        {
            return Err(BootModuleError::ParavirtIoQueueNotAllowed);
        }
        Ok(())
    }

    #[inline(never)]
    fn parse_internal(
        bytes: &'static [u8],
        expected_pubkey: Option<&[u8; 32]>,
        min_rollback_svn: u64,
        require_bootable: bool,
    ) -> Result<Self, BootModuleError> {
        let mut reg = Self::empty();
        reg.parse_into(bytes, expected_pubkey, min_rollback_svn, require_bootable)?;
        Ok(reg)
    }

    /// Parse and cryptographically verify a `'static` `HALOS_BUNDLE` v2 byte slice
    /// without pinning a specific public key (still verifying any `HLOSSIG2`
    /// trailer present and enforcing `require-signed-boot` when compiled in).
    pub fn load_from_bundle_slice(bytes: &'static [u8]) -> Result<Self, BootModuleError> {
        Self::parse_from_slice(bytes, None)
    }

    /// Load and verify the first PVH boot module (if present) directly into `self`
    /// in place (zero 3.5 KiB `BootModuleRegistry` stack copy during boot).
    #[inline(never)]
    pub fn load_from_boot_info_into(&mut self, boot: &BootInfo) -> Result<(), BootModuleError> {
        #[cfg(feature = "insecure-ci-test-signing-key")]
        let _ = core::hint::black_box(&__HALOS_INSECURE_CI_TEST_KEY_ACTIVE);

        let Some(first) = boot.modules().first() else {
            #[cfg(all(feature = "require-signed-boot", not(test)))]
            {
                return Err(BootModuleError::UnsignedBundleRejected);
            }
            #[cfg(not(all(feature = "require-signed-boot", not(test))))]
            {
                *self = Self::empty();
                return Ok(());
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
        let va = usize::try_from(phys_to_virt(first.phys_start))
            .map_err(|_| BootModuleError::OutOfDirectMap(first.phys_start))?;
        let ptr = va as *const u8;
        // SAFETY: `init_phys_memory` sealed all PVH boot module physical frames so
        // they remain immutable for the lifetime of the kernel.
        let slice = unsafe { core::slice::from_raw_parts(ptr, len_usize) };
        let boot_min_svn = boot.min_rollback_svn();
        if boot_min_svn > 0 && !has_sig_trailer(slice) {
            return Err(BootModuleError::UnsignedBundleRejected);
        }
        let effective_min_svn = TRUSTED_MIN_ROLLBACK_SVN.max(boot_min_svn);
        self.parse_into(slice, pinned_boot_pubkey(), effective_min_svn, true)
    }

    /// Load and verify the first PVH boot module (if present) via `PHYS_MAP_BASE`.
    ///
    /// Enforces `parse_bootable_from_slice` (`HLOSSIG2` + `validate_bootable_v2` +
    /// Step-5 profile checks) against [`pinned_boot_pubkey()`] and
    /// [`TRUSTED_MIN_ROLLBACK_SVN`]. Under `--features require-signed-boot`
    /// (non-test builds), a missing PVH boot module fails closed with
    /// [`BootModuleError::UnsignedBundleRejected`].
    pub fn load_from_boot_info(boot: &BootInfo) -> Result<Self, BootModuleError> {
        let mut reg = Self::empty();
        reg.load_from_boot_info_into(boot)?;
        Ok(reg)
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

    /// Look up the canonical `"system.topology"` (`BundleKind::SystemTopology`) module record.
    pub fn system_topology(&self) -> Option<&BootModuleRecord> {
        self.records[..self.count]
            .iter()
            .flatten()
            .find(|rec| {
                rec.kind == BundleKind::SystemTopology
                    && rec.name_str() == SYSTEM_TOPOLOGY_ENTRY_NAME
            })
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

struct BootModulesCell {
    state: AtomicU8,
    inner: UnsafeCell<BootModuleRegistry>,
}

// SAFETY: `inner` is mutated at most once during single-threaded boot when `state`
// transitions `0 -> 1`, and read immutably only after `state == 2` (`Acquire`/`Release`).
unsafe impl Sync for BootModulesCell {}

const BOOT_MOD_UNINIT: u8 = 0;
const BOOT_MOD_INITING: u8 = 1;
const BOOT_MOD_READY: u8 = 2;

static BOOT_MODULES: BootModulesCell = BootModulesCell {
    state: AtomicU8::new(BOOT_MOD_UNINIT),
    inner: UnsafeCell::new(BootModuleRegistry::empty()),
};

/// Parse, BLAKE3-verify, and publish the immutable global [`BootModuleRegistry`] once at boot
/// directly in `.bss` storage (zero stack-copy of `BootModuleRegistry`).
#[inline(never)]
pub fn init_boot_modules(boot: &BootInfo) -> Result<&'static BootModuleRegistry, BootModuleError> {
    if BOOT_MODULES.state.load(Ordering::Acquire) == BOOT_MOD_READY {
        // SAFETY: `state == BOOT_MOD_READY` guarantees immutable, fully initialized `.bss` storage.
        return Ok(unsafe { &*BOOT_MODULES.inner.get() });
    }
    if BOOT_MODULES
        .state
        .compare_exchange(
            BOOT_MOD_UNINIT,
            BOOT_MOD_INITING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return boot_modules().ok_or(BootModuleError::InvalidSystemTopology);
    }
    // SAFETY: Exclusive owner of `BOOT_MODULES.inner` while `state == BOOT_MOD_INITING`.
    let slot = unsafe { &mut *BOOT_MODULES.inner.get() };
    if let Err(err) = slot.load_from_boot_info_into(boot) {
        BOOT_MODULES.state.store(BOOT_MOD_UNINIT, Ordering::Release);
        return Err(err);
    }
    BOOT_MODULES.state.store(BOOT_MOD_READY, Ordering::Release);
    // SAFETY: Initialization is permanently sealed (`state == BOOT_MOD_READY`).
    Ok(unsafe { &*BOOT_MODULES.inner.get() })
}

/// Access the globally published immutable [`BootModuleRegistry`], if initialized.
#[inline]
pub fn boot_modules() -> Option<&'static BootModuleRegistry> {
    if BOOT_MODULES.state.load(Ordering::Acquire) == BOOT_MOD_READY {
        // SAFETY: `state == BOOT_MOD_READY` guarantees immutable, fully initialized `.bss` storage.
        Some(unsafe { &*BOOT_MODULES.inner.get() })
    } else {
        None
    }
}

/// Authenticated `HLOSSIG2.target_arch_flags` of the booted `HALOS_BUNDLE` v2 (`0` if unsigned/unloaded).
#[inline]
pub fn boot_bundle_arch_flags() -> u32 {
    boot_modules().map_or(0, BootModuleRegistry::boot_bundle_arch_flags)
}

/// Returns `true` iff the booted `HALOS_BUNDLE` v2 is `HLOSSIG2`-signed with
/// `ARCH_FLAG_QUALIFICATION_IMAGE` set (`QA-024 §2`).
#[inline]
pub fn is_qualification_image() -> bool {
    boot_modules().is_some_and(BootModuleRegistry::is_qualification_image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::paging::{phys_frame_allocator, phys_to_virt};
    use crate::{serial_print, serial_println};
    use halos_abi::wire::{WireCodec, WireWriter};
    use halos_abi::{
        BUNDLE_ENTRY_SIZE, BUNDLE_HASH_DOMAIN, BUNDLE_MAGIC, BUNDLE_VERSION, BundleEntry,
        BundleHeader, DomainBootSpec, DomainId, DomainPolicy, EndpointBootSpec, EndpointId,
        FRAME_SIZE, PlacementHint, ResourceBudget, SENTINEL_CORE_ELF_ENTRY_NAME,
        SENTINEL_CORE_MANIFEST_ENTRY_NAME, ServiceBootSpec, encode_boot_name, encode_name,
        write_entry, write_header,
    };
    use halos_kmem::FrameState;
    use halos_sign::{ARCH_FLAG_X86_64, SignBundleParams, SigningKey, sign_bundle_trailer_v2};

    static TEST_REG_SCRATCH: IrqSpinLock<BootModuleRegistry> =
        IrqSpinLock::new(BootModuleRegistry::empty());
    static TEST_BOOT_SCRATCH: IrqSpinLock<BootInfo> =
        IrqSpinLock::new(BootInfo::empty_for_test());
    static TEST_TOPO_SCRATCH: IrqSpinLock<SystemBootManifest> = IrqSpinLock::new(
        SystemBootManifest::empty(
            match ModuleId::new(1) {
                Some(id) => id,
                None => unreachable!(),
            },
            match ModuleId::new(1) {
                Some(id) => id,
                None => unreachable!(),
            },
        ),
    );

    fn encode_minimal_topology(out: &mut [u8]) -> usize {
        let m1 = ModuleId::new(1).unwrap();
        let m2 = ModuleId::new(2).unwrap();
        let d1 = DomainId::new(1).unwrap();
        let d2 = DomainId::new(2).unwrap();
        let ep20 = EndpointId::new(20).unwrap();

        let mut topo = TEST_TOPO_SCRATCH.lock();
        *topo = SystemBootManifest::empty(m1, m2);
        let mut root_pol = DomainPolicy::SENTINEL_CORE_ROOT;
        root_pol.allow_shutdown = false;
        topo.push_domain(DomainBootSpec {
            id: d1,
            parent: None,
            name: encode_boot_name("sentinel-core").unwrap(),
            policy: root_pol,
        })
        .unwrap();
        topo.push_domain(DomainBootSpec {
            id: d2,
            parent: Some(d1),
            name: encode_boot_name("berth").unwrap(),
            policy: DomainPolicy::BERTH_ZERO_PRIVILEGE,
        })
        .unwrap();
        topo.push_endpoint(EndpointBootSpec {
            id: ep20,
            owner_domain: d2,
            peer_domain: Some(d1),
            tier_b_bulk_quota: 4,
        })
        .unwrap();
        topo.push_service(ServiceBootSpec {
            name: encode_boot_name("berth").unwrap(),
            elf_module: m1,
            domain: d2,
            group: None,
            budget: ResourceBudget {
                arena_bytes: 64 * 1024,
                stack_bytes: 64 * 1024,
                max_regions: 12,
                poll_quota_tsc: 1_000_000,
            },
            priority: 16,
            placement: PlacementHint {
                preferred_core: None,
            },
            entry_endpoint: ep20,
            boot_wave: 0,
        })
        .unwrap();
        topo.validate().unwrap();
        let mut w = WireWriter::new(out);
        topo.encode(&mut w).unwrap();
        w.written().len()
    }

    fn write_test_bundle(buf: &mut [u8], topo_bytes: &[u8]) -> (usize, [u8; 32]) {
        let core_elf = b"\x7fELF-test-core";
        let core_man = b"test-manifest";
        let data_start = BUNDLE_HEADER_SIZE + 3 * BUNDLE_ENTRY_SIZE;
        let off0 = data_start;
        let off1 = off0 + core_elf.len();
        let off2 = off1 + core_man.len();
        let total = off2 + topo_bytes.len();
        assert!(total + SIG_TRAILER_SIZE <= buf.len());

        let mut hdr = BundleHeader {
            magic: BUNDLE_MAGIC,
            version: BUNDLE_VERSION,
            entry_count: 3,
            total_size: total as u64,
            bundle_blake3: [0u8; 32],
        };
        let entries = [
            BundleEntry {
                name: encode_name(SENTINEL_CORE_ELF_ENTRY_NAME).unwrap(),
                kind: BundleKind::ElfImage,
                offset: off0 as u64,
                len: core_elf.len() as u64,
                entry_blake3: halos_hash::hash(core_elf),
            },
            BundleEntry {
                name: encode_name(SENTINEL_CORE_MANIFEST_ENTRY_NAME).unwrap(),
                kind: BundleKind::BootManifest,
                offset: off1 as u64,
                len: core_man.len() as u64,
                entry_blake3: halos_hash::hash(core_man),
            },
            BundleEntry {
                name: encode_name(SYSTEM_TOPOLOGY_ENTRY_NAME).unwrap(),
                kind: BundleKind::SystemTopology,
                offset: off2 as u64,
                len: topo_bytes.len() as u64,
                entry_blake3: halos_hash::hash(topo_bytes),
            },
        ];
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        for (i, e) in entries.iter().enumerate() {
            let start = BUNDLE_HEADER_SIZE + i * BUNDLE_ENTRY_SIZE;
            write_entry(&mut buf[start..start + BUNDLE_ENTRY_SIZE], e).unwrap();
        }
        buf[off0..off1].copy_from_slice(core_elf);
        buf[off1..off2].copy_from_slice(core_man);
        buf[off2..total].copy_from_slice(topo_bytes);

        let mut h = halos_hash::Hasher::new_derive_key(BUNDLE_HASH_DOMAIN);
        h.update(&buf[0..24]);
        h.update(&buf[BUNDLE_HEADER_SIZE..total]);
        hdr.bundle_blake3 = h.finalize();
        write_header(&mut buf[0..BUNDLE_HEADER_SIZE], &hdr).unwrap();
        (total, hdr.bundle_blake3)
    }

    #[test_case]
    fn boot_modules_enforces_uefi_min_rollback_svn_floor() {
        serial_print!("boot_modules_enforces_uefi_min_rollback_svn_floor... ");
        let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator");
        let free_before = phys_alloc.free_frame_count();
        let frame = phys_alloc
            .alloc_frame(FrameState::UserRam)
            .expect("alloc test bundle frame");
        let frame_phys = frame.phys_addr();
        let frame_va = usize::try_from(phys_to_virt(frame_phys)).unwrap();

        let mut topo_buf = [0u8; 512];
        let topo_len = encode_minimal_topology(&mut topo_buf);

        // SAFETY: `frame` is a uniquely owned 4 KiB physical page mapped via `PHYS_MAP_BASE`.
        let frame_slice = unsafe {
            core::slice::from_raw_parts_mut(
                core::ptr::with_exposed_provenance_mut::<u8>(frame_va),
                FRAME_SIZE,
            )
        };
        frame_slice.fill(0);
        let (unsigned_len, blake3) = write_test_bundle(frame_slice, &topo_buf[..topo_len]);

        let sk = SigningKey::from_bytes([0x5A; 32]);
        let params = SignBundleParams {
            rollback_svn: 2,
            target_arch_flags: ARCH_FLAG_X86_64,
            build_epoch: 1_700_000_000,
        };
        let trailer = sign_bundle_trailer_v2(&sk, &blake3, params).unwrap();
        let signed_len = unsigned_len + SIG_TRAILER_SIZE;
        frame_slice[unsigned_len..signed_len].copy_from_slice(&trailer);

        let mut boot = TEST_BOOT_SCRATCH.lock();
        let mut reg = TEST_REG_SCRATCH.lock();

        // UEFI NVRAM floor = 3 MUST reject a validly signed rollback_svn = 2 bundle.
        boot.set_test_bundle_and_min_svn(frame_phys, signed_len as u64, 3);
        assert_eq!(
            reg.load_from_boot_info_into(&boot),
            Err(BootModuleError::InvalidSignature(
                SignError::RollbackSvnTooLow
            ))
        );

        // UEFI NVRAM floor = 2 MUST accept rollback_svn = 2.
        boot.set_test_bundle_and_min_svn(frame_phys, signed_len as u64, 2);
        assert_eq!(reg.load_from_boot_info_into(&boot), Ok(()));
        assert!(reg.signed);
        assert_eq!(reg.rollback_svn, 2);

        // Unsigned slice under UEFI NVRAM floor = 2 MUST fail closed.
        boot.set_test_bundle_and_min_svn(frame_phys, unsigned_len as u64, 2);
        assert_eq!(
            reg.load_from_boot_info_into(&boot),
            Err(BootModuleError::UnsignedBundleRejected)
        );

        *reg = BootModuleRegistry::empty();
        drop(reg);
        drop(boot);
        phys_alloc.free_frame(frame, FrameState::UserRam);
        assert_eq!(phys_alloc.free_frame_count(), free_before);
        serial_println!("[ok]");
    }
}
