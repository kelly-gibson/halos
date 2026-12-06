//! Kernel-private `Capability(u128)` codec, 24-bit keyed BLAKE3 MAC, and
//! capability class bitflags.
//!
//! Implements the normative v0.5.0 token layout (`HALOS-MEMORY-SPEC §6`) and
//! capability classes (`SENTINEL-SPEC §5.1–§5.2`):
//!
//! ```text
//! bits   0..64   region_id / subject_id   (u64)
//! bits  64..96   epoch_lo32               (Epoch::low32())
//! bits  96..104  rights                   (Protection as u8, or CapClass::bits())
//! bits 104..128  integrity MAC            (24-bit keyed BLAKE3 truncation)
//! ```
//!
//! Memory capabilities, non-memory authority capabilities, and hardware
//! device I/O capabilities use three distinct BLAKE3-derived 256-bit subkeys
//! so that a token of one kind can never validate as another.

use core::fmt;

use halos_abi::{Capability, Epoch, MemoryGrant, Protection, RegionId};
pub use halos_abi::{
    TRACE_SCOPE_PAYLOAD_MASK, TRACE_SCOPE_TAG_DOMAIN, TRACE_SCOPE_TAG_PROCESS,
    TRACE_SCOPE_TAG_SHIFT, TRACE_SCOPE_TAG_SYSTEM, TraceClass, TraceScope,
};

use crate::error::CapError;

/// Bit offset of the 64-bit target identifier (`RegionId` or subject ID).
pub const TARGET_SHIFT: u32 = 0;

/// Bit offset of the 32-bit low epoch field (`Epoch::low32()`).
pub const EPOCH_SHIFT: u32 = 64;

/// Bit offset of the 8-bit rights field (`Protection` or `CapClass`).
pub const RIGHTS_SHIFT: u32 = 96;

/// Bit offset of the 24-bit keyed integrity MAC field.
pub const MAC_SHIFT: u32 = 104;

/// Mask covering the 24-bit MAC value (`0x00FF_FFFF`).
pub const MAC_MASK: u32 = 0x00FF_FFFF;

/// BLAKE3 KDF domain-separation context for memory capability MAC subkeys.
const MEM_KEY_CONTEXT: &str = "HALOS v0.5.0 capability memory MAC";

/// BLAKE3 KDF domain-separation context for authority capability MAC subkeys.
const AUTH_KEY_CONTEXT: &str = "HALOS v0.5.0 capability authority MAC";

/// BLAKE3 KDF domain-separation context for hardware Device I/O capability MAC subkeys.
const IO_KEY_CONTEXT: &str = "HALOS-v0.5.0-CAP-MAC-IO";

/// BLAKE3 KDF domain-separation context for HTrace observability capability MAC subkeys.
const TRACE_KEY_CONTEXT: &str = "HALOS-v0.5.0-CAP-MAC-TRACE";

/// Kernel-private 256-bit secret key used to authenticate all minted
/// [`Capability`] tokens.
///
/// `Debug` output is redacted to avoid accidentally leaking key material into
/// kernel logs or panic payloads.
#[derive(Clone)]
pub struct CapSecret([u8; 32]);

impl CapSecret {
    /// Construct a [`CapSecret`] from 32 bytes of kernel entropy.
    #[inline]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Alias for [`CapSecret::new`].
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub(crate) const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for CapSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CapSecret([REDACTED])")
    }
}

/// Hand-rolled `const fn` capability class bitflags for non-memory kernel
/// authorities (`SENTINEL-SPEC §5.2`).
///
/// Occupies all 8 bits of the capability token's `rights` field (`bits 96..104`).
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct CapClass(u8);

impl CapClass {
    /// Empty rights set (authorises nothing).
    pub const NONE: Self = Self(0);
    /// Start, stop, or restart a process (`CAP_PROC_LIFECYCLE`, SENTINEL §5.2).
    pub const PROC_LIFECYCLE: Self = Self(1 << 0);
    /// Establish an IPC path between endpoints (`CAP_IPC_ROUTE`, SENTINEL §5.2).
    pub const IPC_ROUTE: Self = Self(1 << 1);
    /// Receive lifecycle and fault events (`CAP_OBSERVE`, SENTINEL §5.2).
    pub const OBSERVE: Self = Self(1 << 2);
    /// Create an isolated execution domain (`CAP_SANDBOX`, SENTINEL §5.2).
    pub const SANDBOX: Self = Self(1 << 3);
    /// Invoke the kernel constructor primitive (`CAP_CONSTRUCT`, SENTINEL §5.2).
    pub const CONSTRUCT: Self = Self(1 << 4);
    /// Send messages to a scoped IPC endpoint.
    pub const ENDPOINT_SEND: Self = Self(1 << 5);
    /// Receive messages from a scoped IPC endpoint.
    pub const ENDPOINT_RECV: Self = Self(1 << 6);
    /// Read-scoped access to a single program image (e.g., Berth `ParseImage`).
    pub const IMAGE_READ: Self = Self(1 << 7);

    /// Full Sentinel-Core supervisory class mask (SENTINEL §5.2).
    pub const SENTINEL_CORE: Self = Self(
        Self::PROC_LIFECYCLE.0
            | Self::IPC_ROUTE.0
            | Self::OBSERVE.0
            | Self::SANDBOX.0
            | Self::CONSTRUCT.0,
    );

    /// All 8 capability class bits set.
    pub const ALL: Self = Self(0xFF);
}

halos_abi::impl_u8_bitflags!(CapClass);

/// Kernel-internal decoded view of a non-memory authority capability
/// (`SENTINEL-SPEC §5.2`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct AuthorityGrant {
    /// Target identifier scoped by this authority (e.g., `ProcessId.0`,
    /// `EndpointId.0`, `DomainId.0`, or image descriptor ID).
    pub subject: u64,
    /// Granted [`CapClass`] bitmask.
    pub class: CapClass,
    /// Epoch tag (low 32 bits when returned by [`CapAuthority::decode_authority`];
    /// full live 64-bit `Epoch` when returned by [`CapAuthority::validate_authority`]).
    pub epoch: Epoch,
}

/// Hand-rolled `const fn` capability rights bitflags for hardware device I/O
/// (`CAP_MMIO`, `CAP_DMA`, `CAP_IRQ`).
///
/// Authenticated under a dedicated domain-separated BLAKE3 MAC subkey
/// (`"HALOS-v0.5.0-CAP-MAC-IO"`) so device I/O tokens can never validate as
/// memory or non-memory authority tokens.
#[repr(transparent)]
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
pub struct IoClass(u8);

impl IoClass {
    /// Empty hardware I/O rights set.
    pub const NONE: Self = Self(0);
    /// Map device PCIe/MMIO BAR pages into the driver's isolated Ring-3 address space.
    pub const MMIO: Self = Self(1 << 0);
    /// Allocate and map driver-scoped physical DMA frames.
    pub const DMA: Self = Self(1 << 1);
    /// Receive hardware interrupt notifications bound to the device.
    pub const IRQ: Self = Self(1 << 2);
    /// All defined hardware device I/O rights (`MMIO | DMA | IRQ`).
    pub const ALL: Self = Self(0x07);
}

halos_abi::impl_u8_bitflags!(IoClass);

/// Kernel-internal decoded view of a hardware device I/O capability.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct DeviceIoGrant {
    /// Target hardware device identifier scoped by this capability.
    pub device_id: u64,
    /// Epoch tag (low 32 bits when returned by [`CapAuthority::decode_device_io`];
    /// full live 64-bit `Epoch` when returned by [`CapAuthority::validate_device_io`]).
    pub epoch: Epoch,
    /// Granted [`IoClass`] bitmask (`MMIO`, `DMA`, `IRQ`).
    pub rights: IoClass,
}

/// Kernel-internal decoded view of an HTrace observability capability.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct TraceGrant {
    /// Confinement scope (`System`, `Process(pid)`, or `Domain(domain)`).
    pub scope: TraceScope,
    /// Granted [`TraceClass`] bitmask (`READ_RING`, `CONFIGURE`).
    pub rights: TraceClass,
    /// Epoch tag (low 32 bits when returned by [`CapAuthority::decode_trace`];
    /// full live 64-bit `Epoch` when returned by [`CapAuthority::validate_trace`]).
    pub epoch: Epoch,
}

/// Kernel capability minting, validation, and attenuation authority.
///
/// Pre-derives four domain-separated 256-bit BLAKE3 MAC subkeys from the
/// kernel-private [`CapSecret`] so every [`Capability`] mint/verify runs as a
/// single 1-block keyed BLAKE3 compression.
///
/// `Debug` output is redacted to avoid leaking derived key material into
/// kernel logs or panic payloads.
#[derive(Clone)]
pub struct CapAuthority {
    mem_key: [u8; 32],
    auth_key: [u8; 32],
    io_key: [u8; 32],
    trace_key: [u8; 32],
}

impl fmt::Debug for CapAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CapAuthority([REDACTED])")
    }
}

impl CapAuthority {
    /// Create a new [`CapAuthority`] backed by four domain-separated subkeys
    /// derived from the given kernel-private secret.
    #[inline]
    pub const fn new(secret: CapSecret) -> Self {
        Self {
            mem_key: halos_hash::derive_key(MEM_KEY_CONTEXT, secret.as_bytes()),
            auth_key: halos_hash::derive_key(AUTH_KEY_CONTEXT, secret.as_bytes()),
            io_key: halos_hash::derive_key(IO_KEY_CONTEXT, secret.as_bytes()),
            trace_key: halos_hash::derive_key(TRACE_KEY_CONTEXT, secret.as_bytes()),
        }
    }

    /// Replace the kernel-private 256-bit secret key by re-deriving all four
    /// domain-separated MAC subkeys.
    ///
    /// Callers must ensure no live capabilities authenticated under the
    /// previous key remain active (e.g., during early boot before processes or
    /// endpoints exist).
    #[inline]
    pub const fn reseed_secret(&mut self, secret: CapSecret) {
        *self = Self::new(secret);
    }

    #[inline]
    fn mint_raw(key: &[u8; 32], target: u64, epoch: Epoch, rights: u8) -> Capability {
        let epoch_lo32 = epoch.low32();
        let low104 = pack_low104(target, epoch_lo32, rights);
        let mac24 = Self::compute_mac24(key, &low104);
        pack_token(target, epoch_lo32, rights, mac24)
    }

    #[inline]
    fn verify_mac_and_unpack(key: &[u8; 32], cap: Capability) -> Result<(u64, u32, u8), CapError> {
        let (target, epoch_lo32, rights_byte, token_mac) = unpack_token(cap);
        let low104 = pack_low104(target, epoch_lo32, rights_byte);
        let expected_mac = Self::compute_mac24(key, &low104);
        if !ct_eq_mac24(token_mac, expected_mac) {
            return Err(CapError::InvalidMac);
        }
        Ok((target, epoch_lo32, rights_byte))
    }

    #[inline]
    fn check_target_and_epoch(
        actual_target: u64,
        expected_target: u64,
        actual_epoch: Epoch,
        live_epoch: Epoch,
    ) -> Result<(), CapError> {
        if !ct_eq_u64(actual_target, expected_target) {
            return Err(CapError::TargetMismatch);
        }
        if !ct_eq_u32(actual_epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        Ok(())
    }

    // ── Memory Capabilities (HALOS-MEMORY §6) ──────────────────────────────

    /// Mint an authenticated 128-bit memory capability for `(region, epoch, rights)`.
    pub fn mint_memory(&self, region: RegionId, epoch: Epoch, rights: Protection) -> Capability {
        Self::mint_raw(&self.mem_key, region.0, epoch, rights as u8)
    }

    /// Verify the MAC and decode a memory capability into a [`MemoryGrant`].
    ///
    /// MAC verification runs before rights decoding so forged tokens always
    /// fail with [`CapError::InvalidMac`].
    pub fn decode_memory(&self, cap: Capability) -> Result<MemoryGrant, CapError> {
        let (region_id, epoch_lo32, rights_byte) = Self::verify_mac_and_unpack(&self.mem_key, cap)?;
        let rights = Protection::from_u8(rights_byte).ok_or(CapError::InvalidRights)?;
        Ok(MemoryGrant {
            region: RegionId(region_id),
            rights,
            epoch: Epoch(epoch_lo32 as u64),
        })
    }

    /// Perform O(1) constant-time validation of a memory capability against
    /// `(expected_region, live_epoch, required)` per `HALOS-MEMORY §6`.
    pub fn validate_memory(
        &self,
        cap: Capability,
        expected_region: RegionId,
        live_epoch: Epoch,
        required: Protection,
    ) -> Result<MemoryGrant, CapError> {
        let grant = self.decode_memory(cap)?;
        Self::check_target_and_epoch(grant.region.0, expected_region.0, grant.epoch, live_epoch)?;
        if !required.is_subset_of(grant.rights) {
            return Err(CapError::InsufficientRights);
        }
        Ok(MemoryGrant {
            epoch: live_epoch,
            ..grant
        })
    }

    /// Attenuate an existing live memory capability to `new_rights`.
    pub fn attenuate_memory(
        &self,
        cap: Capability,
        live_epoch: Epoch,
        new_rights: Protection,
    ) -> Result<Capability, CapError> {
        let grant = self.decode_memory(cap)?;
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        if !new_rights.is_subset_of(grant.rights) {
            return Err(CapError::RightsEscalation);
        }
        Ok(self.mint_memory(grant.region, live_epoch, new_rights))
    }

    /// Re-mint a verified memory capability under `new_epoch`.
    pub fn remint_memory(&self, cap: Capability, new_epoch: Epoch) -> Result<Capability, CapError> {
        let grant = self.decode_memory(cap)?;
        Ok(self.mint_memory(grant.region, new_epoch, grant.rights))
    }

    // ── Authority Capabilities (SENTINEL §5.2) ─────────────────────────────

    /// Mint an authenticated 128-bit non-memory authority capability for
    /// `(subject, epoch, class)`.
    pub fn mint_authority(&self, subject: u64, epoch: Epoch, class: CapClass) -> Capability {
        Self::mint_raw(&self.auth_key, subject, epoch, class.bits())
    }

    /// Verify the MAC and decode a non-memory authority capability into an
    /// [`AuthorityGrant`].
    pub fn decode_authority(&self, cap: Capability) -> Result<AuthorityGrant, CapError> {
        let (subject, epoch_lo32, rights_byte) = Self::verify_mac_and_unpack(&self.auth_key, cap)?;
        let class = CapClass::from_bits(rights_byte).ok_or(CapError::InvalidRights)?;
        Ok(AuthorityGrant {
            subject,
            class,
            epoch: Epoch(epoch_lo32 as u64),
        })
    }

    /// Perform constant-time subject, low-32 epoch, and monotonic rights
    /// verification on an already MAC-verified [`AuthorityGrant`].
    pub fn verify_decoded_authority(
        grant: &AuthorityGrant,
        expected_subject: u64,
        live_epoch: Epoch,
        required: CapClass,
    ) -> Result<(), CapError> {
        Self::check_target_and_epoch(grant.subject, expected_subject, grant.epoch, live_epoch)?;
        if !required.is_subset_of(grant.class) {
            return Err(CapError::InsufficientRights);
        }
        Ok(())
    }

    /// Perform O(1) constant-time validation of a non-memory authority
    /// capability against `(expected_subject, live_epoch, required)`.
    pub fn validate_authority(
        &self,
        cap: Capability,
        expected_subject: u64,
        live_epoch: Epoch,
        required: CapClass,
    ) -> Result<AuthorityGrant, CapError> {
        let grant = self.decode_authority(cap)?;
        Self::verify_decoded_authority(&grant, expected_subject, live_epoch, required)?;
        Ok(AuthorityGrant {
            epoch: live_epoch,
            ..grant
        })
    }

    /// Attenuate an existing live authority capability to `new_class`.
    pub fn attenuate_authority(
        &self,
        cap: Capability,
        live_epoch: Epoch,
        new_class: CapClass,
    ) -> Result<Capability, CapError> {
        let grant = self.decode_authority(cap)?;
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        if !new_class.is_subset_of(grant.class) {
            return Err(CapError::RightsEscalation);
        }
        Ok(self.mint_authority(grant.subject, live_epoch, new_class))
    }

    /// Re-mint a verified authority capability under `new_epoch`.
    pub fn remint_authority(
        &self,
        cap: Capability,
        new_epoch: Epoch,
    ) -> Result<Capability, CapError> {
        let grant = self.decode_authority(cap)?;
        Ok(self.mint_authority(grant.subject, new_epoch, grant.class))
    }

    // ── Device I/O Capabilities (M4: CAP_MMIO / CAP_DMA / CAP_IRQ) ────────

    /// Mint an authenticated 128-bit hardware device I/O capability for
    /// `(device_id, epoch, rights)` under the `"HALOS-v0.5.0-CAP-MAC-IO"` subkey.
    pub fn mint_device_io(&self, device_id: u64, epoch: Epoch, rights: IoClass) -> Capability {
        Self::mint_raw(&self.io_key, device_id, epoch, rights.bits())
    }

    /// Verify the MAC and decode a hardware device I/O capability into a
    /// [`DeviceIoGrant`].
    pub fn decode_device_io(&self, cap: Capability) -> Result<DeviceIoGrant, CapError> {
        let (device_id, epoch_lo32, rights_byte) = Self::verify_mac_and_unpack(&self.io_key, cap)?;
        let rights = IoClass::from_bits(rights_byte).ok_or(CapError::InvalidRights)?;
        Ok(DeviceIoGrant {
            device_id,
            epoch: Epoch(epoch_lo32 as u64),
            rights,
        })
    }

    /// Perform O(1) constant-time validation of a hardware device I/O
    /// capability against `(expected_device, live_epoch, required)`.
    pub fn validate_device_io(
        &self,
        cap: Capability,
        expected_device: u64,
        live_epoch: Epoch,
        required: IoClass,
    ) -> Result<DeviceIoGrant, CapError> {
        let grant = self.decode_device_io(cap)?;
        Self::check_target_and_epoch(grant.device_id, expected_device, grant.epoch, live_epoch)?;
        if !required.is_subset_of(grant.rights) {
            return Err(CapError::InsufficientRights);
        }
        Ok(DeviceIoGrant {
            epoch: live_epoch,
            ..grant
        })
    }

    /// Attenuate an existing live hardware device I/O capability to `new_rights`.
    pub fn attenuate_device_io(
        &self,
        cap: Capability,
        live_epoch: Epoch,
        new_rights: IoClass,
    ) -> Result<Capability, CapError> {
        let grant = self.decode_device_io(cap)?;
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        if !new_rights.is_subset_of(grant.rights) {
            return Err(CapError::RightsEscalation);
        }
        Ok(self.mint_device_io(grant.device_id, live_epoch, new_rights))
    }

    /// Re-mint a verified hardware device I/O capability under `new_epoch`.
    pub fn remint_device_io(
        &self,
        cap: Capability,
        new_epoch: Epoch,
    ) -> Result<Capability, CapError> {
        let grant = self.decode_device_io(cap)?;
        Ok(self.mint_device_io(grant.device_id, new_epoch, grant.rights))
    }

    // ── HTrace Observability Capabilities (M7: READ_RING / CONFIGURE) ─────

    /// Mint an authenticated 128-bit HTrace capability for `(scope, epoch, rights)`
    /// under the `"HALOS-v0.5.0-CAP-MAC-TRACE"` subkey.
    pub fn mint_trace(&self, scope: TraceScope, epoch: Epoch, rights: TraceClass) -> Capability {
        Self::mint_raw(&self.trace_key, scope.to_subject(), epoch, rights.bits())
    }

    /// Verify the MAC and decode an HTrace capability into a [`TraceGrant`].
    pub fn decode_trace(&self, cap: Capability) -> Result<TraceGrant, CapError> {
        let (subject, epoch_lo32, rights_byte) =
            Self::verify_mac_and_unpack(&self.trace_key, cap)?;
        let rights = TraceClass::from_bits(rights_byte).ok_or(CapError::InvalidRights)?;
        let scope = TraceScope::from_subject(subject).ok_or(CapError::TargetMismatch)?;
        Ok(TraceGrant {
            scope,
            rights,
            epoch: Epoch(epoch_lo32 as u64),
        })
    }

    /// Perform O(1) constant-time validation of an HTrace capability against
    /// `(expected_scope, live_epoch, required)`.
    pub fn validate_trace(
        &self,
        cap: Capability,
        expected_scope: TraceScope,
        live_epoch: Epoch,
        required: TraceClass,
    ) -> Result<TraceGrant, CapError> {
        let grant = self.decode_trace(cap)?;
        let grant_subject = grant
            .scope
            .checked_to_subject()
            .ok_or(CapError::TargetMismatch)?;
        let expected_subject = expected_scope
            .checked_to_subject()
            .ok_or(CapError::TargetMismatch)?;
        Self::check_target_and_epoch(grant_subject, expected_subject, grant.epoch, live_epoch)?;
        if !required.is_subset_of(grant.rights) {
            return Err(CapError::InsufficientRights);
        }
        Ok(TraceGrant {
            epoch: live_epoch,
            ..grant
        })
    }

    /// Attenuate an existing live HTrace capability to `new_rights`.
    pub fn attenuate_trace(
        &self,
        cap: Capability,
        live_epoch: Epoch,
        new_rights: TraceClass,
    ) -> Result<Capability, CapError> {
        let grant = self.decode_trace(cap)?;
        if !ct_eq_u32(grant.epoch.low32(), live_epoch.low32()) {
            return Err(CapError::StaleEpoch);
        }
        if !new_rights.is_subset_of(grant.rights) {
            return Err(CapError::RightsEscalation);
        }
        Ok(self.mint_trace(grant.scope, live_epoch, new_rights))
    }

    /// Re-mint a verified HTrace capability under `new_epoch`.
    pub fn remint_trace(&self, cap: Capability, new_epoch: Epoch) -> Result<Capability, CapError> {
        let grant = self.decode_trace(cap)?;
        Ok(self.mint_trace(grant.scope, new_epoch, grant.rights))
    }

    /// Compute the 24-bit keyed integrity MAC:
    /// `BLAKE3_keyed(subkey, low104_bytes)[0..3]`.
    #[inline]
    fn compute_mac24(key: &[u8; 32], low104: &[u8; 13]) -> u32 {
        let digest = halos_hash::keyed_hash(key, low104);
        (digest[0] as u32) | ((digest[1] as u32) << 8) | ((digest[2] as u32) << 16)
    }
}

#[inline]
const fn pack_low104(target: u64, epoch_lo32: u32, rights: u8) -> [u8; 13] {
    let t = target.to_le_bytes();
    let e = epoch_lo32.to_le_bytes();
    [
        t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7], e[0], e[1], e[2], e[3], rights,
    ]
}

#[inline]
const fn pack_token(target: u64, epoch_lo32: u32, rights: u8, mac24: u32) -> Capability {
    let raw = (target as u128)
        | ((epoch_lo32 as u128) << EPOCH_SHIFT)
        | ((rights as u128) << RIGHTS_SHIFT)
        | (((mac24 & MAC_MASK) as u128) << MAC_SHIFT);
    Capability(raw)
}

#[inline]
const fn unpack_token(cap: Capability) -> (u64, u32, u8, u32) {
    let raw = cap.0;
    let target = raw as u64;
    let epoch_lo32 = (raw >> EPOCH_SHIFT) as u32;
    let rights = (raw >> RIGHTS_SHIFT) as u8;
    let mac24 = ((raw >> MAC_SHIFT) as u32) & MAC_MASK;
    (target, epoch_lo32, rights, mac24)
}

/// Constant-time equality comparison for 24-bit MAC values.
#[inline]
fn ct_eq_mac24(a: u32, b: u32) -> bool {
    ct_eq_u32(a & MAC_MASK, b & MAC_MASK)
}

/// Constant-time equality comparison for `u32` values.
#[inline]
pub(crate) fn ct_eq_u32(a: u32, b: u32) -> bool {
    let diff = core::hint::black_box(a) ^ core::hint::black_box(b);
    let f = diff | (diff >> 16);
    let f = f | (f >> 8);
    let f = f | (f >> 4);
    let f = f | (f >> 2);
    let f = f | (f >> 1);
    core::hint::black_box(f & 1) == 0
}

/// Constant-time equality comparison for `u64` values.
#[inline]
pub(crate) fn ct_eq_u64(a: u64, b: u64) -> bool {
    let diff = core::hint::black_box(a) ^ core::hint::black_box(b);
    let f = diff | (diff >> 32);
    let f = f | (f >> 16);
    let f = f | (f >> 8);
    let f = f | (f >> 4);
    let f = f | (f >> 2);
    let f = f | (f >> 1);
    core::hint::black_box(f & 1) == 0
}
