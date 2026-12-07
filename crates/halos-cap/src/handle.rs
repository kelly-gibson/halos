//! Ring-0 private-field generational handles (`GenHandle<Tag>`) and unforgeable
//! per-table minting authorities (`TableMinter<Tag>`)
//! (`HALOS-MEMORY-SPEC-v0_6_0.md §2`, `ARCH-QA-LOG QA-003`).
//!
//! Because `halos-cap` is strictly Ring-0 (never imported by Ring-3 crates),
//! `GenHandle<Tag>` is unreachable from user space by crate topology.
//! `DomainHandle` is minted exclusively via `pub(crate)` inside
//! [`crate::DomainTable`]; downstream Ring-0 tables (`ProcessTable`,
//! `EndpointTable`, `BootModuleRegistry`, `TraceSessionTable`,
//! `VfsMountRegistry`) hold a private, non-`Copy`, non-`Clone`
//! [`TableMinter<Tag>`].

use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;

use halos_abi::NonZeroEpoch;

/// Zero-overhead niche-optimized generational handle (`Option<GenHandle<T>>` == 16 bytes).
///
/// Inner fields (`slot`, `epoch`) are strictly private so arbitrary callers
/// cannot forge handles.
pub struct GenHandle<Tag> {
    slot: u16,
    epoch: NonZeroEpoch,
    _tag: PhantomData<fn() -> Tag>,
}

impl<Tag> Copy for GenHandle<Tag> {}

impl<Tag> Clone for GenHandle<Tag> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<Tag> PartialEq for GenHandle<Tag> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.slot == other.slot && self.epoch == other.epoch
    }
}

impl<Tag> Eq for GenHandle<Tag> {}

impl<Tag> Hash for GenHandle<Tag> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.slot.hash(state);
        self.epoch.hash(state);
    }
}

impl<Tag> fmt::Debug for GenHandle<Tag> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenHandle")
            .field("slot", &self.slot)
            .field("epoch", &self.epoch)
            .finish()
    }
}

impl<Tag> GenHandle<Tag> {
    /// Crate-private constructor used by [`crate::DomainTable`] and [`TableMinter`].
    #[inline]
    pub(crate) const fn mint_internal(slot: u16, epoch: NonZeroEpoch) -> Self {
        Self {
            slot,
            epoch,
            _tag: PhantomData,
        }
    }

    /// Raw `u16` table slot index.
    #[inline]
    pub const fn slot(self) -> u16 {
        self.slot
    }

    /// Zero-based `usize` table slot index.
    #[inline]
    pub const fn slot_index(self) -> usize {
        self.slot as usize
    }

    /// Full 64-bit non-zero generation epoch bound to this handle.
    #[inline]
    pub const fn epoch(self) -> NonZeroEpoch {
        self.epoch
    }
}

/// Tag for `ProcessTable` generational handles.
pub enum ProcessTag {}
/// Tag for `DomainTable` generational handles (minted solely inside `halos-cap`).
pub enum DomainTag {}
/// Tag for `EndpointTable` generational handles.
pub enum EndpointTag {}
/// Tag for `BootModuleRegistry` generational handles.
pub enum BootImageTag {}
/// Tag for `TraceSessionTable` generational handles.
pub enum TraceSessionTag {}
/// Tag for `VfsMountRegistry` generational handles.
pub enum VfsMountTag {}

pub type ProcessHandle = GenHandle<ProcessTag>;
pub type DomainHandle = GenHandle<DomainTag>;
pub type EndpointHandle = GenHandle<EndpointTag>;
pub type BootImageHandle = GenHandle<BootImageTag>;
pub type TraceSessionHandle = GenHandle<TraceSessionTag>;
pub type VfsMountHandle = GenHandle<VfsMountTag>;

// Compile-time niche optimization proof (`HALOS-MEMORY-SPEC §2`, `QA-003`).
const _: () = {
    assert!(core::mem::size_of::<DomainHandle>() == 16);
    assert!(core::mem::size_of::<Option<DomainHandle>>() == 16);
    assert!(core::mem::size_of::<Option<ProcessHandle>>() == 16);
    assert!(core::mem::size_of::<Option<EndpointHandle>>() == 16);
    assert!(core::mem::size_of::<Option<BootImageHandle>>() == 16);
    assert!(core::mem::size_of::<Option<TraceSessionHandle>>() == 16);
    assert!(core::mem::size_of::<Option<VfsMountHandle>>() == 16);
};

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::ProcessTag {}
    impl Sealed for super::EndpointTag {}
    impl Sealed for super::BootImageTag {}
    impl Sealed for super::TraceSessionTag {}
    impl Sealed for super::VfsMountTag {}
    // INTENTIONALLY NOT implemented for `DomainTag`: `DomainHandle` can ONLY be
    // minted inside `halos-cap::domain::DomainTable` (`QA-003`).
}

/// Sealed marker trait for the 5 downstream Ring-0 kernel tables permitted to
/// own a [`TableMinter<Tag>`]. Intentionally NOT implemented for [`DomainTag`].
pub trait Ring0TableTag: sealed::Sealed {}

impl Ring0TableTag for ProcessTag {}
impl Ring0TableTag for EndpointTag {}
impl Ring0TableTag for BootImageTag {}
impl Ring0TableTag for TraceSessionTag {}
impl Ring0TableTag for VfsMountTag {}

/// Move-only (non-`Copy`, non-`Clone`) handle minting authority stored as a
/// private field inside a downstream Ring-0 kernel table (`QA-003`).
///
/// Callers holding `&ProcessTable` or `&CSpace` cannot forge handles.
pub struct TableMinter<Tag: Ring0TableTag>(PhantomData<Tag>);

impl<Tag: Ring0TableTag> TableMinter<Tag> {
    /// Construct a new [`TableMinter`] for storing inside the owning kernel table.
    #[inline]
    pub const fn new() -> Self {
        Self(PhantomData)
    }

    /// Mint a generational handle for `(slot, epoch)` under this table's authority.
    #[inline]
    pub const fn mint(&self, slot: u16, epoch: NonZeroEpoch) -> GenHandle<Tag> {
        GenHandle::mint_internal(slot, epoch)
    }
}

impl<Tag: Ring0TableTag> Default for TableMinter<Tag> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}
