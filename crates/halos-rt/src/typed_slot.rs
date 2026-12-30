//! Compile-time and construction-time typed capability slots (`TypedSlot<R: CapRole>`,
//! `SENTINEL-SPEC v0.6.0 §3.4`, `ARCH-QA-LOG QA-018 §3`).
//!
//! Eliminates untyped positional slot assumptions (`CapSlot(3)`) by pairing each
//! slot index with a zero-cost phantom [`CapRole`] marker whose [`ExpectedCapKind`]
//! matches `.note.halos` (`HALOS_NOTE_TYPE_CSPACE_SCHEMA = 0x4841_0003`).

use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;

use halos_abi::{
    CSpaceLayout, CSpaceSlotSpec, CapSlot, ExpectedCapKind, MAX_CSPACE_SLOTS, Protection,
    SLOT_FLAG_LEASE_TARGET, SLOT_FLAG_OPTIONAL,
};

mod sealed {
    pub trait Sealed {}
}

/// Sealed compile-time capability slot role marker (`SENTINEL-SPEC §3.4`).
pub trait CapRole: sealed::Sealed {
    /// Expected capability discriminant enforced by `halos-cap::CSpace`.
    const EXPECTED_KIND: ExpectedCapKind;
    /// Default `rights_mask` for roles with a fixed rights contract.
    const DEFAULT_RIGHTS_MASK: u8 = 0;
    /// Default slot `flags` (`SLOT_FLAG_OPTIONAL`, `SLOT_FLAG_LEASE_TARGET`).
    const DEFAULT_FLAGS: u8 = 0;
    /// Human-readable role name for diagnostics.
    const ROLE_NAME: &'static str;
}

macro_rules! define_cap_role {
    (
        $(#[$meta:meta])*
        $name:ident => $kind:expr, rights: $rights:expr, flags: $flags:expr, label: $label:literal
    ) => {
        $(#[$meta])*
        #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug, Default)]
        pub struct $name;

        impl sealed::Sealed for $name {}

        impl CapRole for $name {
            const EXPECTED_KIND: ExpectedCapKind = $kind;
            const DEFAULT_RIGHTS_MASK: u8 = $rights;
            const DEFAULT_FLAGS: u8 = $flags;
            const ROLE_NAME: &'static str = $label;
        }
    };
}

define_cap_role!(
    /// Mandatory process `HEAP` grant at `CapSlot(0)`.
    HeapGrantRole => ExpectedCapKind::HeapGrant,
    rights: Protection::ReadWrite as u8,
    flags: 0,
    label: "HeapGrant"
);

define_cap_role!(
    /// Send-only IPC endpoint capability (`EpRights::Send`).
    EndpointSendRole => ExpectedCapKind::EndpointSend,
    rights: 0,
    flags: 0,
    label: "EndpointSend"
);

define_cap_role!(
    /// Receive-only IPC endpoint capability (`EpRights::Recv`).
    EndpointRecvRole => ExpectedCapKind::EndpointRecv,
    rights: 0,
    flags: 0,
    label: "EndpointRecv"
);

define_cap_role!(
    /// Bidirectional IPC endpoint capability (`EpRights::SendRecv`).
    EndpointSendRecvRole => ExpectedCapKind::EndpointSendRecv,
    rights: 0,
    flags: 0,
    label: "EndpointSendRecv"
);

define_cap_role!(
    /// Static (non-lease) boot-module `ImageRead` capability.
    ImageReadRole => ExpectedCapKind::ImageRead,
    rights: 0,
    flags: 0,
    label: "ImageRead"
);

define_cap_role!(
    /// Optional `ImageRead` slot accepting `CapTransferMode::LeaseUntilReply`
    /// (`SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET`).
    ImageLeaseTargetRole => ExpectedCapKind::ImageRead,
    rights: 0,
    flags: SLOT_FLAG_OPTIONAL | SLOT_FLAG_LEASE_TARGET,
    label: "ImageLeaseTarget"
);

define_cap_role!(
    /// Privileged `KernelCap::Authority` slot (`rights_mask = CapClass` bits).
    SupervisorCoreRole => ExpectedCapKind::SupervisorCore,
    rights: 0,
    flags: 0,
    label: "SupervisorCore"
);

define_cap_role!(
    /// Device I/O capability slot (`rights_mask = IoClass` bits).
    DeviceIoRole => ExpectedCapKind::DeviceIo,
    rights: 0,
    flags: 0,
    label: "DeviceIo"
);

define_cap_role!(
    /// Validated paravirt/`VirtIO` `IoQueue` capability slot.
    IoQueueRole => ExpectedCapKind::IoQueue,
    rights: 0,
    flags: 0,
    label: "IoQueue"
);

define_cap_role!(
    /// `HTrace` session capability slot (`rights_mask = TraceClass` bits).
    TraceSessionRole => ExpectedCapKind::TraceSession,
    rights: 0,
    flags: 0,
    label: "TraceSession"
);

define_cap_role!(
    /// Clean system shutdown authority slot.
    SystemShutdownRole => ExpectedCapKind::SystemShutdown,
    rights: 0,
    flags: 0,
    label: "SystemShutdown"
);

define_cap_role!(
    /// Scoped VFS mount capability slot (`rights_mask = MountRights` bits).
    VfsMountRole => ExpectedCapKind::VfsMount,
    rights: 0,
    flags: 0,
    label: "VfsMount"
);

/// Zero-cost Rust compile-time typed slot wrapper (`SENTINEL-SPEC §3.4`).
#[repr(transparent)]
pub struct TypedSlot<R: CapRole> {
    slot: CapSlot,
    _role: PhantomData<fn() -> R>,
}

const _: () = {
    assert!(core::mem::size_of::<TypedSlot<HeapGrantRole>>() == core::mem::size_of::<CapSlot>());
    assert!(core::mem::align_of::<TypedSlot<HeapGrantRole>>() == core::mem::align_of::<CapSlot>());
};

impl<R: CapRole> Copy for TypedSlot<R> {}

impl<R: CapRole> Clone for TypedSlot<R> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<R: CapRole> PartialEq for TypedSlot<R> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.slot == other.slot
    }
}

impl<R: CapRole> Eq for TypedSlot<R> {}

impl<R: CapRole> Hash for TypedSlot<R> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.slot.hash(state);
    }
}

impl<R: CapRole> fmt::Debug for TypedSlot<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypedSlot")
            .field("role", &R::ROLE_NAME)
            .field("slot", &self.slot.0)
            .finish()
    }
}

impl<R: CapRole> TypedSlot<R> {
    /// Construct a compile-time [`TypedSlot`] for a declarative `.note.halos`
    /// schema binding. Panics at compile time / runtime if `slot.0 >= 64`.
    #[inline]
    pub const fn new(slot: CapSlot) -> Self {
        assert!(
            (slot.0 as usize) < MAX_CSPACE_SLOTS,
            "TypedSlot index must be in 0..64"
        );
        Self {
            slot,
            _role: PhantomData,
        }
    }

    /// Construct a [`TypedSlot`] by checking `spec` against role `R`.
    #[inline]
    pub const fn from_spec(spec: CSpaceSlotSpec) -> Option<Self> {
        if !spec.is_well_formed() {
            return None;
        }
        if (spec.expected_kind as u8) != (R::EXPECTED_KIND as u8) {
            return None;
        }
        if matches!(R::EXPECTED_KIND, ExpectedCapKind::ImageRead)
            && ((spec.flags & SLOT_FLAG_LEASE_TARGET) != (R::DEFAULT_FLAGS & SLOT_FLAG_LEASE_TARGET))
        {
            return None;
        }
        Some(Self {
            slot: CapSlot(spec.slot as u32),
            _role: PhantomData,
        })
    }

    /// Resolve and type-check `slot` against a validated [`CSpaceLayout`].
    #[inline]
    pub fn from_layout(layout: &CSpaceLayout, slot: CapSlot) -> Option<Self> {
        let spec = *layout.find_slot(slot)?;
        Self::from_spec(spec)
    }

    /// Underlying opaque [`CapSlot`] passed to syscalls.
    #[inline]
    pub const fn slot(self) -> CapSlot {
        self.slot
    }

    /// Raw `u32` slot index (`0..64`).
    #[inline]
    pub const fn raw(self) -> u32 {
        self.slot.0
    }

    /// Bitmask (`1u64 << slot`) for `PollDisposition::WaitEndpoints` and `EndpointWait`.
    #[inline]
    pub const fn slot_bit(self) -> u64 {
        1u64 << (self.slot.0 as u64)
    }

    /// Build a [`CSpaceSlotSpec`] bound to this typed slot with explicit `rights_mask` and `flags`.
    #[inline]
    pub const fn spec(self, rights_mask: u8, flags: u8) -> CSpaceSlotSpec {
        CSpaceSlotSpec {
            slot: self.slot.0.to_le_bytes()[0],
            expected_kind: R::EXPECTED_KIND,
            rights_mask,
            flags,
        }
    }

    /// Build a [`CSpaceSlotSpec`] using this role's default `rights_mask` and `flags`.
    #[inline]
    pub const fn default_spec(self) -> CSpaceSlotSpec {
        self.spec(R::DEFAULT_RIGHTS_MASK, R::DEFAULT_FLAGS)
    }
}

/// Canonical mandatory `CapSlot(0)` `HeapGrant` typed slot.
pub const TYPED_SLOT_HEAP: TypedSlot<HeapGrantRole> = TypedSlot::new(CapSlot(0));
