//! MAC-free, non-`Copy`, non-`Clone` [`KernelCap`], armed linear RAII grants,
//! and the zero-cost [`CapReclaimer`] teardown contract
//! (`HALOS-MEMORY-SPEC-v0_6_0.md §5.2`, `ARCH-QA-LOG QA-004`).

use halos_abi::{
    CSpaceSlotSpec, CapClass, DomainId, DomainPolicy, EpRights, Epoch, ExpectedCapKind, IoClass,
    ModuleId, MountRights, NonZeroEpoch, PciBdf, ProcessId, Protection, RegionId,
    RightsAttenuation, TraceClass, TraceScope, TraceScopeCeiling, VolumeId,
};

use crate::error::CapError;
use crate::handle::{
    BootImageHandle, DomainHandle, EndpointHandle, ProcessHandle, TraceSessionHandle,
    VfsMountHandle,
};

/// Scope of a supervisory [`KernelCap::Authority`] capability (`HALOS-MEMORY §5.2`).
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum AuthorityScope {
    System,
    Domain(DomainHandle),
    Process(ProcessHandle),
}

// ── Five Armed Linear RAII Grant Types (`QA-004`) ──

/// Linear hardware PCIe/IOMMU device grant (`IOMMU-IO-SPEC`).
///
/// Stamped with a kernel-wide monotonic `grant_epoch: NonZeroEpoch` on minting
/// so stale/unactivated grant drops never clobber a newer active binding of the
/// same BDF (`NEW-MF-1`).
///
/// Armed on creation; `Drop` unconditionally asserts `!self.armed` in both
/// debug and release builds so no code path can silently leak an `IommuDomain`
/// or leave PCI Bus Master enabled without running [`CapReclaimer::reclaim_device_io`].
#[derive(Eq, PartialEq, Debug)]
pub struct OwnedDeviceGrant {
    bdf: PciBdf,
    iommu_domain: DomainId,
    grant_epoch: NonZeroEpoch,
    armed: bool,
}

impl OwnedDeviceGrant {
    #[inline]
    pub const fn mint(bdf: PciBdf, iommu_domain: DomainId, grant_epoch: NonZeroEpoch) -> Self {
        Self {
            bdf,
            iommu_domain,
            grant_epoch,
            armed: true,
        }
    }

    #[inline]
    pub const fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub const fn iommu_domain(&self) -> DomainId {
        self.iommu_domain
    }

    #[inline]
    pub const fn grant_epoch(&self) -> NonZeroEpoch {
        self.grant_epoch
    }

    #[inline]
    pub(crate) fn disarm(mut self) -> (PciBdf, DomainId, NonZeroEpoch) {
        self.armed = false;
        (self.bdf, self.iommu_domain, self.grant_epoch)
    }
}

impl Drop for OwnedDeviceGrant {
    fn drop(&mut self) {
        assert!(
            !self.armed,
            "halos-cap: OwnedDeviceGrant ({:?}) dropped without CapReclaimer teardown",
            self.bdf
        );
    }
}

/// Linear paravirtual `VirtIO` `IoQueue` grant (`IOMMU-IO-SPEC §4`).
///
/// Stamped with a kernel-wide monotonic `grant_epoch: NonZeroEpoch` on minting
/// so stale/unactivated grant drops never clobber a newer active binding of the
/// same BDF (`NEW-MF-1`).
#[derive(Eq, PartialEq, Debug)]
pub struct OwnedIoQueueGrant {
    bdf: PciBdf,
    queue_index: u16,
    max_descriptors: u16,
    grant_epoch: NonZeroEpoch,
    armed: bool,
}

impl OwnedIoQueueGrant {
    #[inline]
    pub const fn mint(
        bdf: PciBdf,
        queue_index: u16,
        max_descriptors: u16,
        grant_epoch: NonZeroEpoch,
    ) -> Self {
        Self {
            bdf,
            queue_index,
            max_descriptors,
            grant_epoch,
            armed: true,
        }
    }

    #[inline]
    pub const fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub const fn queue_index(&self) -> u16 {
        self.queue_index
    }

    #[inline]
    pub const fn max_descriptors(&self) -> u16 {
        self.max_descriptors
    }

    #[inline]
    pub const fn grant_epoch(&self) -> NonZeroEpoch {
        self.grant_epoch
    }

    #[inline]
    pub(crate) fn disarm(mut self) -> (PciBdf, u16, u16, NonZeroEpoch) {
        self.armed = false;
        (
            self.bdf,
            self.queue_index,
            self.max_descriptors,
            self.grant_epoch,
        )
    }
}

impl Drop for OwnedIoQueueGrant {
    fn drop(&mut self) {
        assert!(
            !self.armed,
            "halos-cap: OwnedIoQueueGrant ({:?}, q={}) dropped without CapReclaimer teardown",
            self.bdf,
            self.queue_index
        );
    }
}

/// Linear capability-owned `HTrace` session grant (`HTRACE-SPEC §3`).
///
/// Constructed exclusively via typed scope constructors ([`Self::new_system`],
/// [`Self::new_domain`], [`Self::new_process`]) so `TraceScope::Process(pid)`
/// always carries its authoritative target `scope_domain` for Ring-0
/// `TraceScopeCeiling::OwnDomain` confinement checks.
#[derive(Eq, PartialEq, Debug)]
pub struct OwnedTraceSession {
    handle: TraceSessionHandle,
    scope: TraceScope,
    scope_domain: Option<DomainId>,
    owner_domain: DomainId,
    ring_pages_per_cpu: u16,
    exclude_owner_domain: bool,
    armed: bool,
}

impl OwnedTraceSession {
    /// Construct an armed system-wide [`OwnedTraceSession`] (`TraceScope::System`).
    #[inline]
    pub const fn new_system(
        handle: TraceSessionHandle,
        owner_domain: DomainId,
        ring_pages_per_cpu: u16,
        exclude_owner_domain: bool,
    ) -> Self {
        Self {
            handle,
            scope: TraceScope::System,
            scope_domain: None,
            owner_domain,
            ring_pages_per_cpu,
            exclude_owner_domain,
            armed: true,
        }
    }

    /// Construct an armed domain-scoped [`OwnedTraceSession`] (`TraceScope::Domain`).
    #[inline]
    pub const fn new_domain(
        handle: TraceSessionHandle,
        target_domain: DomainId,
        owner_domain: DomainId,
        ring_pages_per_cpu: u16,
        exclude_owner_domain: bool,
    ) -> Self {
        Self {
            handle,
            scope: TraceScope::Domain(target_domain),
            scope_domain: Some(target_domain),
            owner_domain,
            ring_pages_per_cpu,
            exclude_owner_domain,
            armed: true,
        }
    }

    /// Construct an armed process-scoped [`OwnedTraceSession`] (`TraceScope::Process`)
    /// bound to the target process's authoritative `target_proc_domain`.
    #[inline]
    pub const fn new_process(
        handle: TraceSessionHandle,
        target_pid: ProcessId,
        target_proc_domain: DomainId,
        owner_domain: DomainId,
        ring_pages_per_cpu: u16,
        exclude_owner_domain: bool,
    ) -> Self {
        Self {
            handle,
            scope: TraceScope::Process(target_pid),
            scope_domain: Some(target_proc_domain),
            owner_domain,
            ring_pages_per_cpu,
            exclude_owner_domain,
            armed: true,
        }
    }

    #[inline]
    pub const fn handle(&self) -> TraceSessionHandle {
        self.handle
    }

    #[inline]
    pub const fn scope(&self) -> TraceScope {
        self.scope
    }

    /// Target domain associated with `TraceScope::Domain` or `TraceScope::Process`,
    /// or `None` for `TraceScope::System`.
    #[inline]
    pub const fn scope_domain(&self) -> Option<DomainId> {
        self.scope_domain
    }

    #[inline]
    pub const fn owner_domain(&self) -> DomainId {
        self.owner_domain
    }

    #[inline]
    pub const fn ring_pages_per_cpu(&self) -> u16 {
        self.ring_pages_per_cpu
    }

    #[inline]
    pub const fn exclude_owner_domain(&self) -> bool {
        self.exclude_owner_domain
    }

    #[inline]
    pub(crate) fn disarm(
        mut self,
    ) -> (TraceSessionHandle, TraceScope, DomainId, u16, bool) {
        self.armed = false;
        (
            self.handle,
            self.scope,
            self.owner_domain,
            self.ring_pages_per_cpu,
            self.exclude_owner_domain,
        )
    }
}

impl Drop for OwnedTraceSession {
    fn drop(&mut self) {
        assert!(
            !self.armed,
            "halos-cap: OwnedTraceSession ({:?}) dropped without CapReclaimer teardown",
            self.handle
        );
    }
}

/// Armed persistent VFS volume mount grant (`VFS-SPEC §5.1`).
#[derive(Eq, PartialEq, Debug)]
pub struct OwnedVfsMount {
    handle: VfsMountHandle,
    volume_id: VolumeId,
    volume_epoch: Epoch,
    rights: MountRights,
    armed: bool,
}

impl OwnedVfsMount {
    #[inline]
    pub const fn new(
        handle: VfsMountHandle,
        volume_id: VolumeId,
        volume_epoch: Epoch,
        rights: MountRights,
    ) -> Self {
        Self {
            handle,
            volume_id,
            volume_epoch,
            rights,
            armed: true,
        }
    }

    #[inline]
    pub const fn handle(&self) -> VfsMountHandle {
        self.handle
    }

    #[inline]
    pub const fn volume_id(&self) -> VolumeId {
        self.volume_id
    }

    #[inline]
    pub const fn volume_epoch(&self) -> Epoch {
        self.volume_epoch
    }

    #[inline]
    pub const fn rights(&self) -> MountRights {
        self.rights
    }

    #[inline]
    pub(crate) fn set_rights(&mut self, rights: MountRights) {
        self.rights = rights;
    }

    #[inline]
    pub(crate) fn disarm(mut self) -> (VfsMountHandle, VolumeId, Epoch, MountRights) {
        self.armed = false;
        (self.handle, self.volume_id, self.volume_epoch, self.rights)
    }
}

impl Drop for OwnedVfsMount {
    fn drop(&mut self) {
        assert!(
            !self.armed,
            "halos-cap: OwnedVfsMount ({:?}) dropped without CapReclaimer teardown",
            self.handle
        );
    }
}

/// Qualification-only controlled hypervisor shutdown grant (`BOOT-SUPPLY-CHAIN §4.1`).
#[derive(Eq, PartialEq, Debug)]
pub struct OwnedShutdownGrant {
    armed: bool,
}

impl OwnedShutdownGrant {
    #[inline]
    pub const fn new() -> Self {
        Self { armed: true }
    }

    #[inline]
    pub(crate) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Default for OwnedShutdownGrant {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for OwnedShutdownGrant {
    fn drop(&mut self) {
        assert!(
            !self.armed,
            "halos-cap: OwnedShutdownGrant dropped without CapReclaimer teardown"
        );
    }
}

/// Ring-0 reclamation & ref-counted delegation interface (`QA-004`).
///
/// Every `CSpace` teardown, slot revocation, or atomic `RebindCapabilities`
/// mutation disarms displaced linear grants and invokes these exact hooks so
/// Ring 0 performs synchronous SLPT/IOTLB teardown, device reset, trace-ring
/// frame freeing, or VFS mount invalidation deterministically.
pub trait CapReclaimer {
    fn reclaim_device_io(
        &mut self,
        bdf: PciBdf,
        iommu_domain: DomainId,
        grant_epoch: NonZeroEpoch,
        rights: IoClass,
    );
    fn reclaim_io_queue(
        &mut self,
        bdf: PciBdf,
        queue_index: u16,
        max_descriptors: u16,
        grant_epoch: NonZeroEpoch,
    );
    fn reclaim_trace_session(
        &mut self,
        handle: TraceSessionHandle,
        scope: TraceScope,
        owner_domain: DomainId,
        ring_pages_per_cpu: u16,
        exclude_owner_domain: bool,
        rights: TraceClass,
    );
    fn reclaim_vfs_mount(
        &mut self,
        handle: VfsMountHandle,
        volume_id: VolumeId,
        volume_epoch: Epoch,
        rights: MountRights,
    );
    fn reclaim_shutdown(&mut self);

    /// Ref-counted attenuated copy of an [`OwnedVfsMount`] for `CapTransferMode::Copy`
    /// or `DelegateFromCaller { move_from_caller: false, .. }`.
    fn clone_vfs_mount(
        &mut self,
        handle: VfsMountHandle,
        volume_id: VolumeId,
        volume_epoch: Epoch,
        new_rights: MountRights,
    ) -> Result<OwnedVfsMount, CapError>;
}

/// MAC-free, strongly typed, non-`Copy`, non-`Clone` kernel capability object
/// stored in a process's [`crate::CSpace`] (`HALOS-MEMORY-SPEC §5.2`, `QA-004`).
#[derive(Eq, PartialEq, Debug)]
pub enum KernelCap {
    Memory {
        owner_pid: ProcessId,
        region: RegionId,
        epoch: NonZeroEpoch,
        rights: Protection,
    },
    Endpoint {
        ep: EndpointHandle,
        rights: EpRights,
    },
    ImageRead {
        image: BootImageHandle,
        module_id: ModuleId,
        /// Present when installed via `CapTransferMode::LeaseUntilReply`.
        lease_reply_ep: Option<EndpointHandle>,
    },
    Authority {
        scope: AuthorityScope,
        rights: CapClass,
    },
    DeviceIo {
        grant: OwnedDeviceGrant,
        rights: IoClass,
    },
    IoQueue {
        grant: OwnedIoQueueGrant,
    },
    Trace {
        session: OwnedTraceSession,
        rights: TraceClass,
    },
    VfsMount {
        mount: OwnedVfsMount,
    },
    SystemShutdown {
        grant: OwnedShutdownGrant,
    },
}

impl KernelCap {
    /// Returns `true` if this capability is strictly linear (move-only) and
    /// cannot be duplicated via `CapTransferMode::Copy`.
    #[inline]
    pub const fn is_linear(&self) -> bool {
        matches!(
            self,
            Self::DeviceIo { .. }
                | Self::IoQueue { .. }
                | Self::Trace { .. }
                | Self::SystemShutdown { .. }
        )
    }

    /// Returns `true` if this capability is a temporary `LeaseUntilReply`
    /// `ImageRead` capability (non-delegable, auto-revoked on reply/fault).
    #[inline]
    pub const fn is_leased(&self) -> bool {
        matches!(
            self,
            Self::ImageRead {
                lease_reply_ep: Some(_),
                ..
            }
        )
    }

    /// Validate that `self` carries structurally well-formed, non-empty rights
    /// and valid region/scope invariants (`HALOS-MEMORY-SPEC §5.2–§5.4`).
    pub const fn validate_well_formed(&self) -> Result<(), CapError> {
        match self {
            Self::Memory { region, rights, .. } => {
                if matches!(rights, Protection::None) || !region.is_valid() {
                    return Err(CapError::InvalidRights);
                }
            }
            Self::Endpoint { .. }
            | Self::ImageRead { .. }
            | Self::IoQueue { .. }
            | Self::VfsMount { .. }
            | Self::SystemShutdown { .. } => {}
            Self::Authority { rights, .. } => {
                if rights.is_empty() || !rights.is_subset_of(CapClass::SENTINEL_CORE) {
                    return Err(CapError::InvalidRights);
                }
            }
            Self::DeviceIo { rights, .. } => {
                if rights.is_empty() || IoClass::from_bits(rights.0).is_none() {
                    return Err(CapError::InvalidRights);
                }
            }
            Self::Trace { session, rights } => {
                if rights.is_empty() || TraceClass::from_bits(rights.0).is_none() {
                    return Err(CapError::InvalidRights);
                }
                if !matches!(session.ring_pages_per_cpu, 16 | 32 | 64) {
                    return Err(CapError::InvalidRights);
                }
                if matches!(session.scope, TraceScope::Process(_)) && session.scope_domain.is_none()
                {
                    return Err(CapError::InvalidRights);
                }
            }
        }
        Ok(())
    }

    /// Minimal [`DomainPolicy`] ceiling required for a domain to hold `self`
    /// (`HALOS-MEMORY-SPEC §5.4`).
    pub const fn required_domain_policy(&self) -> DomainPolicy {
        let mut p = DomainPolicy::NONE;
        match self {
            Self::Memory { .. } => {}
            Self::Endpoint { rights, .. } => {
                p.allowed_cap_classes = rights.required_cap_class();
            }
            Self::ImageRead { .. } => {
                p.allowed_cap_classes = CapClass::IMAGE_READ;
            }
            Self::Authority { rights, .. } => {
                p.allowed_cap_classes = *rights;
            }
            Self::DeviceIo { rights, .. } => {
                p.allowed_io_classes = *rights;
            }
            Self::IoQueue { .. } => {
                p.allow_io_queue = true;
            }
            Self::Trace { session, rights } => {
                p.allowed_trace_classes = *rights;
                p.max_trace_scope = match session.scope {
                    TraceScope::System => TraceScopeCeiling::System,
                    TraceScope::Domain(_) | TraceScope::Process(_) => TraceScopeCeiling::OwnDomain,
                };
            }
            Self::VfsMount { .. } => {
                p.allow_vfs_mount = true;
            }
            Self::SystemShutdown { .. } => {
                p.allow_shutdown = true;
            }
        }
        p
    }

    /// Verify that `self` is well-formed AND `target_policy` (for `target_domain_id`)
    /// permits holding `self`.
    ///
    /// Enforces `self.validate_well_formed()`, `self.required_domain_policy().is_subset_of(target_policy)`,
    /// AND exact `TraceScope::Domain(d)` / `TraceScope::Process(pid)` domain confinement
    /// when `max_trace_scope == OwnDomain`.
    pub const fn check_domain_ceiling(
        &self,
        target_domain_id: DomainId,
        target_policy: &DomainPolicy,
    ) -> Result<(), CapError> {
        if let Err(err) = self.validate_well_formed() {
            return Err(err);
        }
        let req = self.required_domain_policy();
        if !req.is_subset_of(target_policy) {
            return Err(CapError::DomainCeilingExceeded);
        }
        if let Self::Trace { session, .. } = self
            && matches!(target_policy.max_trace_scope, TraceScopeCeiling::OwnDomain)
        {
            match (session.scope, session.scope_domain) {
                (TraceScope::Domain(dom), _) if dom.get() == target_domain_id.get() => {}
                (TraceScope::Process(_), Some(proc_dom))
                    if proc_dom.get() == target_domain_id.get() => {}
                _ => return Err(CapError::DomainCeilingExceeded),
            }
        }
        Ok(())
    }

    /// Verify that `self` is well-formed AND `target_policy` (for `target_domain_id`)
    /// permits holding `self` after applying `attenuate_rights` (`QA-006`), WITHOUT
    /// mutating `self`. Used by `transfer_cap` (`CapTransferMode::Move`) and
    /// `CSpace::apply_slot_mutations` (`DelegateFromCaller`) for atomic rollbacks.
    pub(crate) fn check_domain_ceiling_after_move_attenuation(
        &self,
        target_domain_id: DomainId,
        target_policy: &DomainPolicy,
        attenuate_rights: RightsAttenuation,
    ) -> Result<(), CapError> {
        self.validate_well_formed()?;
        self.validate_move_attenuation(attenuate_rights)?;
        let mut req = self.required_domain_policy();
        match (self, attenuate_rights) {
            (Self::Endpoint { .. }, RightsAttenuation::Endpoint(att)) => {
                req.allowed_cap_classes = att.required_cap_class();
            }
            (Self::Authority { .. }, RightsAttenuation::Authority(att)) => {
                req.allowed_cap_classes = att;
            }
            (Self::DeviceIo { .. }, RightsAttenuation::DeviceIo(att)) => {
                req.allowed_io_classes = att;
            }
            (Self::Trace { .. }, RightsAttenuation::Trace(att)) => {
                req.allowed_trace_classes = att;
            }
            _ => {}
        }
        if !req.is_subset_of(target_policy) {
            return Err(CapError::DomainCeilingExceeded);
        }
        if let Self::Trace { session, .. } = self
            && matches!(target_policy.max_trace_scope, TraceScopeCeiling::OwnDomain)
        {
            match (session.scope, session.scope_domain) {
                (TraceScope::Domain(dom), _) if dom.get() == target_domain_id.get() => {}
                (TraceScope::Process(_), Some(proc_dom))
                    if proc_dom.get() == target_domain_id.get() => {}
                _ => return Err(CapError::DomainCeilingExceeded),
            }
        }
        Ok(())
    }

    /// Disarm any armed linear grant inside `self` and run the corresponding
    /// [`CapReclaimer`] teardown hook (`QA-004`).
    pub fn disarm_and_reclaim(self, reclaimer: &mut impl CapReclaimer) {
        match self {
            Self::Memory { .. }
            | Self::Endpoint { .. }
            | Self::ImageRead { .. }
            | Self::Authority { .. } => {}
            Self::DeviceIo { grant, rights } => {
                let (bdf, iommu_domain, grant_epoch) = grant.disarm();
                reclaimer.reclaim_device_io(bdf, iommu_domain, grant_epoch, rights);
            }
            Self::IoQueue { grant } => {
                let (bdf, queue_index, max_descriptors, grant_epoch) = grant.disarm();
                reclaimer.reclaim_io_queue(bdf, queue_index, max_descriptors, grant_epoch);
            }
            Self::Trace { session, rights } => {
                let (handle, scope, owner_domain, ring_pages_per_cpu, exclude_owner_domain) =
                    session.disarm();
                reclaimer.reclaim_trace_session(
                    handle,
                    scope,
                    owner_domain,
                    ring_pages_per_cpu,
                    exclude_owner_domain,
                    rights,
                );
            }
            Self::VfsMount { mount } => {
                let (handle, volume_id, volume_epoch, rights) = mount.disarm();
                reclaimer.reclaim_vfs_mount(handle, volume_id, volume_epoch, rights);
            }
            Self::SystemShutdown { grant } => {
                grant.disarm();
                reclaimer.reclaim_shutdown();
            }
        }
    }

    /// Duplicate a copyable capability with typed monotonic attenuation (`QA-006`).
    ///
    /// Rejects linear capabilities (`LinearCapCannotCopy`), leased `ImageRead`
    /// capabilities (`LeaseCannotDelegate`), cross-kind attenuation arms
    /// (`KindMismatch` -> `InvalidCapability`), invalid empty/None rights
    /// (`InvalidRights`), and widening (`RightsEscalation`).
    pub(crate) fn try_copy_attenuated(
        &self,
        attenuate_rights: RightsAttenuation,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<Self, CapError> {
        self.validate_well_formed()?;
        if self.is_linear() {
            return Err(CapError::LinearCapCannotCopy);
        }
        if self.is_leased() {
            return Err(CapError::LeaseCannotDelegate);
        }
        match (self, attenuate_rights) {
            (
                Self::Memory {
                    owner_pid,
                    region,
                    epoch,
                    rights,
                },
                RightsAttenuation::Keep | RightsAttenuation::Memory(_),
            ) => Self::copy_memory(*owner_pid, *region, *epoch, *rights, attenuate_rights),
            (
                Self::Endpoint { ep, rights },
                RightsAttenuation::Keep | RightsAttenuation::Endpoint(_),
            ) => Self::copy_endpoint(*ep, *rights, attenuate_rights),
            (
                Self::ImageRead {
                    image,
                    module_id,
                    lease_reply_ep: None,
                },
                RightsAttenuation::Keep | RightsAttenuation::ImageRead,
            ) => Ok(Self::ImageRead {
                image: *image,
                module_id: *module_id,
                lease_reply_ep: None,
            }),
            (
                Self::Authority { scope, rights },
                RightsAttenuation::Keep | RightsAttenuation::Authority(_),
            ) => Self::copy_authority(*scope, *rights, attenuate_rights),
            (
                Self::VfsMount { mount },
                RightsAttenuation::Keep | RightsAttenuation::VfsMount(_),
            ) => Self::copy_vfs_mount(mount, attenuate_rights, reclaimer),
            (
                Self::ImageRead {
                    lease_reply_ep: Some(_),
                    ..
                },
                _,
            ) => Err(CapError::LeaseCannotDelegate),
            (
                Self::DeviceIo { .. }
                | Self::IoQueue { .. }
                | Self::Trace { .. }
                | Self::SystemShutdown { .. },
                _,
            ) => Err(CapError::LinearCapCannotCopy),
            // Any non-Keep arm whose kind does not match `self` fails closed (`QA-006`).
            _ => Err(CapError::KindMismatch),
        }
    }

    fn copy_memory(
        owner_pid: ProcessId,
        region: RegionId,
        epoch: Epoch,
        rights: Protection,
        attenuate: RightsAttenuation,
    ) -> Result<Self, CapError> {
        let new_rights = match attenuate {
            RightsAttenuation::Keep => rights,
            RightsAttenuation::Memory(req) => {
                if req == Protection::None {
                    return Err(CapError::InvalidRights);
                }
                if !req.is_subset_of(rights) {
                    return Err(CapError::RightsEscalation);
                }
                req
            }
            _ => return Err(CapError::KindMismatch),
        };
        Ok(Self::Memory {
            owner_pid,
            region,
            epoch,
            rights: new_rights,
        })
    }

    fn copy_endpoint(
        ep: EndpointHandle,
        rights: EpRights,
        attenuate: RightsAttenuation,
    ) -> Result<Self, CapError> {
        let new_rights = match attenuate {
            RightsAttenuation::Keep => rights,
            RightsAttenuation::Endpoint(req) => {
                if !req.is_subset_of(rights) {
                    return Err(CapError::RightsEscalation);
                }
                req
            }
            _ => return Err(CapError::KindMismatch),
        };
        Ok(Self::Endpoint {
            ep,
            rights: new_rights,
        })
    }

    fn copy_authority(
        scope: AuthorityScope,
        rights: CapClass,
        attenuate: RightsAttenuation,
    ) -> Result<Self, CapError> {
        let new_rights = match attenuate {
            RightsAttenuation::Keep => rights,
            RightsAttenuation::Authority(req) => {
                if req.is_empty() || !req.is_subset_of(CapClass::SENTINEL_CORE) {
                    return Err(CapError::InvalidRights);
                }
                if !req.is_subset_of(rights) {
                    return Err(CapError::RightsEscalation);
                }
                req
            }
            _ => return Err(CapError::KindMismatch),
        };
        Ok(Self::Authority {
            scope,
            rights: new_rights,
        })
    }

    fn copy_vfs_mount(
        mount: &OwnedVfsMount,
        attenuate: RightsAttenuation,
        reclaimer: &mut impl CapReclaimer,
    ) -> Result<Self, CapError> {
        let new_rights = match attenuate {
            RightsAttenuation::Keep => mount.rights(),
            RightsAttenuation::VfsMount(req) => {
                if !req.is_subset_of(mount.rights()) {
                    return Err(CapError::RightsEscalation);
                }
                req
            }
            _ => return Err(CapError::KindMismatch),
        };
        let cloned = reclaimer.clone_vfs_mount(
            mount.handle(),
            mount.volume_id(),
            mount.volume_epoch(),
            new_rights,
        )?;
        Ok(Self::VfsMount { mount: cloned })
    }

    /// Validate that `self` can be moved with typed `attenuate_rights` (`QA-006`)
    /// BEFORE mutating or removing the capability from its source slot.
    pub(crate) fn validate_move_attenuation(
        &self,
        attenuate_rights: RightsAttenuation,
    ) -> Result<(), CapError> {
        self.validate_well_formed()?;
        if self.is_leased() {
            return Err(CapError::LeaseCannotDelegate);
        }
        match (self, attenuate_rights) {
            (_, RightsAttenuation::Keep)
            | (Self::ImageRead { .. }, RightsAttenuation::ImageRead) => Ok(()),
            (Self::Memory { rights, .. }, RightsAttenuation::Memory(req)) => {
                if req == Protection::None {
                    return Err(CapError::InvalidRights);
                }
                if !req.is_subset_of(*rights) {
                    return Err(CapError::RightsEscalation);
                }
                Ok(())
            }
            (Self::Endpoint { rights, .. }, RightsAttenuation::Endpoint(req)) => {
                if !req.is_subset_of(*rights) {
                    return Err(CapError::RightsEscalation);
                }
                Ok(())
            }
            (Self::Authority { rights, .. }, RightsAttenuation::Authority(req)) => {
                if req.is_empty() || !req.is_subset_of(CapClass::SENTINEL_CORE) {
                    return Err(CapError::InvalidRights);
                }
                if !req.is_subset_of(*rights) {
                    return Err(CapError::RightsEscalation);
                }
                Ok(())
            }
            (Self::DeviceIo { rights, .. }, RightsAttenuation::DeviceIo(req)) => {
                if req.is_empty() || IoClass::from_bits(req.bits()).is_none() {
                    return Err(CapError::InvalidRights);
                }
                if !req.is_subset_of(*rights) {
                    return Err(CapError::RightsEscalation);
                }
                Ok(())
            }
            (Self::Trace { rights, .. }, RightsAttenuation::Trace(req)) => {
                if req.is_empty() || TraceClass::from_bits(req.bits()).is_none() {
                    return Err(CapError::InvalidRights);
                }
                if !req.is_subset_of(*rights) {
                    return Err(CapError::RightsEscalation);
                }
                Ok(())
            }
            (Self::VfsMount { mount }, RightsAttenuation::VfsMount(req)) => {
                if !req.is_subset_of(mount.rights()) {
                    return Err(CapError::RightsEscalation);
                }
                Ok(())
            }
            // Any non-Keep arm whose kind does not match `self` (including IoQueue / SystemShutdown)
            // fails closed with KindMismatch (`SyscallStatus::InvalidCapability`, `QA-006`).
            _ => Err(CapError::KindMismatch),
        }
    }

    /// Verify whether `self` satisfies a declared [`CSpaceSlotSpec`] under the
    /// exact `QA-018` §3 `ExpectedCapKind` / `rights_mask` / `flags` matching matrix.
    pub const fn matches_slot_spec(&self, spec: &CSpaceSlotSpec) -> bool {
        if !spec.is_well_formed() {
            return false;
        }
        match (spec.expected_kind, self) {
            (
                ExpectedCapKind::HeapGrant,
                Self::Memory {
                    rights: Protection::ReadWrite,
                    ..
                },
            ) => spec.slot == 0 && spec.rights_mask == (Protection::ReadWrite as u8) && spec.flags == 0,
            (
                ExpectedCapKind::EndpointSend,
                Self::Endpoint {
                    rights: EpRights::Send,
                    ..
                },
            )
            | (
                ExpectedCapKind::EndpointRecv,
                Self::Endpoint {
                    rights: EpRights::Recv,
                    ..
                },
            )
            | (
                ExpectedCapKind::EndpointSendRecv,
                Self::Endpoint {
                    rights: EpRights::SendRecv,
                    ..
                },
            )
            | (ExpectedCapKind::IoQueue, Self::IoQueue { .. })
            | (ExpectedCapKind::SystemShutdown, Self::SystemShutdown { .. }) => {
                spec.rights_mask == 0 && !spec.is_lease_target()
            }
            (
                ExpectedCapKind::ImageRead,
                Self::ImageRead { lease_reply_ep, .. },
            ) => spec.rights_mask == 0 && lease_reply_ep.is_some() == spec.is_lease_target(),
            (ExpectedCapKind::SupervisorCore, Self::Authority { rights, .. }) => {
                if spec.is_lease_target() {
                    return false;
                }
                match CapClass::from_bits(spec.rights_mask) {
                    Some(req) if !req.is_empty() => req.is_subset_of(*rights),
                    _ => false,
                }
            }
            (ExpectedCapKind::DeviceIo, Self::DeviceIo { rights, .. }) => {
                if spec.is_lease_target() {
                    return false;
                }
                match IoClass::from_bits(spec.rights_mask) {
                    Some(req) if !req.is_empty() => req.is_subset_of(*rights),
                    _ => false,
                }
            }
            (ExpectedCapKind::TraceSession, Self::Trace { rights, .. }) => {
                if spec.is_lease_target() {
                    return false;
                }
                match TraceClass::from_bits(spec.rights_mask) {
                    Some(req) if !req.is_empty() => req.is_subset_of(*rights),
                    _ => false,
                }
            }
            (ExpectedCapKind::VfsMount, Self::VfsMount { mount }) => {
                if spec.is_lease_target() {
                    return false;
                }
                match MountRights::from_u8(spec.rights_mask) {
                    Some(req) => req.is_subset_of(mount.rights()),
                    None => false,
                }
            }
            _ => false,
        }
    }

    /// Verify whether `self` will satisfy `spec` after applying a validated
    /// move attenuation `attenuate_rights`, without mutating `self`.
    pub(crate) const fn matches_slot_spec_after_move_attenuation(
        &self,
        attenuate_rights: RightsAttenuation,
        spec: CSpaceSlotSpec,
    ) -> bool {
        if !spec.is_well_formed() {
            return false;
        }
        match (spec.expected_kind, self, attenuate_rights) {
            (_, _, RightsAttenuation::Keep) => self.matches_slot_spec(&spec),
            (
                ExpectedCapKind::EndpointSend,
                Self::Endpoint { .. },
                RightsAttenuation::Endpoint(EpRights::Send),
            )
            | (
                ExpectedCapKind::EndpointRecv,
                Self::Endpoint { .. },
                RightsAttenuation::Endpoint(EpRights::Recv),
            )
            | (
                ExpectedCapKind::EndpointSendRecv,
                Self::Endpoint { .. },
                RightsAttenuation::Endpoint(EpRights::SendRecv),
            ) => spec.rights_mask == 0 && !spec.is_lease_target(),
            (
                ExpectedCapKind::ImageRead,
                Self::ImageRead { lease_reply_ep, .. },
                RightsAttenuation::ImageRead,
            ) => spec.rights_mask == 0 && lease_reply_ep.is_some() == spec.is_lease_target(),
            (
                ExpectedCapKind::SupervisorCore,
                Self::Authority { .. },
                RightsAttenuation::Authority(att),
            ) => {
                if spec.is_lease_target() {
                    return false;
                }
                match CapClass::from_bits(spec.rights_mask) {
                    Some(req) if !req.is_empty() => req.is_subset_of(att),
                    _ => false,
                }
            }
            (
                ExpectedCapKind::DeviceIo,
                Self::DeviceIo { .. },
                RightsAttenuation::DeviceIo(att),
            ) => {
                if spec.is_lease_target() {
                    return false;
                }
                match IoClass::from_bits(spec.rights_mask) {
                    Some(req) if !req.is_empty() => req.is_subset_of(att),
                    _ => false,
                }
            }
            (
                ExpectedCapKind::TraceSession,
                Self::Trace { .. },
                RightsAttenuation::Trace(att),
            ) => {
                if spec.is_lease_target() {
                    return false;
                }
                match TraceClass::from_bits(spec.rights_mask) {
                    Some(req) if !req.is_empty() => req.is_subset_of(att),
                    _ => false,
                }
            }
            (
                ExpectedCapKind::VfsMount,
                Self::VfsMount { .. },
                RightsAttenuation::VfsMount(att),
            ) => {
                if spec.is_lease_target() {
                    return false;
                }
                match MountRights::from_u8(spec.rights_mask) {
                    Some(req) => req.is_subset_of(att),
                    None => false,
                }
            }
            _ => false,
        }
    }

    /// Apply a pre-validated move attenuation (`validate_move_attenuation` must
    /// have already succeeded).
    pub(crate) fn apply_validated_move_attenuation(&mut self, attenuate_rights: RightsAttenuation) {
        match (self, attenuate_rights) {
            (Self::Memory { rights, .. }, RightsAttenuation::Memory(req)) => {
                *rights = req;
            }
            (Self::Endpoint { rights, .. }, RightsAttenuation::Endpoint(req)) => {
                *rights = req;
            }
            (Self::Authority { rights, .. }, RightsAttenuation::Authority(req)) => {
                *rights = req;
            }
            (Self::DeviceIo { rights, .. }, RightsAttenuation::DeviceIo(req)) => {
                *rights = req;
            }
            (Self::Trace { rights, .. }, RightsAttenuation::Trace(req)) => {
                *rights = req;
            }
            (Self::VfsMount { mount }, RightsAttenuation::VfsMount(req)) => {
                mount.set_rights(req);
            }
            _ => {}
        }
    }
}

/// One occupied capability slot in a process's [`crate::CSpace`]
/// (`HALOS-MEMORY-SPEC §5.2`, `QA-004`).
///
/// Deliberately non-`Copy` and non-`Clone`. Every capability lookup checks
/// `domain_table.is_live(self.grant_domain)` in $O(1)$ so revoking the
/// originating domain subtree instantaneously invalidates capabilities
/// delegated into surviving domains.
#[derive(Eq, PartialEq, Debug)]
pub struct CSpaceSlotEntry {
    /// Originating/minting domain checked in $O(1)$ against `DomainTable::is_live`.
    pub grant_domain: DomainHandle,
    /// MAC-free strongly typed kernel capability object.
    pub cap: KernelCap,
}

impl CSpaceSlotEntry {
    #[inline]
    pub const fn new(grant_domain: DomainHandle, cap: KernelCap) -> Self {
        Self { grant_domain, cap }
    }
}
