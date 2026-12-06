//! Fixed-capacity user-space capability storage service (`VfsService`).
//!
//! Coordinates up to `MAX_DOMAINS` completely isolated [`DomainVolume`]
//! instances alongside a service-internal [`MountGrantTable`], exposing
//! copy-only typed IPC request and response messages ([`VfsRequest`] /
//! [`VfsResponse`]) wire-codable via `halos_abi::wire`.

use halos_abi::types::{CapSlot, Epoch, ProcessId, RegionId};
use halos_abi::wire::{WireCodec, WireError, WireReader, WireWriter};

use crate::StorageError;
use crate::cap::{DEFAULT_MAX_GRANTS, MountGrant, MountGrantTable, MountRights};
use crate::crypto::Digest;
use crate::merkle::MerkleProof;
use crate::store::{
    DEFAULT_BLOCK_SIZE, DEFAULT_MAX_EXTENTS, DEFAULT_MAX_FILES, DEFAULT_MAX_SNAPSHOTS,
    DomainVolume, ExtentId, FileId, InvariantError, ScrubReport, SnapshotId,
};
use crate::wal::{RecoveryReport, WalLog, WalOp, apply_op_to_domain, replay_committed};

/// Default maximum number of isolated storage domains hosted by [`VfsService`].
pub const DEFAULT_MAX_DOMAINS: usize = 8;

/// Copy-only typed IPC request addressed to [`VfsService`].
///
/// Clients pass ONLY opaque `(ProcessId, CapSlot)` handles — never forgeable
/// bearer capability structs.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum VfsRequest<const BLOCK_SIZE: usize = DEFAULT_BLOCK_SIZE> {
    /// Read a live file (`ReadOnly`).
    ReadFile {
        caller: ProcessId,
        cap_slot: CapSlot,
        file_id: FileId,
    },
    /// Insert or CoW-overwrite a live file (`ReadWrite`).
    WriteFile {
        caller: ProcessId,
        cap_slot: CapSlot,
        file_id: FileId,
        data: [u8; BLOCK_SIZE],
    },
    /// Delete a live file (`ReadWrite`).
    DeleteFile {
        caller: ProcessId,
        cap_slot: CapSlot,
        file_id: FileId,
    },
    /// Capture a CoW snapshot (`SnapshotAdmin`).
    CreateSnapshot {
        caller: ProcessId,
        cap_slot: CapSlot,
        snap_id: SnapshotId,
    },
    /// Read a file captured in a snapshot (`ReadOnly`).
    ReadSnapshotFile {
        caller: ProcessId,
        cap_slot: CapSlot,
        snap_id: SnapshotId,
        file_id: FileId,
    },
    /// Restore live state from a snapshot (`SnapshotAdmin`).
    RestoreSnapshot {
        caller: ProcessId,
        cap_slot: CapSlot,
        snap_id: SnapshotId,
    },
    /// Delete an existing snapshot (`SnapshotAdmin`).
    DeleteSnapshot {
        caller: ProcessId,
        cap_slot: CapSlot,
        snap_id: SnapshotId,
    },
    /// Monotonically attenuate a held grant from `from_slot` into `to_slot`.
    AttenuateCap {
        caller: ProcessId,
        from_slot: CapSlot,
        to_slot: CapSlot,
        new_rights: MountRights,
    },
    /// Voluntarily revoke one of the caller's own capability slots.
    RevokeCap {
        caller: ProcessId,
        cap_slot: CapSlot,
    },
    /// Query the domain's canonical Merkle root (`ReadOnly`).
    MerkleRoot {
        caller: ProcessId,
        cap_slot: CapSlot,
    },
    /// Produce a Merkle inclusion proof for a live file (`ReadOnly`).
    ProveFile {
        caller: ProcessId,
        cap_slot: CapSlot,
        file_id: FileId,
    },
    /// Scrub all live extents and snapshots in the domain (`ReadOnly`).
    Scrub {
        caller: ProcessId,
        cap_slot: CapSlot,
    },
    /// Bulk-expire the domain (zero all files/snapshots/extents and bump epoch) (`SnapshotAdmin`).
    ExpireDomain {
        caller: ProcessId,
        cap_slot: CapSlot,
    },
}

impl<const BLOCK_SIZE: usize> WireCodec for VfsRequest<BLOCK_SIZE> {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match self {
            Self::ReadFile {
                caller,
                cap_slot,
                file_id,
            } => {
                w.write_u32(0)?;
                caller.encode(w)?;
                cap_slot.encode(w)?;
                file_id.encode(w)
            }
            Self::WriteFile {
                caller,
                cap_slot,
                file_id,
                data,
            } => {
                w.write_u32(1)?;
                caller.encode(w)?;
                cap_slot.encode(w)?;
                file_id.encode(w)?;
                w.write_bytes(data)
            }
            Self::DeleteFile {
                caller,
                cap_slot,
                file_id,
            } => {
                w.write_u32(2)?;
                caller.encode(w)?;
                cap_slot.encode(w)?;
                file_id.encode(w)
            }
            Self::CreateSnapshot {
                caller,
                cap_slot,
                snap_id,
            } => {
                w.write_u32(3)?;
                caller.encode(w)?;
                cap_slot.encode(w)?;
                snap_id.encode(w)
            }
            Self::ReadSnapshotFile {
                caller,
                cap_slot,
                snap_id,
                file_id,
            } => {
                w.write_u32(4)?;
                caller.encode(w)?;
                cap_slot.encode(w)?;
                snap_id.encode(w)?;
                file_id.encode(w)
            }
            Self::RestoreSnapshot {
                caller,
                cap_slot,
                snap_id,
            } => {
                w.write_u32(5)?;
                caller.encode(w)?;
                cap_slot.encode(w)?;
                snap_id.encode(w)
            }
            Self::DeleteSnapshot {
                caller,
                cap_slot,
                snap_id,
            } => {
                w.write_u32(6)?;
                caller.encode(w)?;
                cap_slot.encode(w)?;
                snap_id.encode(w)
            }
            Self::AttenuateCap {
                caller,
                from_slot,
                to_slot,
                new_rights,
            } => {
                w.write_u32(7)?;
                caller.encode(w)?;
                from_slot.encode(w)?;
                to_slot.encode(w)?;
                new_rights.encode(w)
            }
            Self::RevokeCap { caller, cap_slot } => {
                w.write_u32(8)?;
                caller.encode(w)?;
                cap_slot.encode(w)
            }
            Self::MerkleRoot { caller, cap_slot } => {
                w.write_u32(9)?;
                caller.encode(w)?;
                cap_slot.encode(w)
            }
            Self::ProveFile {
                caller,
                cap_slot,
                file_id,
            } => {
                w.write_u32(10)?;
                caller.encode(w)?;
                cap_slot.encode(w)?;
                file_id.encode(w)
            }
            Self::Scrub { caller, cap_slot } => {
                w.write_u32(11)?;
                caller.encode(w)?;
                cap_slot.encode(w)
            }
            Self::ExpireDomain { caller, cap_slot } => {
                w.write_u32(12)?;
                caller.encode(w)?;
                cap_slot.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::ReadFile {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
                file_id: FileId::decode(r)?,
            }),
            1 => Ok(Self::WriteFile {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
                file_id: FileId::decode(r)?,
                data: r.read_bytes::<BLOCK_SIZE>()?,
            }),
            2 => Ok(Self::DeleteFile {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
                file_id: FileId::decode(r)?,
            }),
            3 => Ok(Self::CreateSnapshot {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
                snap_id: SnapshotId::decode(r)?,
            }),
            4 => Ok(Self::ReadSnapshotFile {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
                snap_id: SnapshotId::decode(r)?,
                file_id: FileId::decode(r)?,
            }),
            5 => Ok(Self::RestoreSnapshot {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
                snap_id: SnapshotId::decode(r)?,
            }),
            6 => Ok(Self::DeleteSnapshot {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
                snap_id: SnapshotId::decode(r)?,
            }),
            7 => Ok(Self::AttenuateCap {
                caller: ProcessId::decode(r)?,
                from_slot: CapSlot::decode(r)?,
                to_slot: CapSlot::decode(r)?,
                new_rights: MountRights::decode(r)?,
            }),
            8 => Ok(Self::RevokeCap {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
            }),
            9 => Ok(Self::MerkleRoot {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
            }),
            10 => Ok(Self::ProveFile {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
                file_id: FileId::decode(r)?,
            }),
            11 => Ok(Self::Scrub {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
            }),
            12 => Ok(Self::ExpireDomain {
                caller: ProcessId::decode(r)?,
                cap_slot: CapSlot::decode(r)?,
            }),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

/// Copy-only typed IPC response returned by [`VfsService`].
///
/// Boxing `FileProof` is intentionally disallowed because this crate is
/// `#![no_std]` with zero heap allocation and all IPC messages are `Copy`.
#[allow(clippy::large_enum_variant)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum VfsResponse<const BLOCK_SIZE: usize = DEFAULT_BLOCK_SIZE> {
    /// Operation succeeded with no payload.
    Ok,
    /// File payload returned by `ReadFile` or `ReadSnapshotFile`.
    FileData { data: [u8; BLOCK_SIZE] },
    /// Extent handle assigned by `WriteFile`.
    Written { extent: ExtentId },
    /// Canonical Merkle root returned by `MerkleRoot`, `CreateSnapshot`, or `RestoreSnapshot`.
    Digest { digest: Digest },
    /// Inclusion proof returned by `ProveFile`.
    FileProof {
        leaf_digest: Digest,
        proof: MerkleProof,
    },
    /// Integrity audit summary returned by `Scrub`.
    ScrubReport(ScrubReport),
    /// New generation epoch returned by `ExpireDomain`.
    EpochAdvanced { new_epoch: Epoch },
    /// Structured error response.
    Err(StorageError),
}

impl<const BLOCK_SIZE: usize> WireCodec for VfsResponse<BLOCK_SIZE> {
    fn encode(&self, w: &mut WireWriter<'_>) -> Result<(), WireError> {
        match self {
            Self::Ok => w.write_u32(0),
            Self::FileData { data } => {
                w.write_u32(1)?;
                w.write_bytes(data)
            }
            Self::Written { extent } => {
                w.write_u32(2)?;
                extent.encode(w)
            }
            Self::Digest { digest } => {
                w.write_u32(3)?;
                w.write_bytes(digest)
            }
            Self::FileProof { leaf_digest, proof } => {
                w.write_u32(4)?;
                w.write_bytes(leaf_digest)?;
                proof.encode(w)
            }
            Self::ScrubReport(rep) => {
                w.write_u32(5)?;
                rep.encode(w)
            }
            Self::EpochAdvanced { new_epoch } => {
                w.write_u32(6)?;
                new_epoch.encode(w)
            }
            Self::Err(err) => {
                w.write_u32(7)?;
                err.encode(w)
            }
        }
    }

    fn decode(r: &mut WireReader<'_>) -> Result<Self, WireError> {
        match r.read_u32()? {
            0 => Ok(Self::Ok),
            1 => Ok(Self::FileData {
                data: r.read_bytes::<BLOCK_SIZE>()?,
            }),
            2 => Ok(Self::Written {
                extent: ExtentId::decode(r)?,
            }),
            3 => Ok(Self::Digest {
                digest: r.read_bytes::<32>()?,
            }),
            4 => Ok(Self::FileProof {
                leaf_digest: r.read_bytes::<32>()?,
                proof: MerkleProof::decode(r)?,
            }),
            5 => Ok(Self::ScrubReport(ScrubReport::decode(r)?)),
            6 => Ok(Self::EpochAdvanced {
                new_epoch: Epoch::decode(r)?,
            }),
            7 => Ok(Self::Err(StorageError::decode(r)?)),
            other => Err(WireError::InvalidDiscriminant(other)),
        }
    }
}

/// Fixed-capacity unprivileged user-space capability storage service.
///
/// Hosts up to `MAX_DOMAINS` completely isolated [`DomainVolume`] instances
/// alongside a service-internal [`MountGrantTable`].
pub struct VfsService<
    const MAX_DOMAINS: usize = DEFAULT_MAX_DOMAINS,
    const MAX_GRANTS: usize = DEFAULT_MAX_GRANTS,
    const BLOCK_SIZE: usize = DEFAULT_BLOCK_SIZE,
    const MAX_EXTENTS: usize = DEFAULT_MAX_EXTENTS,
    const MAX_FILES: usize = DEFAULT_MAX_FILES,
    const MAX_SNAPSHOTS: usize = DEFAULT_MAX_SNAPSHOTS,
> {
    domains: [Option<DomainVolume<BLOCK_SIZE, MAX_EXTENTS, MAX_FILES, MAX_SNAPSHOTS>>; MAX_DOMAINS],
    domain_count: usize,
    grants: MountGrantTable<MAX_GRANTS>,
}

impl<
    const MAX_DOMAINS: usize,
    const MAX_GRANTS: usize,
    const BLOCK_SIZE: usize,
    const MAX_EXTENTS: usize,
    const MAX_FILES: usize,
    const MAX_SNAPSHOTS: usize,
> Default
    for VfsService<MAX_DOMAINS, MAX_GRANTS, BLOCK_SIZE, MAX_EXTENTS, MAX_FILES, MAX_SNAPSHOTS>
{
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<
    const MAX_DOMAINS: usize,
    const MAX_GRANTS: usize,
    const BLOCK_SIZE: usize,
    const MAX_EXTENTS: usize,
    const MAX_FILES: usize,
    const MAX_SNAPSHOTS: usize,
> VfsService<MAX_DOMAINS, MAX_GRANTS, BLOCK_SIZE, MAX_EXTENTS, MAX_FILES, MAX_SNAPSHOTS>
{
    /// Creates an empty storage service with zero domains and zero grants.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            domains: [const { None }; MAX_DOMAINS],
            domain_count: 0,
            grants: MountGrantTable::new(),
        }
    }

    /// Number of active storage domains hosted by this service.
    #[inline]
    pub const fn domain_count(&self) -> usize {
        self.domain_count
    }

    /// Read-only view of the service-internal capability grant table.
    #[inline]
    pub const fn grants(&self) -> &MountGrantTable<MAX_GRANTS> {
        &self.grants
    }

    fn find_domain_index(&self, region: RegionId) -> Option<usize> {
        for (i, dom) in self.domains.iter().enumerate() {
            if let Some(d) = dom
                && d.region() == region
            {
                return Some(i);
            }
        }
        None
    }

    /// Returns a read-only reference to the [`DomainVolume`] for `region`.
    #[must_use]
    pub fn domain(
        &self,
        region: RegionId,
    ) -> Option<&DomainVolume<BLOCK_SIZE, MAX_EXTENTS, MAX_FILES, MAX_SNAPSHOTS>> {
        let idx = self.find_domain_index(region)?;
        self.domains[idx].as_ref()
    }

    /// Returns the live [`Epoch`] of `region`, if active.
    #[must_use]
    pub fn domain_epoch(&self, region: RegionId) -> Option<Epoch> {
        self.domain(region).map(DomainVolume::epoch)
    }

    /// Creates a new isolated storage domain bound to `(region, initial_epoch)`.
    pub fn create_domain(
        &mut self,
        region: RegionId,
        initial_epoch: Epoch,
    ) -> Result<(), StorageError> {
        if self.find_domain_index(region).is_some() {
            return Err(StorageError::DuplicateRegion);
        }
        for slot in &mut self.domains {
            if slot.is_none() {
                *slot = Some(DomainVolume::new(region, initial_epoch));
                self.domain_count += 1;
                return Ok(());
            }
        }
        Err(StorageError::DomainTableFull)
    }

    /// Installs a service-internal capability grant for `(owner, slot)` bound
    /// to `region`'s current live epoch.
    pub fn grant_mount(
        &mut self,
        owner: ProcessId,
        slot: CapSlot,
        region: RegionId,
        rights: MountRights,
    ) -> Result<(), StorageError> {
        let epoch = self.domain_epoch(region).ok_or(StorageError::InvalidRegion)?;
        self.grants.grant(owner, slot, region, epoch, rights)
    }

    /// Monotonically attenuates `(owner, from_slot)` into `(owner, to_slot)`,
    /// validating live region existence, epoch alignment, and monotonic rights.
    pub fn attenuate_grant(
        &mut self,
        owner: ProcessId,
        from_slot: CapSlot,
        to_slot: CapSlot,
        new_rights: MountRights,
    ) -> Result<(), StorageError> {
        let domains = &self.domains;
        self.grants
            .attenuate(owner, from_slot, to_slot, new_rights, |region| {
                for dom in domains.iter().flatten() {
                    if dom.region() == region {
                        return Some(dom.epoch());
                    }
                }
                None
            })
    }

    /// Rebinds all capability grants held by `owner` for `region` to `region`'s
    /// current live epoch without any client-memory fix-up.
    pub fn rebind_epoch(
        &mut self,
        owner: ProcessId,
        region: RegionId,
    ) -> Result<usize, StorageError> {
        let live_epoch = self.domain_epoch(region).ok_or(StorageError::InvalidRegion)?;
        self.grants.rebind_epoch(owner, region, live_epoch)
    }

    /// Revokes a single capability slot belonging to `owner`.
    pub fn revoke_slot(&mut self, owner: ProcessId, slot: CapSlot) -> Result<(), StorageError> {
        self.grants.revoke_slot(owner, slot)
    }

    /// Revokes all capability slots held by `owner`.
    pub fn revoke_process(&mut self, owner: ProcessId) -> usize {
        self.grants.revoke_process(owner)
    }

    /// Advances `region`'s generation epoch in O(1), invalidating all prior-epoch
    /// capability grants for `region` without wiping stored data.
    pub fn bump_domain_epoch(&mut self, region: RegionId) -> Result<Epoch, StorageError> {
        let idx = self
            .find_domain_index(region)
            .ok_or(StorageError::InvalidRegion)?;
        self.domains[idx]
            .as_mut()
            .ok_or(StorageError::InvalidRegion)?
            .bump_epoch()
    }

    /// Bulk-expires `region`: zeroes all files, snapshots, and extents in O(table)
    /// and bumps its generation epoch.
    pub fn expire_domain(&mut self, region: RegionId) -> Result<Epoch, StorageError> {
        let idx = self
            .find_domain_index(region)
            .ok_or(StorageError::InvalidRegion)?;
        self.domains[idx]
            .as_mut()
            .ok_or(StorageError::InvalidRegion)?
            .expire()
    }

    /// Audits invariants across every active storage domain.
    pub fn verify_all_invariants(&self) -> Result<(), (RegionId, InvariantError)> {
        for dom in self.domains.iter().flatten() {
            if let Err(err) = dom.verify_invariants() {
                return Err((dom.region(), err));
            }
        }
        Ok(())
    }

    fn resolve_cap(
        &self,
        caller: ProcessId,
        slot: CapSlot,
        required: MountRights,
    ) -> Result<(usize, MountGrant), StorageError> {
        let grant = self
            .grants
            .validate(caller, slot, required, |r| self.domain_epoch(r))?;
        let idx = self
            .find_domain_index(grant.region())
            .ok_or(StorageError::InvalidRegion)?;
        Ok((idx, grant))
    }

    /// Handles a typed copy-only [`VfsRequest`] without WAL journaling.
    pub fn handle(&mut self, req: &VfsRequest<BLOCK_SIZE>) -> VfsResponse<BLOCK_SIZE> {
        self.dispatch(req, None)
    }

    /// Handles a typed copy-only [`VfsRequest`] and atomically journals every
    /// committed state mutation (`WriteFile`, `DeleteFile`, `CreateSnapshot`,
    /// `RestoreSnapshot`, `DeleteSnapshot`, `ExpireDomain`) into `wal`.
    pub fn handle_with_wal(
        &mut self,
        req: &VfsRequest<BLOCK_SIZE>,
        wal: &mut WalLog<'_>,
    ) -> VfsResponse<BLOCK_SIZE> {
        self.dispatch(req, Some(wal))
    }

    fn dispatch(
        &mut self,
        req: &VfsRequest<BLOCK_SIZE>,
        mut wal: Option<&mut WalLog<'_>>,
    ) -> VfsResponse<BLOCK_SIZE> {
        match *req {
            VfsRequest::ReadFile {
                caller,
                cap_slot,
                file_id,
            } => match self.resolve_cap(caller, cap_slot, MountRights::ReadOnly) {
                Ok((idx, _)) => match self.domains[idx].as_ref() {
                    Some(dom) => match dom.read_file(file_id) {
                        Ok(data) => VfsResponse::FileData { data },
                        Err(e) => VfsResponse::Err(e),
                    },
                    None => VfsResponse::Err(StorageError::InvalidRegion),
                },
                Err(e) => VfsResponse::Err(e),
            },

            VfsRequest::WriteFile {
                caller,
                cap_slot,
                file_id,
                data,
            } => {
                let (idx, grant) = match self.resolve_cap(caller, cap_slot, MountRights::ReadWrite)
                {
                    Ok(v) => v,
                    Err(e) => return VfsResponse::Err(e),
                };
                let op = [WalOp::WriteFile { file_id, data }];
                if let Some(ref w) = wal
                    && !w.can_append_tx(&op)
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                let ext = match self.domains[idx].as_mut() {
                    Some(dom) => match dom.write_file(file_id, &data) {
                        Ok(ext) => ext,
                        Err(e) => return VfsResponse::Err(e),
                    },
                    None => return VfsResponse::Err(StorageError::InvalidRegion),
                };
                if let Some(ref mut w) = wal
                    && w.append_tx(grant.region(), &op).is_err()
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                VfsResponse::Written { extent: ext }
            }

            VfsRequest::DeleteFile {
                caller,
                cap_slot,
                file_id,
            } => {
                let (idx, grant) = match self.resolve_cap(caller, cap_slot, MountRights::ReadWrite)
                {
                    Ok(v) => v,
                    Err(e) => return VfsResponse::Err(e),
                };
                let op = [WalOp::<BLOCK_SIZE>::DeleteFile { file_id }];
                if let Some(ref w) = wal
                    && !w.can_append_tx(&op)
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                match self.domains[idx].as_mut() {
                    Some(dom) => {
                        if let Err(e) = dom.delete_file(file_id) {
                            return VfsResponse::Err(e);
                        }
                    }
                    None => return VfsResponse::Err(StorageError::InvalidRegion),
                }
                if let Some(ref mut w) = wal
                    && w.append_tx(grant.region(), &op).is_err()
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                VfsResponse::Ok
            }

            VfsRequest::CreateSnapshot {
                caller,
                cap_slot,
                snap_id,
            } => {
                let (idx, grant) =
                    match self.resolve_cap(caller, cap_slot, MountRights::SnapshotAdmin) {
                        Ok(v) => v,
                        Err(e) => return VfsResponse::Err(e),
                    };
                let op = [WalOp::<BLOCK_SIZE>::CreateSnapshot { snap_id }];
                if let Some(ref w) = wal
                    && !w.can_append_tx(&op)
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                let digest = match self.domains[idx].as_mut() {
                    Some(dom) => match dom.create_snapshot(snap_id) {
                        Ok(d) => d,
                        Err(e) => return VfsResponse::Err(e),
                    },
                    None => return VfsResponse::Err(StorageError::InvalidRegion),
                };
                if let Some(ref mut w) = wal
                    && w.append_tx(grant.region(), &op).is_err()
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                VfsResponse::Digest { digest }
            }

            VfsRequest::ReadSnapshotFile {
                caller,
                cap_slot,
                snap_id,
                file_id,
            } => match self.resolve_cap(caller, cap_slot, MountRights::ReadOnly) {
                Ok((idx, _)) => match self.domains[idx].as_ref() {
                    Some(dom) => match dom.read_snapshot_file(snap_id, file_id) {
                        Ok(data) => VfsResponse::FileData { data },
                        Err(e) => VfsResponse::Err(e),
                    },
                    None => VfsResponse::Err(StorageError::InvalidRegion),
                },
                Err(e) => VfsResponse::Err(e),
            },

            VfsRequest::RestoreSnapshot {
                caller,
                cap_slot,
                snap_id,
            } => {
                let (idx, grant) =
                    match self.resolve_cap(caller, cap_slot, MountRights::SnapshotAdmin) {
                        Ok(v) => v,
                        Err(e) => return VfsResponse::Err(e),
                    };
                let op = [WalOp::<BLOCK_SIZE>::RestoreSnapshot { snap_id }];
                if let Some(ref w) = wal
                    && !w.can_append_tx(&op)
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                let digest = match self.domains[idx].as_mut() {
                    Some(dom) => match dom.restore_snapshot(snap_id) {
                        Ok(d) => d,
                        Err(e) => return VfsResponse::Err(e),
                    },
                    None => return VfsResponse::Err(StorageError::InvalidRegion),
                };
                if let Some(ref mut w) = wal
                    && w.append_tx(grant.region(), &op).is_err()
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                VfsResponse::Digest { digest }
            }

            VfsRequest::DeleteSnapshot {
                caller,
                cap_slot,
                snap_id,
            } => {
                let (idx, grant) =
                    match self.resolve_cap(caller, cap_slot, MountRights::SnapshotAdmin) {
                        Ok(v) => v,
                        Err(e) => return VfsResponse::Err(e),
                    };
                let op = [WalOp::<BLOCK_SIZE>::DeleteSnapshot { snap_id }];
                if let Some(ref w) = wal
                    && !w.can_append_tx(&op)
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                match self.domains[idx].as_mut() {
                    Some(dom) => {
                        if let Err(e) = dom.delete_snapshot(snap_id) {
                            return VfsResponse::Err(e);
                        }
                    }
                    None => return VfsResponse::Err(StorageError::InvalidRegion),
                }
                if let Some(ref mut w) = wal
                    && w.append_tx(grant.region(), &op).is_err()
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                VfsResponse::Ok
            }

            VfsRequest::AttenuateCap {
                caller,
                from_slot,
                to_slot,
                new_rights,
            } => match self.attenuate_grant(caller, from_slot, to_slot, new_rights) {
                Ok(()) => VfsResponse::Ok,
                Err(e) => VfsResponse::Err(e),
            },

            VfsRequest::RevokeCap { caller, cap_slot } => match self.revoke_slot(caller, cap_slot) {
                Ok(()) => VfsResponse::Ok,
                Err(e) => VfsResponse::Err(e),
            },

            VfsRequest::MerkleRoot { caller, cap_slot } => {
                match self.resolve_cap(caller, cap_slot, MountRights::ReadOnly) {
                    Ok((idx, _)) => match self.domains[idx].as_ref() {
                        Some(dom) => VfsResponse::Digest {
                            digest: dom.merkle_root(),
                        },
                        None => VfsResponse::Err(StorageError::InvalidRegion),
                    },
                    Err(e) => VfsResponse::Err(e),
                }
            }

            VfsRequest::ProveFile {
                caller,
                cap_slot,
                file_id,
            } => match self.resolve_cap(caller, cap_slot, MountRights::ReadOnly) {
                Ok((idx, _)) => match self.domains[idx].as_ref() {
                    Some(dom) => match dom.prove_file(file_id) {
                        Ok((leaf_digest, proof)) => {
                            VfsResponse::FileProof { leaf_digest, proof }
                        }
                        Err(e) => VfsResponse::Err(e),
                    },
                    None => VfsResponse::Err(StorageError::InvalidRegion),
                },
                Err(e) => VfsResponse::Err(e),
            },

            VfsRequest::Scrub { caller, cap_slot } => {
                match self.resolve_cap(caller, cap_slot, MountRights::ReadOnly) {
                    Ok((idx, _)) => match self.domains[idx].as_ref() {
                        Some(dom) => VfsResponse::ScrubReport(dom.scrub()),
                        None => VfsResponse::Err(StorageError::InvalidRegion),
                    },
                    Err(e) => VfsResponse::Err(e),
                }
            }

            VfsRequest::ExpireDomain { caller, cap_slot } => {
                let (idx, grant) =
                    match self.resolve_cap(caller, cap_slot, MountRights::SnapshotAdmin) {
                        Ok(v) => v,
                        Err(e) => return VfsResponse::Err(e),
                    };
                let op = [WalOp::<BLOCK_SIZE>::Expire];
                if let Some(ref w) = wal
                    && !w.can_append_tx(&op)
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                let new_epoch = match self.domains[idx].as_mut() {
                    Some(dom) => match dom.expire() {
                        Ok(ep) => ep,
                        Err(e) => return VfsResponse::Err(e),
                    },
                    None => return VfsResponse::Err(StorageError::InvalidRegion),
                };
                if let Some(ref mut w) = wal
                    && w.append_tx(grant.region(), &op).is_err()
                {
                    return VfsResponse::Err(StorageError::WalFull);
                }
                VfsResponse::EpochAdvanced { new_epoch }
            }
        }
    }

    /// Replays all committed WAL transactions in `wal_bytes` across the
    /// registered domains of this service.
    pub fn recover_from_wal(&mut self, wal_bytes: &[u8]) -> Result<RecoveryReport, StorageError> {
        replay_committed(wal_bytes, |region, op| {
            let idx = self
                .find_domain_index(region)
                .ok_or(StorageError::InvalidRegion)?;
            let dom = self.domains[idx]
                .as_mut()
                .ok_or(StorageError::InvalidRegion)?;
            apply_op_to_domain(dom, op)
        })
    }
}
