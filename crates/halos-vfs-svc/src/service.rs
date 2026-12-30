//! Authenticated Ring-3 VFS Service Dispatcher (`VfsService`, `VFS-SPEC-v0_6_0.md §5`,
//! `ARCH-QA-LOG QA-031 §1, §3a, §5`).
//!
//! Authenticates every client request against BOTH:
//! 1. Service-internal [`MountGrantTable`] keyed by Ring-0-stamped 40-byte
//!    `(RecvMeta.sender_pid, sender_domain, sender_epoch)` + `req.cap_slot`, AND
//! 2. Pluggable Ring-0 [`MountCapVerifier`] (`cap_invoke::VFS_VERIFY_CLIENT_MOUNT = 0x25`),
//!    confirming live unrevoked `KernelCap::VfsMount` possession and exact `volume_epoch`.

use halos_abi::storage::{
    StorageError, VFS_PROOF_STEP_WIRE_SIZE, VfsAdminCmd, VfsAdminReply, VfsRequest,
    VfsRequestHeader, VfsResponseHeader,
};
use halos_abi::syscall::RecvMeta;
use halos_abi::types::DomainId;
use halos_abi::wire::WireCodec;

use crate::alloc::DEFAULT_MAX_BLOCKS;
use crate::cap::{
    DEFAULT_MAX_GRANTS, MountCapVerifier, MountGrantRegistration, MountGrantTable,
};
use crate::device::BlockDevice;
use crate::engine::{DEFAULT_MAX_FILES_PER_VOL, MountReport, VfsEngine};

/// Complete Ring-3 VFS daemon state combining persistent 4 KiB CoW [`VfsEngine`]
/// with authenticated [`MountGrantTable`] (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub struct VfsService<
    const MAX_BLOCKS: usize = DEFAULT_MAX_BLOCKS,
    const MAX_FILES_PER_VOL: usize = DEFAULT_MAX_FILES_PER_VOL,
    const MAX_GRANTS: usize = DEFAULT_MAX_GRANTS,
> {
    pub engine: VfsEngine<MAX_BLOCKS, MAX_FILES_PER_VOL>,
    pub grants: MountGrantTable<MAX_GRANTS>,
}

impl<const MAX_BLOCKS: usize, const MAX_FILES_PER_VOL: usize, const MAX_GRANTS: usize> Default
    for VfsService<MAX_BLOCKS, MAX_FILES_PER_VOL, MAX_GRANTS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_BLOCKS: usize, const MAX_FILES_PER_VOL: usize, const MAX_GRANTS: usize>
    VfsService<MAX_BLOCKS, MAX_FILES_PER_VOL, MAX_GRANTS>
{
    #[must_use]
    pub const fn new() -> Self {
        Self {
            engine: VfsEngine::new(),
            grants: MountGrantTable::new(),
        }
    }

    /// Mount existing volume or format blank disk if authorized (`VFS-SPEC §2.1, §4.1`).
    pub fn mount_or_format(
        &mut self,
        dev: &mut impl BlockDevice,
        allow_blank_format: bool,
        volume_uuid: [u8; 16],
    ) -> Result<MountReport, StorageError> {
        self.engine
            .mount_or_format(dev, allow_blank_format, volume_uuid)
    }

    /// Authenticate and dispatch a privileged `admin_ep` (`CapSlot(1)`) command
    /// exclusively from `core_domain` (`Sentinel-Core`).
    pub fn dispatch_admin(
        &mut self,
        dev: &mut impl BlockDevice,
        recv_meta: RecvMeta,
        core_domain: DomainId,
        cmd: VfsAdminCmd,
    ) -> VfsAdminReply {
        if recv_meta.sender_domain != core_domain {
            return VfsAdminReply::Err(StorageError::InvalidCapability);
        }
        match cmd {
            VfsAdminCmd::CreateVolume {
                volume_id,
                owner_domain,
                initial_epoch,
            } => match self
                .engine
                .create_volume(dev, volume_id, owner_domain, initial_epoch)
            {
                Ok((tx_seq, merkle_root)) => VfsAdminReply::Ok {
                    tx_seq,
                    volume_epoch: Some(initial_epoch),
                    merkle_root,
                },
                Err(e) => VfsAdminReply::Err(e),
            },
            VfsAdminCmd::RegisterMountGrant {
                client_pid,
                client_domain,
                client_epoch,
                cap_slot,
                volume_id,
                volume_epoch,
                rights,
            } => {
                let Some((owner_domain, live_epoch)) = self.engine.volume_owner_and_epoch(volume_id)
                else {
                    return VfsAdminReply::Err(StorageError::InvalidVolume);
                };
                if owner_domain != client_domain {
                    return VfsAdminReply::Err(StorageError::InvalidCapability);
                }
                if volume_epoch != live_epoch {
                    return VfsAdminReply::Err(StorageError::StaleEpoch);
                }
                let engine = &self.engine;
                match self.grants.register_with_eviction(
                    MountGrantRegistration {
                        client_pid,
                        client_domain,
                        client_epoch,
                        cap_slot,
                        volume_id,
                        volume_epoch,
                        rights,
                    },
                    |vid| engine.volume_owner_and_epoch(vid).map(|(_, ep)| ep),
                ) {
                    Ok(()) => {
                        let (tx_seq, root) = self
                            .engine
                            .merkle_root(volume_id)
                            .unwrap_or((self.engine.tx_seq(), [0u8; 32]));
                        VfsAdminReply::Ok {
                            tx_seq,
                            volume_epoch: Some(live_epoch),
                            merkle_root: root,
                        }
                    }
                    Err(e) => VfsAdminReply::Err(e),
                }
            }
            VfsAdminCmd::RevokeProcessGrants {
                client_pid,
                client_epoch,
            } => {
                let _ = self.grants.revoke_process(client_pid, client_epoch);
                VfsAdminReply::Ok {
                    tx_seq: self.engine.tx_seq(),
                    volume_epoch: None,
                    merkle_root: [0u8; 32],
                }
            }
            VfsAdminCmd::RebindDomainEpoch {
                volume_id,
                new_epoch,
            } => match self.engine.rebind_volume_epoch(dev, volume_id, new_epoch) {
                Ok((tx_seq, merkle_root)) => {
                    let _ = self.grants.rebind_volume_epoch(volume_id, new_epoch);
                    VfsAdminReply::Ok {
                        tx_seq,
                        volume_epoch: Some(new_epoch),
                        merkle_root,
                    }
                }
                Err(e) => VfsAdminReply::Err(e),
            },
            VfsAdminCmd::ExpireVolume { volume_id } => {
                match self.engine.expire_volume(dev, volume_id) {
                    Ok((tx_seq, new_epoch, merkle_root)) => VfsAdminReply::Ok {
                        tx_seq,
                        volume_epoch: Some(new_epoch),
                        merkle_root,
                    },
                    Err(e) => VfsAdminReply::Err(e),
                }
            }
            VfsAdminCmd::QueryStatus => {
                let st = self.engine.status();
                VfsAdminReply::Status {
                    boot_mode: st.boot_mode,
                    tx_seq: st.tx_seq,
                    checkpoint_lsn: st.checkpoint_lsn,
                    head_lsn: st.head_lsn,
                    sb_gen: st.sb_gen,
                    total_blocks: st.total_blocks,
                    allocated_blocks: st.allocated_blocks,
                    volume_count: st.volume_count,
                }
            }
        }
    }

    /// Authenticate and dispatch a client `client_ep` (`CapSlot(2)`) [`VfsRequest`]
    /// using Ring-0-stamped [`RecvMeta`], [`MountGrantTable`], and [`MountCapVerifier`].
    ///
    /// Writes any variable response payload (`ReadData` bytes or `FileProof` steps)
    /// into `out_payload` and returns `(VfsResponseHeader, payload_len)`.
    pub fn dispatch_client(
        &mut self,
        dev: &mut impl BlockDevice,
        verifier: &mut impl MountCapVerifier,
        recv_meta: RecvMeta,
        req: VfsRequest<'_>,
        out_payload: &mut [u8],
    ) -> (VfsResponseHeader, usize) {
        let cap_slot = req.header.cap_slot();
        let required = req.header.required_rights();

        // 1. Validate local MountGrantTable against kernel-stamped sender identity.
        let grant = match self
            .grants
            .validate(recv_meta, cap_slot, required, |vol_id| {
                self.engine.volume_owner_and_epoch(vol_id)
            }) {
            Ok(g) => g,
            Err(e) => return (VfsResponseHeader::Err(e), 0),
        };

        // 2. Confirm live unrevoked Ring-0 `KernelCap::VfsMount` via `0x25` verifier!
        let kernel_vol_epoch = match verifier.verify_client_mount(
            recv_meta.sender_pid,
            recv_meta.sender_epoch,
            cap_slot,
            grant.volume_id(),
            required,
        ) {
            Ok(ep) => ep,
            Err(e) => return (VfsResponseHeader::Err(e), 0),
        };
        if kernel_vol_epoch != grant.volume_epoch() {
            return (VfsResponseHeader::Err(StorageError::StaleEpoch), 0);
        }

        let vol_id = grant.volume_id();
        match req.header {
            VfsRequestHeader::ReadFileRange {
                file_id,
                offset,
                max_len,
                ..
            } => {
                let want = max_len as usize;
                if want == 0 || want > out_payload.len() {
                    return (VfsResponseHeader::Err(StorageError::InvalidArgument), 0);
                }
                match self
                    .engine
                    .read_file_range(dev, vol_id, file_id, offset, &mut out_payload[..want])
                {
                    Ok((tx_seq, total_byte_len, copied)) => (
                        VfsResponseHeader::ReadData {
                            tx_seq,
                            total_byte_len,
                            data_len: copied as u32,
                        },
                        copied,
                    ),
                    Err(e) => (VfsResponseHeader::Err(e), 0),
                }
            }
            VfsRequestHeader::WriteFileRange {
                file_id,
                offset,
                flags,
                data_len,
                ..
            } => {
                if req.data.len() != data_len as usize {
                    return (VfsResponseHeader::Err(StorageError::InvalidArgument), 0);
                }
                match self
                    .engine
                    .write_file_range(dev, vol_id, file_id, offset, flags, req.data)
                {
                    Ok((tx_seq, merkle_root)) => (
                        VfsResponseHeader::Ok {
                            tx_seq,
                            merkle_root,
                        },
                        0,
                    ),
                    Err(e) => (VfsResponseHeader::Err(e), 0),
                }
            }
            VfsRequestHeader::StatFile { file_id, .. } => {
                match self.engine.stat_file(vol_id, file_id) {
                    Ok(stat) => (VfsResponseHeader::FileStat(stat), 0),
                    Err(e) => (VfsResponseHeader::Err(e), 0),
                }
            }
            VfsRequestHeader::DeleteFile { file_id, .. } => {
                match self.engine.delete_file(dev, vol_id, file_id) {
                    Ok((tx_seq, merkle_root)) => (
                        VfsResponseHeader::Ok {
                            tx_seq,
                            merkle_root,
                        },
                        0,
                    ),
                    Err(e) => (VfsResponseHeader::Err(e), 0),
                }
            }
            VfsRequestHeader::CreateSnapshot { snap_id, .. } => {
                match self.engine.create_snapshot(dev, vol_id, snap_id) {
                    Ok((tx_seq, merkle_root)) => (
                        VfsResponseHeader::Ok {
                            tx_seq,
                            merkle_root,
                        },
                        0,
                    ),
                    Err(e) => (VfsResponseHeader::Err(e), 0),
                }
            }
            VfsRequestHeader::ReadSnapshotRange {
                snap_id,
                file_id,
                offset,
                max_len,
                ..
            } => {
                let want = max_len as usize;
                if want == 0 || want > out_payload.len() {
                    return (VfsResponseHeader::Err(StorageError::InvalidArgument), 0);
                }
                match self.engine.read_snapshot_range(
                    dev,
                    vol_id,
                    snap_id,
                    file_id,
                    offset,
                    &mut out_payload[..want],
                ) {
                    Ok((tx_seq, total_byte_len, copied)) => (
                        VfsResponseHeader::ReadData {
                            tx_seq,
                            total_byte_len,
                            data_len: copied as u32,
                        },
                        copied,
                    ),
                    Err(e) => (VfsResponseHeader::Err(e), 0),
                }
            }
            VfsRequestHeader::RestoreSnapshot { snap_id, .. } => {
                match self.engine.restore_snapshot(dev, vol_id, snap_id) {
                    Ok((tx_seq, merkle_root)) => (
                        VfsResponseHeader::Ok {
                            tx_seq,
                            merkle_root,
                        },
                        0,
                    ),
                    Err(e) => (VfsResponseHeader::Err(e), 0),
                }
            }
            VfsRequestHeader::DeleteSnapshot { snap_id, .. } => {
                match self.engine.delete_snapshot(dev, vol_id, snap_id) {
                    Ok((tx_seq, merkle_root)) => (
                        VfsResponseHeader::Ok {
                            tx_seq,
                            merkle_root,
                        },
                        0,
                    ),
                    Err(e) => (VfsResponseHeader::Err(e), 0),
                }
            }
            VfsRequestHeader::MerkleRoot { .. } => match self.engine.merkle_root(vol_id) {
                Ok((tx_seq, merkle_root)) => (
                    VfsResponseHeader::MerkleRoot {
                        tx_seq,
                        merkle_root,
                    },
                    0,
                ),
                Err(e) => (VfsResponseHeader::Err(e), 0),
            },
            VfsRequestHeader::ProveFile { file_id, .. } => {
                match self.engine.prove_file(vol_id, file_id) {
                    Ok((inode, domain_merkle_root, proof)) => {
                        let depth = usize::from(proof.len);
                        let need = depth * VFS_PROOF_STEP_WIRE_SIZE;
                        if out_payload.len() < need {
                            return (VfsResponseHeader::Err(StorageError::InvalidArgument), 0);
                        }
                        for (i, step) in proof.steps.iter().enumerate().take(depth) {
                            let off = i * VFS_PROOF_STEP_WIRE_SIZE;
                            if step
                                .encode_to_slice(&mut out_payload[off..off + VFS_PROOF_STEP_WIRE_SIZE])
                                .is_err()
                            {
                                return (VfsResponseHeader::Err(StorageError::IntegrityError), 0);
                            }
                        }
                        (
                            VfsResponseHeader::FileProof {
                                file_id: inode.file_id,
                                byte_len: inode.byte_len,
                                file_merkle_root: inode.file_merkle_root,
                                domain_merkle_root,
                                proof_depth: proof.len,
                                leaf_count: proof.leaf_count,
                            },
                            need,
                        )
                    }
                    Err(e) => (VfsResponseHeader::Err(e), 0),
                }
            }
            VfsRequestHeader::Scrub { .. } => match self.engine.scrub_volume(dev, vol_id) {
                Ok(report) => (VfsResponseHeader::ScrubReport(report), 0),
                Err(e) => (VfsResponseHeader::Err(e), 0),
            },
            VfsRequestHeader::Checkpoint { .. } => match self.engine.checkpoint(dev) {
                Ok((tx_seq, _)) => {
                    let (_, root) = self
                        .engine
                        .merkle_root(vol_id)
                        .unwrap_or((tx_seq, [0u8; 32]));
                    (
                        VfsResponseHeader::Ok {
                            tx_seq,
                            merkle_root: root,
                        },
                        0,
                    )
                }
                Err(e) => (VfsResponseHeader::Err(e), 0),
            },
            VfsRequestHeader::ExpireDomain { .. } => match self.engine.expire_volume(dev, vol_id) {
                Ok((tx_seq, _new_epoch, merkle_root)) => (
                    VfsResponseHeader::Ok {
                        tx_seq,
                        merkle_root,
                    },
                    0,
                ),
                Err(e) => (VfsResponseHeader::Err(e), 0),
            },
        }
    }
}
