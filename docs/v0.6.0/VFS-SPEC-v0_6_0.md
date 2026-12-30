# HALOS v0.6.0 Production 4 KiB Copy-on-Write Merkle Storage Specification (`VFS-SPEC-v0_6_0`)

**Status:** Normative (HALOS v0.6.0 Architecture Freeze)  
**Supersedes:** `HALOS-PRODUCTION-ROADMAP.md` §M4 (VFS clauses), `crates/halos-vfs-svc` v0.5.0 64-byte layout, `services/vfs-svc`, `crates/halos-abi/src/storage.rs` (`VfsClientCmd` / `VfsReply`)  
**Scope:** On-disk 4 KiB CoW Merkle layout (dual BLAKE3 superblocks, bounded 64-block circular append-only WAL, persistent 4 KiB multi-block extent store), strict write-ahead ordering, O(1)-tail-reclaim checkpointing, external `SIGKILL` crash-consistency invariants, `KernelCap::VfsMount` + `VfsService` + `MountGrantTable` authentication over kernel-stamped `(sender_pid, sender_domain)` IPC, and transparent `virtio-blk` restart recovery.

---

## 1. Architectural Principles & Retired v0.5.0 Defects

Storage in HALOS v0.6.0 remains strictly outside the Ring-0 microkernel TCB: `crates/halos-vfs-svc` is `#![no_std]`, `#![forbid(unsafe_code)]`, zero-external-dependency pure Rust (`halos-abi` + `halos-hash`), hosted inside the unprivileged Ring-3 `services/vfs-svc` daemon communicating with `services/virtio-blk` over copy-only IPC.

HALOS v0.6.0 eliminates every structural shortcut identified in the v0.5.0 M4 storage audit:

1. **Retires Fixed 64-Byte Toy Files (`DomainVolume<64, 64, 16, 4>`):** Replaces fixed 64-byte in-RAM arrays with persistent **4 KiB (`4096`-byte) CoW data and metadata extent blocks (`blocks 66..N`)** supporting arbitrary byte-length multi-block files (`0 B .. 40 MiB+`, including ELF/Rune `Unit` artifacts, topology journals, and captured stackless `Frame` checkpoints).
2. **Retires 16 KiB Full-History WAL Bricking:** Replaces the 4-block ping-pong full-history replay log (which rewrote the entire WAL on every 64-byte write and bricked permanently after ~100 overwrites) with a **64-block (`256 KiB`) Circular Append-Only Metadata WAL (`blocks 2..=65`)**. Because CoW data extents are written to shadow-free blocks in `66..N` *before* logging metadata, **every committed transaction appends exactly 1 `4 KiB` WAL block + 1 `FLUSH`** and never rewrites historical WAL records.
3. **Strict Write-Ahead Ordering (Zero Write-Behind Mutation):** Neither `VfsService` nor `services/vfs-svc` ever mutates the committed in-memory index before the CoW data blocks and WAL commit block have both completed durable `VIRTIO_BLK_T_FLUSH` barriers. I/O failures abort staged deltas in O(1) with zero full-WAL replay rollback.
4. **Pure Slot-Capability ABI & Unforgeable Sender Credentials:**
   - All mount capabilities are MAC-free `KernelCap::VfsMount(OwnedVfsMount)` entries in kernel `CSpace` with full 64-bit `NonZeroEpoch` and RAII `Drop` reclamation (**zero `Capability(u128)` wire tokens**).
   - `services/vfs-svc` wires `halos_vfs_svc::VfsService` and `MountGrantTable` directly onto its IPC loop. The spoofable `caller: ProcessId` field is **deleted** from `VfsRequest`; client identity `(sender_pid: NonZeroPid, sender_domain: NonZeroDomainId, sender_epoch: NonZeroEpoch)` is supplied exclusively by Ring 0 on `OpSelector::EndpointRecv`.
5. **Transparent Block-Driver Recovery & Production Binary Hygiene:**
   - Stable `CapSlot` endpoint bindings across `virtio-blk` restarts eliminate `VfsClientCmd::RebindBlockDriver`.
   - All hardcoded M4 fixture files, synthetic `TORN_TAIL_GARBAGE` buffers, `VfsClientCmd::TriggerBlkFault`, and `BlkOp::FaultTrigger` (`0xFF`) opcodes are permanently deleted from production `halos-abi`, `vfs-svc`, and `virtio-blk`.

---

## 2. Normative 4 KiB On-Disk Layout (`BLK_BLOCK_SIZE = 4096`)

A HALOS v0.6.0 volume occupies a contiguous array of `total_blocks` (`>= 128`) 4 KiB logical blocks (`PhysBlockAddr(u64)`, each `8 × 512-byte` VirtIO sectors):

```
┌───────────────────────┬──────────────────────────────────┬───────────────────────────────────────────┐
│   Blocks 0 ..= 1      │         Blocks 2 ..= 65          │            Blocks 66 .. N-1               │
│ Dual Ping-Pong        │ Bounded Circular Append-Only WAL │ Persistent 4 KiB CoW Extent Pool          │
│ Superblocks (2 × 4K)  │ (64 × 4 KiB = 256 KiB Ring)      │ (Data Extents, Inode Trees, Alloc Bitmap) │
└───────────────────────┴──────────────────────────────────┴───────────────────────────────────────────┘
```

### 2.1 Dual BLAKE3-Authenticated Superblocks (`Blocks 0..=1`, `SuperblockV2`)

Blocks `0` and `1` hold alternating checkpoint generations (`target_block = sb_gen & 1`). Every field is little-endian with zero implicit padding (`4096` bytes exact):

| Offset | Size | Field | Normative Invariant |
|---:|---:|---|---|
| `0x000` | 8 | `magic: [u8; 8]` | Must equal `*b"HALOSFS2"` |
| `0x008` | 4 | `version: u32` | Must equal `2` |
| `0x00C` | 4 | `block_size: u32` | Must equal `4096` |
| `0x010` | 16 | `volume_uuid: [u8; 16]` | CSPRNG volume identifier minted at format |
| `0x020` | 8 | `total_blocks: u64` | `>= 128` and `<= virtio_blk_capacity_blocks` |
| `0x028` | 8 | `wal_start_block: u64` | Must equal `2` |
| `0x030` | 4 | `wal_block_count: u32` | Must equal `64` (`blocks 2..=65`) |
| `0x034` | 4 | `flags: u32` | Must equal `0` (unknown bits rejected fail-closed) |
| `0x038` | 8 | `extent_start_block: u64` | Must equal `66` |
| `0x040` | 8 | `sb_gen: u64` | Strictly monotonic (`>= 1`); written to block `sb_gen & 1` |
| `0x048` | 8 | `tx_seq: u64` | Highest `tx_seq` materialized into `root_extent_block` |
| `0x050` | 8 | `checkpoint_lsn: u64` | Monotonic WAL tail cursor; WAL entries `< checkpoint_lsn` are reclaimed |
| `0x058` | 8 | `root_extent_block: u64` | `0` if volume empty, else block in `66..total_blocks` of `CatalogRootBlock` |
| `0x060` | 32 | `merkle_root: [u8; 32]` | Domain-separated BLAKE3 digest of `CatalogRootBlock` (`ZERO_DIGEST` iff `root_extent_block == 0`) |
| `0x080` | 8 | `alloc_root_block: u64` | Block in `66..total_blocks` of CoW `AllocTreeRootBlock` |
| `0x088` | 32 | `alloc_merkle_root: [u8; 32]` | Domain-separated BLAKE3 digest of `AllocTreeRootBlock` |
| `0x0A8` | 3892 | `reserved_zero: [u8; 3892]` | Must be all `0x00` |
| `0xFDC` | 4 | `crc32c: u32` | Castagnoli CRC-32C over `bytes[0x000..0xFDC]` |
| `0xFE0` | 32 | `sb_blake3: [u8; 32]` | `halos_hash::derive_key("HALOS-VFS-SB-v2", &bytes[0x000..0xFE0])` (`ct_eq_32`; `QA-031`) |

**Superblock Selection Rule:** At mount, `vfs-svc` reads both Block `0` and Block `1` and validates `magic`, `version`, geometry bounds, zeroed reserved bytes, `crc32c`, and constant-time `sb_blake3`. If both are valid, the superblock with the strictly larger `sb_gen` wins (`sb0.sb_gen == sb1.sb_gen` is rejected as `StorageError::WalCorrupt`). If only one is valid (e.g., power loss mid-write on the newer slot), the surviving valid superblock wins cleanly. If neither is valid, mount fails closed with `StorageError::UnformattedOrCorrupt` unless all `0..=1` bytes are `0x00` **and** `SystemBootManifest` explicitly authorizes initial blank formatting.

### 2.2 Bounded Circular Append-Only Metadata WAL (`Blocks 2..=65`, `WalBlockV2`)

Logical WAL sequence number `lsn: u64` maps deterministically to physical disk block `2 + (lsn % 64)`. Because `lsn` is monotonically increasing and embedded inside every `WalBlockV2` header, ring wraparound **never requires erasing old WAL blocks**: during recovery starting at `lsn = sb.checkpoint_lsn`, the first ring slot whose `hdr.lsn != expected_lsn` or whose `block_blake3` fails marks the exact uncommitted head of the log.

#### `WalBlockV2` Layout (`4096` bytes LE = `72`-byte header + `4024`-byte payload)

| Offset | Size | Field | Description |
|---:|---:|---|---|
| `0x000` | 4 | `magic: [u8; 4]` | Must equal `*b"HWB2"` |
| `0x004` | 2 | `version: u16` | Must equal `2` |
| `0x006` | 2 | `op_count: u16` | Number of `WalDeltaOp` records (`1..=32`) |
| `0x008` | 8 | `lsn: u64` | Monotonic WAL block sequence (`>= base_checkpoint_lsn`) |
| `0x010` | 8 | `tx_seq: u64` | Monotonic committed transaction sequence (`sb.tx_seq + 1..`) |
| `0x018` | 8 | `base_checkpoint_lsn: u64` | Active `checkpoint_lsn` (`lsn - base_checkpoint_lsn < 64`) |
| `0x020` | 4 | `payload_len: u32` | Canonical byte length in `0x048..0x048 + payload_len` (`1..=4024`) |
| `0x024` | 4 | `crc32c: u32` | CRC-32C over `bytes[0x000..0x024] \|\| bytes[0x048..0x1000]` |
| `0x028` | 32 | `block_blake3: [u8; 32]` | `Hasher::new_derive_key("HALOS-VFS-WAL-v2")` over `header[0..0x28] \|\| payload[0..4024]` (`QA-031`) |
| `0x048` | 4024 | `payload: [u8; 4024]` | `op_count` canonical `WalDeltaOp` entries + zero-padded tail |

#### Metadata-Only `WalDeltaOp` Records (Why 1 Tx Always Fits in 1 WAL Block)
Data bytes are **never** stored inside `WalBlockV2`. Instead, `WalDeltaOp` records reference already-flushed CoW extent blocks in `66..N` (where `pub struct VolumeId(pub NonZeroU64)` identifies the persistent VFS domain volume, distinct from per-process `halos_mem::RegionId(u16)`):
- `UpsertFileInode { volume_id: VolumeId, domain_epoch: NonZeroEpoch, inode: InodeRecordV2, freed_extents_inline: BoundedSlice<u64, 16> }` (~300–428 B; if a large overwritten file frees `> 16` extents, `freed_list_indirect: ExtentPtr` points to a flushed 4 KiB freed-extent list block!).
- `DeleteFileInode { volume_id: VolumeId, domain_epoch: NonZeroEpoch, file_id: FileId, freed_extents: FreedExtentRef }`.
- `CreateSnapshot { volume_id: VolumeId, domain_epoch: NonZeroEpoch, snap_id: SnapshotId }`.
- `RestoreSnapshot { volume_id: VolumeId, domain_epoch: NonZeroEpoch, snap_id: SnapshotId }`.
- `DeleteSnapshot { volume_id: VolumeId, domain_epoch: NonZeroEpoch, snap_id: SnapshotId }`.
- `CreateOrExpireDomain { volume_id: VolumeId, new_epoch: NonZeroEpoch, owner_domain: NonZeroDomainId }`.

### 2.3 Persistent 4 KiB CoW Data & Metadata Extent Store (`Blocks 66..N`)

Every block pointer inside metadata trees is a **cryptographically self-verifying 40-byte `ExtentPtr`**:

```rust
#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct ExtentPtr {
    /// Physical 4 KiB block index (`0` = sparse/empty, else `66..total_blocks`).
    pub block_addr: u64,
    /// Domain-separated BLAKE3 digest of the target 4 KiB block (`[0u8; 32]` iff `block_addr == 0`).
    pub blake3: [u8; 32],
}
```

#### Hierarchical CoW Metadata DAG (`ARCH-QA-LOG QA-031`)
All domain-separated BLAKE3 digests across `SuperblockV2`, `WalBlockV2`, data extents (`"HALOS-VFS-DATA-v2"`), and CoW metadata blocks use `halos_hash::Hasher::new_derive_key(context)` (verified in constant time via `halos_abi::ct_eq_32`). Every metadata block in `66..total_blocks` is exact `4096` bytes with `block_blake3` at `0x20..0x40` covering `bytes[0..32] || bytes[64..4096]` and zeroed unused slots/padding:
1. **`CatalogRootBlock` (`4096` B exact, pointed to by `SuperblockV2.root_extent_block`):**
   - Header (`64` B: `magic = *b"HCAT"`, `version = 2u32`, `tx_seq: u64`, `domain_count: u32 <= MAX_VFS_VOLUMES (28)`, `_reserved: [u8; 12]`, `catalog_blake3: [u8; 32]` under `"HALOS-VFS-CATALOG-v2"`) + `28 × DomainDescriptor` (`136` B each, naturally 8-byte aligned = `3,808` B) + `reserved_zero: [u8; 224]` (`64 + 3808 + 224 == 4096` B exact):
     - `volume_id: VolumeId` (`8` B), `owner_domain: NonZeroDomainId` (`8` B), `live_epoch: NonZeroEpoch` (`8` B), `live_inode_tree: ExtentPtr` (`40` B), `snap_table_block: ExtentPtr` (`40` B, pointing to `SnapTableBlock`: `64` B `*b"HSNP"` header + `42 × 96` B `SnapshotRecordV2` under `"HALOS-VFS-SNAP-TBL-v2"`), `domain_merkle_root: [u8; 32]` (`32` B under `"HALOS-VFS-DOMAIN-v2"`).
2. **`InodeLeafBlock` / `InodeInternalBlock` (`4096` B CoW Radix/B+Tree keyed by `FileId(u64)`):**
   - `InodeInternalBlock` (`96` B `*b"HIIN"` header under `"HALOS-VFS-INODE-INT-v2"` + `80 × 48` B `(min_file_id: u64, child_ptr: ExtentPtr)` + `160` B `reserved_zero`).
   - Each `InodeLeafBlock` holds a `256`-byte `*b"HILF"` header (`"HALOS-VFS-INODE-LEAF-v2"`) + **`15` × `256`-byte `InodeRecordV2` entries**:
     - `0x00..0x08`: `file_id: u64`
     - `0x08..0x10`: `byte_len: u64` (exact byte size — arbitrary lengths from `0` to `MAX_FILE_BYTES = 40,976,384` bytes = `10,004 × 4 KiB`!)
     - `0x10..0x14`: `extent_count: u32` (`== byte_len.div_ceil(4096)`)
     - `0x14..0x18`: `flags: u32`
     - `0x18..0xB8`: `direct_extents: [ExtentPtr; 4]` (`0..=16 KiB` inline with **zero** indirect lookups)
     - `0xB8..0xE0`: `indirect_root: ExtentPtr` (for `extent_count > 4`, pointing to `4096` B `ExtentIndexBlock` `*b"HEIX"` under `"HALOS-VFS-EXTENT-IDX-v2"`, `96` B header + `100 × 40` B `ExtentPtr`: `level == 1` when `5 <= extent_count <= 104` up to `416 KiB`; `level == 2` when `105 <= extent_count <= 10_004` up to `40,976,384` B; indirect freed-extent chains use `4096` B `FreedListBlock` `*b"HFRL"` under `"HALOS-VFS-FREED-v2"`, `96` B header with `next_freed: ExtentPtr` + `500 × u64`)
     - `0xE0..0x100`: `file_merkle_root: [u8; 32]` (`Hasher::new_derive_key("HALOS-VFS-FILE-v2")` over `file_id_le8 || byte_len_le8 || leaf_extent_digests`).
3. **`AllocTreeRootBlock` & `AllocTreeLeafBlock` (`4096` B each, `"HALOS-VFS-ALLOC-v2"`):**
   - `AllocTreeRootBlock` (`96` B `*b"HALR"` header + `100 × 40` B `ExtentPtr`) indexes `AllocTreeLeafBlock`s (`96` B `*b"HALL"` header + `1000 × 4` B `AllocEntry { owner_vol_slot: u8 /* 0=free, 1..=28=volume_slot+1, 0xFF=shared_global_meta */, flags: u8, refcount: u16 }`, scaling up to `100,000` blocks = `400 MiB`).
   - **Zero Cross-Domain Deduplication Invariant:** Content-addressed CoW sharing operates **strictly within a single `VolumeId` volume** (between live files and snapshots of the same domain). Two distinct domains NEVER share physical extent blocks, and any block released by a domain (`ExpireDomain` or checkpoint reclaim) is **zero-filled (`[0u8; 4096]`) and flushed** before returning to the cross-domain free pool.

---

## 3. Strict Write-Ahead Ordering & O(1)-Tail-Reclaim Checkpointing

### 3.1 Shadow-Safe Block Allocation Rule (Two-Generation Bitmap)

To guarantee crash safety without overwriting checkpointed state, the in-memory block allocator tracks two bitmaps over `66..total_blocks`:
- `checkpoint_allocated`: blocks reachable from the currently durable `SuperblockV2` (`sb.root_extent_block` + `sb.alloc_root_block`).
- `live_allocated`: blocks reachable from the current committed in-memory index (plus blocks staged by in-flight uncommitted WAL transactions).

A physical block `b >= 66` is eligible for new CoW writes iff **`!checkpoint_allocated[b] && !live_allocated[b]`**. Blocks freed by transactions at `lsn >= sb.checkpoint_lsn` clear `live_allocated[b]` only; they remain protected by `checkpoint_allocated[b] == true` until the next superblock checkpoint completes!

### 3.2 Normative 4-Phase Transaction Commit Protocol

Every mutating request (`WriteFile`, `WriteFileRange`, `DeleteFile`, `CreateSnapshot`, `RestoreSnapshot`, `DeleteSnapshot`, `ExpireDomain`) executes in strict write-ahead order:

```mermaid
sequenceDiagram
    participant Client as Ring-3 Client
    participant VFS as services/vfs-svc (VfsService)
    participant Blk as services/virtio-blk (Disk)

    Client->>VFS: VfsRequest (EndpointRecv stamps sender_pid, sender_domain)
    Note over VFS: 1. Validate MountGrantTable & stage shadow CoW delta (committed index UNTOUCHED)
    alt head_lsn - checkpoint_lsn >= 48
        Note over VFS,Blk: Run CoW Checkpoint first to reclaim WAL ring tail
    end
    VFS->>Blk: Phase A: Write new 4 KiB CoW data/indirect extent blocks (blocks 66..N)
    VFS->>Blk: Phase B: BlkOp::Flush (Barrier 1 — data extents durable before WAL pointer!)
    VFS->>Blk: Phase C: Write single 4 KiB WalBlockV2 at block 2 + (head_lsn % 64)
    VFS->>Blk: Phase D: BlkOp::Flush (Barrier 2 — transaction atomically durable!)
    Note over VFS: Phase E: Commit staged delta to in-memory DomainIndex; head_lsn += 1
    VFS-->>Client: VfsResponse::Ok { tx_seq, merkle_root }
```

**Fail-Closed Rollback Guarantee:** If any `virtio-blk` operation in Phases A–D fails or is interrupted, `vfs-svc` drops the transient `StagedTx` struct and clears its staged shadow-block reservations. Because `DomainIndex` was **never mutated** prior to Phase D's `Flush` completion, zero in-memory state corruption occurs and zero full-WAL re-reads are needed.

### 3.3 Real CoW Checkpointing & O(1) WAL Tail Reclamation

Checkpointing runs automatically whenever `(head_lsn - checkpoint_lsn) >= WAL_WATERMARK` (`48` blocks) or on explicit `VfsRequest::Checkpoint`:

1. **Materialize Dirty CoW Metadata Nodes:** Write all dirty `InodeLeafBlock`s, `InodeInternalBlock`s, `SnapTableBlock`s, `AllocTree` leaf/root blocks, and the new `CatalogRootBlock` into newly allocated shadow-free blocks (`!checkpoint_allocated && !live_allocated`) in `66..N`.
2. **Metadata Durability Barrier:** Issue `BlkOp::Flush` (`VIRTIO_BLK_T_FLUSH`). All tree blocks reachable from `new_root_extent_block` and `new_alloc_root_block` are now durable on stable storage while the previous `SuperblockV2` still points cleanly to the old tree!
3. **Advance Alternating Superblock:** Encode `SuperblockV2` with `sb_gen = prev_sb_gen + 1`, `tx_seq = committed_tx_seq`, `checkpoint_lsn = head_lsn`, `root_extent_block = new_root_extent_block`, `merkle_root = new_catalog_digest`, `alloc_root_block = new_alloc_root_block`, and `sb_blake3`. Write to `block (sb_gen & 1)` (`0` or `1`) and issue `BlkOp::Flush`.
4. **O(1) WAL & Shadow-Block Reclamation:**
   - Set `checkpoint_lsn = head_lsn` (`active_wal_blocks == 0` in O(1), with **zero** disk writes to `blocks 2..=65`).
   - Replace `checkpoint_allocated := live_allocated`, immediately unlocking all blocks freed during the prior checkpoint epoch for reuse!

---

## 4. Cold-Boot Recovery & External `SIGKILL` Crash-Consistency Invariants

### 4.1 Deterministic Recovery State Machine

On boot, `vfs-svc` executes `recover_volume()`:

1. **Superblock Anchor:** Select the highest-`sb_gen` valid `SuperblockV2` from `blocks 0..=1`.
2. **CoW Tree Verification:** Load `CatalogRootBlock` (`sb.root_extent_block`) and `AllocTreeRootBlock` (`sb.alloc_root_block`), verifying `sb.merkle_root` and `sb.alloc_merkle_root`. Initialize `checkpoint_allocated` and `live_allocated` identically from `AllocTree`.
3. **Bounded Circular WAL Forward Scan (`<= 64` blocks):**
   - For `lsn` starting at `sb.checkpoint_lsn` up to `sb.checkpoint_lsn + 63`:
     - Read physical block `2 + (lsn % 64)`.
     - If `hdr.magic != *b"HWB2"` or `hdr.lsn != lsn` or `hdr.base_checkpoint_lsn > sb.checkpoint_lsn` or `block_blake3` fails verification: **stop scan immediately** (exact clean boundary between committed prefix and unwritten/torn tail).
     - Assert `hdr.tx_seq == expected_tx_seq`. For every `ExtentPtr` referenced by `WalDeltaOp`s in the block, read the referenced 4 KiB extent(s) in `66..N` and verify `BLAKE3(extent_bytes) == ptr.blake3` (confirming Phase B Barrier 1 invariant; any mismatch returns `StorageError::WalCorrupt` fail-closed).
     - Apply `WalDeltaOp`s to `DomainIndex` and `live_allocated`.
   - Any orphan blocks written in `66..N` before a crash mid-Phase A/B are absent from both `checkpoint_allocated` and `live_allocated` and are **automatically reclaimed** with zero leaks!

### 4.2 Crash-Consistency Proof Theorems & External `SIGKILL` Gate

Synthetic `TORN_TAIL_GARBAGE` injection is forbidden as a substitute for real power-cut testing. Under any external host `kill -9` (`SIGKILL`) at arbitrary instruction/DMA boundaries:

- **Durability (Prefix Linearizability):** Every `VfsRequest` for which `vfs-svc` sent `VfsResponse::Ok` prior to `SIGKILL` completed Phase D (`WalBlockV2` + `VIRTIO_BLK_T_FLUSH`) and MUST be present with exact byte contents and `merkle_root` after reboot.
- **Atomicity (All-or-Nothing):** Any `VfsRequest` interrupted in Phases A–D either recovers completely (if `SIGKILL` occurred after Phase D `Flush` persisted) or leaves zero trace in `DomainIndex` and `live_allocated` (if `SIGKILL` occurred before Phase D `Flush` persisted). Mid-checkpoint `SIGKILL` recovers cleanly either from `sb_old + WAL[sb_old.checkpoint_lsn..head_lsn]` (if `sb_new` tore) or directly from `sb_new` (if `sb_new` persisted).

---

## 5. Capability Model, Kernel-Authenticated IPC & Driver Crash Recovery

### 5.1 `KernelCap::VfsMount` (`ExpectedCapKind::VfsMount = 11`) & `MountGrantTable`

*(Note on `halos-abi` NonZero IDs: In HALOS v0.6.0 (`SENTINEL-SPEC-v0_6_0.md §3.2`), `ProcessId(pub NonZeroU64)`, `DomainId(pub NonZeroU64)`, and `Epoch(pub NonZeroU64)` are `NonZeroU64` newtypes directly; `NonZeroPid`, `NonZeroDomainId`, and `NonZeroEpoch` denote these exact `NonZeroU64`-backed ABI types.)*

1. **Ring-0 Capability Object (`KernelCap::VfsMount`):**
   ```rust
   /// Persistent VFS volume identifier (`NonZeroU64`; distinct from `halos_mem::RegionId(u16)`).
   #[repr(transparent)]
   #[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
   pub struct VolumeId(pub NonZeroU64);

   /// Stored inside `KernelCap::VfsMount(OwnedVfsMount)` in kernel `CSpace`
   /// (`ExpectedCapKind::VfsMount = 11` in `.note.halos` `CSpaceLayout`).
   pub struct OwnedVfsMount {
       pub handle: GenHandle<VfsMountTag>, // Epoch(NonZeroU64) + u16 registry slot
       pub volume_id: VolumeId,
       pub volume_epoch: Epoch,
       pub rights: MountRights,            // ReadOnly (0) < ReadWrite (1) < SnapshotAdmin (2)
   }
   ```
   - Installed by `Sentinel-Core` during `CreateProcess` / `ConstructAddressSpace` / `RebindCapabilities` via `SlotMutation { target_slot, op: SlotOp::Replace(CapGrantSpec::MintVfsMount { volume_id, volume_epoch, rights }) }`, gated by `target_domain.policy.allow_vfs_mount` (`SENTINEL-SPEC-v0_6_0.md §3.3–§3.5`).
   - Delegated/attenuated strictly via `CapTransfer { src_slot, mode, attenuate_rights }` (monotonically non-increasing `MountRights`).
   - Dropping `OwnedVfsMount` (on client crash, `DestroyProcess`, or `SlotOp::Revoke`) immediately invalidates `handle` in the kernel `VfsMountRegistry` in O(1).
2. **Mandatory `VfsService` + `MountGrantTable` Authentication & `.note.halos` `CSpaceLayout` in `services/vfs-svc` (`ARCH-QA-LOG QA-033 §1a, §1c`):**
   - `services/vfs-svc` declares `CapSlot(0) = HeapGrant`, `CapSlot(1) = admin_ep` (`EndpointRecv`, exclusively bridged to `CORE_DOMAIN` for `VfsAdminCmd`), `CapSlot(2) = client_ep` (`EndpointRecv`, `bulk_quota >= 16` for `61,440` B Tier-B transfers), `CapSlot(3) = blk_req_ep` (`EndpointSend`, immutable), `CapSlot(4) = blk_reply_ep` (`EndpointRecv`, immutable), `CapSlot(5) = admin_reply_ep` (`EndpointSend`), `CapSlot(6) = client_reply_ep` (`EndpointSend`, `bulk_quota >= 16`), plus optional secondary client slots `CapSlot(7)`/`CapSlot(8)` (`SLOT_FLAG_OPTIONAL`) for multi-domain client topologies. `Sentinel-Core` discovers `vfs-svc` structurally and executes `CreateVolume` + `RegisterMountGrant` strictly after `ConstructAddressSpace(client)` and before `ActivateProcess(client)`.
   - On `OpSelector::EndpointRecv (0x001)` from `client_ep` (`CapSlot 2` or optional `CapSlot 7`), Ring 0 writes the canonical 40-byte `RecvMeta` record (`SENTINEL-SPEC-v0_6_0.md` Table 5.2e, `EXEC-MODEL-SPEC-v0_6_0.md §3.3`) to `out_meta_ptr` (`R8`):
     ```rust
     #[repr(C)]
     #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
     pub struct RecvMeta {
         pub sender_pid: ProcessId,     // 0..8   (64-bit NonZeroU64 stamped by Ring 0)
         pub sender_domain: DomainId,   // 8..16  (64-bit NonZeroU64 stamped by Ring 0)
         pub sender_epoch: Epoch,       // 16..24 (64-bit NonZeroU64 stamped by Ring 0)
         pub tag: u32,                  // 24..28 (out-of-band message tag)
         pub len: u32,                  // 28..32 (exact payload byte length)
         pub flags: RecvFlags,          // 32..36 (TIER_A_INLINE | TIER_B_BULK | LEASE_ATTACHED)
         pub leased_cap_slot: u32,      // 36..40 (`0..64` if CapTransfer/Lease installed, else `u32::MAX`)
     }
     ```
   - `VfsService::dispatch(recv_meta, req)` authenticates `(recv_meta.sender_pid, recv_meta.sender_domain, recv_meta.sender_epoch, req.cap_slot)` against `MountGrantTable` **and** confirms live `CSpace` possession via `cap_invoke::VFS_VERIFY_CLIENT_MOUNT = 0x25` (`RSI = 0x25` on `client_ep` `CapSlot`, requiring caller domain `policy.allow_vfs_mount == true` and `ep.owner_domain == caller_domain`; `ARCH-QA-LOG QA-031`: `RDX = sender_pid.get(), R10 = sender_epoch.get(), R8 = pack_vfs_verify_r8(req.cap_slot, required_rights) /* (req.cap_slot.0 as u64) | ((required_rights as u64) << 32) */, R9 = volume_id.get()` -> O(1) Ring-0 slot lookup verifying `(sender_pid, sender_epoch, req.cap_slot)` currently holds an unrevoked `KernelCap::VfsMount` matching full 64-bit `(volume_id, >= required_rights)` and returning `RAX = volume_epoch.get()`).

### 5.2 De-Spoofed Stack-Safe `VfsRequest` & `VfsResponse` Wire Schema (`halos-abi::storage`, `QA-031`)

`caller: ProcessId` is **removed from every variant** (alongside administrative `VfsAdminCmd` / `VfsAdminReply` on `admin_ep` with `VFS_ADMIN_TAG = 0x7103` / `VFS_ADMIN_REPLY_TAG = 0x7104`). Control requests (`<= 512` B) travel over Tier-A inline IPC; payload transfers (`<= 61,440` B = `VFS_MAX_INLINE_DATA`, up to `15 × 4 KiB` extents per call) travel over Tier-B copy-only IPC using compact `Copy` headers (`VfsRequestHeader` / `VfsResponseHeader`) paired with zero-copy borrowed payload slices (`VfsRequest<'a>` / `VfsResponse<'a>`, avoiding 60 KiB Ring-3 stack frames):

```rust
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum VfsRequest {
    /// Read `[offset .. offset + max_len)` of `file_id` (`MountRights::ReadOnly`, Tier-A req -> Tier-B reply).
    ReadFileRange {
        cap_slot: CapSlot,
        file_id: FileId,
        offset: u64,
        max_len: u32, // 1..=61_440
    },
    /// CoW write/overwrite `[offset .. offset + data.len())` (`MountRights::ReadWrite`, Tier-B req).
    /// `flags & VFS_WRITE_TRUNCATE != 0` sets final `byte_len = offset + data.len()`.
    WriteFileRange {
        cap_slot: CapSlot,
        file_id: FileId,
        offset: u64,
        flags: u32,
        data: BoundedBytes<61_440>,
    },
    /// Stat file byte length, extent count, and `file_merkle_root` (`MountRights::ReadOnly`).
    StatFile {
        cap_slot: CapSlot,
        file_id: FileId,
    },
    /// Delete live file (`MountRights::ReadWrite`).
    DeleteFile {
        cap_slot: CapSlot,
        file_id: FileId,
    },
    /// O(1) CoW snapshot creation (`MountRights::SnapshotAdmin`).
    CreateSnapshot {
        cap_slot: CapSlot,
        snap_id: SnapshotId,
    },
    /// Read file range from immutable snapshot (`MountRights::ReadOnly`).
    ReadSnapshotRange {
        cap_slot: CapSlot,
        snap_id: SnapshotId,
        file_id: FileId,
        offset: u64,
        max_len: u32,
    },
    /// Restore live domain catalog to `snap_id` (`MountRights::SnapshotAdmin`).
    RestoreSnapshot {
        cap_slot: CapSlot,
        snap_id: SnapshotId,
    },
    /// Delete snapshot and release unshared CoW extents (`MountRights::SnapshotAdmin`).
    DeleteSnapshot {
        cap_slot: CapSlot,
        snap_id: SnapshotId,
    },
    /// Query domain `merkle_root` and `tx_seq` (`MountRights::ReadOnly`).
    MerkleRoot {
        cap_slot: CapSlot,
    },
    /// Generate cryptographic Merkle inclusion proof (`MountRights::ReadOnly`).
    ProveFile {
        cap_slot: CapSlot,
        file_id: FileId,
    },
    /// Full BLAKE3 block-read scrub across all domain extents (`MountRights::ReadOnly`).
    Scrub {
        cap_slot: CapSlot,
    },
    /// Force immediate CoW checkpoint + O(1) WAL tail reclaim (`MountRights::SnapshotAdmin`).
    Checkpoint {
        cap_slot: CapSlot,
    },
    /// Zero all domain extents on disk and advance domain `NonZeroEpoch` (`MountRights::SnapshotAdmin`).
    ExpireDomain {
        cap_slot: CapSlot,
    },
}
```

### 5.3 Seamless Stackless Client & `EndpointWait` Integration

- **Stackful Daemon (`services/vfs-svc`):** Multiplexes `admin_ep`, `client_ep`, and `blk_reply_ep` using a single blocking `OpSelector::EndpointWait (0x006)` (`RDI = wait_ep_mask, RSI = timeout_ns`; `SENTINEL-SPEC-v0_6_0.md` Table 5.2a) loop (**0% idle CPU**, zero `syscall_yield()` spin-loops), pipelining non-conflicting domain reads while tracking in-flight `BlkReqHeader.req_id` continuations.
- **Stackless Clients (`Option B O(cores)`):** A stackless actor sends `VfsRequest` on its VFS `Send` slot and returns from `poll_step` via `OpSelector::PollPark (0x005)` (`RDI = next_state, RSI = 1u64 << vfs_reply_slot, RDX = arena_bump_off`), unwinding the core-local `CorePollStack` (`PML4[255]`, `O(online_cpus)`) and entering `ProcessState::QuiescentAwait`. When `vfs-svc` replies, Ring 0 wakes the actor for its next `poll_step` (and `CaptureFrame (0x107)` can snapshot the actor cleanly at `QuiescentAwait` into `vfs-svc` itself!).

### 5.4 Transparent `virtio-blk` Crash Recovery (Zero `RebindBlockDriver`, `ARCH-QA-LOG QA-033 §1b`)

1. The IPC channel pair `(blk_req_ep, blk_reply_ep)` between `vfs-svc` and `virtio-blk` is a durable supervised service channel owned by `Sentinel-Core`'s topology edge (`vfs-svc --DependsOn--> virtio-blk`).
2. `vfs-svc` holds `blk_req_ep` (`Send`) and `blk_reply_ep` (`Recv`) at **immutable `CapSlot` indices** (`CapSlot 3` and `CapSlot 4`) across the entire lifetime of `vfs-svc`.
3. If `virtio-blk` faults mid-I/O:
   - Ring 0 tears down `virtio-blk`'s `OwnedDeviceGrant` / `OwnedIoQueueGrant` (halting DMA and reclaiming frames) and delivers `FaultNotification` to `Sentinel-Core`.
   - `Sentinel-Core` rotates `(blk_req_ep, blk_reply_ep)` (`CLOSE_ENDPOINT` + `CREATE_ENDPOINT`, purging any half-processed request and waking `vfs-svc` from `OpSelector::EndpointWait`), reconstructs `virtio-blk` under `epoch + 1`, and atomically rebinds `vfs-svc`'s **exact `CapSlot(3)` and `CapSlot(4)` in-place** via `OpSelector::RebindCapabilities` (`SlotOp::Replace(CapGrantSpec::MintEndpoint)`).
   - If `vfs-svc` wakes before in-place rebind completes (`NotFound | StaleEpoch | InvalidCapability`), `BlkIpcDevice` blocks cleanly via bounded `OpSelector::EndpointWait` on `admin_ep` (`0` `syscall_yield`) until rebind lands; if in-place rebind already completed (`WouldBlock` on the fresh `epoch + 1` mailbox), `BlkIpcDevice` probes `BlkOp::Capacity` and compares Ring-0-stamped `RecvMeta.sender_epoch` against `known_blk_epoch` so slow TCG completions are never double-submitted while genuine `epoch + 1` restarts immediately re-transmit the purged `BlkReqHeader { req_id, op, block_idx }` on the **exact same `CapSlot(3)`** (shadow-free CoW blocks `!checkpoint_allocated` + idempotent WAL slot `2 + (head_lsn % 64)`), yielding zero `RebindBlockDriver` RPCs and zero failed client transactions!

---

## 6. Verification & Qualification Exit Gates

1. **Sustained Multi-Block & WAL-Wrap Endurance Gate:**
   - Write, overwrite, snapshot, and delete `10,000` transactions across multi-block files (`64 B`, `4 KiB`, `64 KiB`, `512 KiB`) on a `64 MiB` disk image, cycling the 64-block circular WAL (`blocks 2..=65`) over `150+` full ring wraps and `200+` CoW checkpoints with `0` `WalFull` errors, `scrub().is_clean()`, and exact block-allocation conservation.
2. **100-Iteration External `SIGKILL` Power-Cut Gate (`scripts/verify_vfs_powercut.sh`):**
   - Host harness runs `100` randomized external `kill -9` power cuts against QEMU/Firecracker mid-extent-write, mid-WAL-commit, and mid-superblock-checkpoint on persistent `disk.img`. Every reboot recovers deterministically in `< 50 ms`, preserves `100%` of acknowledged transactions, leaks `0` shadow blocks, and passes `scrub()` + `verify_invariants()`.
3. **Cross-Domain Confinement & Anti-Spoofing Gate:**
   - Adversarial client in `Domain B` attempts (a) reading/writing `Domain A`'s volume via forged `CapSlot`s, (b) replaying a revoked `VfsMount` slot after `SlotMutation::Revoke`, and (c) triggering `virtio-blk` restart mid-transaction while `Domain A` commits a `64 KiB` CoW file. `Domain B` is denied `100%` with `StorageError::InvalidCapability`, while `Domain A`'s transaction completes transparently with zero `RebindBlockDriver` intervention.
