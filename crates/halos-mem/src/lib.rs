//! HALOS v0.6.0 Kernel Memory Subsystem, Linear Typestate Page Tables
//! (`StagingRoot` → `PublishedRoot`), `PHYS_MAP_BASE` `ValidatedUserSlice`,
//! Option B `CorePollStack` Contracts, `exec::FrameMeta`, and Zero-Writable-Instant
//! W^X Atomic Constructor Primitive (`halos-mem`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies,
//! and **zero dependency on Ring-3 `halos-rt`** (depends strictly on
//! `halos-kmem`, `halos-abi`, and `halos-cap`).

#![no_std]
#![forbid(unsafe_code)]

pub mod constructor;
pub mod error;
pub mod exec;
pub mod mapper;
pub mod region;
pub mod slice;
pub mod space;
pub mod topology_region;

pub use constructor::{
    ConstructRequest, ConstructServices, START_RECORD_BYTES, StagedAddressSpace,
    construct_address_space, construct_address_space_with_rehydration, decode_auxv_handle,
    decode_start_record_bytes, encode_auxv_handle, encode_start_record_bytes,
    kernel_cap_handle_kind, read_start_record, stage_address_space_standalone,
    stage_and_publish_into_slot, synthesized_region_count,
};
pub use error::MemError;
pub use exec::{
    CORE_POLL_GUARD_LOWER_VA, CORE_POLL_STACK_PAGES, CORE_POLL_STACK_PML4_IDX,
    CORE_POLL_STACK_TOP_VA, CORE_POLL_STACK_VA, ExecState, MAX_CAPTURED_FRAME_BYTES,
    MAX_FRAME_BYTES, PhysFrameMeta,
};
pub use mapper::{
    CacheMode, PageMapper, SoftwareMapping, SoftwarePageMapper, SoftwarePublishedRoot,
    SoftwareStagingRoot, read_virt_bytes, write_staging_virt_bytes, write_virt_bytes,
};
pub use region::{ProcessStack, Region, SchedulerStack};
pub use slice::{
    ActivePollStackFrames, MAX_VALIDATED_SLICE_PAGES, ParkedUserSliceMut, PhysSliceChunk, PhysSpan,
    ValidatedUserSlice, ValidatedUserSliceMut, copy_user_to_user, copy_user_to_user_mut,
};
pub use space::{
    AddressSpace, DEFAULT_SYNTH_VA_BASE, ProcessMemory, USER_SPACE_VA_LIMIT, USER_VA_LIMIT,
    USER_VA_MIN, reclaim_published_memory, reclaim_published_root_and_frames,
};
pub use topology_region::{
    TopologyStateFrames, map_topology_state_region_published, map_topology_state_region_staging,
    read_topology_recovery_header, record_core_recovery_header, verify_and_commit_topology_bank,
    write_topology_bank_payload, write_topology_recovery_header,
};
