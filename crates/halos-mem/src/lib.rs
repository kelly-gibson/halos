//! HALOS v0.6.0 Kernel Memory Subsystem, Linear Typestate Page Tables
//! (`StagingRoot` → `PublishedRoot`), `PHYS_MAP_BASE` `ValidatedUserSlice`,
//! and Zero-Writable-Instant W^X Atomic Constructor Primitive (`halos-mem`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies,
//! and **zero dependency on Ring-3 `halos-rt`** (depends strictly on
//! `halos-kmem`, `halos-abi`, and `halos-cap`).

#![no_std]
#![forbid(unsafe_code)]

pub mod constructor;
pub mod error;
pub mod mapper;
pub mod region;
pub mod slice;
pub mod space;

pub use constructor::{
    ConstructRequest, ConstructServices, FRAME_HEADER_BYTES, MAX_CAPTURED_FRAME_BYTES,
    START_RECORD_BYTES, StacklessPollStackSpec, StagedAddressSpace, construct_address_space,
    construct_address_space_with_rehydration, decode_auxv_handle, decode_frame_header_bytes,
    decode_start_record_bytes, encode_auxv_handle, encode_frame_header_bytes,
    encode_start_record_bytes, kernel_cap_handle_kind, read_frame_header, read_start_record,
    stage_address_space_standalone, synthesized_region_count,
};
pub use error::MemError;
pub use mapper::{
    CacheMode, PageMapper, SoftwareMapping, SoftwarePageMapper, SoftwarePublishedRoot,
    SoftwareStagingRoot, read_virt_bytes, write_staging_virt_bytes, write_virt_bytes,
};
pub use region::{ProcessStack, Region, SchedulerStack};
pub use slice::{
    MAX_VALIDATED_SLICE_PAGES, ParkedUserSliceMut, PhysSliceChunk, PhysSpan, ValidatedUserSlice,
    ValidatedUserSliceMut, copy_user_to_user, copy_user_to_user_mut,
};
pub use space::{
    AddressSpace, DEFAULT_SYNTH_VA_BASE, ProcessMemory, USER_SPACE_VA_LIMIT, USER_VA_LIMIT,
    USER_VA_MIN, reclaim_published_memory, reclaim_published_root_and_frames,
};
