//! HALOS v0.5.0 Kernel Memory Subsystem & Atomic Constructor Primitive (`halos-mem`).
//!
//! Zero-external-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` kernel
//! memory subsystem implementing:
//!
//! - **Hardware-Agnostic Page Mapping** ([`mapper`]): [`PageMapper`] trait for
//!   architecture page-table and physical-frame byte access, plus a zero-alloc
//!   `#![no_std]` [`SoftwarePageMapper`] enforcing structural W^X and root/frame
//!   accounting for host tests and bare-metal QEMU PVH kernels.
//! - **Core Memory Structures** ([`region`], [`space`], `HALOS-MEMORY §4.3–§4.8`):
//!   [`Region`], [`ProcessStack`], [`SchedulerStack`], [`AddressSpace`] (fixed
//!   manifest placement + monotonic overlap-checked reservation), [`ProcessMemory`]
//!   with constant-time `O(1)` capability validation (`HALOS-MEMORY §6`), and
//!   [`ProcessMemoryTable`] with deterministic single-pass bulk teardown
//!   (`HALOS-MEMORY §8`).
//! - **Atomic 8-Step Constructor Primitive** ([`constructor`], `HALOS-MEMORY §7`,
//!   `SENTINEL §5.3–§5.4`): independent kernel structural re-check, staging-list
//!   tracking (`DEFAULT_STAGING_FRAMES`), zero-filled frame allocation, two-phase
//!   page-boundary copies, wide `i128` cross-page relocations, `ReadWrite ->
//!   ReadExecute`/`ReadOnly` W^X reseal with zero-survivor verification,
//!   stackless (`StartRecord` + root `FrameHeader`) and stackful (`GUARD` +
//!   `STACK` + optional `TLS` + `HEAP` + System V auxv) synthesis, CSpace
//!   capability binding, atomic commit, and guaranteed zero-leak rollback on
//!   every error.

#![no_std]
#![forbid(unsafe_code)]

pub mod constructor;
pub mod error;
pub mod mapper;
pub mod region;
pub mod space;

pub use constructor::{
    ConstructRequest, ConstructServices, DEFAULT_STAGING_FRAMES, FRAME_HEADER_BYTES,
    MAX_CAPTURED_FRAME_BYTES, START_RECORD_BYTES, StagedFrame, construct_address_space,
    construct_address_space_with_rehydration, construct_address_space_with_staging,
    decode_auxv_handle, decode_frame_header_bytes, decode_start_record_bytes, encode_auxv_handle,
    encode_frame_header_bytes, encode_start_record_bytes, read_frame_header, read_start_record,
    synthesized_region_count,
};
pub use error::MemError;
pub use mapper::{
    PageMapper, SoftwareMapping, SoftwarePageMapper, SoftwareRoot, read_virt_bytes,
    write_virt_bytes,
};
pub use region::{ProcessStack, Region, SchedulerStack};
pub use space::{
    AddressSpace, DEFAULT_SYNTH_VA_BASE, ProcessMemory, ProcessMemoryTable, USER_VA_LIMIT,
    USER_VA_MIN,
};
