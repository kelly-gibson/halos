//! HALOS v0.6.0 Kernel Memory Subsystem & Zero-Writable-Instant W^X Atomic
//! Constructor Primitive (`halos-mem`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies,
//! and **zero dependency on Ring-3 `halos-rt`** (depends strictly on
//! `halos-kmem`, `halos-abi`, and `halos-cap`).
//!
//! - **Hardware-Agnostic Page Mapping** ([`mapper`]): [`PageMapper`] trait for
//!   single-shot W^X page-table mapping and `PHYS_MAP_BASE` frame access (no
//!   `reseal_page`!), plus a zero-alloc `#![no_std]` [`SoftwarePageMapper`].
//! - **Core Memory Structures** ([`region`], [`space`], `HALOS-MEMORY-SPEC §4`):
//!   linear [`Region`] supporting all 6 [`halos_abi::RegionBacking`] variants
//!   (`Ram`, `Guard` with `Protection::None`, `MmioBar`, `DmaPinned`,
//!   `IoQueuePool`, `TopologyState`), [`AddressSpace`] bounded by
//!   [`USER_SPACE_VA_LIMIT`] (`0x0000_7F80_0000_0000`), [`ProcessMemory`] with
//!   MAC-free `O(1)` slot-capability validation, and [`ProcessMemoryTable`] with
//!   deterministic linear [`halos_kmem::OwnedFrameChain`] teardown.
//! - **Zero-Writable-Instant W^X Constructor** ([`constructor`], `HALOS-MEMORY §6`):
//!   populates `.text`, `.rodata`, `RelRo`, `.data`, and `.bss` physical frames
//!   (including `ReadWrite` and `RelRo` relocations) through `PHYS_MAP_BASE`
//!   BEFORE mapping user PTEs **once** with their final [`halos_abi::Protection`],
//!   enforces `TextRelocationForbidden` and `TlsForbiddenInStackless`, stages
//!   unbounded frames via `OwnedFrameChain`, and installs pure MAC-free
//!   `KernelCap`s under live `DomainTable` ceilings.

#![no_std]
#![forbid(unsafe_code)]

pub mod constructor;
pub mod error;
pub mod mapper;
pub mod region;
pub mod space;

pub use constructor::{
    ConstructRequest, ConstructServices, FRAME_HEADER_BYTES, MAX_CAPTURED_FRAME_BYTES,
    START_RECORD_BYTES, StagedAddressSpace, construct_address_space,
    construct_address_space_with_rehydration, decode_auxv_handle, decode_frame_header_bytes,
    decode_start_record_bytes, encode_auxv_handle, encode_frame_header_bytes,
    encode_start_record_bytes, kernel_cap_handle_kind, read_frame_header, read_start_record,
    stage_address_space_for_commit, synthesized_region_count,
};
pub use error::MemError;
pub use mapper::{
    PageMapper, SoftwareMapping, SoftwarePageMapper, SoftwareRoot, read_virt_bytes,
    write_virt_bytes,
};
pub use region::{ProcessStack, Region, SchedulerStack};
pub use space::{
    AddressSpace, DEFAULT_SYNTH_VA_BASE, ProcessMemory, ProcessMemoryTable, USER_SPACE_VA_LIMIT,
    USER_VA_LIMIT, USER_VA_MIN,
};
