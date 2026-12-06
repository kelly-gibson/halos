//! Independent Core Manifest Validator (SENTINEL-SPEC v0.5.0 §5.4 & §6.1,
//! HALOS-MEMORY-SPEC v0.5.0 §4.6, §4.8, §7).
//!
//! Validates a fixed-shape, zero-pointer [`ManifestBuf`] emitted by Berth against
//! structural bounds, user-space canonical virtual-address constraints, page-aligned
//! non-overlap, ABI-specific frame/stack/TLS rules, and [`CorePolicyBounds`].
//!
//! Performs zero binary/ELF parsing and zero MMU page-table manipulation.

use core::mem::size_of;

use halos_abi::privileged::{MAX_SEGMENTS, ManifestBuf, ProgramAbi, RuneMode, SegmentPerms};
use halos_abi::{FRAME_SIZE, FrameHeader, MAX_REGIONS, ResourceBudget, StartRecord};

/// Architectural page size as `u64` (4 KiB).
const PAGE_SIZE: u64 = FRAME_SIZE as u64;

/// Lowest legal user-space virtual address (null page `[0, FRAME_SIZE)` is forbidden).
pub const USER_VA_MIN: u64 = PAGE_SIZE;

/// Exclusive upper bound of the x86_64 lower canonical user-space virtual address half.
///
/// Any address `>= 0x0000_8000_0000_0000` is either non-canonical or kernel space.
pub const USER_VA_MAX: u64 = 0x0000_8000_0000_0000;

/// Default policy ceiling on per-process synthesized `HEAP`/arena size (16 MiB).
pub const DEFAULT_MAX_ARENA_BYTES: u64 = 16 * 1024 * 1024;

/// Default policy ceiling on per-process stack size for stackful arms (1 MiB).
pub const DEFAULT_MAX_STACK_BYTES: u64 = 1024 * 1024;

/// Sentinel-Core host bounds governing manifest acceptance (SENTINEL §5.4, §6.1).
///
/// Under HALOS v0.5.0, Core hosts `HalosNative`, `HalosRune(Stackless)`, and
/// `HalosRune(Stackful)` by default, while `SystemVAmd64` is constructible-but-dormant
/// unless `allow_systemv_amd64` is explicitly set to `true`.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CorePolicyBounds {
    /// Maximum permitted `ResourceBudget.arena_bytes`.
    pub max_arena_bytes: u64,
    /// Maximum permitted process stack size for stackful arms.
    pub max_stack_bytes: u64,
    /// Whether the far-forward `ProgramAbi::SystemVAmd64` arm is permitted.
    /// Defaults to `false` per v0.5.0.
    pub allow_systemv_amd64: bool,
}

impl CorePolicyBounds {
    /// Normative HALOS v0.5.0 default bounds (`allow_systemv_amd64: false`).
    #[inline]
    pub const fn v0_5_default() -> Self {
        Self {
            max_arena_bytes: DEFAULT_MAX_ARENA_BYTES,
            max_stack_bytes: DEFAULT_MAX_STACK_BYTES,
            allow_systemv_amd64: false,
        }
    }
}

impl Default for CorePolicyBounds {
    #[inline]
    fn default() -> Self {
        Self::v0_5_default()
    }
}

/// Structured rejection produced by [`validate_manifest`].
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ValidationError {
    /// `budget.max_regions` exceeds the system-wide [`MAX_REGIONS`] cap.
    BudgetMaxRegionsExceedsSystem { requested: u32, system_max: u32 },
    /// `budget.arena_bytes` is zero or exceeds `bounds.max_arena_bytes`.
    ArenaBudgetOutOfBounds { requested: u64, max: u64 },
    /// `manifest.segment_count` exceeds [`MAX_SEGMENTS`].
    SegmentCountOverflow,
    /// `manifest.relocation_count` exceeds [`halos_abi::privileged::MAX_RELOCATIONS`].
    RelocationCountOverflow,
    /// Manifest declares zero loadable segments.
    EmptyManifestSegments,
    /// `segments.len() + synthesized_regions` exceeds `min(MAX_REGIONS, budget.max_regions)`.
    RegionLimitExceeded { required: usize, limit: usize },
    /// Segment has `mem_size == 0`.
    ZeroMemSizeSegment { index: usize },
    /// Segment violates `mem_size >= file_size`.
    FileSizeExceedsMemSize { index: usize },
    /// Segment `source_offset + file_size` overflows `u64`.
    SourceRangeOverflow { index: usize },
    /// Segment `virt_addr + mem_size` or page-ceiling alignment overflows `u64`.
    SegmentAddressOverflow { index: usize },
    /// Segment maps into the forbidden null page `[0, FRAME_SIZE)`.
    NullPageMapping { index: usize },
    /// Segment maps at or above `0x0000_8000_0000_0000` (kernel/non-canonical VA space).
    KernelSpaceMapping { index: usize },
    /// Two segments overlap after page-aligning their virtual address ranges.
    OverlappingSegments { first: usize, second: usize },
    /// `manifest.entry_point` is zero.
    ZeroEntryPoint,
    /// `manifest.entry_point` does not fall inside any `ReadExecute` segment's
    /// initialized `file_size` range (e.g., unmapped, non-executable, or in BSS).
    EntryPointNotInExecutableFileRange { entry_point: u64 },
    /// `manifest.abi` is dormant under the active [`CorePolicyBounds`].
    DormantAbiRejected(ProgramAbi),
    /// Stackless `root_frame_size` is smaller than `size_of::<FrameHeader>()`.
    RootFrameTooSmall {
        root_frame_size: u32,
        min_header_size: u32,
    },
    /// Stackless `root_frame_size + size_of::<StartRecord>()` exceeds `budget.arena_bytes`.
    RootFrameExceedsArena { required: u64, arena_bytes: u64 },
    /// Stackful image requested zero stack bytes.
    ZeroStackSize,
    /// Stackful image requested more stack bytes than allowed by `budget` or `bounds`.
    StackSizeExceedsBounds {
        requested: u64,
        budget: u64,
        policy_max: u64,
    },
    /// TLS template violates `file_size <= mem_size`.
    TlsFileSizeExceedsMemSize,
    /// TLS template offsets/sizes overflow `u64`.
    TlsRangeOverflow,
    /// TLS alignment is neither `0` nor a power of two.
    InvalidTlsAlignment { align: u64 },
    /// Relocation target `[at_virt_addr, at_virt_addr + 8)` overflows or falls outside
    /// every mapped segment.
    RelocationOutOfBounds { index: usize },
}

/// Number of constructor-synthesized regions required for the given ABI and TLS presence
/// (HALOS-MEMORY §4.8 & §7).
///
/// - Stackless arms (`HalosNative`, `HalosRune(Stackless)`): 1 (`HEAP` / arena).
/// - Stackful arms (`HalosRune(Stackful)`, `SystemVAmd64`): 3 (`HEAP`, `STACK`, `GUARD`)
///   plus 1 if a `TLS` template is present.
#[inline]
pub const fn synthesized_region_count(abi: ProgramAbi, has_tls: bool) -> usize {
    if abi.is_stackless() {
        1
    } else if has_tls {
        4
    } else {
        3
    }
}

/// Align `addr` down to the containing [`FRAME_SIZE`] page boundary.
#[inline]
const fn page_floor(addr: u64) -> u64 {
    addr & !(PAGE_SIZE - 1)
}

/// Align `addr` up to the next [`FRAME_SIZE`] page boundary without wrapping.
#[inline]
const fn page_ceil(addr: u64) -> Option<u64> {
    let mask = PAGE_SIZE - 1;
    match addr.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Independently validate a Berth-emitted [`ManifestBuf`] against `budget` and `bounds`
/// before Sentinel-Core authorizes `ConstructAddressSpace` (SENTINEL §5.4 & §6.1).
pub fn validate_manifest(
    manifest: &ManifestBuf,
    budget: &ResourceBudget,
    bounds: &CorePolicyBounds,
) -> Result<(), ValidationError> {
    // 1. Validate resource budget bounds.
    if (budget.max_regions as usize) > MAX_REGIONS {
        return Err(ValidationError::BudgetMaxRegionsExceedsSystem {
            requested: budget.max_regions,
            system_max: MAX_REGIONS as u32,
        });
    }
    if budget.arena_bytes == 0 || budget.arena_bytes > bounds.max_arena_bytes {
        return Err(ValidationError::ArenaBudgetOutOfBounds {
            requested: budget.arena_bytes,
            max: bounds.max_arena_bytes,
        });
    }

    // 2. Validate inline slice counts without silently clamping.
    let segments = manifest
        .try_segments()
        .ok_or(ValidationError::SegmentCountOverflow)?;
    let relocations = manifest
        .try_relocations()
        .ok_or(ValidationError::RelocationCountOverflow)?;

    if segments.is_empty() {
        return Err(ValidationError::EmptyManifestSegments);
    }

    // 3. Reject dormant ABI unless explicitly enabled by policy bounds.
    if matches!(manifest.abi, ProgramAbi::SystemVAmd64) && !bounds.allow_systemv_amd64 {
        return Err(ValidationError::DormantAbiRejected(
            ProgramAbi::SystemVAmd64,
        ));
    }

    // 4. Region-table capacity check (mapped segments + constructor-synthesized regions).
    let synthesized = synthesized_region_count(manifest.abi, manifest.tls.is_some());
    let region_limit = MAX_REGIONS.min(budget.max_regions as usize);
    let required_regions = segments.len().saturating_add(synthesized);
    if required_regions > region_limit {
        return Err(ValidationError::RegionLimitExceeded {
            required: required_regions,
            limit: region_limit,
        });
    }

    // 5. Per-segment validation + page-aligned overlap detection (overflow-proof).
    let mut page_ranges = [(0u64, 0u64); MAX_SEGMENTS];
    for (idx, seg) in segments.iter().enumerate() {
        if seg.mem_size == 0 {
            return Err(ValidationError::ZeroMemSizeSegment { index: idx });
        }
        if seg.file_size > seg.mem_size {
            return Err(ValidationError::FileSizeExceedsMemSize { index: idx });
        }
        if seg.source_offset.checked_add(seg.file_size).is_none() {
            return Err(ValidationError::SourceRangeOverflow { index: idx });
        }

        let seg_end = seg
            .virt_addr
            .checked_add(seg.mem_size)
            .ok_or(ValidationError::SegmentAddressOverflow { index: idx })?;
        let page_start = page_floor(seg.virt_addr);
        let page_end =
            page_ceil(seg_end).ok_or(ValidationError::SegmentAddressOverflow { index: idx })?;

        if page_start < USER_VA_MIN {
            return Err(ValidationError::NullPageMapping { index: idx });
        }
        if page_end > USER_VA_MAX {
            return Err(ValidationError::KernelSpaceMapping { index: idx });
        }

        for (prev_idx, &(prev_start, prev_end)) in page_ranges[..idx].iter().enumerate() {
            if page_start < prev_end && prev_start < page_end {
                return Err(ValidationError::OverlappingSegments {
                    first: prev_idx,
                    second: idx,
                });
            }
        }
        page_ranges[idx] = (page_start, page_end);
    }

    // 6. Entry point must be non-zero and lie within a ReadExecute segment's file_size range.
    if manifest.entry_point == 0 {
        return Err(ValidationError::ZeroEntryPoint);
    }
    let entry_valid = segments.iter().any(|seg| {
        if seg.perms != SegmentPerms::ReadExecute || seg.file_size == 0 {
            return false;
        }
        // Safe: file_size <= mem_size and virt_addr + mem_size was already checked.
        let file_end = seg.virt_addr + seg.file_size;
        manifest.entry_point >= seg.virt_addr && manifest.entry_point < file_end
    });
    if !entry_valid {
        return Err(ValidationError::EntryPointNotInExecutableFileRange {
            entry_point: manifest.entry_point,
        });
    }

    // 7. ABI-specific validation rules.
    match manifest.abi {
        ProgramAbi::HalosNative {
            root_frame_size, ..
        }
        | ProgramAbi::HalosRune(RuneMode::Stackless {
            root_frame_size, ..
        }) => {
            let min_header = size_of::<FrameHeader>();
            if (root_frame_size as usize) < min_header {
                return Err(ValidationError::RootFrameTooSmall {
                    root_frame_size,
                    min_header_size: min_header as u32,
                });
            }
            let required_arena = (root_frame_size as u64)
                .checked_add(size_of::<StartRecord>() as u64)
                .ok_or(ValidationError::RootFrameExceedsArena {
                    required: u64::MAX,
                    arena_bytes: budget.arena_bytes,
                })?;
            if required_arena > budget.arena_bytes {
                return Err(ValidationError::RootFrameExceedsArena {
                    required: required_arena,
                    arena_bytes: budget.arena_bytes,
                });
            }
        }
        ProgramAbi::HalosRune(RuneMode::Stackful) | ProgramAbi::SystemVAmd64 => {
            if manifest.stack.size == 0 {
                return Err(ValidationError::ZeroStackSize);
            }
            if manifest.stack.size > budget.stack_bytes
                || manifest.stack.size > bounds.max_stack_bytes
                || page_ceil(manifest.stack.size).is_none()
            {
                return Err(ValidationError::StackSizeExceedsBounds {
                    requested: manifest.stack.size,
                    budget: budget.stack_bytes,
                    policy_max: bounds.max_stack_bytes,
                });
            }
            if let Some(tls) = manifest.tls {
                if tls.file_size > tls.mem_size {
                    return Err(ValidationError::TlsFileSizeExceedsMemSize);
                }
                if tls.source_offset.checked_add(tls.file_size).is_none()
                    || page_ceil(tls.mem_size).is_none()
                {
                    return Err(ValidationError::TlsRangeOverflow);
                }
                if tls.align != 0 && !tls.align.is_power_of_two() {
                    return Err(ValidationError::InvalidTlsAlignment { align: tls.align });
                }
            }
        }
    }

    // 8. Every relocation target [at_virt_addr, at_virt_addr + 8) must lie inside a mapped segment.
    for (idx, reloc) in relocations.iter().enumerate() {
        let reloc_end = reloc
            .at_virt_addr
            .checked_add(8)
            .ok_or(ValidationError::RelocationOutOfBounds { index: idx })?;
        let in_mapped_segment = segments.iter().any(|seg| {
            let seg_end = seg.virt_addr + seg.mem_size;
            reloc.at_virt_addr >= seg.virt_addr && reloc_end <= seg_end
        });
        if !in_mapped_segment {
            return Err(ValidationError::RelocationOutOfBounds { index: idx });
        }
    }

    Ok(())
}
