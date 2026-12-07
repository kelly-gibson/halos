//! Independent Core Manifest Validator (`SENTINEL-SPEC-v0_6_0.md §5.4`,
//! `HALOS-MEMORY-SPEC-v0_6_0.md §4.4, §6.1`, `ARCH-QA-LOG QA-005`).
//!
//! Validates a fixed-shape, zero-pointer [`ManifestBuf`] emitted by Berth against
//! structural bounds, `USER_SPACE_VA_LIMIT` (`PML4[0..255]`), page-aligned
//! non-overlap, `NO-TEXT-RELOC-EVER` (`TextRelocationForbidden`),
//! `TlsForbiddenInStackless`, `SegmentPerms::RelRo`, ABI-specific frame/stack/TLS
//! rules, and [`CorePolicyBounds`].
//!
//! Performs zero binary/ELF parsing and zero MMU page-table manipulation.

use core::mem::size_of;

use halos_abi::privileged::{
    MAX_SEGMENTS, ManifestBuf, ProgramAbi, RelocationKind, RuneMode, SegmentPerms,
};
use halos_abi::{FRAME_SIZE, FrameHeader, MAX_REGIONS, ResourceBudget, StartRecord};

/// Architectural page size as `u64` (4 KiB).
const PAGE_SIZE: u64 = FRAME_SIZE as u64;

/// Lowest legal user-space virtual address (null page `[0, FRAME_SIZE)` is forbidden).
pub const USER_VA_MIN: u64 = PAGE_SIZE;

/// Exclusive upper bound of per-process persistent user-space virtual addresses
/// (`0x0000_7F80_0000_0000`, `PML4[0..255]`; reserves `PML4[255]` for Option B
/// `CorePollStack` and leaves the top canonical page unmapped as CVE-2012-0217 guard).
pub const USER_SPACE_VA_LIMIT: u64 = halos_abi::USER_VA_LIMIT;

/// Alias for [`USER_SPACE_VA_LIMIT`].
pub const USER_VA_MAX: u64 = USER_SPACE_VA_LIMIT;

/// Default policy ceiling on per-process synthesized `HEAP`/arena size (16 MiB).
pub const DEFAULT_MAX_ARENA_BYTES: u64 = 16 * 1024 * 1024;

/// Default policy ceiling on per-process stack size for stackful arms (1 MiB).
pub const DEFAULT_MAX_STACK_BYTES: u64 = 1024 * 1024;

/// Sentinel-Core host bounds governing manifest acceptance (`SENTINEL-SPEC §5.4`).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct CorePolicyBounds {
    /// Maximum permitted `ResourceBudget.arena_bytes`.
    pub max_arena_bytes: u64,
    /// Maximum permitted process stack size for stackful arms.
    pub max_stack_bytes: u64,
    /// Whether the far-forward `ProgramAbi::SystemVAmd64` arm is permitted.
    /// Defaults to `false`.
    pub allow_systemv_amd64: bool,
}

impl CorePolicyBounds {
    /// Normative HALOS v0.6.0 default bounds (`allow_systemv_amd64: false`).
    #[inline]
    pub const fn v0_6_default() -> Self {
        Self {
            max_arena_bytes: DEFAULT_MAX_ARENA_BYTES,
            max_stack_bytes: DEFAULT_MAX_STACK_BYTES,
            allow_systemv_amd64: false,
        }
    }

    /// Backwards-compatible alias for [`Self::v0_6_default`].
    #[inline]
    pub const fn v0_5_default() -> Self {
        Self::v0_6_default()
    }
}

impl Default for CorePolicyBounds {
    #[inline]
    fn default() -> Self {
        Self::v0_6_default()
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
    /// `manifest.load_bias` is not aligned to [`FRAME_SIZE`].
    UnalignedLoadBias { load_bias: u64 },
    /// `segments.len() + synthesized_regions` exceeds `min(MAX_REGIONS, budget.max_regions)`.
    RegionLimitExceeded { required: usize, limit: usize },
    /// Segment has `mem_size == 0`.
    ZeroMemSizeSegment { index: usize },
    /// Segment violates `mem_size >= file_size`.
    FileSizeExceedsMemSize { index: usize },
    /// Segment `source_offset + file_size` overflows `u64`.
    SourceRangeOverflow { index: usize },
    /// Segment `virt_addr + load_bias + mem_size` or page-ceiling alignment overflows `u64`.
    SegmentAddressOverflow { index: usize },
    /// Segment maps into the forbidden null page `[0, FRAME_SIZE)`.
    NullPageMapping { index: usize },
    /// Segment maps at or above [`USER_SPACE_VA_LIMIT`] (`0x0000_7F80_0000_0000`).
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
    /// `PT_TLS` template present on a stackless image (`SENTINEL-SPEC §5.4`, `QA-005`).
    TlsForbiddenInStackless,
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
    /// Relocation target `[at_virt_addr, at_virt_addr + 8)` does not lie wholly
    /// within a single `SegmentPerms::ReadWrite` or `SegmentPerms::RelRo` segment
    /// (`NO-TEXT-RELOC-EVER`, `SENTINEL-SPEC §5.4`).
    TextRelocationForbidden { index: usize },
    /// `manifest.entry_point + manifest.load_bias` overflows `u64`.
    EntryPointOverflow,
    /// Relocation `base + addend` overflows or underflows `u64` (1:1 parity with Ring-0 `constructor.rs`).
    RelocationOverflow { index: usize },
}

/// Number of constructor-synthesized regions required for the given ABI and TLS presence.
#[inline]
pub const fn synthesized_region_count(abi: ProgramAbi, has_tls: bool) -> usize {
    abi.synthesized_region_count(has_tls)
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
/// before Sentinel-Core authorizes `ConstructAddressSpace` (`SENTINEL-SPEC §5.4`).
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
    if !manifest.load_bias.is_multiple_of(PAGE_SIZE) {
        return Err(ValidationError::UnalignedLoadBias {
            load_bias: manifest.load_bias,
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

    // 4. Reject PT_TLS on stackless images fail-closed (`SENTINEL-SPEC §5.4`, `QA-005`).
    if manifest.abi.is_stackless() && manifest.tls.is_some() {
        return Err(ValidationError::TlsForbiddenInStackless);
    }

    // 5. Region-table capacity check (mapped segments + constructor-synthesized regions).
    let synthesized = manifest.abi.synthesized_region_count(manifest.tls.is_some());
    let region_limit = MAX_REGIONS.min(budget.max_regions as usize);
    let required_regions = segments.len().saturating_add(synthesized);
    if required_regions > region_limit {
        return Err(ValidationError::RegionLimitExceeded {
            required: required_regions,
            limit: region_limit,
        });
    }

    // 6. Per-segment validation + page-aligned overlap detection (overflow-proof).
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

        let eff_start = seg
            .virt_addr
            .checked_add(manifest.load_bias)
            .ok_or(ValidationError::SegmentAddressOverflow { index: idx })?;
        let eff_end = eff_start
            .checked_add(seg.mem_size)
            .ok_or(ValidationError::SegmentAddressOverflow { index: idx })?;
        // Also ensure unbiased `seg.virt_addr + seg.mem_size` does not overflow.
        if seg.virt_addr.checked_add(seg.mem_size).is_none() {
            return Err(ValidationError::SegmentAddressOverflow { index: idx });
        }
        let page_start = page_floor(eff_start);
        let page_end =
            page_ceil(eff_end).ok_or(ValidationError::SegmentAddressOverflow { index: idx })?;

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

    // 7. Entry point must be non-zero, not overflow with `load_bias`, and lie
    //    within a ReadExecute segment's initialized `file_size` range (1:1 parity with Ring 0).
    if manifest.entry_point == 0 {
        return Err(ValidationError::ZeroEntryPoint);
    }
    let biased_entry = manifest
        .entry_point
        .checked_add(manifest.load_bias)
        .ok_or(ValidationError::EntryPointOverflow)?;
    let entry_valid = segments.iter().any(|seg| {
        if seg.perms != SegmentPerms::ReadExecute || seg.file_size == 0 {
            return false;
        }
        let Some(seg_va) = seg.virt_addr.checked_add(manifest.load_bias) else {
            return false;
        };
        biased_entry >= seg_va && (biased_entry - seg_va) < seg.file_size
    });
    if !entry_valid {
        return Err(ValidationError::EntryPointNotInExecutableFileRange {
            entry_point: manifest.entry_point,
        });
    }

    // 8. ABI-specific validation rules.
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

    // 9. Normative `NO-TEXT-RELOC-EVER` (`SENTINEL-SPEC §5.4`):
    //    Every relocation's full biased 8-byte span `[biased_at, biased_at + 8)`
    //    MUST lie wholly within a SINGLE `ReadWrite` or `RelRo` segment, AND
    //    its wide `i128` `base + addend` value must fit in `u64` (1:1 parity with Ring 0).
    for (idx, reloc) in relocations.iter().enumerate() {
        let biased_at = reloc
            .at_virt_addr
            .checked_add(manifest.load_bias)
            .ok_or(ValidationError::TextRelocationForbidden { index: idx })?;
        let reloc_end = biased_at
            .checked_add(8)
            .ok_or(ValidationError::TextRelocationForbidden { index: idx })?;
        let in_relocatable_segment = segments.iter().any(|seg| {
            let Some(seg_va) = seg.virt_addr.checked_add(manifest.load_bias) else {
                return false;
            };
            let Some(seg_end) = seg_va.checked_add(seg.mem_size) else {
                return false;
            };
            seg.perms.permits_relocation() && biased_at >= seg_va && reloc_end <= seg_end
        });
        if !in_relocatable_segment {
            return Err(ValidationError::TextRelocationForbidden { index: idx });
        }
        let base: u64 = match reloc.kind {
            RelocationKind::Absolute64 => 0,
            RelocationKind::Relative64 => manifest.load_bias,
        };
        let wide = i128::from(base) + i128::from(reloc.addend);
        if u64::try_from(wide).is_err() {
            return Err(ValidationError::RelocationOverflow { index: idx });
        }
    }

    Ok(())
}
