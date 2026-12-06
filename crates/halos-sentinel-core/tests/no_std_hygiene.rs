//! `#![no_std]` + `#![forbid(unsafe_code)]` hygiene, manifest validation matrix,
//! and full end-to-end Sentinel-Core lifecycle walkthrough tests.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::size_of;

use halos_abi::privileged::{
    ActivateProcess, BerthCommand, ConstructAddressSpace, CreateProcess, DestroyProcess,
    ImageParsed, KernelCommand, MAX_RELOCATIONS, MAX_SEGMENTS, ManifestBuf, ParseImage, ProgramAbi,
    Relocation, RelocationKind, RuneMode, Segment, SegmentPerms, StackRequest, TlsTemplate,
};
use halos_abi::{
    Capability, DomainId, EndpointId, Epoch, FRAME_SIZE, FaultKind, FaultNotification, FrameHeader,
    KernelEvent, LifecycleState, MAX_REGIONS, ProcessId, ProposeRestart, ProposeTeardown,
    ResourceBudget, StartRecord, TopologyRequest,
};
use halos_sentinel_core::{
    CoreAction, CoreController, CoreFactEvent, CorePolicyBounds, MAX_DOMAINS, MAX_EDGES,
    MAX_GROUP_MEMBERS, MAX_GROUPS, MAX_NODES, USER_VA_MAX, USER_VA_MIN, ValidationError,
    synthesized_region_count, validate_manifest,
};

fn default_budget() -> ResourceBudget {
    ResourceBudget {
        arena_bytes: 64 * 1024,
        stack_bytes: 64 * 1024,
        max_regions: MAX_REGIONS as u32,
    }
}

fn valid_stackless_manifest(pid: ProcessId, epoch: Epoch, abi: ProgramAbi) -> ManifestBuf {
    let mut m = ManifestBuf::new(pid, epoch, abi, 0x0040_1000);
    m.push_segment(Segment {
        virt_addr: 0x0040_1000,
        file_size: 0x1000,
        mem_size: 0x1000,
        source_offset: 0x1000,
        perms: SegmentPerms::ReadExecute,
    })
    .unwrap();
    m.push_segment(Segment {
        virt_addr: 0x0040_2000,
        file_size: 0x200,
        mem_size: 0x1000,
        source_offset: 0x2000,
        perms: SegmentPerms::ReadWrite,
    })
    .unwrap();
    m.push_relocation(Relocation {
        at_virt_addr: 0x0040_2010,
        kind: RelocationKind::Relative64,
        addend: 0x40,
    })
    .unwrap();
    m
}

fn valid_stackful_manifest(pid: ProcessId, epoch: Epoch, abi: ProgramAbi) -> ManifestBuf {
    let mut m = valid_stackless_manifest(pid, epoch, abi);
    m.stack = StackRequest { size: 16 * 1024 };
    m.tls = Some(TlsTemplate {
        source_offset: 0x3000,
        file_size: 64,
        mem_size: 128,
        align: 16,
    });
    m
}

#[test]
fn no_std_hygiene_and_normative_constants() {
    assert_eq!(MAX_NODES, 64);
    assert_eq!(MAX_EDGES, 128);
    assert_eq!(MAX_GROUPS, 32);
    assert_eq!(MAX_DOMAINS, 16);
    assert_eq!(MAX_GROUP_MEMBERS, 32);
    assert_eq!(USER_VA_MIN, FRAME_SIZE as u64);
    assert_eq!(USER_VA_MAX, 0x0000_7FFF_FFFF_F000);

    let bounds = CorePolicyBounds::default();
    assert!(!bounds.allow_systemv_amd64);
    assert!(bounds.max_arena_bytes > 0);
    assert!(bounds.max_stack_bytes > 0);

    assert_eq!(
        synthesized_region_count(
            ProgramAbi::HalosNative {
                root_frame_size: 64,
                initial_state: 0,
            },
            false,
        ),
        1
    );
    assert_eq!(
        synthesized_region_count(
            ProgramAbi::HalosRune(RuneMode::Stackless {
                root_frame_size: 64,
                initial_state: 0,
            }),
            true,
        ),
        1
    );
    assert_eq!(
        synthesized_region_count(ProgramAbi::HalosRune(RuneMode::Stackful), false),
        3
    );
    assert_eq!(
        synthesized_region_count(ProgramAbi::HalosRune(RuneMode::Stackful), true),
        4
    );
}

#[test]
fn full_lifecycle_walkthrough_verifies_invariants_at_every_step() {
    let mut ctrl = CoreController::with_default_policy();
    let domain = DomainId(1);
    let ep = EndpointId(10);
    let image_cap = Capability(0xAABB_CCDD);
    let init_caps = [Capability(0x11), Capability(0x22)];
    let install_caps = [Capability(0x33)];
    let install_eps = [ep];
    let budget = default_budget();

    // Setup domain
    ctrl.topology_mut().create_domain(domain, false).unwrap();
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // 1. StartProgram -> CreateProcess (Loading)
    let (pid, epoch0, create_cmd) = ctrl
        .begin_start_program(domain, budget, ep, &init_caps)
        .unwrap();
    assert_eq!(epoch0, Epoch::INITIAL);
    match create_cmd {
        KernelCommand::CreateProcess(cp) => {
            assert_eq!(cp.pid, pid);
            assert_eq!(cp.epoch, epoch0);
            assert_eq!(cp.initial_caps(), &init_caps);
        }
        other => panic!("expected CreateProcess, got {other:?}"),
    }
    assert_eq!(
        ctrl.topology().get_node(pid).unwrap().state,
        LifecycleState::Loading
    );
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // 2. Dispatch ParseImage (Loading -> Parsing)
    let parse_cmd = ctrl.dispatch_parse_image(pid, epoch0, image_cap).unwrap();
    assert_eq!(
        parse_cmd,
        BerthCommand::ParseImage(ParseImage {
            pid,
            epoch: epoch0,
            elf_image: image_cap,
        })
    );
    assert_eq!(
        ctrl.topology().get_node(pid).unwrap().state,
        LifecycleState::Parsing
    );
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // 3. Berth ImageParsed -> validate_manifest -> ConstructAddressSpace (Parsing -> Validated)
    let manifest0 = valid_stackless_manifest(
        pid,
        epoch0,
        ProgramAbi::HalosNative {
            root_frame_size: 256,
            initial_state: 0,
        },
    );
    let parsed = ImageParsed {
        pid,
        epoch: epoch0,
        manifest: manifest0,
    };
    let construct_cmd = ctrl
        .on_berth_image_parsed(&parsed, &install_caps, &install_eps)
        .unwrap();
    match construct_cmd {
        KernelCommand::ConstructAddressSpace(ConstructAddressSpace {
            pid: c_pid,
            epoch: c_epoch,
            manifest: c_manifest,
            budget: c_budget,
            ..
        }) => {
            assert_eq!(c_pid, pid);
            assert_eq!(c_epoch, epoch0);
            assert_eq!(c_manifest, manifest0);
            assert_eq!(c_budget, budget);
        }
        other => panic!("expected ConstructAddressSpace, got {other:?}"),
    }
    assert_eq!(
        ctrl.topology().get_node(pid).unwrap().state,
        LifecycleState::Validated
    );
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // 4. Construct committed -> ActivateProcess (Validated -> Constructed -> Active)
    let activate_cmd = ctrl.on_construct_committed(pid, epoch0).unwrap();
    assert_eq!(
        activate_cmd,
        KernelCommand::ActivateProcess(ActivateProcess {
            pid,
            epoch: epoch0,
            entry_endpoint: ep,
        })
    );
    assert_eq!(
        ctrl.topology().get_node(pid).unwrap().state,
        LifecycleState::Active
    );
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // 5. Scheduler admits process -> Running (Active -> Running)
    let running_fact = ctrl.on_process_running(pid, epoch0).unwrap();
    assert_eq!(
        running_fact,
        CoreFactEvent::ProcessRunning {
            pid,
            epoch: epoch0,
            domain,
        }
    );
    assert_eq!(
        ctrl.topology().get_node(pid).unwrap().state,
        LifecycleState::Running
    );
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // 6. Kernel FaultNotification -> Crashed (Running -> Crashed)
    let fault_fact = ctrl
        .on_kernel_event(&KernelEvent::Fault(FaultNotification {
            pid,
            epoch: epoch0,
            fault: FaultKind::PageFault,
            instruction_pointer: 0x0040_1042,
            timestamp: 12_345,
        }))
        .unwrap();
    assert_eq!(
        fault_fact,
        CoreFactEvent::ProcessFaulted {
            pid,
            epoch: epoch0,
            domain,
            group: None,
            fault: FaultKind::PageFault,
            instruction_pointer: 0x0040_1042,
            timestamp: 12_345,
        }
    );
    assert_eq!(
        ctrl.topology().get_node(pid).unwrap().state,
        LifecycleState::Crashed
    );
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // 7. Logic ProposeRestart -> Restarting under fresh epoch1
    let restart_action = ctrl
        .handle_topology_request(&TopologyRequest::ProposeRestart(ProposeRestart {
            target: pid,
            reason_hint: 7,
        }))
        .unwrap();
    let epoch1 = epoch0.checked_next().unwrap();
    assert_eq!(
        restart_action,
        CoreAction::RestartProcess {
            pid,
            old_epoch: epoch0,
            new_epoch: epoch1,
            destroy_old: KernelCommand::DestroyProcess(DestroyProcess { pid, epoch: epoch0 }),
            create_new: KernelCommand::CreateProcess(CreateProcess::new(pid, epoch1)),
        }
    );
    let node_after_restart = ctrl.topology().get_node(pid).unwrap();
    assert_eq!(node_after_restart.state, LifecycleState::Restarting);
    assert_eq!(node_after_restart.epoch, epoch1);
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // 8. Reconstruct under epoch1 -> ConstructAddressSpace
    let manifest1 = valid_stackless_manifest(
        pid,
        epoch1,
        ProgramAbi::HalosNative {
            root_frame_size: 256,
            initial_state: 0,
        },
    );
    let recon_cmd = ctrl
        .begin_reconstruct(pid, epoch1, &manifest1, &install_caps, &install_eps)
        .unwrap();
    assert!(matches!(
        recon_cmd,
        KernelCommand::ConstructAddressSpace(ConstructAddressSpace { epoch, .. }) if epoch == epoch1
    ));
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // 9. Construct committed -> ActivateProcess (Restarting -> Constructed -> Active)
    let reactivate_cmd = ctrl.on_construct_committed(pid, epoch1).unwrap();
    assert_eq!(
        reactivate_cmd,
        KernelCommand::ActivateProcess(ActivateProcess {
            pid,
            epoch: epoch1,
            entry_endpoint: ep,
        })
    );
    assert_eq!(
        ctrl.topology().get_node(pid).unwrap().state,
        LifecycleState::Active
    );
    assert_eq!(ctrl.verify_invariants(), Ok(()));

    // 10. Logic ProposeTeardown -> DestroyProcess -> Dead
    let teardown_action = ctrl
        .handle_topology_request(&TopologyRequest::ProposeTeardown(ProposeTeardown {
            target: pid,
            reason_hint: 99,
        }))
        .unwrap();
    assert_eq!(
        teardown_action,
        CoreAction::TeardownProcess {
            pid,
            epoch: epoch1,
            destroy: KernelCommand::DestroyProcess(DestroyProcess { pid, epoch: epoch1 }),
        }
    );
    assert_eq!(
        ctrl.topology().get_node(pid).unwrap().state,
        LifecycleState::Dead
    );
    assert_eq!(ctrl.verify_invariants(), Ok(()));
}

#[test]
fn manifest_validator_accepts_all_v0_5_active_arms_and_opt_in_sysv() {
    let bounds = CorePolicyBounds::default();
    let budget = default_budget();

    // HalosNative (stackless)
    let native = valid_stackless_manifest(
        ProcessId(1),
        Epoch::INITIAL,
        ProgramAbi::HalosNative {
            root_frame_size: size_of::<FrameHeader>() as u32,
            initial_state: 0,
        },
    );
    assert_eq!(validate_manifest(&native, &budget, &bounds), Ok(()));

    // HalosRune(Stackless)
    let rune_stackless = valid_stackless_manifest(
        ProcessId(2),
        Epoch::INITIAL,
        ProgramAbi::HalosRune(RuneMode::Stackless {
            root_frame_size: 512,
            initial_state: 0,
        }),
    );
    assert_eq!(validate_manifest(&rune_stackless, &budget, &bounds), Ok(()));

    // HalosRune(Stackful) with TLS
    let rune_stackful = valid_stackful_manifest(
        ProcessId(3),
        Epoch::INITIAL,
        ProgramAbi::HalosRune(RuneMode::Stackful),
    );
    assert_eq!(validate_manifest(&rune_stackful, &budget, &bounds), Ok(()));

    // SystemVAmd64 rejected by default, accepted when explicitly opted in
    let sysv = valid_stackful_manifest(ProcessId(4), Epoch::INITIAL, ProgramAbi::SystemVAmd64);
    assert_eq!(
        validate_manifest(&sysv, &budget, &bounds),
        Err(ValidationError::DormantAbiRejected(ProgramAbi::SystemVAmd64))
    );
    let sysv_bounds = CorePolicyBounds {
        allow_systemv_amd64: true,
        ..bounds
    };
    assert_eq!(validate_manifest(&sysv, &budget, &sysv_bounds), Ok(()));
}

#[test]
fn manifest_validator_rejection_matrix() {
    let bounds = CorePolicyBounds::default();
    let budget = default_budget();
    let base_abi = ProgramAbi::HalosNative {
        root_frame_size: 256,
        initial_state: 0,
    };

    // 1. Oversized root_frame_size (> arena_bytes - StartRecord)
    let m_huge_frame = valid_stackless_manifest(
        ProcessId(1),
        Epoch::INITIAL,
        ProgramAbi::HalosNative {
            root_frame_size: (budget.arena_bytes as u32) - (size_of::<StartRecord>() as u32) + 1,
            initial_state: 0,
        },
    );
    assert!(matches!(
        validate_manifest(&m_huge_frame, &budget, &bounds),
        Err(ValidationError::RootFrameExceedsArena { .. })
    ));

    // 2. Undersized root_frame_size (< FrameHeader)
    let m_tiny_frame = valid_stackless_manifest(
        ProcessId(1),
        Epoch::INITIAL,
        ProgramAbi::HalosRune(RuneMode::Stackless {
            root_frame_size: (size_of::<FrameHeader>() as u32) - 1,
            initial_state: 0,
        }),
    );
    assert!(matches!(
        validate_manifest(&m_tiny_frame, &budget, &bounds),
        Err(ValidationError::RootFrameTooSmall { .. })
    ));

    // 3. Dormant SystemVAmd64 rejected by default
    let m_sysv = valid_stackful_manifest(ProcessId(1), Epoch::INITIAL, ProgramAbi::SystemVAmd64);
    assert_eq!(
        validate_manifest(&m_sysv, &budget, &bounds),
        Err(ValidationError::DormantAbiRejected(ProgramAbi::SystemVAmd64))
    );

    // 4. Entry point in BSS (inside mem_size but >= file_size of ReadExecute segment)
    let mut m_bss_entry = ManifestBuf::new(ProcessId(1), Epoch::INITIAL, base_abi, 0x0040_1800);
    m_bss_entry
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 0x800,
            mem_size: 0x1000,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_bss_entry, &budget, &bounds),
        Err(ValidationError::EntryPointNotInExecutableFileRange {
            entry_point: 0x0040_1800
        })
    );

    // 5. Entry point zero or in ReadWrite segment
    let mut m_zero_entry = valid_stackless_manifest(ProcessId(1), Epoch::INITIAL, base_abi);
    m_zero_entry.entry_point = 0;
    assert_eq!(
        validate_manifest(&m_zero_entry, &budget, &bounds),
        Err(ValidationError::ZeroEntryPoint)
    );
    let mut m_rw_entry = valid_stackless_manifest(ProcessId(1), Epoch::INITIAL, base_abi);
    m_rw_entry.entry_point = 0x0040_2000;
    assert!(matches!(
        validate_manifest(&m_rw_entry, &budget, &bounds),
        Err(ValidationError::EntryPointNotInExecutableFileRange { .. })
    ));

    // 6. Page-aligned overlap detection (segments disjoint in bytes but share 4 KiB page)
    let mut m_page_overlap = ManifestBuf::new(ProcessId(1), Epoch::INITIAL, base_abi, 0x0040_1000);
    m_page_overlap
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 0x200,
            mem_size: 0x200,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    m_page_overlap
        .push_segment(Segment {
            virt_addr: 0x0040_1400, // same 4 KiB page [0x40_1000, 0x40_2000)
            file_size: 0x200,
            mem_size: 0x200,
            source_offset: 0x200,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_page_overlap, &budget, &bounds),
        Err(ValidationError::OverlappingSegments {
            first: 0,
            second: 1,
        })
    );

    // 7. max_regions overflow (both budget > MAX_REGIONS and segments + synthesized > budget)
    let valid = valid_stackless_manifest(ProcessId(1), Epoch::INITIAL, base_abi);
    let over_sys_budget = ResourceBudget {
        max_regions: (MAX_REGIONS as u32) + 1,
        ..budget
    };
    assert_eq!(
        validate_manifest(&valid, &over_sys_budget, &bounds),
        Err(ValidationError::BudgetMaxRegionsExceedsSystem {
            requested: (MAX_REGIONS as u32) + 1,
            system_max: MAX_REGIONS as u32,
        })
    );

    // 2 segments + 1 synthesized HEAP = 3 regions required > budget.max_regions(2)
    let tight_budget = ResourceBudget {
        max_regions: 2,
        ..budget
    };
    assert_eq!(
        validate_manifest(&valid, &tight_budget, &bounds),
        Err(ValidationError::RegionLimitExceeded {
            required: 3,
            limit: 2,
        })
    );

    // 8. stack.size > budget.stack_bytes and stack.size > bounds.max_stack_bytes and stack.size == 0
    let mut m_big_stack = valid_stackful_manifest(
        ProcessId(1),
        Epoch::INITIAL,
        ProgramAbi::HalosRune(RuneMode::Stackful),
    );
    m_big_stack.stack.size = budget.stack_bytes + 4096;
    assert!(matches!(
        validate_manifest(&m_big_stack, &budget, &bounds),
        Err(ValidationError::StackSizeExceedsBounds { .. })
    ));

    let mut m_zero_stack = valid_stackful_manifest(
        ProcessId(1),
        Epoch::INITIAL,
        ProgramAbi::HalosRune(RuneMode::Stackful),
    );
    m_zero_stack.stack.size = 0;
    assert_eq!(
        validate_manifest(&m_zero_stack, &budget, &bounds),
        Err(ValidationError::ZeroStackSize)
    );

    // 9. Null page & kernel-half VA rejection + overflow-proof page_ceil
    let mut m_null = ManifestBuf::new(ProcessId(1), Epoch::INITIAL, base_abi, 0x0000_0100);
    m_null
        .push_segment(Segment {
            virt_addr: 0x0000_0100,
            file_size: 0x100,
            mem_size: 0x100,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_null, &budget, &bounds),
        Err(ValidationError::NullPageMapping { index: 0 })
    );

    let mut m_kernel = ManifestBuf::new(
        ProcessId(1),
        Epoch::INITIAL,
        base_abi,
        0x0000_8000_0000_0000,
    );
    m_kernel
        .push_segment(Segment {
            virt_addr: 0x0000_8000_0000_0000,
            file_size: 0x1000,
            mem_size: 0x1000,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_kernel, &budget, &bounds),
        Err(ValidationError::KernelSpaceMapping { index: 0 })
    );

    let mut m_overflow = ManifestBuf::new(ProcessId(1), Epoch::INITIAL, base_abi, 0x0040_1000);
    m_overflow
        .push_segment(Segment {
            virt_addr: u64::MAX - 16,
            file_size: 0,
            mem_size: 16,
            source_offset: 0,
            perms: SegmentPerms::ReadWrite,
        })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_overflow, &budget, &bounds),
        Err(ValidationError::SegmentAddressOverflow { index: 0 })
    );

    // 10. file_size > mem_size, empty segment, empty manifest, count overflow
    let mut m_bad_fs = ManifestBuf::new(ProcessId(1), Epoch::INITIAL, base_abi, 0x0040_1000);
    m_bad_fs
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 0x2000,
            mem_size: 0x1000,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_bad_fs, &budget, &bounds),
        Err(ValidationError::FileSizeExceedsMemSize { index: 0 })
    );

    let mut m_zero_mem = ManifestBuf::new(ProcessId(1), Epoch::INITIAL, base_abi, 0x0040_1000);
    m_zero_mem
        .push_segment(Segment {
            virt_addr: 0x0040_1000,
            file_size: 0,
            mem_size: 0,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_zero_mem, &budget, &bounds),
        Err(ValidationError::ZeroMemSizeSegment { index: 0 })
    );

    let m_empty = ManifestBuf::new(ProcessId(1), Epoch::INITIAL, base_abi, 0x0040_1000);
    assert_eq!(
        validate_manifest(&m_empty, &budget, &bounds),
        Err(ValidationError::EmptyManifestSegments)
    );

    let mut m_seg_overflow = valid;
    m_seg_overflow.segment_count = (MAX_SEGMENTS as u32) + 1;
    assert_eq!(
        validate_manifest(&m_seg_overflow, &budget, &bounds),
        Err(ValidationError::SegmentCountOverflow)
    );

    let mut m_reloc_overflow = valid;
    m_reloc_overflow.relocation_count = (MAX_RELOCATIONS as u32) + 1;
    assert_eq!(
        validate_manifest(&m_reloc_overflow, &budget, &bounds),
        Err(ValidationError::RelocationCountOverflow)
    );

    // 11. TLS validation (file_size > mem_size, non-power-of-two align)
    let mut m_bad_tls_size = valid_stackful_manifest(
        ProcessId(1),
        Epoch::INITIAL,
        ProgramAbi::HalosRune(RuneMode::Stackful),
    );
    m_bad_tls_size.tls = Some(TlsTemplate {
        source_offset: 0,
        file_size: 128,
        mem_size: 64,
        align: 16,
    });
    assert_eq!(
        validate_manifest(&m_bad_tls_size, &budget, &bounds),
        Err(ValidationError::TlsFileSizeExceedsMemSize)
    );

    let mut m_bad_tls_align = valid_stackful_manifest(
        ProcessId(1),
        Epoch::INITIAL,
        ProgramAbi::HalosRune(RuneMode::Stackful),
    );
    m_bad_tls_align.tls = Some(TlsTemplate {
        source_offset: 0,
        file_size: 32,
        mem_size: 64,
        align: 6,
    });
    assert_eq!(
        validate_manifest(&m_bad_tls_align, &budget, &bounds),
        Err(ValidationError::InvalidTlsAlignment { align: 6 })
    );

    // 12. Relocation out-of-bounds (straddling segment end & u64 overflow)
    let mut m_bad_reloc = valid_stackless_manifest(ProcessId(1), Epoch::INITIAL, base_abi);
    m_bad_reloc.relocation_count = 0;
    m_bad_reloc
        .push_relocation(Relocation {
            at_virt_addr: 0x0040_2FFC, // [0x40_2FFC, 0x40_3004) extends past 0x40_3000
            kind: RelocationKind::Absolute64,
            addend: 0,
        })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_bad_reloc, &budget, &bounds),
        Err(ValidationError::RelocationOutOfBounds { index: 0 })
    );

    let mut m_overflow_reloc = valid_stackless_manifest(ProcessId(1), Epoch::INITIAL, base_abi);
    m_overflow_reloc.relocation_count = 0;
    m_overflow_reloc
        .push_relocation(Relocation {
            at_virt_addr: u64::MAX - 3,
            kind: RelocationKind::Absolute64,
            addend: 0,
        })
        .unwrap();
    assert_eq!(
        validate_manifest(&m_overflow_reloc, &budget, &bounds),
        Err(ValidationError::RelocationOutOfBounds { index: 0 })
    );

    // 13. Arena budget zero or exceeding policy ceiling
    let zero_arena = ResourceBudget {
        arena_bytes: 0,
        ..budget
    };
    assert!(matches!(
        validate_manifest(&valid, &zero_arena, &bounds),
        Err(ValidationError::ArenaBudgetOutOfBounds { .. })
    ));
    let huge_arena = ResourceBudget {
        arena_bytes: bounds.max_arena_bytes + 1,
        ..budget
    };
    assert!(matches!(
        validate_manifest(&valid, &huge_arena, &bounds),
        Err(ValidationError::ArenaBudgetOutOfBounds { .. })
    ));
}
