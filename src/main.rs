#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]
#![feature(custom_test_frameworks)]
#![test_runner(crate::test_runner)]
#![reexport_test_harness_main = "test_main"]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

pub mod arch;
pub mod boot;
pub mod kernel;
mod serial;

use boot::boot_info::BootInfo;
#[cfg(test)]
use boot::pvh_info::HVM_MEMMAP_TYPE_RAM;
use boot::pvh_info::PvhBootInfo;

/// Physical address of Xen PVH `HvmStartInfo`, published with `Release` in `pvh_rust_entry`.
static PVH_START_INFO_PHYS: AtomicU64 = AtomicU64::new(0);

/// Returns the validated Xen PVH boot info passed in EBX at direct-boot entry.
pub fn pvh_boot_info() -> Option<PvhBootInfo> {
    let phys = PVH_START_INFO_PHYS.load(Ordering::Acquire);
    if phys == 0 {
        return None;
    }
    unsafe { PvhBootInfo::from_phys_addr(phys).ok() }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial::serial_panic_write(format_args!("[PANIC] {}\n", info));
    exit_qemu(QemuExitCode::Failed);
    x86_64::instructions::interrupts::disable();
    loop {
        x86_64::instructions::hlt();
    }
}

/// 64-bit Rust entry point reached from `_pvh_start32 -> _pvh_start64` (Xen HVM/PVH Direct Boot ABI).
#[unsafe(no_mangle)]
pub extern "C" fn pvh_rust_entry(start_info_phys: u64) -> ! {
    serial::init();
    PVH_START_INFO_PHYS.store(start_info_phys, Ordering::Release);

    serial_println!("HALOS x86_64 booting via Xen PVH direct boot ABI...");
    match pvh_boot_info() {
        Some(info) => {
            let boot_info = BootInfo::from_pvh(&info, start_info_phys);
            serial_println!(
                "BootInfo OK (pvh_v={}, usable_regions={}, usable_ram={} MiB, rsdp={:#x?}, frame_size={} B)",
                info.version(),
                boot_info.usable_regions().len(),
                boot_info.total_usable_ram / (1024 * 1024),
                boot_info.rsdp_paddr,
                halos_rt::FRAME_SIZE,
            );
            let (hw, _phys_alloc) = arch::init(&boot_info);
            serial_println!(
                "x86_64 HW bring-up OK (CR3={:#x}, NXE+WP+SCE+GDT+TSS+IDT active, entropy={:?}, phys_free={}/{} frames)",
                hw.boot_cr3_phys,
                hw.entropy_source,
                hw.free_phys_frames,
                hw.total_phys_frames,
            );
        }
        None => {
            serial_println!("ERROR: invalid or missing PVH hvm_start_info at {:#x}", start_info_phys);
            exit_qemu(QemuExitCode::Failed);
        }
    }

    #[cfg(test)]
    test_main();

    serial_println!("HALOS PVH kernel boot complete; halting.");
    exit_qemu(QemuExitCode::Success);
    loop {
        x86_64::instructions::hlt();
    }
}

#[cfg(test)]
pub fn test_runner(tests: &[&dyn Fn()]) {
    serial_println!("Running {} bare-metal PVH kernel tests", tests.len());
    for test in tests {
        test();
    }
    serial_println!("All {} bare-metal PVH tests passed; exiting QEMU.", tests.len());
    exit_qemu(QemuExitCode::Success);
}

#[test_case]
fn trivial_assertion() {
    serial_print!("trivial_assertion... ");
    assert_eq!(core::hint::black_box(1) + 1, 2);
    serial_println!("[ok]");
}

#[test_case]
fn pvh_start_info_and_memmap_valid() {
    serial_print!("pvh_start_info_and_memmap_valid... ");
    let info = pvh_boot_info().expect("PVH hvm_start_info must be valid");
    assert!(info.version() >= 1, "PVH ABI version must be >= 1");
    let entries = info.memmap();
    assert!(!entries.is_empty(), "PVH memmap must contain entries");
    let ram_regions = entries.iter().filter(|e| e.entry_type == HVM_MEMMAP_TYPE_RAM).count();
    assert!(ram_regions > 0, "PVH memmap must advertise usable RAM");
    let boot = BootInfo::from_pvh(&info, PVH_START_INFO_PHYS.load(Ordering::Acquire));
    assert!(boot.total_usable_ram >= 64 * 1024 * 1024);
    serial_println!("[ok] ({} RAM regions, {} MiB)", ram_regions, boot.total_usable_ram / (1024 * 1024));
}

#[test_case]
fn halos_rt_frame_allocator_and_arena_in_pvh_guest() {
    use core::alloc::Layout;
    use core::sync::atomic::{AtomicU64, AtomicUsize};
    use halos_rt::{FrameAllocator, ProcessArena};

    serial_print!("halos_rt_frame_allocator_and_arena_in_pvh_guest... ");
    static BITMAP: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];
    let alloc = FrameAllocator::new(&BITMAP, 100, &HINTS);
    let f0 = alloc.alloc_frame_from(0).expect("frame 0");
    let f1 = alloc.alloc_frame_from(0).expect("frame 1");
    assert_ne!(f0, f1);
    alloc.free_frame(f0);
    let f_reuse = alloc.alloc_frame_from(0).expect("reused frame");
    assert_eq!(f_reuse, f0);

    let mut backing = [0u8; 256];
    let arena = ProcessArena::new(backing.as_mut_ptr(), backing.len());
    let p1 = arena.alloc_raw(Layout::from_size_align(32, 16).unwrap());
    let p2 = arena.alloc_raw(Layout::from_size_align(32, 16).unwrap());
    assert!(!p1.is_null() && !p2.is_null() && p1 != p2);
    assert_eq!((p1 as usize) % 16, 0);
    assert_eq!((p2 as usize) % 16, 0);
    serial_println!("[ok]");
}

#[test_case]
fn halos_v050_end_to_end_pvh_lifecycle() {
    use core::sync::atomic::{AtomicU64, AtomicUsize};
    use halos_abi::privileged::{ImageParsed, KernelCommand, ManifestBuf, ProgramAbi};
    use halos_abi::wire::{WireCodec, WireReader, WireWriter};
    use halos_abi::{
        DomainId, EndpointId, ExecModel, FaultKind, HALOS_ELF_OSABI, HALOS_NOTE_NAME,
        HALOS_NOTE_TYPE_ABI, LifecycleState, Protection, ResourceBudget, ResumeContext, VirtAddr,
    };
    use halos_berth::{HALOS_NOTE_ABI_TAG_NATIVE, parse_elf64};
    use halos_cap::{CSpace, CapAuthority, CapClass, CapSecret};
    use halos_ipc::{KernelRuntime, ProcessState};
    use halos_mem::{
        ConstructRequest, DEFAULT_SYNTH_VA_BASE, PageMapper, ProcessMemoryTable,
        SoftwarePageMapper, SoftwareRoot, StagedFrame, USER_VA_LIMIT,
        construct_address_space_with_staging,
    };
    use halos_rt::FrameAllocator;
    use halos_sentinel_core::{CoreController, CoreFactEvent, CorePolicyBounds};
    use spin::Mutex;

    serial_print!("halos_v050_end_to_end_pvh_lifecycle... ");

    // Build a minimal valid ELF64 image with `.note.halos` (HalosNative stackless)
    // and one RX PT_LOAD segment in static storage (zero heap, minimal stack).
    // Layout: Ehdr (0..64) | 2 Phdrs (64..176) | Note (176..208) | Code (0x1000..0x1040)
    static ELF_IMG: Mutex<[u8; 0x1040]> = Mutex::new([0u8; 0x1040]);
    static WIRE_BUF: Mutex<[u8; 4096]> = Mutex::new([0u8; 4096]);
    static CORE_CTRL: Mutex<CoreController> =
        Mutex::new(CoreController::new(CorePolicyBounds::v0_5_default()));
    static MAPPER: Mutex<SoftwarePageMapper<16, 32>> = Mutex::new(SoftwarePageMapper::new());
    static MEM_TABLE: Mutex<ProcessMemoryTable<SoftwareRoot<32>, 4>> =
        Mutex::new(ProcessMemoryTable::new());
    static IPC_RT: Mutex<KernelRuntime> = Mutex::new(KernelRuntime::new(CapSecret::new([0; 32])));
    static BITMAP: [AtomicU64; 1] = [AtomicU64::new(0)];
    static HINTS: [AtomicUsize; 1] = [AtomicUsize::new(0)];

    let mut img = ELF_IMG.lock();
    img.fill(0);
    // ELF64 header
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[7] = HALOS_ELF_OSABI;
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    img[24..32].copy_from_slice(&0x0040_0000u64.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    // PHDR 0: PT_LOAD (RX, vaddr 0x0040_0000, offset 0x1000, filesz 0x40, memsz 0x100)
    let p0 = 64;
    img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    img[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    img[p0 + 8..p0 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    img[p0 + 16..p0 + 24].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    img[p0 + 24..p0 + 32].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    img[p0 + 32..p0 + 40].copy_from_slice(&0x40u64.to_le_bytes());
    img[p0 + 40..p0 + 48].copy_from_slice(&0x100u64.to_le_bytes());
    img[p0 + 48..p0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    // PHDR 1: PT_NOTE (offset 176, size 32)
    let p1 = 64 + 56;
    img[p1..p1 + 4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
    img[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes()); // PF_R
    img[p1 + 8..p1 + 16].copy_from_slice(&176u64.to_le_bytes());
    img[p1 + 32..p1 + 40].copy_from_slice(&32u64.to_le_bytes());
    img[p1 + 40..p1 + 48].copy_from_slice(&32u64.to_le_bytes());
    img[p1 + 48..p1 + 56].copy_from_slice(&4u64.to_le_bytes());

    // Note record at 176: namesz=6 ("HALOS\0", padded to 8), descsz=12, type=HALOS_NOTE_TYPE_ABI
    let n = 176;
    img[n..n + 4].copy_from_slice(&(HALOS_NOTE_NAME.len() as u32).to_le_bytes());
    img[n + 4..n + 8].copy_from_slice(&12u32.to_le_bytes());
    img[n + 8..n + 12].copy_from_slice(&HALOS_NOTE_TYPE_ABI.to_le_bytes());
    img[n + 12..n + 18].copy_from_slice(HALOS_NOTE_NAME);
    // Descriptor at n + 20: HalosNative { root_frame_size: 64, initial_state: 0 }
    img[n + 20..n + 24].copy_from_slice(&HALOS_NOTE_ABI_TAG_NATIVE.to_le_bytes());
    img[n + 24..n + 28].copy_from_slice(&64u32.to_le_bytes());
    img[n + 28..n + 32].copy_from_slice(&0u32.to_le_bytes());
    // Executable code byte at file offset 0x1000
    img[0x1000] = 0xC3; // ret

    let boot_secret = arch::entropy::boot_cap_secret().expect("boot CapSecret initialized");
    let auth = CapAuthority::new(boot_secret.clone());
    let frame_alloc = FrameAllocator::new(&BITMAP, 16, &HINTS);
    let initial_free = frame_alloc.free_frame_count();
    let domain = DomainId(1);
    let entry_ep = EndpointId(10);
    let budget = ResourceBudget {
        arena_bytes: 4096,
        stack_bytes: 0,
        max_regions: 8,
    };

    // 1–3. Sentinel-Core domain + shell reservation -> Berth ELF64 parse + §5.6.1 wire
    //      round-trip -> Sentinel-Core manifest validation (isolated into small phases so
    //      unoptimized debug temporaries are popped before constructor staging).
    #[inline(never)]
    fn phase1_reserve(
        ctrl: &mut CoreController,
        auth: &CapAuthority,
        domain: DomainId,
        budget: ResourceBudget,
        entry_ep: EndpointId,
    ) -> (halos_abi::ProcessId, halos_abi::Epoch) {
        ctrl.topology_mut().create_domain(domain, false).unwrap();
        let (pid, epoch, create_cmd) = ctrl
            .begin_start_program(domain, budget, entry_ep, &[])
            .unwrap();
        assert!(matches!(create_cmd, KernelCommand::CreateProcess(_)));
        let img_cap = auth.mint_authority(1, epoch, CapClass::IMAGE_READ);
        let _parse_cmd = ctrl.dispatch_parse_image(pid, epoch, img_cap).unwrap();
        (pid, epoch)
    }

    #[inline(never)]
    fn phase2_parse_and_wire(
        pid: halos_abi::ProcessId,
        epoch: halos_abi::Epoch,
        img: &[u8],
        wire: &mut [u8],
    ) -> usize {
        let parsed_manifest =
            parse_elf64(pid, epoch, img).expect("Berth must parse valid HalosNative ELF64");
        assert_eq!(
            parsed_manifest.abi,
            ProgramAbi::HalosNative {
                root_frame_size: 64,
                initial_state: 0
            }
        );
        let mut w = WireWriter::new(wire);
        parsed_manifest.encode(&mut w).unwrap();
        w.written().len()
    }

    #[inline(never)]
    fn phase3_decode_and_validate(
        ctrl: &mut CoreController,
        pid: halos_abi::ProcessId,
        epoch: halos_abi::Epoch,
        wire: &[u8],
        entry_ep: EndpointId,
        out_manifest: &mut Option<ManifestBuf>,
    ) {
        let manifest_from_wire = {
            let mut r = WireReader::new(wire);
            ManifestBuf::decode(&mut r).unwrap()
        };
        assert_eq!(manifest_from_wire.entry_point, 0x0040_0000);

        let parsed_evt = ImageParsed {
            pid,
            epoch,
            manifest: manifest_from_wire,
        };
        let construct_cmd = ctrl
            .on_berth_image_parsed(&parsed_evt, &[], &[entry_ep])
            .unwrap();
        assert!(matches!(
            construct_cmd,
            KernelCommand::ConstructAddressSpace(_)
        ));
        *out_manifest = Some(parsed_evt.manifest);
    }

    static VALIDATED_MANIFEST: Mutex<Option<ManifestBuf>> = Mutex::new(None);
    let mut ctrl = CORE_CTRL.lock();
    let (pid, epoch) = phase1_reserve(&mut ctrl, &auth, domain, budget, entry_ep);
    let mut manifest_slot = VALIDATED_MANIFEST.lock();
    {
        let mut wire = WIRE_BUF.lock();
        let wire_len = phase2_parse_and_wire(pid, epoch, &*img, &mut *wire);
        phase3_decode_and_validate(
            &mut ctrl,
            pid,
            epoch,
            &wire[..wire_len],
            entry_ep,
            &mut manifest_slot,
        );
    }
    let validated_manifest = manifest_slot.as_ref().unwrap();

    // 4. Kernel atomic 8-step ConstructAddressSpace (W^X sealed + StartRecord + FrameHeader)
    let mut mapper = MAPPER.lock();
    let mut mem_table = MEM_TABLE.lock();
    let req = ConstructRequest {
        pid,
        epoch,
        manifest: validated_manifest,
        budget,
        image_bytes: &*img,
        install_caps: &[],
        ipc_endpoints: &[entry_ep],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: DEFAULT_SYNTH_VA_BASE,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };
    let mut staging = [StagedFrame::EMPTY; 16];
    let mut cspace = CSpace::new();
    let resume = construct_address_space_with_staging(
        &req,
        &mut *mem_table,
        &mut *mapper,
        &frame_alloc,
        &auth,
        &mut staging,
        &mut cspace,
    )
    .expect("atomic constructor must succeed");
    assert_eq!(cspace.len(), 2);
    let frame_ref = match resume {
        ResumeContext::Stackless { frame } => frame,
        _ => panic!("expected stackless resume context"),
    };
    let pm = mem_table.get(pid, epoch).expect("process memory committed");
    let (_f, prot) = mapper
        .lookup(&pm.space.root, VirtAddr(0x0040_0000))
        .expect("RX code page mapped");
    assert_eq!(prot, Protection::ReadExecute, "W^X must be resealed");
    assert!(frame_alloc.free_frame_count() < initial_free);

    // 5. Kernel IPC / Scheduler activates process -> proactive state-0 poll -> fault -> Sentinel-Core
    let mut rt = IPC_RT.lock();
    rt.reseed_secret(boot_secret).unwrap();
    rt.create_endpoint(entry_ep, domain, epoch).unwrap();
    rt.create_process_shell(pid, epoch, domain, &[]).unwrap();
    rt.commit_constructed(
        pid,
        epoch,
        ExecModel::Stackless { frame: frame_ref },
        resume,
        &[],
        &[entry_ep],
    )
    .unwrap();
    let _act_cmd = ctrl.on_construct_committed(pid, epoch).unwrap();
    rt.activate_process(pid, epoch, entry_ep).unwrap();
    let (d_pid, d_epoch, _d_resume, is_proactive_state0) = rt
        .dispatch_next()
        .expect("proactive state-0 poll must be scheduled without inbound message");
    assert_eq!(d_pid, pid);
    assert_eq!(d_epoch, epoch);
    assert!(is_proactive_state0);
    ctrl.on_process_running(pid, epoch).unwrap();

    // Inject fault -> kernel halts process and delivers exact-once KernelEvent::Fault
    rt.report_fault(pid, epoch, FaultKind::PageFault, 0x0040_0000, 42)
        .unwrap();
    assert_eq!(
        rt.processes().get(pid).expect("faulted entry preserved").state,
        ProcessState::Faulted
    );
    let evt = rt.pop_kernel_event().expect("exact-once FaultNotification");
    assert!(rt.pop_kernel_event().is_none());
    let fact = ctrl.on_kernel_event(&evt).unwrap();
    assert!(matches!(
        fact,
        CoreFactEvent::ProcessFaulted {
            fault: FaultKind::PageFault,
            ..
        }
    ));
    assert_eq!(
        ctrl.topology().get_node(pid).unwrap().state,
        LifecycleState::Crashed
    );
    assert!(rt.verify_invariants().is_ok());
    assert!(ctrl.verify_invariants().is_ok());

    // 6. Bulk teardown restores 100% of physical frames
    let next_epoch = mem_table
        .destroy_process(pid, epoch, &mut *mapper, &frame_alloc)
        .unwrap();
    assert_eq!(next_epoch, epoch.checked_next().unwrap());
    assert_eq!(
        frame_alloc.free_frame_count(),
        initial_free,
        "bulk teardown must reclaim 100% of frames"
    );
    serial_println!("[ok] (Berth->Core->Constructor->IPC->Fault->Teardown)");
}

#[test_case]
fn halos_vfs_svc_in_pvh_guest() {
    use halos_abi::{Epoch, RegionId};
    use halos_vfs_svc::crypto::crc32c;
    use halos_vfs_svc::store::{DomainVolume, FileId};
    use halos_vfs_svc::wal::{WalLog, WalOp, recover_domain};
    use spin::Mutex;

    serial_print!("halos_vfs_svc_in_pvh_guest... ");
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);

    static VOL: Mutex<DomainVolume<64, 16, 8, 4>> =
        Mutex::new(DomainVolume::new(RegionId(7), Epoch(1)));
    static RECOVERED: Mutex<DomainVolume<64, 16, 8, 4>> =
        Mutex::new(DomainVolume::new(RegionId(7), Epoch(1)));
    static WAL_BUF: Mutex<[u8; 2048]> = Mutex::new([0u8; 2048]);

    let mut payload = [0u8; 64];
    payload[..17].copy_from_slice(b"halos-pvh-payload");
    let mut tail_payload = [0u8; 64];
    tail_payload[..16].copy_from_slice(b"uncommitted-tail");

    let mut vol = VOL.lock();
    let mut wal_bytes = WAL_BUF.lock();
    let mut wal = WalLog::new(&mut *wal_bytes);

    vol.write_file(FileId(1), &payload).unwrap();
    wal.append_tx(
        RegionId(7),
        &[WalOp::WriteFile {
            file_id: FileId(1),
            data: payload,
        }],
    )
    .unwrap();

    let expected_root = vol.merkle_root();
    assert!(vol.scrub().is_clean());
    assert!(vol.verify_invariants().is_ok());

    // Append an uncommitted torn tail and verify WAL recovery reproduces exact Merkle root
    wal.append_uncommitted_tx(
        RegionId(7),
        &[WalOp::WriteFile {
            file_id: FileId(2),
            data: tail_payload,
        }],
    )
    .unwrap();
    let used = wal.len();

    let mut rec = RECOVERED.lock();
    let report = recover_domain(&mut *rec, &wal_bytes[..used]).unwrap();
    assert_eq!(report.committed_txs, 1);
    assert_eq!(rec.merkle_root(), expected_root);
    assert!(rec.verify_invariants().is_ok());
    serial_println!("[ok] (CRC32C+BLAKE3+Merkle+WAL)");
}

#[test_case]
fn x86_hw_page_mapper_constructor_and_reclamation() {
    use crate::arch::paging::{USER_PML4_1_BASE, X86PageMapper, X86PageTableRoot, phys_frame_allocator};
    use halos_abi::privileged::{ManifestBuf, ProgramAbi, Segment, SegmentPerms};
    use halos_abi::{
        EndpointId, Epoch, ProcessId, Protection, ResourceBudget, ResumeContext, VirtAddr,
    };
    use halos_cap::{CSpace, CapAuthority};
    use halos_mem::{
        ConstructRequest, PageMapper, ProcessMemoryTable, StagedFrame, USER_VA_LIMIT,
        construct_address_space_with_staging, read_virt_bytes,
    };
    use spin::Mutex;

    serial_print!("x86_hw_page_mapper_constructor_and_reclamation... ");

    // Verify #BP IDT vector is live on real hardware first.
    let bp_before = arch::idt::breakpoint_hits();
    x86_64::instructions::interrupts::int3();
    assert_eq!(arch::idt::breakpoint_hits(), bp_before + 1);

    let phys_alloc = phys_frame_allocator().expect("PVH physical FrameAllocator initialized");
    let free_before = phys_alloc.free_frame_count();
    assert!(free_before > 1024, "PVH guest must expose ample free RAM frames");

    static HW_MEM_TABLE: Mutex<ProcessMemoryTable<X86PageTableRoot, 4>> =
        Mutex::new(ProcessMemoryTable::new());

    let mut mapper = X86PageMapper::new(phys_alloc, 0, true);
    let auth = CapAuthority::new(arch::entropy::try_seed_cap_secret().unwrap().0);
    let pid = ProcessId(42);
    let epoch = Epoch(1);
    let code_va = (USER_PML4_1_BASE + 0x0040_0000) as u64;
    let synth_base = USER_PML4_1_BASE + 0x1000_0000;

    let mut manifest = ManifestBuf::new(
        pid,
        epoch,
        ProgramAbi::HalosNative {
            root_frame_size: 64,
            initial_state: 0,
        },
        code_va,
    );
    manifest
        .push_segment(Segment {
            virt_addr: code_va,
            file_size: 16,
            mem_size: 4096,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();

    let mut image = [0u8; 32];
    image[0..4].copy_from_slice(&[0xB8, 0x2A, 0x00, 0x00]); // mov eax, 42
    image[4..6].copy_from_slice(&[0x00, 0xC3]); // ... ret

    let budget = ResourceBudget {
        arena_bytes: 4096,
        stack_bytes: 0,
        max_regions: 8,
    };
    let req = ConstructRequest {
        pid,
        epoch,
        manifest: &manifest,
        budget,
        image_bytes: &image,
        install_caps: &[],
        ipc_endpoints: &[EndpointId(9)],
        allow_systemv_amd64: false,
        load_bias: 0,
        synth_va_base: synth_base,
        synth_va_limit: USER_VA_LIMIT,
        core: 0,
    };

    let mut table = HW_MEM_TABLE.lock();
    let mut staging = [StagedFrame::EMPTY; 16];
    let mut cspace = CSpace::new();
    let resume = construct_address_space_with_staging(
        &req,
        &mut *table,
        &mut mapper,
        phys_alloc,
        &auth,
        &mut staging,
        &mut cspace,
    )
    .expect("hardware X86PageMapper atomic constructor must succeed");
    assert!(matches!(resume, ResumeContext::Stackless { .. }));
    assert_eq!(cspace.len(), 2);

    let pm = table.get(pid, epoch).expect("committed in HW table");
    let (_code_frame, code_prot) = mapper
        .lookup(&pm.space.root, VirtAddr(code_va as usize))
        .expect("RX code page mapped in hardware PT");
    assert_eq!(code_prot, Protection::ReadExecute);
    assert!(pm.space.root.intermediate_frame_count() >= 3); // PDPT + PD + PT

    // Read StartRecord back via hardware page-table walk and validate via halos-rt!
    let mut sr_bytes = [0u8; halos_mem::START_RECORD_BYTES];
    read_virt_bytes(
        &mapper,
        &pm.space.root,
        pm.heap_range.start.0 as u64,
        &mut sr_bytes,
    )
    .unwrap();
    let sr = halos_mem::decode_start_record_bytes(&sr_bytes).unwrap();
    let parsed_sr = halos_rt::parse_start_record(&sr).unwrap();
    assert_eq!(parsed_sr.handles().len(), 2); // 1 HEAP RegionGrant + 1 Endpoint

    // Bulk teardown must reclaim 100% of data frames AND all PML4/PDPT/PD/PT frames!
    let next_epoch = table
        .destroy_process(pid, epoch, &mut mapper, phys_alloc)
        .unwrap();
    assert_eq!(next_epoch, Epoch(2));
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "hardware X86PageMapper teardown must leak ZERO frames (data + page tables)"
    );
    serial_println!("[ok] (4-level PT + W^X + 0 leaked frames)");
}

#[test_case]
fn x86_ring3_syscall_and_ud_fault_to_notification() {
    use crate::arch::idt;
    use crate::arch::paging::{USER_PML4_1_BASE, X86PageMapper, boot_cr3_phys, phys_frame_allocator};
    use crate::arch::syscall::{
        last_cap_pair, latest_trace_record, run_ring3_until_fault, syscall_count,
    };
    use halos_abi::{
        DomainId, EndpointId, ExecModel, FaultKind, FaultNotification, FrameRef, LifecycleState,
        Protection, RegionId, ResourceBudget, ResumeContext, SyscallStatus, VirtAddr,
    };
    use halos_cap::CapSecret;
    use halos_ipc::{KernelRuntime, ProcessState};
    use halos_mem::PageMapper;
    use halos_sentinel_core::{CoreController, CoreFactEvent, CorePolicyBounds};
    use spin::Mutex;

    serial_print!("x86_ring3_syscall_and_ud_fault_to_notification... ");

    static LIVE_IPC: Mutex<KernelRuntime> =
        Mutex::new(KernelRuntime::new(CapSecret::new([0; 32])));
    static LIVE_CORE: Mutex<CoreController> =
        Mutex::new(CoreController::new(CorePolicyBounds::v0_5_default()));

    fn forward_fault_to_runtime(note: FaultNotification) {
        let mut rt = LIVE_IPC.lock();
        let _ = rt.report_fault(
            note.pid,
            note.epoch,
            note.fault,
            note.instruction_pointer,
            note.timestamp,
        );
    }

    let phys_alloc = phys_frame_allocator().unwrap();
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0, true);
    let mut root = mapper.create_root().unwrap();

    let code_va = USER_PML4_1_BASE + 0x0060_0000;
    let stack_va = USER_PML4_1_BASE + 0x0061_0000;
    let code_frame = phys_alloc.alloc_frame_from(0).unwrap();
    let stack_frame = phys_alloc.alloc_frame_from(0).unwrap();
    mapper.zero_frame(code_frame).unwrap();
    mapper.zero_frame(stack_frame).unwrap();

    // Assemble Ring-3 x86_64 code exercising REAL SYSCALL + SYSRETQ + Ring-3 #UD:
    //   1) Trace(event=0xCAFE, level=2, a0=0x11, a1=0x22, a2=0x33, a3=0x44) -> expect RAX=0xCAFE, RDX=0
    //   2) CapInvoke(slot=7, sub=9, r10=0x1122334455667788, r8=0x99AABBCCDDEEFF00)
    //   3) Privileged ConstructAddressSpace(0x101) -> expect RDX=6 (PermissionDenied)
    //   4) Privileged QueryProcessTable(0x106) -> expect RDX=6 (PermissionDenied)
    //   5) ud2 -> triggers real hardware #UD from CPL=3!
    #[rustfmt::skip]
    let stub: &[u8] = &[
        // --- Syscall 1: OpSelector::Trace (3) ---
        0x48, 0xC7, 0xC0, 0x03, 0x00, 0x00, 0x00,             // [0..7]   mov rax, 3
        0x48, 0xC7, 0xC7, 0xFE, 0xCA, 0x00, 0x00,             // [7..14]  mov rdi, 0xCAFE
        0x48, 0xC7, 0xC6, 0x02, 0x00, 0x00, 0x00,             // [14..21] mov rsi, 2 (Info)
        0x48, 0xC7, 0xC2, 0x11, 0x00, 0x00, 0x00,             // [21..28] mov rdx, 0x11
        0x49, 0xC7, 0xC2, 0x22, 0x00, 0x00, 0x00,             // [28..35] mov r10, 0x22
        0x49, 0xC7, 0xC0, 0x33, 0x00, 0x00, 0x00,             // [35..42] mov r8,  0x33
        0x49, 0xC7, 0xC1, 0x44, 0x00, 0x00, 0x00,             // [42..49] mov r9,  0x44
        0x0F, 0x05,                                           // [49..51] syscall
        // Check RAX == 0xCAFE and RDX == 0 (if not, trigger #GP via cli at offset 139)
        0x48, 0x3D, 0xFE, 0xCA, 0x00, 0x00,                   // [51..57] cmp rax, 0xCAFE
        0x75, 0x50,                                           // [57..59] jne bad_path (+80 -> 139)
        0x48, 0x85, 0xD2,                                     // [59..62] test rdx, rdx
        0x75, 0x4B,                                           // [62..64] jnz bad_path (+75 -> 139)
        // --- Syscall 2: OpSelector::CapInvoke (2) with 128-bit CapPair in (R10, R8) ---
        0x48, 0xC7, 0xC0, 0x02, 0x00, 0x00, 0x00,             // [64..71] mov rax, 2
        0x48, 0xC7, 0xC7, 0x07, 0x00, 0x00, 0x00,             // [71..78] mov rdi, 7 (slot)
        0x48, 0xC7, 0xC6, 0x09, 0x00, 0x00, 0x00,             // [78..85] mov rsi, 9 (sub_sel)
        0x49, 0xBA, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // [85..95]  mov r10, 0x1122334455667788
        0x49, 0xB8, 0x00, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, // [95..105] mov r8,  0x99AABBCCDDEEFF00
        0x0F, 0x05,                                           // [105..107] syscall
        // --- Syscall 3: Privileged ConstructAddressSpace (0x101) denied from Ring 3 ---
        0x48, 0xC7, 0xC0, 0x01, 0x01, 0x00, 0x00,             // [107..114] mov rax, 0x101
        0x0F, 0x05,                                           // [114..116] syscall
        0x48, 0x83, 0xFA, SyscallStatus::PermissionDenied as u8, // [116..120] cmp rdx, PermissionDenied (6)
        0x75, 0x11,                                           // [120..122] jne bad_path (+17 -> 139)
        // --- Syscall 4: Privileged QueryProcessTable (0x106) denied from Ring 3 ---
        0x48, 0xC7, 0xC0, 0x06, 0x01, 0x00, 0x00,             // [122..129] mov rax, 0x106
        0x0F, 0x05,                                           // [129..131] syscall
        0x48, 0x83, 0xFA, SyscallStatus::PermissionDenied as u8, // [131..135] cmp rdx, PermissionDenied (6)
        0x75, 0x02,                                           // [135..137] jne bad_path (+2 -> 139)
        // --- Trigger real Ring-3 #UD ---
        0x0F, 0x0B,                                           // [137..139] ud2  (offset = stub.len() - 3)
        // bad_path: cli (#GP in Ring 3 -> distinct FaultKind::CapabilityViolation so test catches failure!)
        0xFA,                                                 // [139] cli
    ];
    assert_eq!(stub.len(), 140);
    let ud2_rip = (code_va + stub.len() - 3) as u64;

    mapper.write_frame(code_frame, 0, stub).unwrap();
    mapper
        .map_page(&mut root, VirtAddr(code_va), code_frame, Protection::ReadExecute)
        .unwrap();
    mapper
        .map_page(&mut root, VirtAddr(stack_va), stack_frame, Protection::ReadWrite)
        .unwrap();

    // Register live process in IPC KernelRuntime + Sentinel-Core so hardware #UD flows end-to-end!
    let domain = DomainId(2);
    let ep = EndpointId(20);
    let budget = ResourceBudget {
        arena_bytes: 4096,
        stack_bytes: 0,
        max_regions: 8,
    };
    let (pid, epoch) = {
        let mut ctrl = LIVE_CORE.lock();
        ctrl.topology_mut().create_domain(domain, false).unwrap();
        let (pid, epoch, _) = ctrl.begin_start_program(domain, budget, ep, &[]).unwrap();
        // Advance node through Validated -> Constructed -> Active -> Running for fault test
        ctrl.topology_mut()
            .transition_state(pid, LifecycleState::Parsing)
            .unwrap();
        ctrl.topology_mut()
            .transition_state(pid, LifecycleState::Validated)
            .unwrap();
        let _ = ctrl.on_construct_committed(pid, epoch).unwrap();
        ctrl.on_process_running(pid, epoch).unwrap();
        (pid, epoch)
    };
    {
        let mut rt = LIVE_IPC.lock();
        rt.reseed_secret(arch::entropy::boot_cap_secret().unwrap())
            .unwrap();
        rt.create_endpoint(ep, domain, epoch).unwrap();
        rt.create_process_shell(pid, epoch, domain, &[]).unwrap();
        let frame_ref = FrameRef {
            region: RegionId(1),
            offset: 0,
        };
        rt.commit_constructed(
            pid,
            epoch,
            ExecModel::Stackless { frame: frame_ref },
            ResumeContext::Stackless { frame: frame_ref },
            &[],
            &[ep],
        )
        .unwrap();
        rt.activate_process(pid, epoch, ep).unwrap();
        let _ = rt.dispatch_next().unwrap();
    }

    let sc_before = syscall_count();
    idt::set_fault_sink(Some(forward_fault_to_runtime));
    let fault = unsafe {
        run_ring3_until_fault(
            pid,
            epoch,
            root.pml4_phys(),
            boot_cr3_phys(),
            code_va as u64,
            (stack_va + 4080) as u64,
        )
    }
    .expect("Ring-3 ud2 must trigger hardware #UD fault");
    idt::set_fault_sink(None);

    // Verify all 4 real Ring-3 SYSCALLs executed cleanly and returned via SYSRETQ!
    assert_eq!(syscall_count(), sc_before + 4);
    let rec = latest_trace_record().expect("TraceRecord emitted by Ring-3 SYSCALL");
    assert_eq!(rec.event_id, 0xCAFE);
    assert_eq!(rec.args(), &[0x11, 0x22, 0x33, 0x44]);
    let cap_pair = last_cap_pair().expect("CapPair marshalled across R10/R8");
    assert_eq!(cap_pair.lo, 0x1122_3344_5566_7788);
    assert_eq!(cap_pair.hi, 0x99AA_BBCC_DDEE_FF00);

    // Verify hardware #UD fault metadata & end-to-end delivery into KernelRuntime + Sentinel-Core!
    assert!(fault.from_ring3, "fault must originate in CPL=3");
    assert_eq!(fault.notification.fault, FaultKind::IllegalInstruction);
    assert_eq!(fault.notification.instruction_pointer, ud2_rip);
    assert!(fault.notification.timestamp > 0);

    let evt = {
        let mut rt = LIVE_IPC.lock();
        assert_eq!(rt.processes().get(pid).unwrap().state, ProcessState::Faulted);
        assert!(rt.verify_invariants().is_ok());
        rt.pop_kernel_event()
            .expect("exact-once KernelEvent::Fault queued by IDT bridge")
    };
    let fact = LIVE_CORE.lock().on_kernel_event(&evt).unwrap();
    assert!(matches!(
        fact,
        CoreFactEvent::ProcessFaulted {
            fault: FaultKind::IllegalInstruction,
            ..
        }
    ));
    assert_eq!(
        LIVE_CORE.lock().topology().get_node(pid).unwrap().state,
        LifecycleState::Crashed
    );

    // Clean up hardware page tables & frames and verify zero leaks.
    let f1 = mapper.unmap_page(&mut root, VirtAddr(code_va)).unwrap().unwrap();
    let f2 = mapper.unmap_page(&mut root, VirtAddr(stack_va)).unwrap().unwrap();
    phys_alloc.free_frame(f1);
    phys_alloc.free_frame(f2);
    mapper.destroy_root(root);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (CPL=3 SYSCALL/SYSRETQ x4 + #UD -> FaultNotification -> Crashed)");
}

#[test_case]
fn x86_ring3_guard_page_wx_and_kernel_isolation_page_faults() {
    use crate::arch::paging::{USER_PML4_1_BASE, X86PageMapper, boot_cr3_phys, phys_frame_allocator};
    use crate::arch::syscall::run_ring3_until_fault;
    use halos_abi::{Epoch, FaultKind, ProcessId, Protection, VirtAddr};
    use halos_mem::PageMapper;
    use x86_64::structures::idt::PageFaultErrorCode;

    serial_print!("x86_ring3_guard_page_wx_and_kernel_isolation_page_faults... ");

    let phys_alloc = phys_frame_allocator().unwrap();
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0, true);
    let mut root = mapper.create_root().unwrap();

    let code_va = USER_PML4_1_BASE + 0x0070_0000;
    let guard_va = USER_PML4_1_BASE + 0x0070_F000; // intentionally UNMAPPED!
    let stack_va = USER_PML4_1_BASE + 0x0071_0000;

    let code_frame = phys_alloc.alloc_frame_from(0).unwrap();
    let stack_frame = phys_alloc.alloc_frame_from(0).unwrap();
    mapper.zero_frame(code_frame).unwrap();
    mapper.zero_frame(stack_frame).unwrap();
    mapper
        .map_page(&mut root, VirtAddr(code_va), code_frame, Protection::ReadExecute)
        .unwrap();
    mapper
        .map_page(&mut root, VirtAddr(stack_va), stack_frame, Protection::ReadWrite)
        .unwrap();

    // Helper: write `mov rax, target; mov qword ptr [rax], 0x99` (or read for kernel test) into RX page.
    // Subtest A: Ring-3 write into unmapped GUARD page -> #PF (!PRESENT | WRITE | USER)
    let guard_addr = (guard_va + 8) as u64;
    let mut stub_a = [0u8; 17];
    stub_a[0..2].copy_from_slice(&[0x48, 0xB8]); // movabs rax, imm64
    stub_a[2..10].copy_from_slice(&guard_addr.to_le_bytes());
    stub_a[10..17].copy_from_slice(&[0x48, 0xC7, 0x00, 0x99, 0x00, 0x00, 0x00]); // mov qword [rax], 0x99
    mapper.write_frame(code_frame, 0, &stub_a).unwrap();

    let fa = unsafe {
        run_ring3_until_fault(
            ProcessId(100),
            Epoch(1),
            root.pml4_phys(),
            boot_cr3_phys(),
            code_va as u64,
            (stack_va + 4080) as u64,
        )
    }
    .expect("GUARD page access must fire #PF");
    assert!(fa.from_ring3);
    assert_eq!(fa.notification.fault, FaultKind::PageFault);
    assert_eq!(fa.cr2, guard_addr);
    let err_a = PageFaultErrorCode::from_bits_truncate(fa.error_code);
    assert!(!err_a.contains(PageFaultErrorCode::PROTECTION_VIOLATION));
    assert!(err_a.contains(PageFaultErrorCode::CAUSED_BY_WRITE));
    assert!(err_a.contains(PageFaultErrorCode::USER_MODE));

    // Subtest B: Ring-3 write into its OWN ReadExecute code page -> hardware W^X #PF (PROTECTION | WRITE | USER)
    let wx_addr = code_va as u64;
    let mut stub_b = [0u8; 17];
    stub_b[0..2].copy_from_slice(&[0x48, 0xB8]);
    stub_b[2..10].copy_from_slice(&wx_addr.to_le_bytes());
    stub_b[10..17].copy_from_slice(&[0x48, 0xC7, 0x00, 0x55, 0x00, 0x00, 0x00]);
    mapper.write_frame(code_frame, 0, &stub_b).unwrap();

    let fb = unsafe {
        run_ring3_until_fault(
            ProcessId(100),
            Epoch(2),
            root.pml4_phys(),
            boot_cr3_phys(),
            code_va as u64,
            (stack_va + 4080) as u64,
        )
    }
    .expect("Writing to ReadExecute page must fire hardware W^X #PF");
    assert!(fb.from_ring3);
    assert_eq!(fb.notification.fault, FaultKind::PageFault);
    assert_eq!(fb.cr2, wx_addr);
    let err_b = PageFaultErrorCode::from_bits_truncate(fb.error_code);
    assert!(err_b.contains(PageFaultErrorCode::PROTECTION_VIOLATION));
    assert!(err_b.contains(PageFaultErrorCode::CAUSED_BY_WRITE));
    assert!(err_b.contains(PageFaultErrorCode::USER_MODE));

    // Subtest C: Ring-3 read of Ring-0 kernel memory (0x0010_0000 in supervisor-only PML4[0]) -> #PF!
    let kernel_addr = 0x0010_0000u64;
    let mut stub_c = [0u8; 13];
    stub_c[0..2].copy_from_slice(&[0x48, 0xB8]);
    stub_c[2..10].copy_from_slice(&kernel_addr.to_le_bytes());
    stub_c[10..13].copy_from_slice(&[0x48, 0x8B, 0x00]); // mov rax, [rax]
    mapper.write_frame(code_frame, 0, &stub_c).unwrap();

    let fc = unsafe {
        run_ring3_until_fault(
            ProcessId(100),
            Epoch(3),
            root.pml4_phys(),
            boot_cr3_phys(),
            code_va as u64,
            (stack_va + 4080) as u64,
        )
    }
    .expect("Ring-3 read of Ring-0 kernel memory must fire hardware isolation #PF");
    assert!(fc.from_ring3);
    assert_eq!(fc.notification.fault, FaultKind::PageFault);
    assert_eq!(fc.cr2, kernel_addr);
    let err_c = PageFaultErrorCode::from_bits_truncate(fc.error_code);
    assert!(err_c.contains(PageFaultErrorCode::PROTECTION_VIOLATION));
    assert!(err_c.contains(PageFaultErrorCode::USER_MODE));

    let f1 = mapper.unmap_page(&mut root, VirtAddr(code_va)).unwrap().unwrap();
    let f2 = mapper.unmap_page(&mut root, VirtAddr(stack_va)).unwrap().unwrap();
    phys_alloc.free_frame(f1);
    phys_alloc.free_frame(f2);
    mapper.destroy_root(root);
    assert_eq!(phys_alloc.free_frame_count(), free_before);
    serial_println!("[ok] (GUARD #PF + W^X #PF + Ring-0 isolation #PF)");
}

#[test_case]
fn x86_m0_unified_pcb_bitmap_sched_and_entropy() {
    use crate::arch::entropy::{EntropySource, boot_cap_secret, try_seed_cap_secret};
    use crate::arch::paging::{USER_PML4_1_BASE, X86PageMapper, phys_frame_allocator};
    use crate::arch::syscall::dispatch_query_process_table;
    use crate::kernel::KernelCoordinator;
    use crate::kernel::pcb::X86_SYNTH_VA_BASE;
    use halos_abi::privileged::{ManifestBuf, ProgramAbi, Segment, SegmentPerms};
    use halos_abi::{
        DomainId, EndpointId, Epoch, ProcessId, Protection, RegionId, ResourceBudget,
        ResumeContext, SyscallStatus,
    };
    use halos_cap::{CapAuthority, CapClass, CapError, CapSecret};
    use halos_ipc::{Priority, ProcessSnapshot, ProcessState};
    use halos_mem::{ConstructRequest, StagedFrame, USER_VA_LIMIT};
    use spin::Mutex;

    serial_print!("x86_m0_unified_pcb_bitmap_sched_and_entropy... ");

    // 1. Verify hardware entropy bootstrap produces distinct 256-bit secrets.
    assert!(boot_cap_secret().is_some(), "boot CapSecret must be seeded in arch::init");
    let (secret1, src1) = try_seed_cap_secret().expect("hardware RNG must succeed");
    let (secret2, src2) = try_seed_cap_secret().expect("hardware RNG must succeed");
    assert_eq!(src1, src2);
    assert!(
        matches!(src1, EntropySource::Rdseed | EntropySource::Rdrand),
        "expected hardware RDSEED/RDRAND in QEMU, got {:?}",
        src1
    );
    let auth1 = CapAuthority::new(secret1.clone());
    let auth2 = CapAuthority::new(secret2);
    let mut mac_mismatches = 0usize;
    for id in 1..=4u64 {
        let cap = auth1.mint_memory(RegionId(id), Epoch(1), Protection::ReadOnly);
        if auth2.decode_memory(cap) == Err(CapError::InvalidMac) {
            mac_mismatches += 1;
        }
    }
    assert!(mac_mismatches > 0, "two consecutive try_seed_cap_secret calls must yield distinct keys");

    // 2. Unified KernelCoordinator over real X86PageMapper + single authoritative CSpace.
    static STAGING: Mutex<[StagedFrame; 16]> = Mutex::new([StagedFrame::EMPTY; 16]);
    static COORD: Mutex<KernelCoordinator<4>> =
        Mutex::new(KernelCoordinator::new(CapSecret::new([0; 32])));

    let phys_alloc = phys_frame_allocator().expect("PVH FrameAllocator initialized");
    let free_before = phys_alloc.free_frame_count();
    let mut mapper = X86PageMapper::new(phys_alloc, 0, true);

    let mut coord = COORD.lock();
    coord.reseed_secret(secret1).unwrap();

    let domain = DomainId(3);
    let ep_low = EndpointId(30);
    let ep_high = EndpointId(31);
    let pid_low = ProcessId(201);
    let pid_high = ProcessId(202);
    let epoch = Epoch(1);

    coord.create_endpoint(ep_low, domain, epoch).unwrap();
    coord.create_endpoint(ep_high, domain, epoch).unwrap();

    let code_va = (USER_PML4_1_BASE + 0x0080_0000) as u64;
    let mut image = [0u8; 32];
    image[0] = 0xC3; // ret
    let budget = ResourceBudget {
        arena_bytes: 4096,
        stack_bytes: 0,
        max_regions: 8,
    };

    let build_manifest = |pid: ProcessId| {
        let mut m = ManifestBuf::new(
            pid,
            epoch,
            ProgramAbi::HalosNative {
                root_frame_size: 64,
                initial_state: 0,
            },
            code_va,
        );
        m.push_segment(Segment {
            virt_addr: code_va,
            file_size: 16,
            mem_size: 4096,
            source_offset: 0,
            perms: SegmentPerms::ReadExecute,
        })
        .unwrap();
        m
    };

    let mut staging = STAGING.lock();

    // Construct & activate LOW-priority process FIRST, HIGH-priority process SECOND.
    let low_prio = Priority::new(40).unwrap();
    let high_prio = Priority::new(5).unwrap();
    for (pid, ep, prio) in [(pid_low, ep_low, low_prio), (pid_high, ep_high, high_prio)] {
        let manifest = build_manifest(pid);
        let req = ConstructRequest {
            pid,
            epoch,
            manifest: &manifest,
            budget,
            image_bytes: &image,
            install_caps: &[],
            ipc_endpoints: &[ep],
            allow_systemv_amd64: false,
            load_bias: 0,
            synth_va_base: X86_SYNTH_VA_BASE,
            synth_va_limit: USER_VA_LIMIT,
            core: 0,
        };
        coord.create_process_shell(pid, epoch, domain, &[]).unwrap();
        let resume = coord
            .construct_process(&req, &mut mapper, phys_alloc, &mut *staging)
            .expect("unified PCB construct_process must succeed");
        assert!(matches!(resume, ResumeContext::Stackless { .. }));

        // Verify single authoritative CSpace owned exclusively by KernelRuntime.
        let pm = coord.memory().get(pid, epoch).expect("committed in memory table");
        assert!(pm.heap_region().is_some(), "HEAP region synthesized");
        let auth_cs = coord.runtime().cspace(pid, epoch).expect("runtime CSpace present");
        assert_eq!(auth_cs.len(), 2, "authoritative CSpace must hold HEAP + Endpoint caps");

        coord.activate_process(pid, epoch, ep, prio).unwrap();
    }

    // 3. O(1) BitmapRunQueue dispatches HIGH priority (5) before LOW priority (40).
    let (d1_pid, d1_epoch, _, d1_state0) = coord.dispatch_next().expect("high-prio dispatch");
    assert_eq!((d1_pid, d1_epoch, d1_state0), (pid_high, epoch, true));

    let (d2_pid, d2_epoch, _, d2_state0) = coord.dispatch_next().expect("low-prio dispatch");
    assert_eq!((d2_pid, d2_epoch, d2_state0), (pid_low, epoch, true));
    assert!(coord.dispatch_next().is_none());

    // 4. Snapshot via query_process_table & CAP_OBSERVE privileged syscall gate.
    let mut snaps = [ProcessSnapshot {
        pid: ProcessId(0),
        epoch: Epoch(0),
        domain: DomainId(0),
        state: ProcessState::Destroyed,
        priority: Priority::DEFAULT,
        entry_endpoint: None,
    }; 4];
    let observe_cap = coord.runtime().authority().mint_authority(1, epoch, CapClass::OBSERVE);
    let denied_cap = coord.runtime().authority().mint_authority(1, epoch, CapClass::IMAGE_READ);

    let (denied_n, denied_st) =
        dispatch_query_process_table(&coord, denied_cap, 1, epoch, &mut snaps);
    assert_eq!((denied_n, denied_st), (0, SyscallStatus::PermissionDenied));

    let (ok_n, ok_st) = dispatch_query_process_table(&coord, observe_cap, 1, epoch, &mut snaps);
    assert_eq!((ok_n, ok_st), (2, SyscallStatus::Ok));
    assert_eq!(coord.query_process_table(&mut snaps), 2);
    assert!(snaps[..2].iter().any(|s| s.pid == pid_high && s.priority == high_prio && s.state == ProcessState::Running));
    assert!(snaps[..2].iter().any(|s| s.pid == pid_low && s.priority == low_prio && s.state == ProcessState::Running));
    assert!(coord.verify_invariants().is_ok());

    // 5. Teardown both processes and verify ZERO leaked frames.
    assert_eq!(coord.destroy_process(pid_high, epoch, &mut mapper, phys_alloc).unwrap(), Epoch(2));
    assert_eq!(coord.destroy_process(pid_low, epoch, &mut mapper, phys_alloc).unwrap(), Epoch(2));
    assert_eq!(coord.query_process_table(&mut snaps), 0);
    assert!(coord.verify_invariants().is_ok());
    assert_eq!(
        phys_alloc.free_frame_count(),
        free_before,
        "unified PCB teardown must leak ZERO frames"
    );
    serial_println!("[ok] (entropy={:?} + single CSpace + O(1) BitmapRunQueue + 0 leaked frames)", src1);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum QemuExitCode {
    Success = 0x10,
    Failed = 0x11,
}

pub fn exit_qemu(exit_code: QemuExitCode) {
    use x86_64::instructions::port::Port;

    unsafe {
        let mut port = Port::new(0xf4);
        port.write(exit_code as u32);
    }
}
