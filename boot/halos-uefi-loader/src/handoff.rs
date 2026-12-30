//! Kernel ELF segment loading (`< 2 GiB`), `AP_TRAMPOLINE_PHYS` (`0x8000`)
//! reservation, bounded `<= 4`-attempt `GetMemoryMap` + `ExitBootServices`,
//! 4-level W^X handoff page-table construction (leaving `_boot_stack_guard`
//! `NOT PRESENT`), and `< 4 GiB` `CR3`-switch jump into Ring-0 `_uefi_start64`
//! (`BOOT-SUPPLY-CHAIN-SPEC §5.2`, `ARCH-QA-LOG QA-036 §3`).

use core::arch::asm;
use core::mem::size_of;
use core::ptr;

use halos_abi::{
    UEFI_HANDOFF_FLAG_BUNDLE_SIGNED, UEFI_HANDOFF_FLAG_KERNEL_SIGNED,
    UEFI_HANDOFF_FLAG_NV_SVN_ACTIVE, UEFI_HANDOFF_FLAG_TCG2_MEASURED, UefiBootHandoff,
};

use crate::efi::{
    self, EFI_BOOT_SERVICES_CODE, EFI_BOOT_SERVICES_DATA, EFI_BUFFER_TOO_SMALL,
    EFI_CONVENTIONAL_MEMORY, EFI_LOADER_CODE, EFI_LOADER_DATA, EFI_SUCCESS, EfiBootServices,
    EfiHandle, EfiMemoryDescriptor, LoadedFile,
};
use crate::elf::{PF_W, PF_X, ParsedKernelElf};
use crate::verify::VerifiedBootArtifacts;

/// Maximum physical address for loader-allocated kernel, bundle, handoff, page-table,
/// and trampoline frames (strictly below `2 GiB`, safely inside early `4 GiB` direct map).
pub const LOADER_MAX_PHYS_ADDR: u64 = 0x7FFF_FFFF;

/// Physical page reserved pre-`ExitBootServices` for Ring-0 SMP AP SIPI trampoline (`QA-036 §3(3)`).
const AP_TRAMPOLINE_PHYS: u64 = 0x8000;

/// Maximum bounded `GetMemoryMap` + `ExitBootServices` attempts (`P10-R2`).
const MAX_EXIT_BOOT_SERVICES_ATTEMPTS: usize = 4;

/// Number of 4 KiB pages pre-allocated for the UEFI memory-map scratch buffer (`64 KiB`).
const MEMMAP_BUF_PAGES: usize = 16;

/// Pool of pre-allocated 4 KiB `EfiLoaderData` pages for 4-level handoff page tables
/// (`1` PML4 + `5` low + `5` phys + `2` hi + up to `51` 4 KiB leaf PTs = `64` pages).
const HANDOFF_PT_POOL_PAGES: usize = 64;

const PAGE_SIZE: u64 = 4096;
const HUGE_PAGE_2M: u64 = 2 * 1024 * 1024;
const PTE_PRESENT: u64 = 1 << 0;
const PTE_WRITABLE: u64 = 1 << 1;
const PTE_HUGE: u64 = 1 << 7;
const PTE_NO_EXECUTE: u64 = 1 << 63;
const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

const IA32_EFER_MSR: u32 = 0xC000_0080;
const EFER_NXE_BIT: u64 = 1 << 11;
const CR0_WP_BIT: u64 = 1 << 16;

/// Position-independent 64-bit transition stub copied into a `< 2 GiB` `EfiLoaderCode`
/// page (`QA-036 §3(4)`):
/// Inputs: `rcx = handoff_phys`, `rdx = cr3_phys`, `r8 = entry_va`.
///
/// Disassembly:
///   `fa`          : `cli`
///   `fc`          : `cld`
///   `0f 22 da`    : `mov cr3, rdx`
///   `48 89 cf`    : `mov rdi, rcx`
///   `41 ff e0`    : `jmp r8`
///   `f4 eb fd`    : `hlt; jmp -3`
const CR3_JUMP_STUB: [u8; 14] = [
    0xFA, 0xFC, 0x0F, 0x22, 0xDA, 0x48, 0x89, 0xCF, 0x41, 0xFF, 0xE0, 0xF4, 0xEB, 0xFD,
];

/// Verified boot inputs consumed while building [`UefiBootHandoff`].
pub struct HandoffBuildInput<'a> {
    pub kernel_elf_bytes: &'a [u8],
    pub parsed: &'a ParsedKernelElf,
    pub bundle_file: LoadedFile,
    pub verified: &'a VerifiedBootArtifacts,
    pub stored_nv_svn: u64,
    pub tcg2_measured: bool,
    pub rsdp_phys: u64,
}

/// Physical resources prepared pre-`ExitBootServices` so zero UEFI allocations occur
/// during or after `ExitBootServices`.
pub struct PreparedHandoff {
    pub kernel_phys_base: u64,
    pub handoff_phys: u64,
    pub memmap_buf_phys: u64,
    pub pt_pool_phys: u64,
    pub trampoline_phys: u64,
}

struct PtPool {
    base_phys: u64,
    next_page: usize,
    max_pages: usize,
}

impl PtPool {
    const fn new(base_phys: u64, max_pages: usize) -> Self {
        Self {
            base_phys,
            next_page: 0,
            max_pages,
        }
    }

    fn alloc_zeroed(&mut self) -> Result<u64, &'static str> {
        if self.next_page >= self.max_pages {
            return Err("handoff page-table pool exhausted");
        }
        let phys = self.base_phys + (self.next_page as u64) * PAGE_SIZE;
        self.next_page += 1;
        let ptr = phys_to_mut_u8(phys)?;
        // SAFETY: `phys` is a freshly allocated, uniquely owned 4 KiB page inside `pt_pool_phys`.
        unsafe {
            ptr::write_bytes(ptr, 0, 4096);
        }
        Ok(phys)
    }
}

fn phys_to_mut_u8(phys: u64) -> Result<*mut u8, &'static str> {
    let addr = usize::try_from(phys).map_err(|_| "phys addr overflow")?;
    Ok(ptr::with_exposed_provenance_mut::<u8>(addr))
}

fn phys_to_mut_u64(phys: u64) -> Result<*mut u64, &'static str> {
    let addr = usize::try_from(phys).map_err(|_| "phys addr overflow")?;
    Ok(ptr::with_exposed_provenance_mut::<u64>(addr))
}

fn init_handoff_block(
    handoff_phys: u64,
    kernel_phys_base: u64,
    input: &HandoffBuildInput<'_>,
) -> Result<(), &'static str> {
    let addr = usize::try_from(handoff_phys).map_err(|_| "handoff addr overflow")?;
    let ptr = ptr::with_exposed_provenance_mut::<UefiBootHandoff>(addr);
    // SAFETY: `handoff_phys` holds `>= size_of::<UefiBootHandoff>()` uniquely owned `EfiLoaderData` bytes.
    unsafe {
        ptr::write(ptr, UefiBootHandoff::EMPTY);
    }
    // SAFETY: `ptr` was initialized immediately above and is uniquely owned prior to handoff.
    let h = unsafe { &mut *ptr };

    let mut flags = 0u32;
    if input.verified.kernel_signed {
        flags |= UEFI_HANDOFF_FLAG_KERNEL_SIGNED;
    }
    if input.verified.bundle_signed {
        flags |= UEFI_HANDOFF_FLAG_BUNDLE_SIGNED;
    }
    if input.tcg2_measured {
        flags |= UEFI_HANDOFF_FLAG_TCG2_MEASURED;
    }
    if input.stored_nv_svn > 0 {
        flags |= UEFI_HANDOFF_FLAG_NV_SVN_ACTIVE;
    }

    h.flags = flags;
    h.rsdp_phys = input.rsdp_phys;
    // QA-036 §3(1): `kernel_vma_base` MUST equal `min_hh_vaddr` (`_text_start`).
    h.kernel_vma_base = input.parsed.kernel_vma_base;
    h.kernel_phys_base = kernel_phys_base;
    h.kernel_phys_size = input.parsed.kernel_span_bytes;
    h.bundle_phys = input.bundle_file.phys_addr;
    h.bundle_len = input.bundle_file.len as u64;
    h.verified_rollback_svn = input.verified.verified_rollback_svn;
    h.stored_nv_svn = input.stored_nv_svn;
    h.kernel_blake3 = input.verified.kernel_blake3;
    h.bundle_blake3 = input.verified.bundle_blake3;
    Ok(())
}

/// Reserve `0x8000..0x9000` (`AP_TRAMPOLINE_PHYS`), load higher-half `PT_LOAD`
/// segments into contiguous `< 2 GiB` `EfiLoaderData`, and pre-allocate handoff,
/// memory-map, page-table, and `< 2 GiB` trampoline pages (`QA-036 §3`).
pub fn prepare_kernel_and_handoff(
    bs: *mut EfiBootServices,
    input: &HandoffBuildInput<'_>,
) -> Result<PreparedHandoff, &'static str> {
    // QA-036 §3(3): Reserve `AP_TRAMPOLINE_PHYS` (`0x8000..0x9000`) before `ExitBootServices`.
    let _ = efi::alloc_pages_at(bs, EFI_LOADER_DATA, 1, AP_TRAMPOLINE_PHYS)
        .map_err(|_| "failed to reserve AP_TRAMPOLINE_PHYS (0x8000) pre-ExitBootServices")?;

    let kernel_pages =
        usize::try_from(input.parsed.kernel_span_bytes / PAGE_SIZE).map_err(|_| "kernel pages")?;
    let kernel_phys_base =
        efi::alloc_pages_below(bs, EFI_LOADER_DATA, kernel_pages, LOADER_MAX_PHYS_ADDR)
            .map_err(|_| "failed to allocate <2 GiB physical memory for kernel ELF")?;

    let kernel_span_usize =
        usize::try_from(input.parsed.kernel_span_bytes).map_err(|_| "kernel span usize")?;
    let dst_base = phys_to_mut_u8(kernel_phys_base)?;
    // SAFETY: `kernel_phys_base` holds `kernel_pages * 4096 == kernel_span_usize` uniquely owned bytes.
    unsafe {
        ptr::write_bytes(dst_base, 0, kernel_span_usize);
    }

    for seg in input.parsed.segments() {
        let rel_u64 = seg
            .vaddr
            .checked_sub(input.parsed.kernel_vma_base)
            .ok_or("segment vaddr below kernel_vma_base")?;
        let rel = usize::try_from(rel_u64).map_err(|_| "segment rel overflow")?;
        if rel
            .checked_add(seg.file_size)
            .is_none_or(|end| end > kernel_span_usize)
        {
            return Err("segment copy exceeds allocated kernel span");
        }
        let seg_dst = phys_to_mut_u8(kernel_phys_base + rel_u64)?;
        let src = &input.kernel_elf_bytes[seg.file_offset..seg.file_offset + seg.file_size];
        // SAFETY: `seg_dst..seg_dst+seg.file_size` lies inside uniquely owned `kernel_phys_base`
        // and does not overlap `input.kernel_elf_bytes`.
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), seg_dst, seg.file_size);
        }
    }

    let handoff_pages = size_of::<UefiBootHandoff>().div_ceil(4096);
    let handoff_phys =
        efi::alloc_pages_below(bs, EFI_LOADER_DATA, handoff_pages, LOADER_MAX_PHYS_ADDR)
            .map_err(|_| "failed to allocate UefiBootHandoff pages")?;
    init_handoff_block(handoff_phys, kernel_phys_base, input)?;

    let memmap_buf_phys =
        efi::alloc_pages_below(bs, EFI_LOADER_DATA, MEMMAP_BUF_PAGES, LOADER_MAX_PHYS_ADDR)
            .map_err(|_| "failed to allocate UEFI memory-map scratch buffer")?;

    let pt_pool_phys = efi::alloc_pages_below(
        bs,
        EFI_LOADER_DATA,
        HANDOFF_PT_POOL_PAGES,
        LOADER_MAX_PHYS_ADDR,
    )
    .map_err(|_| "failed to allocate handoff page-table pool")?;

    let trampoline_phys =
        efi::alloc_pages_below(bs, EFI_LOADER_CODE, 1, LOADER_MAX_PHYS_ADDR)
            .map_err(|_| "failed to allocate <2 GiB EfiLoaderCode trampoline page")?;
    let tramp_dst = phys_to_mut_u8(trampoline_phys)?;
    // SAFETY: `trampoline_phys` is a uniquely owned 4 KiB `EfiLoaderCode` page.
    unsafe {
        ptr::copy_nonoverlapping(CR3_JUMP_STUB.as_ptr(), tramp_dst, CR3_JUMP_STUB.len());
    }

    Ok(PreparedHandoff {
        kernel_phys_base,
        handoff_phys,
        memmap_buf_phys,
        pt_pool_phys,
        trampoline_phys,
    })
}

fn populate_usable_regions(
    handoff_phys: u64,
    memmap_buf_phys: u64,
    map_size: usize,
    desc_size: usize,
) -> Result<usize, &'static str> {
    if desc_size < size_of::<EfiMemoryDescriptor>() || map_size < desc_size {
        return Err("invalid UEFI memory map descriptor size");
    }
    let h_addr = usize::try_from(handoff_phys).map_err(|_| "handoff addr overflow")?;
    let h_ptr = ptr::with_exposed_provenance_mut::<UefiBootHandoff>(h_addr);
    // SAFETY: `handoff_phys` was initialized by `init_handoff_block` and is uniquely owned here.
    let handoff = unsafe { &mut *h_ptr };

    let base_usize = usize::try_from(memmap_buf_phys).map_err(|_| "memmap addr overflow")?;
    let count = map_size / desc_size;
    let mut out_len = 0usize;

    for i in 0..count {
        let entry_addr = base_usize + i * desc_size;
        let desc_ptr = ptr::with_exposed_provenance::<EfiMemoryDescriptor>(entry_addr);
        // SAFETY: `i * desc_size + size_of::<EfiMemoryDescriptor>() <= map_size` inside `memmap_buf_phys`.
        let desc = unsafe { ptr::read_unaligned(desc_ptr) };

        // QA-036 §3(5): Strictly include ONLY Conventional + BootServices RAM after
        // `ExitBootServices`, excluding `EfiLoaderCode`/`EfiLoaderData`/ACPI/Runtime/MMIO.
        let is_usable = matches!(
            desc.mem_type,
            EFI_CONVENTIONAL_MEMORY | EFI_BOOT_SERVICES_CODE | EFI_BOOT_SERVICES_DATA
        );
        if !is_usable || desc.number_of_pages == 0 {
            continue;
        }
        let len = desc
            .number_of_pages
            .checked_mul(PAGE_SIZE)
            .ok_or("UEFI memory descriptor length overflow")?;
        crate::memmap::push_usable_region(
            &mut handoff.usable_regions,
            &mut out_len,
            desc.physical_start,
            len,
        )?;
    }

    handoff.usable_region_count = u32::try_from(out_len).map_err(|_| "region count overflow")?;
    Ok(out_len)
}

/// Execute bounded `<= 4`-attempt `GetMemoryMap` + `ExitBootServices` (`P10-R2`) and
/// populate `UefiBootHandoff.usable_regions` from the final committed memory map.
pub fn exit_boot_services_and_populate_memmap(
    bs: *mut EfiBootServices,
    image_handle: EfiHandle,
    prepared: &PreparedHandoff,
) -> Result<usize, &'static str> {
    // SAFETY: `bs` is valid prior to `ExitBootServices`.
    let get_mm = unsafe { (*bs).get_memory_map };
    // SAFETY: `bs` is valid prior to `ExitBootServices`.
    let exit_bs = unsafe { (*bs).exit_boot_services };
    let buf_ptr = phys_to_mut_u8(prepared.memmap_buf_phys)?;
    let buf_cap = MEMMAP_BUF_PAGES * 4096;

    for _ in 0..MAX_EXIT_BOOT_SERVICES_ATTEMPTS {
        let mut map_size = buf_cap;
        let mut map_key = 0usize;
        let mut desc_size = 0usize;
        let mut desc_version = 0u32;

        let st = get_mm(
            &raw mut map_size,
            buf_ptr,
            &raw mut map_key,
            &raw mut desc_size,
            &raw mut desc_version,
        );
        if st == EFI_BUFFER_TOO_SMALL {
            return Err("UEFI memory map exceeded 64 KiB scratch buffer");
        }
        if st != EFI_SUCCESS {
            return Err("GetMemoryMap failed");
        }

        let exit_st = exit_bs(image_handle, map_key);
        if exit_st == EFI_SUCCESS {
            return populate_usable_regions(
                prepared.handoff_phys,
                prepared.memmap_buf_phys,
                map_size,
                desc_size,
            );
        }
    }
    Err("ExitBootServices failed after 4 bounded retries")
}

fn write_pte(table_phys: u64, index: usize, value: u64) -> Result<(), &'static str> {
    let base = phys_to_mut_u64(table_phys)?;
    let slot = base.wrapping_add(index);
    // SAFETY: `table_phys` is a 4 KiB page table (`512` `u64` entries) and `index < 512`.
    unsafe {
        ptr::write_volatile(slot, value);
    }
    Ok(())
}

fn read_pte(table_phys: u64, index: usize) -> Result<u64, &'static str> {
    let base = phys_to_mut_u64(table_phys)?;
    let slot = base.wrapping_add(index);
    // SAFETY: `table_phys` is a 4 KiB page table (`512` `u64` entries) and `index < 512`.
    Ok(unsafe { ptr::read_volatile(slot) })
}

fn get_or_alloc_table(
    pool: &mut PtPool,
    parent_phys: u64,
    index: usize,
    entry_flags: u64,
) -> Result<u64, &'static str> {
    let existing = read_pte(parent_phys, index)?;
    if (existing & PTE_PRESENT) != 0 {
        return Ok(existing & PTE_ADDR_MASK);
    }
    let child = pool.alloc_zeroed()?;
    write_pte(parent_phys, index, child | entry_flags)?;
    Ok(child)
}

fn map_4gib_2m_window(
    pool: &mut PtPool,
    pml4_phys: u64,
    pml4_index: usize,
    upper_flags: u64,
    leaf_flags: u64,
) -> Result<(), &'static str> {
    let pdpt = get_or_alloc_table(pool, pml4_phys, pml4_index, upper_flags)?;
    for gb in 0..4usize {
        let pd = get_or_alloc_table(pool, pdpt, gb, upper_flags)?;
        let gb_base = (gb as u64) * 512 * HUGE_PAGE_2M;
        for i in 0..512usize {
            let phys = gb_base + (i as u64) * HUGE_PAGE_2M;
            write_pte(pd, i, phys | leaf_flags)?;
        }
    }
    Ok(())
}

fn map_kernel_4k_wx(
    pool: &mut PtPool,
    pml4_phys: u64,
    parsed: &ParsedKernelElf,
    kernel_phys_base: u64,
) -> Result<(), &'static str> {
    let upper_flags = PTE_PRESENT | PTE_WRITABLE;
    for seg in parsed.segments() {
        let leaf_flags = if (seg.flags & PF_X) != 0 {
            PTE_PRESENT
        } else if (seg.flags & PF_W) != 0 {
            PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE
        } else {
            PTE_PRESENT | PTE_NO_EXECUTE
        };
        let seg_pages = seg.mem_size.div_ceil(PAGE_SIZE);
        for p in 0..seg_pages {
            let page_off = p.checked_mul(PAGE_SIZE).ok_or("kernel page offset overflow")?;
            let va = seg
                .vaddr
                .checked_add(page_off)
                .ok_or("kernel segment VA overflow")?;
            // QA-036 §3(4): Leave `_boot_stack_guard` strictly NOT PRESENT in initial PML4[511].
            if va == parsed.boot_stack_guard_va {
                continue;
            }
            let rel = va
                .checked_sub(parsed.kernel_vma_base)
                .ok_or("kernel VA below kernel_vma_base")?;
            let phys = kernel_phys_base
                .checked_add(rel)
                .ok_or("kernel phys addr overflow")?;
            let p4 = usize::try_from((va >> 39) & 0x1FF).map_err(|_| "p4")?;
            let p3 = usize::try_from((va >> 30) & 0x1FF).map_err(|_| "p3")?;
            let p2 = usize::try_from((va >> 21) & 0x1FF).map_err(|_| "p2")?;
            let p1 = usize::try_from((va >> 12) & 0x1FF).map_err(|_| "p1")?;

            let pdpt = get_or_alloc_table(pool, pml4_phys, p4, upper_flags)?;
            let pd = get_or_alloc_table(pool, pdpt, p3, upper_flags)?;
            let pt = get_or_alloc_table(pool, pd, p2, upper_flags)?;
            if (read_pte(pt, p1)? & PTE_PRESENT) != 0 {
                return Err("kernel leaf PTE collision");
            }
            write_pte(pt, p1, phys | leaf_flags)?;
        }
    }
    Ok(())
}

/// Build 4-level handoff page tables (`PML4[0]` `0..4 GiB` identity, `PML4[256]`
/// `0..4 GiB` `PHYS_MAP_BASE` RW+NX, `PML4[511]` 4 KiB strict W^X higher-half kernel
/// excluding `_boot_stack_guard`), enable `IA32_EFER.NXE` + `CR0.WP`, and jump via
/// the `< 2 GiB` `EfiLoaderCode` trampoline to Ring-0 `_uefi_start64(handoff_phys)`.
pub fn activate_page_tables_and_jump(
    prepared: &PreparedHandoff,
    parsed: &ParsedKernelElf,
) -> ! {
    let mut pool = PtPool::new(prepared.pt_pool_phys, HANDOFF_PT_POOL_PAGES);
    let Ok(pml4_phys) = pool.alloc_zeroed() else {
        halt_forever();
    };

    // Temporary 0..4 GiB identity map for `< 2 GiB` trampoline execution (dropped in Ring 0).
    if map_4gib_2m_window(
        &mut pool,
        pml4_phys,
        0,
        PTE_PRESENT | PTE_WRITABLE,
        PTE_PRESENT | PTE_WRITABLE | PTE_HUGE,
    )
    .is_err()
    {
        halt_forever();
    }

    // Physical direct-map (`PHYS_MAP_BASE = 0xFFFF_8000_0000_0000`, 0..4 GiB RW+NX).
    if map_4gib_2m_window(
        &mut pool,
        pml4_phys,
        256,
        PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE,
        PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE | PTE_HUGE,
    )
    .is_err()
    {
        halt_forever();
    }

    // Higher-half 4 KiB strict W^X kernel segments (`PML4[511]`, `_boot_stack_guard` unmapped).
    if map_kernel_4k_wx(&mut pool, pml4_phys, parsed, prepared.kernel_phys_base).is_err() {
        halt_forever();
    }

    enable_nxe_and_wp();

    // SAFETY: `ExitBootServices` succeeded, `EFER.NXE=1` and `CR0.WP=1` are active,
    // `prepared.trampoline_phys` lies in `< 2 GiB` `EfiLoaderCode` mapped identically
    // in both UEFI's active CR3 and `pml4_phys` (`PML4[0]`), and `pml4_phys` maps
    // `parsed.entry_va` (`_uefi_start64`) RX in `PML4[511]`.
    unsafe {
        asm!(
            "jmp {stub}",
            stub = in(reg) prepared.trampoline_phys,
            in("rcx") prepared.handoff_phys,
            in("rdx") pml4_phys,
            in("r8") parsed.entry_va,
            options(noreturn),
        );
    }
}

fn enable_nxe_and_wp() {
    let lo: u32;
    let hi: u32;
    // SAFETY: Reading `IA32_EFER` (`0xC000_0080`) in Ring-0 post-`ExitBootServices` context.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") IA32_EFER_MSR,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    let efer = (u64::from(hi) << 32) | u64::from(lo) | EFER_NXE_BIT;
    let new_lo = efer.to_le_bytes();
    let new_lo_u32 = u32::from_le_bytes([new_lo[0], new_lo[1], new_lo[2], new_lo[3]]);
    let new_hi_u32 = u32::from_le_bytes([new_lo[4], new_lo[5], new_lo[6], new_lo[7]]);
    // SAFETY: Enabling `IA32_EFER.NXE` prior to loading `CR3` with `PTE_NO_EXECUTE` entries.
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") IA32_EFER_MSR,
            in("eax") new_lo_u32,
            in("edx") new_hi_u32,
            options(nomem, nostack, preserves_flags),
        );
    }

    let cr0: u64;
    // SAFETY: Reading `CR0` in Ring-0 post-`ExitBootServices` context.
    unsafe {
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
    }
    let new_cr0 = cr0 | CR0_WP_BIT;
    // SAFETY: Enabling `CR0.WP` to enforce supervisor read-only W^X protections immediately.
    unsafe {
        asm!("mov cr0, {}", in(reg) new_cr0, options(nomem, nostack, preserves_flags));
    }
}

fn halt_forever() -> ! {
    // SAFETY: Unrecoverable post-`ExitBootServices` failure masks IRQs before halting.
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
    loop {
        // SAFETY: Unrecoverable post-`ExitBootServices` halt loop.
        unsafe {
            asm!("hlt", options(nomem, nostack));
        }
    }
}
