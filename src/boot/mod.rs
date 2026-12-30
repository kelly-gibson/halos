//! Xen x86/HVM Direct Boot ABI (PVH) 32-bit -> 64-bit higher-half entry trampoline and ELF note.
//!
//! Emits:
//! - `.note.Xen`: `XEN_ELFNOTE_PHYS32_ENTRY` (`type = 18`, name `"Xen\0"`, desc = `_pvh_start32`)
//! - `.text.boot` (physical `0x0010_0000`, VMA == LMA): 32-bit flat protected-mode entry
//!   (`EBX = &hvm_start_info`), builds initial boot page tables in `.bss.boot`:
//!   - `PML4[0]`   -> temporary low identity map (`0..4 GiB`, 2 MiB pages, dropped in `arch::init`)
//!   - `PML4[256]` -> physical direct-map (`0xFFFF_8000_0000_0000`, `0..4 GiB`, 2 MiB RW+NX)
//!   - `PML4[511]` -> higher-half kernel (`0xFFFF_FFFF_8000_0000`, `PDPT_HI[510]`, `0..1 GiB` 2 MiB)
//!
//!   Enables `CR4.PAE`, `IA32_EFER.{LME,NXE}`, `CR0.{PG,WP,PE}`, loads 64-bit GDT, far-jumps to
//!   `_pvh_start64_low`, and transitions via absolute 64-bit jump to higher-half `_pvh_start64`.
//! - `.text` (`_pvh_start64`, higher-half `0xFFFF_FFFF_8000_0000+`): loads guard-bounded
//!   higher-half `_boot_stack_top`, passes `RDI = start_info_phys`, and calls `pvh_rust_entry`.

pub mod boot_info;
pub mod modules;
pub mod pvh_info;
pub mod uefi_info;

use core::arch::global_asm;

global_asm!(
    r#"
/* ---------- ELF Note: XEN_ELFNOTE_PHYS32_ENTRY (type = 18) ---------- */
.section .note.Xen, "a", @note
.balign 4
    .long 4                 /* n_namesz = strlen("Xen") + 1 */
    .long 4                 /* n_descsz = sizeof(uint32_t) */
    .long 18                /* XEN_ELFNOTE_PHYS32_ENTRY */
    .asciz "Xen"
.balign 4
    .long _pvh_start32
.balign 4

/* ---------- ELF Notes: HALOS_ELFNOTE_UEFI64_ENTRY & BOOT_STACK_GUARD (QA-036) ---------- */
.section .note.HalosBoot, "a", @note
.balign 4
    .long 6                 /* n_namesz = strlen("HALOS") + 1 */
    .long 8                 /* n_descsz = sizeof(uint64_t) */
    .long 0x48410010        /* HALOS_ELFNOTE_UEFI64_ENTRY */
    .asciz "HALOS"
.balign 4
    .quad _uefi_start64
.balign 4
    .long 6                 /* n_namesz = strlen("HALOS") + 1 */
    .long 8                 /* n_descsz = sizeof(uint64_t) */
    .long 0x48410011        /* HALOS_ELFNOTE_BOOT_STACK_GUARD */
    .asciz "HALOS"
.balign 4
    .quad _boot_stack_guard
.balign 4

/* ---------- 32-bit PVH Entry Trampoline (physical 0x0010_0000) ---------- */
.section .text.boot, "ax", @progbits
.code32
.global _pvh_start32
.type _pvh_start32, @function
_pvh_start32:
    cli
    cld

    /* Preserve hvm_start_info physical address (EBX) in ESI across page-table setup */
    mov esi, ebx

    /* Zero all 12 boot page-table pages (12 * 4096 = 49152 bytes = 12288 dwords) */
    lea edi, [_pvh_pml4]
    xor eax, eax
    mov ecx, (12 * 4096) / 4
    rep stosd

    /* PML4[0] = &_pvh_pdpt_low | Present(1) | Writable(2) (temporary low identity map) */
    lea eax, [_pvh_pdpt_low]
    or eax, 0x03
    mov dword ptr [_pvh_pml4 + 0], eax
    mov dword ptr [_pvh_pml4 + 4], 0

    /* PML4[256] (0xFFFF_8000_0000_0000) = &_pvh_pdpt_phys | Present | Writable | NX (bit 63) */
    lea eax, [_pvh_pdpt_phys]
    or eax, 0x03
    mov dword ptr [_pvh_pml4 + 256 * 8], eax
    mov dword ptr [_pvh_pml4 + 256 * 8 + 4], 0x80000000

    /* PML4[511] (0xFFFF_FFFF_8000_0000) = &_pvh_pdpt_hi | Present | Writable */
    lea eax, [_pvh_pdpt_hi]
    or eax, 0x03
    mov dword ptr [_pvh_pml4 + 511 * 8], eax
    mov dword ptr [_pvh_pml4 + 511 * 8 + 4], 0

    /* PDPT_LOW[0..4] = &_pvh_pd_low[0..4] | Present | Writable */
    lea eax, [_pvh_pd_low0]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt_low + 0], eax

    lea eax, [_pvh_pd_low1]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt_low + 8], eax

    lea eax, [_pvh_pd_low2]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt_low + 16], eax

    lea eax, [_pvh_pd_low3]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt_low + 24], eax

    /* PDPT_PHYS[0..4] = &_pvh_pd_phys[0..4] | Present | Writable | NX */
    lea eax, [_pvh_pd_phys0]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt_phys + 0], eax
    mov dword ptr [_pvh_pdpt_phys + 4], 0x80000000

    lea eax, [_pvh_pd_phys1]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt_phys + 8], eax
    mov dword ptr [_pvh_pdpt_phys + 12], 0x80000000

    lea eax, [_pvh_pd_phys2]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt_phys + 16], eax
    mov dword ptr [_pvh_pdpt_phys + 20], 0x80000000

    lea eax, [_pvh_pd_phys3]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt_phys + 24], eax
    mov dword ptr [_pvh_pdpt_phys + 28], 0x80000000

    /* PDPT_HI[510] (0xFFFF_FFFF_8000_0000..+1 GiB) = &_pvh_pd_low0 | Present | Writable */
    lea eax, [_pvh_pd_low0]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt_hi + 510 * 8], eax
    mov dword ptr [_pvh_pdpt_hi + 510 * 8 + 4], 0

    /* Temporary low identity & initial higher-half map: 0..4 GiB via 2048 x 2 MiB (0x83 = P|W|PS) */
    lea edi, [_pvh_pd_low0]
    xor eax, eax
    mov ecx, 2048
2:
    mov edx, eax
    or edx, 0x83
    mov dword ptr [edi], edx
    mov dword ptr [edi + 4], 0
    add eax, 0x00200000
    add edi, 8
    dec ecx
    jnz 2b

    /* Physical Direct-Map (PML4[256]): 0..4 GiB via 2048 x 2 MiB RW+NX (0x8000_0000_0000_0083) */
    lea edi, [_pvh_pd_phys0]
    xor eax, eax
    mov ecx, 2048
3:
    mov edx, eax
    or edx, 0x83
    mov dword ptr [edi], edx
    mov dword ptr [edi + 4], 0x80000000
    add eax, 0x00200000
    add edi, 8
    dec ecx
    jnz 3b

    /* Enable PAE (CR4.PAE = bit 5) */
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax

    /* Load boot PML4 physical address into CR3 */
    lea eax, [_pvh_pml4]
    mov cr3, eax

    /* Enable Long Mode (LME = bit 8) and No-Execute (NXE = bit 11) in IA32_EFER (MSR 0xC0000080) */
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr

    /* Enable Paging (CR0.PG = bit 31), Write Protect (CR0.WP = bit 16), and Protected Mode (CR0.PE = bit 0) */
    mov eax, cr0
    or eax, 0x80010001
    mov cr0, eax

    /* Load temporary 64-bit GDT and far-jump (EA <imm32> <imm16>) into low 64-bit trampoline */
    lgdt [_pvh_gdt_desc]
    .byte 0xea
    .long _pvh_start64_low
    .word 0x08
.size _pvh_start32, . - _pvh_start32

/* ---------- Low 64-bit Trampoline -> Absolute Jump into Higher-Half ---------- */
.code64
.type _pvh_start64_low, @function
_pvh_start64_low:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    movabs rax, offset _pvh_start64
    jmp rax
.size _pvh_start64_low, . - _pvh_start64_low

/* ---------- Minimal Temporary 64-bit GDT (replaced by higher-half GDT in arch::gdt::init) ---------- */
.balign 8
.type _pvh_gdt, @object
_pvh_gdt:
    .quad 0x0000000000000000    /* 0x00: null descriptor */
    .quad 0x00AF9A000000FFFF    /* 0x08: 64-bit kernel code (L=1, P=1, DPL=0, RX) */
    .quad 0x00CF92000000FFFF    /* 0x10: 64-bit kernel data (P=1, DPL=0, RW) */
_pvh_gdt_end:
.size _pvh_gdt, . - _pvh_gdt

.type _pvh_gdt_desc, @object
_pvh_gdt_desc:
    .word (_pvh_gdt_end - _pvh_gdt - 1)
    .quad _pvh_gdt
.size _pvh_gdt_desc, . - _pvh_gdt_desc

/* ---------- Higher-Half 64-bit Entry (0xFFFF_FFFF_8000_0000+) ---------- */
.section .text, "ax", @progbits
.code64
.global _pvh_start64
.type _pvh_start64, @function
_pvh_start64:
    /* Establish 16-byte-aligned higher-half guard-bounded boot stack */
    lea rsp, [rip + _boot_stack_top]
    and rsp, -16
    xor rbp, rbp

    /* First SysV argument RDI = zero-extended 32-bit hvm_start_info physical addr */
    mov edi, esi
    call pvh_rust_entry

4:
    hlt
    jmp 4b
.size _pvh_start64, . - _pvh_start64

/* ---------- Higher-Half 64-bit UEFI Entry (QA-036) ---------- */
.section .text, "ax", @progbits
.code64
.global _uefi_start64
.type _uefi_start64, @function
_uefi_start64:
    cli
    cld
    /* Establish 16-byte-aligned higher-half guard-bounded boot stack */
    lea rsp, [rip + _boot_stack_top]
    and rsp, -16
    xor rbp, rbp

    /* First SysV argument RDI already holds UefiBootHandoff physical address */
    call uefi_rust_entry

5:
    hlt
    jmp 5b
.size _uefi_start64, . - _uefi_start64

/* ---------- Boot Page Tables (12 x 4 KiB = 48 KiB contiguous in low physical .bss.boot) ---------- */
.section .bss.boot, "aw", @nobits
.balign 4096
_pvh_pml4:
    .skip 4096
_pvh_pdpt_low:
    .skip 4096
_pvh_pd_low0:
    .skip 4096
_pvh_pd_low1:
    .skip 4096
_pvh_pd_low2:
    .skip 4096
_pvh_pd_low3:
    .skip 4096
_pvh_pdpt_phys:
    .skip 4096
_pvh_pd_phys0:
    .skip 4096
_pvh_pd_phys1:
    .skip 4096
_pvh_pd_phys2:
    .skip 4096
_pvh_pd_phys3:
    .skip 4096
_pvh_pdpt_hi:
    .skip 4096
"#
);
