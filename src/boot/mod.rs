//! Xen x86/HVM Direct Boot ABI (PVH) 32-bit -> 64-bit entry trampoline and ELF note.
//!
//! Emits:
//! - `.note.Xen`: `XEN_ELFNOTE_PHYS32_ENTRY` (`type = 18`, name `"Xen\0"`, desc = `_pvh_start32`)
//! - `.text.boot`: 32-bit flat protected-mode entry (`EBX = &hvm_start_info`), builds 4 GiB
//!   2 MiB-page identity map, enables PAE + IA32_EFER.{LME,NXE} + CR0.{PG,WP,PE}, loads 64-bit GDT,
//!   switches to 64-bit long mode, sets 128 KiB boot stack, and jumps to `pvh_rust_entry(rdi)`.

pub mod boot_info;
pub mod pvh_info;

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

/* ---------- 32-bit PVH Entry Trampoline ---------- */
.section .text.boot, "ax", @progbits
.code32
.global _pvh_start32
_pvh_start32:
    cli
    cld

    /* Preserve hvm_start_info physical address (EBX) in ESI across page-table setup */
    mov esi, ebx

    /* Zero boot page tables (PML4 + PDPT + 4x PD = 6 * 4096 bytes = 6144 dwords) */
    lea edi, [_pvh_pml4]
    xor eax, eax
    mov ecx, (6 * 4096) / 4
    rep stosd

    /* PML4[0] = &_pvh_pdpt | Present(1) | Writable(2) */
    lea eax, [_pvh_pdpt]
    or eax, 0x03
    mov dword ptr [_pvh_pml4], eax

    /* PDPT[0..4] = &_pvh_pd[0..4] | Present | Writable */
    lea eax, [_pvh_pd0]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt + 0], eax

    lea eax, [_pvh_pd1]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt + 8], eax

    lea eax, [_pvh_pd2]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt + 16], eax

    lea eax, [_pvh_pd3]
    or eax, 0x03
    mov dword ptr [_pvh_pdpt + 24], eax

    /* Identity-map 0..4 GiB using 2048 x 2 MiB huge pages (0x83 = P | W | PS) */
    lea edi, [_pvh_pd0]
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

    /* Enable PAE (CR4.PAE = bit 5) */
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax

    /* Load PML4 physical address into CR3 */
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

    /* Load 64-bit GDT and far-jump (EA <imm32> <imm16>) into 64-bit long mode (CS = 0x08) */
    lgdt [_pvh_gdt_desc]
    .byte 0xea
    .long _pvh_start64
    .word 0x08

/* ---------- 64-bit Long Mode Entry ---------- */
.code64
.global _pvh_start64
_pvh_start64:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    /* Establish 16-byte-aligned 128 KiB boot stack */
    lea rsp, [rip + _pvh_stack_top]
    and rsp, -16
    xor rbp, rbp

    /* First SysV argument RDI = zero-extended 32-bit hvm_start_info physical addr */
    mov edi, esi
    call pvh_rust_entry

3:
    hlt
    jmp 3b

/* ---------- Minimal 64-bit GDT ---------- */
.balign 8
_pvh_gdt:
    .quad 0x0000000000000000    /* 0x00: null descriptor */
    .quad 0x00AF9A000000FFFF    /* 0x08: 64-bit kernel code (L=1, P=1, DPL=0, RX) */
    .quad 0x00CF92000000FFFF    /* 0x10: 64-bit kernel data (P=1, DPL=0, RW) */
_pvh_gdt_end:

_pvh_gdt_desc:
    .word (_pvh_gdt_end - _pvh_gdt - 1)
    .quad _pvh_gdt

/* ---------- Boot Stack & Page Tables (4 KiB aligned in .bss.boot) ---------- */
.section .bss.boot, "aw", @nobits
.balign 4096
_pvh_stack_bottom:
    .skip 131072
_pvh_stack_top:
.balign 4096
_pvh_pml4:
    .skip 4096
_pvh_pdpt:
    .skip 4096
_pvh_pd0:
    .skip 4096
_pvh_pd1:
    .skip 4096
_pvh_pd2:
    .skip 4096
_pvh_pd3:
    .skip 4096
"#
);
