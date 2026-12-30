/* HALOS x86_64 Xen HVM/PVH Direct Boot ABI Linker Script (Higher-Half -2 GiB).
 *
 * Physical layout (LMA) starts cleanly at 1 MiB (0x0010_0000) with strictly
 * non-overlapping, page-aligned PT_LOAD segments plus PT_NOTE carrying
 * `XEN_ELFNOTE_PHYS32_ENTRY` (`type = 18`).
 *
 * Virtual layout (VMA):
 * - `.text.boot` + `.note.Xen` + `.bss.boot`: identity VMA == LMA at 0x0010_0000
 *   (used exclusively during 32->64 long-mode bring-up, dropped when PML4[0] is cleared).
 * - `.text`, `.rodata`, `.data`, `.bss` (including guard-bounded boot stack):
 *   linked in the higher-half -2 GiB kernel window (`KERNEL_VMA = 0xFFFFFFFF80000000`)
 *   with `LMA = VMA - KERNEL_VMA`.
 */

ENTRY(_pvh_start32)

KERNEL_VMA = 0xFFFFFFFF80000000;
KERNEL_LMA = 0x00100000;

PHDRS
{
    boot     PT_LOAD FLAGS(5); /* R | X  (32-bit PVH entry trampoline) */
    boot_bss PT_LOAD FLAGS(6); /* R | W  (temporary boot page tables) */
    text     PT_LOAD FLAGS(5); /* R | X  (higher-half kernel code) */
    rodata   PT_LOAD FLAGS(4); /* R      (higher-half kernel read-only data) */
    data     PT_LOAD FLAGS(6); /* R | W  (higher-half kernel data + bss + guarded boot stack) */
    note     PT_NOTE FLAGS(4); /* R      (consolidated Xen PVH + HALOS UEFI ELF notes; QA-037) */
}

SECTIONS
{
    . = KERNEL_LMA;
    _kernel_phys_start = .;

    .text.boot : ALIGN(4096)
    {
        KEEP(*(.text.boot))
    } :boot

    /* Single PT_NOTE segment carrying XEN_ELFNOTE_PHYS32_ENTRY immediately followed by
     * HALOS_ELFNOTE_UEFI64_ENTRY & HALOS_ELFNOTE_BOOT_STACK_GUARD (`QA-037 §1`), ensuring
     * `rust-vmm/linux-loader` (Firecracker + Cloud Hypervisor), QEMU PVH, Xen PVH, and
     * `boot/halos-uefi-loader` all consume the single byte-identical kernel ELF. */
    .note.Xen : ALIGN(4)
    {
        KEEP(*(.note.Xen))
        KEEP(*(.note.HalosBoot))
    } :boot :note

    . = ALIGN(4096);
    .bss.boot : ALIGN(4096)
    {
        *(.bss.boot)
        . = ALIGN(4096);
    } :boot_bss

    /* Advance VMA into higher-half (-2 GiB) while keeping LMA contiguous above boot tables */
    . = KERNEL_VMA + ALIGN(4096);

    .text : AT(ADDR(.text) - KERNEL_VMA) ALIGN(4096)
    {
        *(.text .text.*)
    } :text
    _text_start = ADDR(.text);
    . = ALIGN(4096);
    _text_end = .;

    .rodata : AT(ADDR(.rodata) - KERNEL_VMA) ALIGN(4096)
    {
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
    } :rodata
    _rodata_start = ADDR(.rodata);
    . = ALIGN(4096);
    _rodata_end = .;

    .data : AT(ADDR(.data) - KERNEL_VMA) ALIGN(4096)
    {
        *(.data .data.*)
        *(.got .got.*)
    } :data
    _data_start = ADDR(.data);

    .bss : AT(ADDR(.bss) - KERNEL_VMA) ALIGN(4096)
    {
        _bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        _boot_stack_guard = .;
        . += 4096;
        _boot_stack_bottom = .;
        . += 131072; /* 128 KiB guard-bounded boot stack */
        _boot_stack_top = .;
        . = ALIGN(4096);
        _bss_end = .;
    } :data
    _data_end = .;

    _kernel_phys_end = . - KERNEL_VMA;

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.comment*)
        *(.note.GNU-stack*)
    }
}
