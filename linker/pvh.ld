/* HALOS x86_64 Xen HVM/PVH Direct Boot ABI Linker Script.
 *
 * Strictly non-overlapping, page-aligned PT_LOAD segments starting at 1 MiB
 * (0x0010_0000), plus PT_NOTE carrying `XEN_ELFNOTE_PHYS32_ENTRY` (`type = 18`).
 */

ENTRY(_pvh_start32)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R | X */
    rodata PT_LOAD FLAGS(4); /* R */
    data   PT_LOAD FLAGS(6); /* R | W */
    note   PT_NOTE FLAGS(4); /* R */
}

SECTIONS
{
    . = 0x00100000;
    _kernel_start = .;

    .text : ALIGN(4096)
    {
        KEEP(*(.text.boot))
        *(.text .text.*)
    } :text

    . = ALIGN(4096);
    .rodata : ALIGN(4096)
    {
        *(.rodata .rodata.*)
    } :rodata

    .note.Xen : ALIGN(4)
    {
        KEEP(*(.note.Xen))
    } :rodata :note

    . = ALIGN(4096);
    .data : ALIGN(4096)
    {
        *(.data .data.*)
        *(.got .got.*)
    } :data

    .bss : ALIGN(4096)
    {
        _bss_start = .;
        *(.bss.boot)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        _bss_end = .;
    } :data

    _kernel_end = .;

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.comment*)
        *(.note.GNU-stack*)
    }
}
