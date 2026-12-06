/* HALOS v0.5.0 x86_64 Ring-3 User-Space Linker Script.
 *
 * Links standalone Ring-3 executables (`sentinel-core`, `berth`, stackless
 * services) at canonical low-half base `0x0040_0000` with strict W^X,
 * 4 KiB page-aligned non-overlapping `PT_LOAD` segments and a `PT_NOTE`
 * segment carrying `.note.halos` (`HALOS_NOTE_TYPE_ABI`).
 */

ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R | X  (executable code) */
    rodata PT_LOAD FLAGS(4); /* R      (read-only data + .note.halos) */
    note   PT_NOTE FLAGS(4); /* R      (.note.halos ABI descriptor) */
    data   PT_LOAD FLAGS(6); /* R | W  (writable data + BSS) */
}

SECTIONS
{
    . = 0x00400000;

    .text : ALIGN(4096)
    {
        *(.text.start .text._start)
        *(.text .text.*)
    } :text

    . = ALIGN(4096);

    .rodata : ALIGN(4096)
    {
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
    } :rodata

    .note.halos : ALIGN(4)
    {
        KEEP(*(.note.halos))
    } :rodata :note

    . = ALIGN(4096);

    .data : ALIGN(4096)
    {
        *(.data .data.*)
        *(.got .got.*)
    } :data

    .bss : ALIGN(16)
    {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.comment*)
        *(.note.gnu.*)
        *(.note.GNU-stack*)
    }
}
