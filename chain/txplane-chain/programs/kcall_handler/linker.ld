ENTRY(_start)

SECTIONS
{
    . = 0x10000;

    .rodata : ALIGN(4) {
        KEEP(*(.rodata*))
    }

    .text : ALIGN(4) {
        KEEP(*(.text.start))
        *(.text*)
    }

    .bss : ALIGN(4) {
        *(.bss*)
    }
}
