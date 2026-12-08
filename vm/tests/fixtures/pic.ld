ENTRY(_start)
PHDRS {
    code PT_LOAD FLAGS(5);
    ro PT_LOAD FLAGS(4);
    dynamic PT_DYNAMIC FLAGS(4);
}
SECTIONS {
    /DISCARD/ : { *(.got*) *(.riscv.attributes) }
    . = 0;
    .text : { *(.text) . = ALIGN(4096); } :code
    .dynsym : { *(.dynsym) } :ro
    .dynstr : { *(.dynstr) } :ro
    .hash : { *(.hash) } :ro
    .gnu.hash : { *(.gnu.hash) } :ro
    .dynamic : { *(.dynamic) } :ro :dynamic
}
