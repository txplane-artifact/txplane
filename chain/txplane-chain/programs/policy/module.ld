PHDRS { text PT_LOAD FLAGS(5); rodata PT_LOAD FLAGS(4); }
SECTIONS {
  . = 0;
  .text : { *(.text*) . = ALIGN(4); LONG(0); } :text
  . = ALIGN(4096);
  .rodata : { *(.rodata*) } :rodata
  /DISCARD/ : { *(.dynsym .dynstr .hash .gnu.hash .dynamic .comment) }
}
