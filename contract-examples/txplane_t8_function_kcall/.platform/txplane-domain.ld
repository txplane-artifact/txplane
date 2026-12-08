OUTPUT_FORMAT("elf32-littleriscv")
OUTPUT_ARCH(riscv)
ENTRY(__txplane_domain_entry)

PHDRS
{
  text PT_LOAD FLAGS(5);
  rodata PT_LOAD FLAGS(4);
  data PT_LOAD FLAGS(6);
  dynamic PT_DYNAMIC FLAGS(6);
  ehframe PT_GNU_EH_FRAME FLAGS(4);
  stack PT_GNU_STACK FLAGS(6);
}

SECTIONS
{
  PROVIDE(__executable_start = 0);
  . = 0;
  .init : { KEEP(*(SORT_NONE(.init))) } :text
  .plt : { *(.plt) *(.iplt) } :text
  .text : { *(.text.unlikely .text.*_unlikely .text.unlikely.*) *(.text.exit .text.exit.*) *(.text.startup .text.startup.*) *(.text.hot .text.hot.*) *(SORT(.text.sorted.*)) *(.text .stub .text.* .gnu.linkonce.t.*) } :text
  .fini : { KEEP(*(SORT_NONE(.fini))) } :text
  . = ALIGN(0x1000);
  .rodata : { *(.rodata .rodata.* .gnu.linkonce.r.*) *(.rodata1) *(.srodata .srodata.*) *(.sdata2 .sbss2 .sbss2.*) } :rodata
  .eh_frame_hdr : { *(.eh_frame_hdr) *(.eh_frame_entry .eh_frame_entry.*) } :rodata :ehframe
  .eh_frame : { KEEP(*(.eh_frame)) *(.eh_frame.*) } :rodata
  . = ALIGN(0x1000);
  .data.rel.ro : { *(.data.rel.ro.local* .gnu.linkonce.d.rel.ro.local.*) *(.data.rel.ro .data.rel.ro.* .gnu.linkonce.d.rel.ro.*) } :data
  .dynamic : { *(.dynamic) } :data :dynamic
  .got : { *(.got) *(.igot) *(.got.plt) *(.igot.plt) } :data
  .preinit_array : { KEEP(*(.preinit_array)) } :data
  .init_array : { KEEP(*(.init_array .ctors)) } :data
  .fini_array : { KEEP(*(.fini_array .dtors)) } :data
  .data : { *(.data .data.* .gnu.linkonce.d.*) *(.data1) } :data
  .sdata : { *(.sdata .sdata.* .gnu.linkonce.s.*) } :data
  .bss (NOLOAD) : { *(.dynbss) *(.bss .bss.* .gnu.linkonce.b.*) *(COMMON) . = ALIGN(4); } :data
  .riscv.attributes 0 : { KEEP(*(.riscv.attributes)) }
  .comment 0 : { *(.comment) }
  /DISCARD/ : { *(.note.GNU-stack) *(.gnu_debuglink) *(.gnu.lto_*) }
}
