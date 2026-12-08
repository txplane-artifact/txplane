OUTPUT_FORMAT("elf32-littleriscv")
OUTPUT_ARCH(riscv)
ENTRY(security_hook_entry)

PHDRS
{
  text PT_LOAD FLAGS(5);
  rodata PT_LOAD FLAGS(4);
  dynamic PT_DYNAMIC FLAGS(4);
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
  PROVIDE(__etext = .);
  . = ALIGN(0x1000);
  .txplane.security_facts : { KEEP(*(.txplane.security_facts)) } :rodata
  .rodata : { *(.rodata .rodata.* .gnu.linkonce.r.*) *(.rodata1) *(.srodata .srodata.*) *(.sdata2 .sbss2 .sbss2.*) } :rodata
  .eh_frame_hdr : { *(.eh_frame_hdr) *(.eh_frame_entry .eh_frame_entry.*) } :rodata :ehframe
  .eh_frame : { KEEP(*(.eh_frame)) *(.eh_frame.*) } :rodata
  /* All metadata shares the same immutable PT_LOAD. Page padding here bought
     no additional protection and consumed one module-pool page per module. */
  . = ALIGN(4);
  .data.rel.ro : { *(.data.rel.ro.local* .gnu.linkonce.d.rel.ro.local.*) *(.data.rel.ro .data.rel.ro.* .gnu.linkonce.d.rel.ro.*) } :rodata
  .dynamic : { *(.dynamic) } :rodata :dynamic
  .got : { *(.got) *(.igot) *(.got.plt) *(.igot.plt) } :rodata
  .data : { *(.data .data.* .gnu.linkonce.d.*) *(.data1) } :rodata
  .sdata : { *(.sdata .sdata.* .gnu.linkonce.s.*) } :rodata
  .bss (NOLOAD) : { *(.dynbss) *(.bss .bss.* .gnu.linkonce.b.*) *(COMMON) . = ALIGN(4); } :rodata
  .riscv.attributes 0 : { KEEP(*(.riscv.attributes)) }
  .comment 0 : { *(.comment) }
  /DISCARD/ : { *(.note.GNU-stack) *(.gnu_debuglink) *(.gnu.lto_*) }
}
