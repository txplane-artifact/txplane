OUTPUT_FORMAT("elf32-littleriscv")
OUTPUT_ARCH(riscv)
ENTRY(__txplane_domain_entry)

/*
 * Formal TxPlane submissions are page-packed by protection class. Keep all
 * executable instructions in the leading RX class, immutable metadata in the
 * following R class, and private writable state in the final RW class. The
 * deployment verifier later normalizes these classes into the canonical
 * DomainImage layout.
 */
PHDRS
{
  text    PT_LOAD FLAGS(5);
  rodata  PT_LOAD FLAGS(4);
  data    PT_LOAD FLAGS(6);
  dynamic PT_DYNAMIC FLAGS(6);
  stack   PT_GNU_STACK FLAGS(6);
}

SECTIONS
{
  PROVIDE(__executable_start = 0);
  . = 0;

  .init           : { KEEP(*(SORT_NONE(.init))) } :text
  .plt            : { *(.plt) *(.iplt) } :text
  .text           : { *(.text.unlikely .text.*_unlikely .text.unlikely.*) *(.text.exit .text.exit.*) *(.text.startup .text.startup.*) *(.text.hot .text.hot.*) *(SORT(.text.sorted.*)) *(.text .stub .text.* .gnu.linkonce.t.*) } :text
  .fini           : { KEEP(*(SORT_NONE(.fini))) } :text
  PROVIDE(__etext = .);
  PROVIDE(_etext = .);
  PROVIDE(etext = .);

  . = ALIGN(0x1000);
  /* Anchor the R PT_LOAD at the canonical page even when early tables are empty. */
  .txplane.ro.start : { LONG(0); } :rodata
  .hash           : { *(.hash) } :rodata
  .gnu.hash       : { *(.gnu.hash) } :rodata
  .dynsym         : { *(.dynsym) } :rodata
  .dynstr         : { *(.dynstr) } :rodata
  .gnu.version    : { *(.gnu.version) } :rodata
  .gnu.version_d  : { *(.gnu.version_d) } :rodata
  .gnu.version_r  : { *(.gnu.version_r) } :rodata
  .rela.dyn       : { *(.rela.init) *(.rela.text .rela.text.*) *(.rela.rodata .rela.rodata.*) *(.rela.data .rela.data.*) *(.rela.got) *(.rela.sdata .rela.sdata.*) *(.rela.bss .rela.bss.*) *(.rela.ifunc) } :rodata
  .rela.plt       : { *(.rela.plt) *(.rela.iplt) } :rodata
  .rodata         : { *(.rodata .rodata.* .gnu.linkonce.r.*) *(.rodata1) *(.srodata .srodata.*) *(.sdata2 .sdata2.*) *(.sbss2 .sbss2.*) } :rodata
  .gcc_except_table : { *(.gcc_except_table .gcc_except_table.*) } :rodata

  . = ALIGN(0x1000);
  /* Avoid GNU ld's special RELRO placement rule for the conventional output
   * section name: TxPlane maps the whole class RW and requires it to begin at
   * the immediately following canonical page. */
  .txplane.data.rel.ro : { *(.data.rel.ro.local* .gnu.linkonce.d.rel.ro.local.*) *(.data.rel.ro .data.rel.ro.* .gnu.linkonce.d.rel.ro.*) } :data
  .dynamic       : { *(.dynamic) } :data :dynamic
  .got           : { *(.got) *(.igot) *(.got.plt) *(.igot.plt) } :data

  .preinit_array : { PROVIDE_HIDDEN(__preinit_array_start = .); KEEP(*(.preinit_array)); PROVIDE_HIDDEN(__preinit_array_end = .); } :data
  .init_array    : { PROVIDE_HIDDEN(__init_array_start = .); KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*) SORT_BY_INIT_PRIORITY(.ctors.*))); KEEP(*(.init_array .ctors)); PROVIDE_HIDDEN(__init_array_end = .); } :data
  .fini_array    : { PROVIDE_HIDDEN(__fini_array_start = .); KEEP(*(SORT_BY_INIT_PRIORITY(.fini_array.*) SORT_BY_INIT_PRIORITY(.dtors.*))); KEEP(*(.fini_array .dtors)); PROVIDE_HIDDEN(__fini_array_end = .); } :data

  .data          : { __DATA_BEGIN__ = .; *(.data .data.* .gnu.linkonce.d.*) *(.data1) } :data
  .sdata         : { __SDATA_BEGIN__ = .; *(.sdata .sdata.* .gnu.linkonce.s.*) } :data
  _edata = .;
  PROVIDE(edata = .);
  __bss_start = .;
  .sbss (NOLOAD) : { *(.dynsbss) *(.sbss .sbss.* .gnu.linkonce.sb.*) *(.scommon) } :data
  .bss (NOLOAD)  : { *(.dynbss) *(.bss .bss.* .gnu.linkonce.b.*) *(COMMON) . = ALIGN(4); } :data
  __BSS_END__ = .;
  __global_pointer$ = MIN(__SDATA_BEGIN__ + 0x800, MAX(__DATA_BEGIN__ + 0x800, __BSS_END__ - 0x800));
  _end = .;
  PROVIDE(end = .);

  .riscv.attributes 0 : { KEEP(*(.riscv.attributes)) }
  .comment 0 : { *(.comment) }
  /* Contracts use panic=abort and the VM has no unwinder. Keeping .eh_frame
   * can cross a page after the stripped output is laid out, leaving a hidden
   * hole between the R and RW classes. */
  /DISCARD/ : { *(.eh_frame_hdr) *(.eh_frame_entry .eh_frame_entry.*) *(.eh_frame .eh_frame.*) *(.note.GNU-stack) *(.gnu_debuglink) *(.gnu.lto_*) }
}
