/* SPDX-License-Identifier: GPL-3.0-or-later */
SECTIONS {
  . = 0x2bbf0;
  .text : { *(.text.agent_entry) *(.text*) }
  .rodata : { *(.rodata*) }
  .data : { *(.data*) *(.bss*) *(COMMON) }
  .jmpback : { *(.jmpback) }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.llvm_addrsig) }
}
