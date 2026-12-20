// SPDX-License-Identifier: GPL-3.0-or-later
    .text
    .global _start
    .type _start, %function
_start:
    mov x29, #0
    mov x30, #0
    ldr x0, [sp]        // argc
    add x1, sp, #8      // argv
    bl run
    mov x8, #94         // exit_group(rc)
    svc #0
    brk #0
