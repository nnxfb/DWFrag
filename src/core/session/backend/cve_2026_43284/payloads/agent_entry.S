// SPDX-License-Identifier: GPL-3.0-or-later
// Hook wrapper for the init-domain agent (works for libc++ sentry or libbase dtor hooks).
    .arch armv8-a
    .text
    .global agent_entry
agent_entry:
    stp x0, x1, [sp, #-16]!
    stp x2, x3, [sp, #-16]!
    stp x4, x5, [sp, #-16]!
    stp x6, x7, [sp, #-16]!
    stp x8, x9, [sp, #-16]!
    stp x10, x11, [sp, #-16]!
    stp x12, x13, [sp, #-16]!
    stp x14, x15, [sp, #-16]!
    stp x16, x17, [sp, #-16]!
    stp x18, x29, [sp, #-16]!
    str x30, [sp, #-16]!
    bl agent_main
    ldr x30, [sp], #16
    ldp x18, x29, [sp], #16
    ldp x16, x17, [sp], #16
    ldp x14, x15, [sp], #16
    ldp x12, x13, [sp], #16
    ldp x10, x11, [sp], #16
    ldp x8, x9, [sp], #16
    ldp x6, x7, [sp], #16
    ldp x4, x5, [sp], #16
    ldp x2, x3, [sp], #16
    ldp x0, x1, [sp], #16
first_inst_copy:
    .word 0xd503201f
    b jmpback_slot

    .section .jmpback, "ax"
    .balign 16, 0
    .global jmpback_slot
jmpback_slot:
    b .
