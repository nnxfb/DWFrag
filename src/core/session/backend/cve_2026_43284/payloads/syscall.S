// SPDX-License-Identifier: GPL-3.0-or-later
// Raw AArch64 syscall entry for the init-domain payload.

    .arch armv8-a
    .text
    .p2align 2

    .global syscall
    .type syscall, %function
syscall:
    svc #0
    ret
    .size syscall, .-syscall

    .global syscall_0
    .type syscall_0, %function
syscall_0:
    mov x8, x0
    b syscall
    .size syscall_0, .-syscall_0

    .global syscall_1
    .type syscall_1, %function
syscall_1:
    mov x8, x0
    mov x0, x1
    b syscall
    .size syscall_1, .-syscall_1

    .global syscall_2
    .type syscall_2, %function
syscall_2:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    b syscall
    .size syscall_2, .-syscall_2

    .global syscall_3
    .type syscall_3, %function
syscall_3:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    b syscall
    .size syscall_3, .-syscall_3

    .global syscall_4
    .type syscall_4, %function
syscall_4:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    b syscall
    .size syscall_4, .-syscall_4

    .global syscall_5
    .type syscall_5, %function
syscall_5:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    b syscall
    .size syscall_5, .-syscall_5

    .global syscall_6
    .type syscall_6, %function
syscall_6:
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    b syscall
    .size syscall_6, .-syscall_6
