// SPDX-License-Identifier: GPL-2.0-only
#ifndef DWFRAG_ELF64_AARCH64_H
#define DWFRAG_ELF64_AARCH64_H

#include <stddef.h>
#include <stdint.h>

int find_hook_target(const char *libcxx, const char *symname,
                     uint64_t *hook_target, uint64_t *payload_target,
                     uint32_t *first_instruction, size_t shellcode_size);

#endif
