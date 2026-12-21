// SPDX-License-Identifier: GPL-2.0-only
#ifndef DWFRAG_HOOK_PLANNER_H
#define DWFRAG_HOOK_PLANNER_H

#include <stddef.h>
#include <stdint.h>

#define DIRTYFRAG_BLOB_CODE_OFF   0x0
#define DIRTYFRAG_BLOB_FIRST_INSN 0x0c /* main.S first_inst_copy offset */
#define DIRTYFRAG_MAX_SHELLCODE_SIZE 4096u
#define DIRTYFRAG_MAX_PATCH_LEN 2048u

struct dirtyfrag_hook_plan {
    const char *lib;
    const char *sym;
    uint64_t hook_off;
    uint64_t shell_off;
    uint32_t first_insn;
    uint32_t hook_insn;
    uint32_t jmpback;
    size_t stage_len;
    size_t padded;
    uint64_t tramp_aligned;
    uint32_t tramp_pos;
};

int dirtyfrag_plan_hook(const char *lib, const char *sym, size_t stage_len,
                        struct dirtyfrag_hook_plan *plan);

#endif
