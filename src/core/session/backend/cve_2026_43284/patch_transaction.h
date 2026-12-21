// SPDX-License-Identifier: GPL-2.0-only
#ifndef DWFRAG_PATCH_TRANSACTION_H
#define DWFRAG_PATCH_TRANSACTION_H

#include <stddef.h>
#include <stdint.h>

#include "hook_planner.h"

struct xfrm_page_cache_writer;

struct dirtyfrag_patch_transaction {
    const char *lib;
    uint64_t tramp_aligned;
    uint8_t tramp_orig[16];
    uint64_t shell_off;
    uint32_t shell_len;
    uint8_t shell_orig[DIRTYFRAG_MAX_PATCH_LEN];
    int valid;
};

int dirtyfrag_patch_transaction_begin(struct dirtyfrag_patch_transaction *txn,
                                      const struct dirtyfrag_hook_plan *plan);

int dirtyfrag_patch_transaction_apply(struct dirtyfrag_patch_transaction *txn,
                                      struct xfrm_page_cache_writer *writer,
                                      const struct dirtyfrag_hook_plan *plan,
                                      const uint8_t *payload,
                                      size_t payload_len);

void dirtyfrag_patch_transaction_restore(struct dirtyfrag_patch_transaction *txn,
                                         struct xfrm_page_cache_writer *writer);

#endif
