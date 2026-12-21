// SPDX-License-Identifier: GPL-2.0-only
#ifndef DWFRAG_INIT_PAYLOAD_BUILDER_H
#define DWFRAG_INIT_PAYLOAD_BUILDER_H

#include <stddef.h>
#include <stdint.h>

#include "hook_planner.h"

const uint8_t *dirtyfrag_payload_blob(size_t *out_len);
uint8_t *dirtyfrag_build_init_payload(const struct dirtyfrag_hook_plan *plan,
                                      size_t *out_len);

#endif
