// SPDX-License-Identifier: GPL-2.0-only
// Runtime input passed from the Java IpSecManager bridge to the DirtyFrag backend.
#ifndef DWFRAG_DIRTYFRAG_RUNTIME_H
#define DWFRAG_DIRTYFRAG_RUNTIME_H

#include <stddef.h>
#include <stdint.h>

struct dirtyfrag_runtime {
    int encap_port;
    int sender_port;
    uint32_t spi;
    uint8_t aes_key[32];
    char tag[16];
    char mutex_path[32];
};

int dirtyfrag_hex_to_bytes(const char *hex, uint8_t *out, size_t len);
int dirtyfrag_runtime_parse_args(struct dirtyfrag_runtime *runtime,
                                 int argc, char **argv);

#endif
