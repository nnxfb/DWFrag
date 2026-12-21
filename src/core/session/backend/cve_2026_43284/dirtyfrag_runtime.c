// SPDX-License-Identifier: GPL-2.0-only
#include "dirtyfrag_runtime.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int dirtyfrag_hex_to_bytes(const char *hex, uint8_t *out, size_t len) {
    if (strlen(hex) != len * 2) return -1;
    for (size_t i = 0; i < len; i++) {
        unsigned int b;
        if (sscanf(hex + i * 2, "%2x", &b) != 1) return -1;
        out[i] = (uint8_t)b;
    }
    return 0;
}

static void dirtyfrag_make_run_tag(struct dirtyfrag_runtime *runtime) {
    static const char hx[] = "0123456789abcdef";
    unsigned int v = (unsigned int)getpid() * 2654435761u;
    int r = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (r >= 0) {
        unsigned int rnd = 0;
        if (read(r, &rnd, sizeof(rnd)) == (ssize_t)sizeof(rnd)) v ^= rnd;
        close(r);
    }
    for (int i = 0; i < 8; i++) {
        runtime->tag[i] = hx[(v >> ((7 - i) * 4)) & 0xf];
    }
    runtime->tag[8] = '\0';
    snprintf(runtime->mutex_path, sizeof(runtime->mutex_path), "/dev/dfn");
}

int dirtyfrag_runtime_parse_args(struct dirtyfrag_runtime *runtime,
                                 int argc, char **argv) {
    int encap = 0, sender = 0, have_aes = 0;
    uint32_t spi = 0;
    uint8_t aes_key[32] = {0};
    if (!runtime) return 2;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--encap-port") && i + 1 < argc) {
            encap = atoi(argv[++i]);
        } else if (!strcmp(a, "--sender-port") && i + 1 < argc) {
            sender = atoi(argv[++i]);
        } else if (!strcmp(a, "--spi") && i + 1 < argc) {
            spi = (uint32_t)strtoul(argv[++i], NULL, 0);
        } else if (!strcmp(a, "--aes-key") && i + 1 < argc) {
            have_aes = dirtyfrag_hex_to_bytes(argv[++i], aes_key, 32) == 0;
        } else {
            printf("bad arg %s\n", a);
            return 2;
        }
    }
    if (!encap || !sender || !spi || !have_aes) {
        printf("usage: --encap-port N --sender-port N --spi N --aes-key HEX\n");
        return 2;
    }

    memset(runtime, 0, sizeof(*runtime));
    runtime->encap_port = encap;
    runtime->sender_port = sender;
    runtime->spi = spi;
    memcpy(runtime->aes_key, aes_key, sizeof(runtime->aes_key));
    dirtyfrag_make_run_tag(runtime);
    printf("=== setup ===\n");
    printf("encap port: %d sender port: %d spi: 0x%x tag: %s\n",
           encap, sender, spi, runtime->tag);
    return 0;
}
