// SPDX-License-Identifier: GPL-3.0-or-later
// Freestanding on-device image-alias profile builder for GhostLock.
// Usage: libmkprofile.so <16-hex _text> <template_profile> <out_profile>
//
// Computes kernel_phys_load = (_text - 0xffffff8000000000) & 0x7fffffffff
// and patches the 8-byte little-endian value of the "kernel_phys_load" entry
// in the template profile. No libc; raw aarch64 syscalls only.
typedef unsigned long u64;
typedef long s64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

static inline s64 sys1(s64 n, s64 a) {
    register s64 x0 __asm__("x0") = a, x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline s64 sys3(s64 n, s64 a, s64 b, s64 c) {
    register s64 x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c, x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}
static inline s64 sys4(s64 n, s64 a, s64 b, s64 c, s64 d) {
    register s64 x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c,
                 x3 __asm__("x3") = d, x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

static s64 sc_openat(const char *p, s64 flags, s64 mode) {
    return sys4(56, -100, (s64)p, flags, mode);
}
static s64 sc_read(s64 fd, void *buf, u64 n) { return sys3(63, fd, (s64)buf, (s64)n); }
static s64 sc_write(s64 fd, const void *buf, u64 n) { return sys3(64, fd, (s64)buf, (s64)n); }
static s64 sc_close(s64 fd) { return sys1(57, fd); }
static void sc_exit(int code) { sys1(94, code); for (;;) { } }

#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT  0100
#define O_TRUNC  01000

static u8 g_buf[4096];

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex16(const char *s, u64 *out) {
    u64 v = 0;
    for (int i = 0; i < 16; i++) {
        int h = hexval(s[i]);
        if (h < 0) return -1;
        v = (v << 4) | (u64)h;
    }
    if (s[16] != 0) return -1;
    *out = v;
    return 0;
}

static int memeq(const u8 *a, const char *b, int n) {
    for (int i = 0; i < n; i++) {
        if (a[i] != (u8)b[i]) return 0;
    }
    return 1;
}

static u16 rd16(const u8 *p) {
    return (u16)((u16)p[0] | ((u16)p[1] << 8));
}
static u32 rd32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

long run(long argc, char **argv) {
    if (argc != 4) return 2;
    u64 text;
    if (parse_hex16(argv[1], &text) < 0) return 3;

    u64 low = (text - 0xffffff8000000000UL) & 0x7fffffffffUL;

    s64 fd = sc_openat(argv[2], O_RDONLY, 0);
    if (fd < 0) return 4;
    s64 total = 0;
    while (total < (s64)sizeof(g_buf)) {
        s64 n = sc_read(fd, g_buf + total, (u64)((s64)sizeof(g_buf) - total));
        if (n < 0) { sc_close(fd); return 5; }
        if (n == 0) break;
        total += n;
    }
    sc_close(fd);
    if (total < 32) return 6;
    if (rd32(g_buf) != 0x0D000721u) return 7; // wire-v2 magic

    long pos = 16 + (long)rd16(g_buf + 12); // skip header + release string
    if (pos + 2 > total) return 8;
    int nsec = (int)rd16(g_buf + pos);
    pos += 2;

    int found = 0;
    for (int s = 0; s < nsec && !found; s++) {
        if (pos >= total) return 8;
        int nl = g_buf[pos++];
        if (pos + nl + 4 > total) return 8;
        int is_kernel = (nl == 6 && memeq(g_buf + pos, "kernel", 6));
        pos += nl;
        long count = (long)rd32(g_buf + pos);
        pos += 4;
        for (long e = 0; e < count; e++) {
            if (pos >= total) return 8;
            int kl = g_buf[pos++];
            if (pos + kl + 8 > total) return 8;
            if (is_kernel && kl == 16 && memeq(g_buf + pos, "kernel_phys_load", 16)) {
                u8 *v = g_buf + pos + kl;
                for (int i = 0; i < 8; i++) v[i] = (u8)((low >> (8 * i)) & 0xff);
                found = 1;
            }
            pos += kl + 8;
        }
    }
    if (!found) return 9;

    s64 ofd = sc_openat(argv[3], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (ofd < 0) return 10;
    s64 written = 0;
    while (written < total) {
        s64 n = sc_write(ofd, g_buf + written, (u64)(total - written));
        if (n <= 0) { sc_close(ofd); return 11; }
        written += n;
    }
    sc_close(ofd);
    return 0;
}
