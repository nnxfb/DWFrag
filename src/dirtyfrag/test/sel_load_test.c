// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *path = argv[1];
    int fd = open(path, O_RDONLY);
    if (fd < 0) { printf("open %s: %d %s\n", path, errno, strerror(errno)); return 1; }
    off_t sz = lseek(fd, 0, SEEK_END); lseek(fd, 0, SEEK_SET);
    char *buf = malloc((size_t)sz);
    if (read(fd, buf, (size_t)sz) != sz) { printf("read fail\n"); return 1; }
    close(fd);
    printf("policy size=%ld first bytes=%02x %02x %02x %02x\n", (long)sz,
           (unsigned char)buf[0], (unsigned char)buf[1], (unsigned char)buf[2], (unsigned char)buf[3]);
    errno = 0;
    int wfd = open("/sys/fs/selinux/load", O_WRONLY);
    printf("open load -> %d errno=%d (%s)\n", wfd, errno, strerror(errno));
    if (wfd < 0) return 1;
    errno = 0;
    ssize_t w = write(wfd, buf, (size_t)sz);
    printf("write -> %zd errno=%d (%s)\n", w, errno, strerror(errno));
    close(wfd);
    return 0;
}
