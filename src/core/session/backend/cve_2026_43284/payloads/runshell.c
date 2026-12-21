// SPDX-License-Identifier: GPL-3.0-or-later
// Init-hook child stage: switch to the shell SELinux domain and exec the
// on-device recovery script with the current _text address.
#include "syscall.h"

static const char k_attr_exec[] = "/proc/self/attr/exec";
static const char k_ctx[] = "u:r:shell:s0";

void run_shell(const char *shell, const char **argv) {
    // Request shell domain via attr/exec (needed under SELinux Enforcing)
    long afd = SYS_openat(k_attr_exec, O_WRONLY, 0);
    if (afd >= 0) {
        SYS_write(afd, k_ctx, 13);
        SYS_close(afd);
    }

    char *envp[1];
    envp[0] = 0;
    SYS_execve(shell, argv, envp);
    SYS_exit(1);
    for (;;) { }
}
