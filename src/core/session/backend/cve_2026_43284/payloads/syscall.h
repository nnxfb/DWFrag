// SPDX-License-Identifier: GPL-3.0-or-later
// Syscall wrappers and constants shared by the freestanding DirtyFrag payloads.
// The raw ABI entry points live in syscall.S.
#ifndef DWFRAG_SYSCALL_H
#define DWFRAG_SYSCALL_H

typedef long s64;

extern s64 syscall_0(s64 n);
extern s64 syscall_1(s64 n, s64 a);
extern s64 syscall_2(s64 n, s64 a, s64 b);
extern s64 syscall_3(s64 n, s64 a, s64 b, s64 c);
extern s64 syscall_4(s64 n, s64 a, s64 b, s64 c, s64 d);
extern s64 syscall_5(s64 n, s64 a, s64 b, s64 c, s64 d, s64 e);
extern s64 syscall_6(s64 n, s64 a, s64 b, s64 c, s64 d, s64 e, s64 f);

/* fcntl/openat constants used by the init-domain payloads. */
#define AT_FDCWD   (-100)
#define O_RDONLY   0
#define O_WRONLY   1
#define O_CREAT    0100
#define O_EXCL     0200
#define O_CLOEXEC  02000000
#define SIGCHLD    17

/* Linux aarch64 syscall numbers. */
#define SYS_getuid() syscall_0(174)
#define SYS_gettid() syscall_0(178)
#define SYS_openat(path, flags, mode) syscall_4(56, AT_FDCWD, (s64)(path), (s64)(flags), (s64)(mode))
#define SYS_close(fd) syscall_1(57, (s64)(fd))
#define SYS_read(fd, buf, count) syscall_3(63, (s64)(fd), (s64)(buf), (s64)(count))
#define SYS_write(fd, buf, count) syscall_3(64, (s64)(fd), (s64)(buf), (s64)(count))
#define SYS_clone(flags, newsp, parent_tidptr, child_tidptr, tls) syscall_5(220, (s64)(flags), (s64)(newsp), (s64)(parent_tidptr), (s64)(child_tidptr), (s64)(tls))
#define SYS_execve(path, argv, envp) syscall_3(221, (s64)(path), (s64)(argv), (s64)(envp))
#define SYS_exit(status) syscall_1(93, (s64)(status))

#endif
