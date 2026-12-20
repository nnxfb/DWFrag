HONOR ELI-AN00（Android 16 / kernel 5.15.180）临时 root 并加载 ko 文件

## 参考

- [DFRoot](https://github.com/diabl0w/DFRoot) — DirtyFrag（CVE-2026-43284）xfrm/ESP AES-CBC 页缓存写原语与 `IpSecManager` 参数协议参考（GPL-2.0）。
- [DirtyWrap-Android](https://github.com/HoneyWhiteCloud/DirtyWrap-Android) / [DWRoot](https://github.com/VoidInTheShell/DWRoot) — libc++/libbase hook、16 字节对齐 trampoline 保存恢复和页缓存补丁清理流程参考（GPL-2.0）。
- [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag) — CVE-2026-43284 漏洞研究参考。
- [LSPosed/LSPrivilege](https://github.com/LSPosed/LSPrivilege) — GhostLock（CVE-2026-43499）内核利用核心来源；`src/ghostlock/` 基于其早期 `src/core` 精简修改（Apache-2.0）。
- [KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next) — KernelSU-Next 管理器、`ksud` 与内核模块参考。
- Magic5 V2.1.1 一键提权包 — 本项目使用的 Honor 适配版 `kernelsu-next-magic5.ko`、`ksud` 和 `KernelSU_Next.apk` 来源（社区工具包）。
- [Android SELinux](https://source.android.com/docs/security/features/selinux) — SELinux 策略与 `selinux_state` / `enforcing` 机制参考。
- [CVE-2026-43284](https://nvd.nist.gov/vuln/detail/CVE-2026-43284)（DirtyFrag）、[CVE-2026-43499](https://nvd.nist.gov/vuln/detail/CVE-2026-43499)（GhostLock）。
- 第三方代码与许可证说明见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
