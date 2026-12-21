# Third-Party Notices

This repository contains code and research references derived from third-party
projects. The original licenses and attribution notices of those projects
continue to apply to their respective portions.

## Project license

- Root project: **GPL-3.0-or-later** — see `LICENSE`.
- `src/ghostlock/`: **Apache-2.0** — see `src/ghostlock/LICENSE`.

## DFRoot

- Repository: https://github.com/diabl0w/DFRoot
- License: **GPL-2.0** (see `LICENSES/GPL-2.0.txt`)
- Derived files:
  - `src/ghostlock/session/backend/cve_2026_43284/dirtyfrag_runtime.c`
  - `src/ghostlock/session/backend/cve_2026_43284/dirtyfrag_procedure.c`
  - `src/ghostlock/session/backend/cve_2026_43284/xfrm_page_cache_writer.c`
  - `src/ghostlock/session/backend/cve_2026_43284/elf64_aarch64.c`
  - `src/ghostlock/session/backend/cve_2026_43284/aes256.h`
  - `src/ghostlock/session/backend/cve_2026_43284/hook_planner.c`
  - `src/ghostlock/session/backend/cve_2026_43284/init_payload_builder.c`
  - `src/ghostlock/session/backend/cve_2026_43284/patch_transaction.c`
- Description: DirtyFrag (CVE-2026-43284) xfrm/ESP AES-CBC page-cache write
  primitive, `IpSecManager` parameter protocol, ELF hook/code-cave parsing, and
  the minimal AES-256 helper are adapted from DFRoot and DirtyWrap/DWRoot.
- Modifications in this repository: hook target was changed to
  `libbase.so::_ZN7android4base10LogMessageD1Ev`, the embedded payload was
  replaced with the project's freestanding
  `src/ghostlock/session/backend/cve_2026_43284/payloads/agent_shell.c`
  shellcode, and logging/cleanup and target handling were adjusted for this
  project.

## DirtyWrap-Android / DWRoot

- DirtyWrap-Android: https://github.com/HoneyWhiteCloud/DirtyWrap-Android
- DWRoot (VoidInTheShell): https://github.com/VoidInTheShell/DWRoot
- License: **GPL-2.0**
- Derived files/techniques:
  - `src/ghostlock/session/backend/cve_2026_43284/dirtyfrag_procedure.c`、
    `hook_planner.c`、`init_payload_builder.c`、`patch_transaction.c` —
    libc++/libbase hook flow, 16-byte-aligned trampoline save/restore, and
    page-cache patch/cleanup ordering.
  - `src/ghostlock/session/backend/cve_2026_43284/elf64_aarch64.c` — ELF hook
    site and code-cave search.
- Note: early experiments used the DirtyWrap/DWRoot libcxx patch blob; the
  current build embeds the project's own `agent_shell.c` shellcode instead.

## V4bel/dirtyfrag

- Repository: https://github.com/V4bel/dirtyfrag
- Used as vulnerability research/reference for CVE-2026-43284; no code from
  this project is included here.

## LSPosed/LSPrivilege

- Repository: https://github.com/LSPosed/LSPrivilege
- License of the vendored core: **Apache-2.0** — see `src/ghostlock/LICENSE`.
- Files: `src/ghostlock/` is a minimal vendored/derived core from the earlier
  `src/core` layout of LSPrivilege, with local modifications for the generic
  write interface and this device's profile/address handling.

## License compatibility note

The DirtyFrag backend files under
`src/ghostlock/session/backend/cve_2026_43284/` (derived from DFRoot / DirtyWrap /
DWRoot) keep their GPL-2.0-only terms, while the root project `LICENSE` is
GPL-3.0-or-later and the vendored core under `src/ghostlock/` keeps Apache-2.0
where applicable. Before redistributing the combined work or contributing these
files to another project, verify GPL-2.0 vs GPL-3.0-or-later compatibility or
replace the derived portions with an independent implementation.
