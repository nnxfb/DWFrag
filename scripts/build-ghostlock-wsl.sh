#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build GhostLock (libghostlock.so) on WSL using clang + the Android NDK sysroot.
# Source: <exploit>/src/ghostlock (vendored minimal core, derived from
# LSPosed/LSPrivilege, Apache-2.0).
# Usage: build-ghostlock-wsl.sh [output]
# Required env:
#   GHOSTLOCK_NDK  NDK LLVM prebuilt dir (contains sysroot/ and lib/clang/19/)
# Optional env:
#   GHOSTLOCK_CXX  C++ compiler (default: /usr/lib/llvm-19/bin/clang++)
#   GHOSTLOCK_LD   linker       (default: /usr/lib/llvm-19/bin/ld.lld)
# Default output: <exploit>/dist/ondevice/libghostlock.so; optional $1 overrides it.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC_ROOT="${GHOSTLOCK_ROOT:-$PROJECT/src/ghostlock}"
if [ ! -f "$SRC_ROOT/main.cpp" ]; then
  echo "cannot find GhostLock source under $SRC_ROOT" >&2
  exit 1
fi
if [ "${1:-}" != "" ]; then
  OUT="$1"
  case "$OUT" in
    /*) ;;
    *) OUT="$(pwd)/$OUT" ;;
  esac
else
  OUT="$PROJECT/dist/ondevice/libghostlock.so"
fi

TOOLCHAIN="${GHOSTLOCK_NDK:-}"
CXX="${GHOSTLOCK_CXX:-/usr/lib/llvm-19/bin/clang++}"
LD="${GHOSTLOCK_LD:-/usr/lib/llvm-19/bin/ld.lld}"
if [ -z "$TOOLCHAIN" ] || [ ! -d "$TOOLCHAIN/sysroot" ]; then
  echo "GHOSTLOCK_NDK is not set or has no sysroot/: ${TOOLCHAIN:-<empty>}" >&2
  echo "Set GHOSTLOCK_NDK to the NDK LLVM prebuilt directory (the one containing sysroot/ and lib/clang/19/)." >&2
  exit 1
fi
if [ ! -x "$CXX" ]; then
  echo "C++ compiler not found or not executable: $CXX" >&2
  exit 1
fi
if [ ! -x "$LD" ]; then
  echo "linker not found or not executable: $LD" >&2
  exit 1
fi
SYSROOT="$TOOLCHAIN/sysroot"
RESDIR="$TOOLCHAIN/lib/clang/19"
if [ ! -d "$RESDIR" ]; then
  echo "clang resource directory not found: $RESDIR" >&2
  exit 1
fi
BUILTINS="$RESDIR/lib/linux/aarch64"

SRCS=(
  main.cpp
  attack/ops.cpp
  profile/entry.cpp
  memory/address_space.cpp
  memory/heap_context.cpp
  race/pi_race.cpp
  race/threads.cpp
  route/multicast_waiter_route.cpp
  memory/payload_builder.cpp
  session/runtime_config.cpp
  profile/binary.cpp
  support/util.cpp
  session/exploit_session.cpp
  session/backend/cve_2026_43499_backend.cpp
  support/native_resource.cpp
)

COMMON=(
  -O2
  --target=aarch64-linux-android35
  --sysroot="$SYSROOT"
  -resource-dir "$RESDIR"
  -stdlib=libc++
  -fPIE
  -Wall -Wextra -Wconversion -Wsign-conversion
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function
  -I. -I"$SYSROOT/usr/include/c++/v1"
  -DTARGET_CONFIG_H='"kernel/target.h"'
  -std=c++23 -fno-rtti
)

OBJDIR="$PROJECT/build/ghostlock-wsl-obj"
mkdir -p "$OBJDIR" "$(dirname "$OUT")"
OBJS=()
cd "$SRC_ROOT"
for s in "${SRCS[@]}"; do
  obj="$OBJDIR/$(echo "$s" | tr '/' '_').o"
  OBJS+=("$obj")
  echo "CXX $s"
  "$CXX" "${COMMON[@]}" -c "$s" -o "$obj"
done

echo "LD $OUT"
"$CXX" "${OBJS[@]}" \
  --target=aarch64-linux-android35 --sysroot="$SYSROOT" -resource-dir "$RESDIR" \
  -stdlib=libc++ -static-libstdc++ -fPIE -pie -pthread \
  -fuse-ld="$LD" --rtlib=compiler-rt -unwindlib=libunwind \
  -L"$SYSROOT/usr/lib/aarch64-linux-android/35" \
  -L"$SYSROOT/usr/lib/aarch64-linux-android" \
  -L"$BUILTINS" \
  -o "$OUT"
ls -l "$OUT"
