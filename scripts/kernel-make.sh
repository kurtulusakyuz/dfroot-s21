#!/usr/bin/env bash
# Run kbuild with the compiler reported by the connected stock S21.
# Usage: bash scripts/kernel-make.sh olddefconfig
#        bash scripts/kernel-make.sh modules_prepare
#
# Override via env vars for other S21 variants (e.g. SM-G991U1 SM8350):
#   S21_KERNEL=.../kernel-G991U1UESJHZAA S21_OUT=.../out/u1-prepare \
#   S21_LOCALVER=-30957850-abG991U1UESJHZAA PLATFORM_VERSION=15 \
#   ANDROID_MAJOR_VERSION=v CROSS_COMPILE_COMPAT=""
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if [ -n "${S21_ROOT_OVERRIDE:-}" ]; then
    S21_ROOT="$S21_ROOT_OVERRIDE"
elif [ -d "$REPO_ROOT/toolchains" ]; then
    S21_ROOT="$REPO_ROOT"
elif [ -d "$(dirname "$REPO_ROOT")/S21/toolchains" ]; then
    S21_ROOT="$(cd -- "$(dirname "$REPO_ROOT")/S21" && pwd)"
else
    S21_ROOT="$REPO_ROOT"
fi
S21_KERNEL="${S21_KERNEL:-$S21_ROOT/kernel-G991BXXSJHZC2}"
S21_OUT="${S21_OUT:-$S21_ROOT/out/stock-prepare}"
S21_LOCALVER="${S21_LOCALVER:--30958140-abG991BXXSJHZC2}"
S21_CLANG="$S21_ROOT/toolchains/clang-r383902/bin"
S21_GNU="$S21_ROOT/toolchains/aarch64-gcc-4.9/bin"
S21_GNU32="$S21_ROOT/toolchains/arm-gcc-4.9/bin"
S21_HOST="$S21_ROOT/toolchains/host-tools/usr"

export PATH="$S21_CLANG:$S21_GNU:$S21_GNU32:$PATH"
if [ -d "$S21_HOST/share/bison" ]; then
    export PATH="$S21_HOST/bin:$PATH"
    export BISON_PKGDATADIR="$S21_HOST/share/bison"
fi
export PLATFORM_VERSION="${PLATFORM_VERSION:-11}"
export ANDROID_MAJOR_VERSION="${ANDROID_MAJOR_VERSION:-r}"
export SEC_BUILD_CONF_VENDOR_BUILD_OS="${SEC_BUILD_CONF_VENDOR_BUILD_OS:-15}"

mkdir -p "$S21_OUT"
COMPAT_ARG=()
if [ "${CROSS_COMPILE_COMPAT+set}" = "set" ]; then
    [ -n "$CROSS_COMPILE_COMPAT" ] && COMPAT_ARG=(CROSS_COMPILE_COMPAT="$CROSS_COMPILE_COMPAT")
else
    COMPAT_ARG=(CROSS_COMPILE_COMPAT="$S21_GNU32/arm-linux-androideabi-")
fi
exec make -C "$S21_KERNEL" O="$S21_OUT" \
    ARCH=arm64 LLVM=1 LLVM_IAS=1 \
    CC="$S21_CLANG/clang" LD="$S21_CLANG/ld.lld" \
    CROSS_COMPILE="$S21_GNU/aarch64-linux-android-" \
    "${COMPAT_ARG[@]}" \
    HOSTCFLAGS="-DOPENSSL_NO_ENGINE" \
    CLANG_TRIPLE=aarch64-linux-gnu- \
    LOCALVERSION="$S21_LOCALVER" \
    "$@"
