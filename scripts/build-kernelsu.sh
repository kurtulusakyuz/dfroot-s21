#!/usr/bin/env bash
# Compile the experimental S21 module; never install or load it.
set -euo pipefail
# Self-contained clone: S21_ROOT_OVERRIDE disinda toolchains arar
# (repo dista 2GB toolchain tasimaz; yanina S21/toolchains koy
# ya da override ver).
REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
S21_MODULE="${S21_MODULE:-$REPO_ROOT/kernel-ksu}"
KSU_VERSION="${KSU_VERSION:-32601}"
KSU_EXPECTED_SIZE="${KSU_EXPECTED_SIZE:-0x2E8}"
KSU_EXPECTED_HASH="${KSU_EXPECTED_HASH:-a86318b5df56e93f258851c5e7337a35c479ffc8e730d47c0ef1da47fb8308a3}"
KSU_MANAGER_PACKAGE="${KSU_MANAGER_PACKAGE:-me.weishu.kernelsu}"
exec bash "$REPO_ROOT/scripts/kernel-make.sh" \
    M="$S21_MODULE" src="$S21_MODULE" \
    CONFIG_KSU=m CONFIG_KSU_S21_54=y \
    CONFIG_KSU_SAMSUNG_KDP=y CONFIG_KSU_SAMSUNG_RKP=y \
    CONFIG_KSU_SAMSUNG_DEFEX=y CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT=y \
    KSU_VERSION="$KSU_VERSION" \
    KSU_EXPECTED_SIZE="$KSU_EXPECTED_SIZE" \
    KSU_EXPECTED_HASH="$KSU_EXPECTED_HASH" \
    KSU_MANAGER_PACKAGE="$KSU_MANAGER_PACKAGE" \
    "$@" modules
