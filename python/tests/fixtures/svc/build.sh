#!/usr/bin/env bash
# Build libsvc_stubs.so (the native_svc_scan fixture) from svc_stubs.c. The .so is committed so the
# tests run without an NDK; rebuild after editing the source and commit both:
#
#     bash tests/fixtures/svc/build.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
NDK_HOST="${NDK_HOST:-$SDK/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin}"
CC="${CC:-$NDK_HOST/aarch64-linux-android26-clang}"

"$CC" -O2 -fPIC -shared -o "$HERE/libsvc_stubs.so" "$HERE/svc_stubs.c"
echo "libsvc_stubs.so $(wc -c < "$HERE/libsvc_stubs.so") bytes"
