#!/usr/bin/env bash
# Build the native_detect_imports fixtures from detect.c and plain.c for arm64-v8a and armeabi-v7a.
# The .so files are committed so the tests run without an NDK; rebuild after editing a source:
#
#     bash tests/fixtures/detect/build.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
NDK_HOST="${NDK_HOST:-$SDK/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin}"

for triple in aarch64-linux-android26 armv7a-linux-androideabi26; do
  abi=$([ "$triple" = aarch64-linux-android26 ] && echo arm64 || echo armv7)
  for name in detect plain; do
    "$NDK_HOST/$triple-clang" -O2 -fPIC -shared -o "$HERE/lib${name}_$abi.so" "$HERE/$name.c"
    echo "lib${name}_$abi.so $(wc -c < "$HERE/lib${name}_$abi.so") bytes"
  done
done
