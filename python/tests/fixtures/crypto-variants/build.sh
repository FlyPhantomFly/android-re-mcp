#!/usr/bin/env bash
# Build the crypto-variant scan fixtures from std.c and variant.c:
#
#   libcrypto_std.so      textbook constants (the negative control)
#   libcrypto_variant.so  the real mutations (see variant.c)
#
# -O0 on purpose: an optimising build may fold the tables into immediates, and a fixture that no
# longer holds its own constants would prove nothing. The .so files are committed so the tests run
# without an NDK; rebuild after editing a source and commit both together:
#
#     bash tests/fixtures/crypto-variants/build.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
NDK_HOST="${NDK_HOST:-$SDK/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin}"
CC="${CC:-$NDK_HOST/aarch64-linux-android26-clang}"

for name in std variant; do
  "$CC" -O0 -fPIC -shared -o "$HERE/libcrypto_$name.so" "$HERE/$name.c"
  echo "libcrypto_$name.so $(wc -c < "$HERE/libcrypto_$name.so") bytes"
done
