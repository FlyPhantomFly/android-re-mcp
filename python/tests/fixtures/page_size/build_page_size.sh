#!/usr/bin/env bash
# Build the GAP-23 page-size fixtures: tiny.c as arm64 with 4 KB and 16 KB max page size, and armeabi-v7a
# (32-bit, exempt), then page_size_stored.apk with one stored .so at a 16 KB-aligned zip offset and one not.
# Needs the Android NDK (NDK=…, default ~/Android/Sdk/ndk/29.0.14206865), aapt2 and python3.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ndk="${NDK:-$HOME/Android/Sdk/ndk/29.0.14206865}"
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
cflags=(-O2 -shared -fPIC -nostdlib -Wl,--build-id=none -ffile-prefix-map="$here"=.)
"$bin/aarch64-linux-android24-clang" "${cflags[@]}" -Wl,-z,max-page-size=4096 -o "$here/libtiny_arm64_4k.so" "$here/tiny.c"
"$bin/aarch64-linux-android24-clang" "${cflags[@]}" -Wl,-z,max-page-size=16384 -o "$here/libtiny_arm64_16k.so" "$here/tiny.c"
"$bin/armv7a-linux-androideabi24-clang" "${cflags[@]}" -Wl,-z,max-page-size=4096 -o "$here/libtiny_armv7_4k.so" "$here/tiny.c"
python3 "$here/make_stored_apk.py" "$here"
