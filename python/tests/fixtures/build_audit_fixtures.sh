#!/usr/bin/env bash
# Build the fixtures for the 2026-12-24 audit fixes:
#
#   exported_components.apk       — a binary-AXML manifest that declares
#       <uses-permission-sdk-23 READ_SMS>, an activity exported only through
#       its intent filter (targetSdk 30), and three providers: one guarded by
#       readPermission alone, one unguarded, one guarded by android:permission
#   exported_components_base.apk  — the same manifest without the implicitly
#       exported activity, so apk_diff has something to diff against
#   libvariant_pcs.so             — an arm64 library exporting a vector-PCS
#       function (readelf prints a [VARIANT_PCS] column for it) and an
#       ifunc-dispatched symbol (GNU readelf prints "<OS specific>: 10")
#
# The .apk pair is built from the committed .xml sources, the .so from the
# committed .c source. All three are committed so the tests run hermetically
# in CI (no SDK, no NDK) — hence the .gitignore exceptions next to the
# notesdemo.apk ones. Rebuild and re-commit together after editing a source.
#
# Needs: Android build-tools (aapt2) and an NDK with an aarch64 clang.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
build_tools="$(ls -d "$sdk"/build-tools/* | sort -V | tail -1)"
platform="$(ls -d "$sdk"/platforms/android-* | sort -V | tail -1)"
ndk="${ANDROID_NDK_HOME:-$(ls -d "$sdk"/ndk/* | sort -V | tail -1)}"
clang="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"

for name in exported_components exported_components_base; do
    "$build_tools/aapt2" link \
        -o "$here/$name.apk" \
        --manifest "$here/$name.xml" \
        -I "$platform/android.jar"
    echo "built $here/$name.apk"
done

# -fno-plt keeps the ifunc resolver out of the PLT so the IFUNC symbol stays
# in .dynsym where native_exports reads it.
"$clang" -shared -fPIC -O2 -o "$here/libvariant_pcs.so" "$here/variant_pcs.c"
echo "built $here/libvariant_pcs.so"

echo
echo "Verify the markers the tests depend on:"
readelf --dyn-syms --wide "$here/libvariant_pcs.so" | grep -E 'VARIANT_PCS|OS specific'
