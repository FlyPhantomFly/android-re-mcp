#!/usr/bin/env bash
# Build the jni_bindings fixtures:
#
#   python/tests/fixtures/jni_fixture.dex  — classes.dex whose JniBridge/Other
#       classes carry ACC_NATIVE declarations (javac + d8)
#   python/tests/fixtures/libjni_fixture.so — an arm64 shared library with
#       JNI-shaped exports and a static JNINativeMethod table in
#       .data.rel.ro (NDK aarch64 clang)
#   python/tests/fixtures/libjni_addend.so — an arm64 shared library whose
#       table pointers are R_AARCH64_ABS64 relocations with an addend
#
# Both artifacts are committed so the tests run hermetically in CI (no SDK,
# no NDK). They are our own fixtures — hence the explicit .gitignore
# exceptions next to the notesdemo.apk one. Rebuild after editing the
# sources and re-commit both together:
#
#     bash tests/fixtures/build_jni_fixture.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
D8="${D8:-$SDK/build-tools/34.0.0/d8}"
NDK_HOST="${NDK_HOST:-$SDK/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin}"
CC="${CC:-$NDK_HOST/aarch64-linux-android21-clang}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# ── dex with native declarations ──────────────────────────────────────────
mkdir -p "$TMP/classes"
# -source/-target works on JDK 8 and on modern JDKs; --release is rejected by
# JDK 8 itself (the condition used to pick it whenever javac --version ran).
javac -source 8 -target 8 -d "$TMP/classes" "$HERE"/jni-src/*.java
(cd "$TMP/classes" && "$D8" --release --min-api 21 --output "$HERE" \
    com/example/notes/JniBridge.class com/example/notes/Other.class)
mv "$HERE/classes.dex" "$HERE/jni_fixture.dex"

# ── arm64 JNI library ─────────────────────────────────────────────────────
"$CC" -shared -O2 -o "$HERE/libjni_fixture.so" "$HERE/jni-src/jni_lib.c"
"$CC" -shared -O2 -o "$HERE/libjni_addend.so" "$HERE/jni-src/jni_addend.c"

echo "built $(ls -l "$HERE/jni_fixture.dex" | awk '{print $5}') bytes dex, " \
     "$(ls -l "$HERE/libjni_fixture.so" | awk '{print $5}') bytes .so"
