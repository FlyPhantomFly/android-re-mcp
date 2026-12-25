#!/bin/sh
# Rebuild the fixtures for the 2026-12-24 audit's unreproduced candidates (see candidates_fixtures_PROVENANCE.md).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}
platform=$(ls -d "$sdk"/platforms/android-* | sort -V | tail -1)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# utf16pool.apk: aapt v1 writes resources.arsc's string pool as UTF-16, which an ASCII strings scan cannot see
"$sdk/build-tools/34.0.0/aapt" package -f -M "$here/candidates_src/utf16pool/AndroidManifest.xml" \
    -S "$here/candidates_src/utf16pool/res" -I "$platform/android.jar" -F "$tmp/utf16pool.apk"
cp "$tmp/utf16pool.apk" "$here/utf16pool.apk"

# container041.dex: a two-part DEX 041 container, written by the DexFile library inside the pinned dexfile-cli jar
java -cp "${ANDROID_RE_MCP_TOOLS_DIR:-$HOME/tools}/dexfile-cli.jar" "$here/candidates_src/container041/Make041.java" \
    "$here/container041.dex"

# gadget_arm64.apk / gadget_v7a.apk: inject_gadget targets. The launcher is an <activity-alias>, and each carries one
# native lib for one ABI (the v7a one is a 32-bit-only app). extractNativeLibs="false" with the lib stored: Frida 17.32.1's
# gadget still read its libgadget.config.so from inside the APK on f982678d, so inject_gadget leaves that flag alone. Unsigned.
ndk=${ANDROID_NDK_HOME:-$(ls -d "$sdk"/ndk/* | sort -V | tail -1)}
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
java -jar "${ANDROID_RE_MCP_TOOLS_DIR:-$HOME/tools}/dexfile-cli.jar" assemble "$here/candidates_src/gadget/Main.smali" \
    --out "$tmp/classes.dex" >/dev/null
for pair in arm64-v8a:aarch64-linux-android23-clang:gadget_arm64 armeabi-v7a:armv7a-linux-androideabi23-clang:gadget_v7a; do
    abi=${pair%%:*}; rest=${pair#*:}; cc=${rest%%:*}; name=${rest#*:}
    stage="$tmp/$name"
    mkdir -p "$stage/lib/$abi"
    "$bin/$cc" -shared -fPIC -O2 -Wl,--build-id=none -o "$stage/lib/$abi/libgadgetfix.so" "$here/candidates_src/gadget/native.c"
    cp "$tmp/classes.dex" "$stage/classes.dex"
    "$sdk/build-tools/34.0.0/aapt" package -f -M "$here/candidates_src/gadget/AndroidManifest.xml" -S "$here/candidates_src/gadget/res" \
        -I "$platform/android.jar" -F "$stage/base.apk"
    # aapt add ignores -0, so the entries go in with zipfile: the dex deflated, the lib stored, a fixed timestamp
    python3 - "$stage" "$abi" <<'PY'
import sys, zipfile
stage, abi = sys.argv[1:]
with zipfile.ZipFile(f"{stage}/base.apk", "a") as zf:
    for name, method in (("classes.dex", zipfile.ZIP_DEFLATED), (f"lib/{abi}/libgadgetfix.so", zipfile.ZIP_STORED)):
        info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = method
        with open(f"{stage}/{name}", "rb") as fh:
            zf.writestr(info, fh.read())
PY
    "$sdk/build-tools/34.0.0/zipalign" -f -p 4 "$stage/base.apk" "$here/$name.apk"
done
