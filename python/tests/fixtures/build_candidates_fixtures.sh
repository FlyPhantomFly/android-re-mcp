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
