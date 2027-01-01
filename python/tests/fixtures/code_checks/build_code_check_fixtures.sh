#!/usr/bin/env bash
# Build the GAP-1 code-check fixtures: one APK per directory here (code_checks/<check>/ -> <check>.apk).
# Each directory holds an AndroidManifest.xml, optional res/, and smali/*.smali with the positive and
# negative cases. aapt2 links the manifest (and resources); the released dexfile-cli jar assembles each
# class and merges them into classes.dex; Python adds classes.dex with a fixed timestamp so a rebuild
# gives the same bytes. The .apk files are committed so the tests run without an SDK.
#
# Needs: Android build-tools (aapt2), a platform android.jar, java 17+ and the dexfile-cli jar.
# Usage: build_code_check_fixtures.sh [check...]   (default: every directory; FIXTURE_DIR picks another fixture folder)
set -euo pipefail

here="${FIXTURE_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
build_tools="${BUILD_TOOLS:-$sdk/build-tools/37.0.0}"
platform="${PLATFORM:-$sdk/platforms/android-36}"
jar="${DEXFILE_CLI_JAR:-$HOME/tools/dexfile-cli.jar}"
checks=("$@")
if [ ${#checks[@]} -eq 0 ]; then
    for d in "$here"/*/; do checks+=("$(basename "$d")"); done
fi
for check in "${checks[@]}"; do
    src="$here/$check"
    work="$(mktemp -d)"
    link=("$build_tools/aapt2" link -o "$work/base.apk" --manifest "$src/AndroidManifest.xml" -I "$platform/android.jar")
    if [ -d "$src/res" ]; then
        "$build_tools/aapt2" compile --dir "$src/res" -o "$work/res.zip"
        link+=("$work/res.zip")
    fi
    "${link[@]}"
    dexes=()
    for smali in "$src"/smali/*.smali; do
        out="$work/$(basename "$smali" .smali).dex"
        java -jar "$jar" assemble "$smali" --out "$out" > /dev/null
        dexes+=("$out")
    done
    if [ ${#dexes[@]} -eq 1 ]; then
        cp "${dexes[0]}" "$work/classes.dex"
    else
        java -jar "$jar" merge "${dexes[@]}" --out "$work/classes.dex" > /dev/null
    fi
    python3 - "$work/base.apk" "$work/classes.dex" "$here/$check.apk" <<'PY'
import sys, zipfile
base, dex, out = sys.argv[1:]
with zipfile.ZipFile(base) as src, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
    for info in src.infolist():
        dst.writestr(info, src.read(info))
    entry = zipfile.ZipInfo("classes.dex", date_time=(1980, 1, 1, 0, 0, 0))
    entry.compress_type = zipfile.ZIP_DEFLATED
    dst.writestr(entry, open(dex, "rb").read())
PY
    rm -rf "$work"
    echo "built $here/$check.apk"
done
