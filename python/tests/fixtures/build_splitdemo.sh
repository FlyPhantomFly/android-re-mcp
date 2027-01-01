#!/usr/bin/env bash
# Build tests/fixtures/splitdemo.apks: a real split delivery (base + split_config.<abi>.apk, as Play
# delivers and adb_app_pull pulls) for the GAP-24 split round trip. A launcher activity loads libdemo.so,
# so a patched, re-signed install proves the native library still loads from its config split.
# Built as an app bundle and split by bundletool with its default debug signing. Rebuild and re-commit with:
#
#     bash tests/fixtures/build_splitdemo.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/splitdemo"
BT="${BUILD_TOOLS:-$HOME/Android/Sdk/build-tools/37.0.0}"
ANDROID_JAR="${ANDROID_JAR:-$HOME/Android/Sdk/platforms/android-36/android.jar}"
NDK="${NDK:-$HOME/Android/Sdk/ndk/29.0.14206865}"
BUNDLETOOL="${BUNDLETOOL:-$HOME/tools/bundletool-all-1.18.3.jar}"
CLANG="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export SOURCE_DATE_EPOCH=1767225600  # 2026-01-01, for a stable zip

mkdir -p "$TMP/classes" "$TMP/module/manifest" "$TMP/module/dex" \
         "$TMP/module/lib/arm64-v8a" "$TMP/module/lib/x86_64"
javac --release 8 -classpath "$ANDROID_JAR" -d "$TMP/classes" "$SRC/MainActivity.java" 2>/dev/null \
    || javac -source 8 -target 8 -bootclasspath "$ANDROID_JAR" -d "$TMP/classes" "$SRC/MainActivity.java"
"$BT/d8" --release --min-api 24 --lib "$ANDROID_JAR" --output "$TMP/module/dex" "$TMP/classes/com/example/splitdemo/MainActivity.class"

"$CLANG/aarch64-linux-android24-clang" -shared -fPIC -O2 -Wl,-z,max-page-size=16384 -Wl,--build-id=none \
    -o "$TMP/module/lib/arm64-v8a/libdemo.so" "$SRC/demo.c"
"$CLANG/x86_64-linux-android24-clang" -shared -fPIC -O2 -Wl,-z,max-page-size=16384 -Wl,--build-id=none \
    -o "$TMP/module/lib/x86_64/libdemo.so" "$SRC/demo.c"

"$BT/aapt2" link --proto-format --no-compile-sdk-metadata -o "$TMP/linked.zip" -I "$ANDROID_JAR" \
    --manifest "$SRC/AndroidManifest.xml"
(cd "$TMP" && unzip -q linked.zip -d linked \
    && mv linked/AndroidManifest.xml module/manifest/ && mv linked/resources.pb module/)
(cd "$TMP/module" && find . -exec touch -d @"$SOURCE_DATE_EPOCH" {} + && zip -q -X -r "$TMP/base.zip" .)

java -jar "$BUNDLETOOL" build-bundle --modules="$TMP/base.zip" --output="$TMP/splitdemo.aab"
java -jar "$BUNDLETOOL" build-apks --bundle="$TMP/splitdemo.aab" --output="$TMP/set.apks"
for abi in arm64-v8a x86_64; do
    printf '{"supportedAbis": ["%s"], "supportedLocales": ["en"], "screenDensity": 420, "sdkVersion": 34}' "$abi" > "$TMP/spec-$abi.json"
    java -jar "$BUNDLETOOL" extract-apks --apks="$TMP/set.apks" --output-dir="$TMP/parts-$abi" --device-spec="$TMP/spec-$abi.json"
done
# the names the device stores them under (pm path), which adb_app_pull pulls
mkdir "$TMP/device"
cmp "$TMP"/parts-arm64-v8a/base-master*.apk "$TMP"/parts-x86_64/base-master*.apk
cp "$TMP"/parts-arm64-v8a/base-master*.apk "$TMP/device/base.apk"
cp "$TMP"/parts-arm64-v8a/base-arm64_v8a*.apk "$TMP/device/split_config.arm64_v8a.apk"
cp "$TMP"/parts-x86_64/base-x86_64*.apk "$TMP/device/split_config.x86_64.apk"
touch -d @"$SOURCE_DATE_EPOCH" "$TMP/device"/*.apk
rm -f "$HERE/splitdemo.apks"
(cd "$TMP/device" && zip -q -X -0 "$HERE/splitdemo.apks" base.apk split_config.arm64_v8a.apk split_config.x86_64.apk)
unzip -l "$HERE/splitdemo.apks"
sha256sum "$HERE/splitdemo.apks"
