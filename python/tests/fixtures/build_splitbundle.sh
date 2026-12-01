#!/usr/bin/env bash
# Build tests/fixtures/notesdemo_split.apks — a two-module split delivery
# (base + config.en) used by the jar-gated apk_merge_splits test.
#
# The bundle is committed so the merge test runs hermetically in CI (which
# has apkeditor.jar + java but no Android SDK). It is our own fixture, built
# from the notesdemo manifest; hence the explicit .gitignore exception for
# exactly this file next to the notesdemo.apk one. Rebuild after changing
# the res tree and re-commit both together:
#
#     bash tests/fixtures/build_splitbundle.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
AAPT2="${AAPT2:-$HOME/Android/Sdk/build-tools/34.0.0/aapt2}"
D8="${D8:-$HOME/Android/Sdk/build-tools/34.0.0/d8}"
ANDROID_JAR="${ANDROID_JAR:-$HOME/Android/Sdk/platforms/android-36.1/android.jar}"
MANIFEST="$HERE/notesdemo/AndroidManifest.xml"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# res tree: base values + an en config, so aapt2 --split has something to move
mkdir -p "$TMP/res/values" "$TMP/res/values-en"
cat > "$TMP/res/values/strings.xml" <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">Notes Demo</string>
    <string name="greeting">Hello</string>
</resources>
EOF
cat > "$TMP/res/values-en/strings.xml" <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="greeting">Hello EN</string>
</resources>
EOF

# Trivial classes.dex in the base module (the merge test asserts it survives)
mkdir -p "$TMP/gen/com/example/notes" "$TMP/classes"
cat > "$TMP/gen/com/example/notes/Notes.java" <<'EOF'
package com.example.notes;
public final class Notes {
    public int id;
    public Notes() {}
}
EOF
mkdir -p "$TMP/classes"  # JDK 8 javac does not create -d itself
if ! javac --version >/dev/null 2>&1; then
    javac -source 8 -target 8 -d "$TMP/classes" "$TMP/gen/com/example/notes/Notes.java"
else
    javac --release 8 -d "$TMP/classes" "$TMP/gen/com/example/notes/Notes.java"
fi
(cd "$TMP/classes" && "$D8" --release --min-api 21 --output "$TMP" com/example/notes/Notes.class)

"$AAPT2" compile --dir "$TMP/res" -o "$TMP/res.zip"
"$AAPT2" link --no-compile-sdk-metadata \
    -o "$TMP/base_final.apk" -I "$ANDROID_JAR" \
    --manifest "$MANIFEST" "$TMP/res.zip" --split "$TMP/split_en.apk:en"
(cd "$TMP" && zip -j -q "$TMP/base_final.apk" "$TMP/classes.dex")

rm -f "$HERE/notesdemo_split.apks"
(cd "$TMP" && zip -q "$HERE/notesdemo_split.apks" base_final.apk split_en.apk)
echo "built $(ls -l "$HERE/notesdemo_split.apks" | awk '{print $5}') bytes"
