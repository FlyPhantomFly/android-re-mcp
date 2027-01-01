#!/usr/bin/env bash
# Rebuild the frida_scripts/*.js bundles from the raw sources in src/.
#
# frida 17 removed the global `Java`/`ObjC` bridges from script runtimes
# (QuickJS *and* V8): scripts must import them explicitly. Raw sources
# are written against the classic global and cannot work as-is, so every
# Java-hooking script ships as a self-contained bundle with
# frida-java-bridge compiled in. memory_scan is pure-native and ships as
# the raw source.
#
# Prerequisites: node + frida-compile (pipx-installed frida-tools ships
# it); the script installs frida-java-bridge 7.1.0 itself.
#
# Usage:  cd python/src/android_re_mcp/frida_scripts && bash build_bundles.sh
# BUNDLE_OUT=/some/dir writes the bundles there instead of over the shipped ones
# (scripts/check_frida_bundles.py uses it to compare a rebuild byte for byte).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${BUNDLE_OUT:-$HERE}"
mkdir -p "$OUT"
COMPILE="${FRIDA_COMPILE:-$(command -v frida-compile || true)}"
if [ -z "$COMPILE" ]; then
    echo "error: frida-compile not found on PATH. Install it with: npm install -g frida-compile" \
        "or set FRIDA_COMPILE=/path/to/frida-compile" >&2
    exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cd "$WORK"
# The bridge must resolve from the working directory.
if [ ! -d node_modules/frida-java-bridge ]; then
    echo "[*] Installing frida-java-bridge..."
    npm init -y >/dev/null
    # pinned: the shipped bundles rebuild byte for byte with this version
    npm install frida-java-bridge@7.1.0 >/dev/null 2>&1
fi

# Guard JNI GetFieldID on array classes (SIGSEGV at 0x10 on Android 16 ART); runs for cached node_modules too.
python3 "$HERE/patch_java_bridge.py" "$WORK/node_modules/frida-java-bridge/lib/class-factory.js"

for f in "$HERE"/src/*.js; do
    name="$(basename "$f" .js)"
    if [ "$name" = "memory_scan" ]; then
        continue  # pure-native: ships as-is
    fi
    {
        echo 'import Java from "frida-java-bridge";'
        cat "$f"
    } > "$name.entry.js"
    "$COMPILE" -S -B iife "$name.entry.js" -o "$OUT/$name.js"
    node --check "$OUT/$name.js"
    echo "[+] bundled $name ($(wc -c < "$OUT/$name.js") bytes)"
done

# The bridge on its own, for caller-supplied and rasp_bypass scripts that use
# Java (handlers/dynamic.py create_agent loads it and evaluates the script).
cat > java_bridge.entry.js <<'ENTRY'
import bridge from "frida-java-bridge";
rpc.exports = {
    run: function (source) {
        if (typeof globalThis.Java === "undefined") globalThis.Java = bridge;
        Script.evaluate("/agent.js", source);
    },
};
ENTRY
"$COMPILE" -S -B iife java_bridge.entry.js -o "$OUT/java_bridge.js"
node --check "$OUT/java_bridge.js"
echo "[+] bundled java_bridge ($(wc -c < "$OUT/java_bridge.js") bytes)"

echo "[*] Verifying config-protocol and bridge markers..."
for src in "$HERE"/src/*.js; do
    name="$(basename "$src" .js)"
    [ "$name" = "memory_scan" ] && continue
    out="$OUT/$name.js"
    # java_oracle is the oracle/java_inspect tools' RPC agent, not a catalogue script: no config protocol
    if [ "$name" = "java_oracle" ]; then
        grep -q "frida-java-bridge" "$out" || { echo "[!] $name: no bridge — refusing" >&2; exit 1; }
        continue
    fi
    n_recv=$(grep -c 'recv("config"' "$out" || true)
    n_bridge=$(grep -c "frida-java-bridge" "$out" || true)
    if [ "$n_recv" -lt 2 ] || [ "$n_bridge" -lt 1 ]; then
        echo "[!] $name: recv=$n_recv bridge=$n_bridge — refusing" >&2
        exit 1
    fi
done
echo "[*] All bundles verified."
