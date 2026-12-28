#!/bin/sh
# Rebuild the dex_repair/dex_coverage/dex_recover fixtures (see recovery_fixtures_PROVENANCE.md).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
jar="${ANDROID_RE_MCP_TOOLS_DIR:-$HOME/tools}/dexfile-cli.jar"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# recovery_full.dex: four methods, one of them loading fixture.Hidden through Class.forName
java -jar "$jar" assemble "$here/recovery_src/Reflect.smali" --out "$here/recovery_full.dex" >/dev/null
# recovery_stripped.dex: sum and twice lose their code the way a method-extracting packer's dump does
# (code_off zeroed in place, class_data keeps its length), then repair makes the header match again
python3 -I "$here/recovery_src/strip_dex.py" "$here/recovery_full.dex" "$tmp/stale.dex" sum twice
java -jar "$jar" repair "$tmp/stale.dex" --out "$here/recovery_stripped.dex" >/dev/null
# recovery_badsum.dex: recovery_full.dex with the first checksum byte flipped, nothing else
python3 -I -c 'import sys; d = bytearray(open(sys.argv[1], "rb").read()); d[8] ^= 0xFF; open(sys.argv[2], "wb").write(d)' \
    "$here/recovery_full.dex" "$here/recovery_badsum.dex"
