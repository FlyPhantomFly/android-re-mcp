#!/bin/sh
# Run the android-re-mcp suite the way GitHub CI does: a fresh venv with only `pip install -e ./python[dev]`, a fresh HOME, and a PATH without ~/frida/bin, ~/tools or any other optional tool.
# The optional third argument "jar" copies the pinned jars from ANDROID_RE_MCP_TOOLS_DIR (default ~/tools) into the fresh HOME and runs the jar-gated job's checks too.
# usage: scripts/ci_like_run.sh REPO [PYTHON] [jar]
# Exit status: pytest's, or check_jar_skips.py's in jar mode when pytest passed.
set -eu
repo=$(cd "$1" && pwd); py=${2:-python3}; mode=${3:-}
work=$(mktemp -d "${TMPDIR:-/tmp}/ci-like.XXXXXX")
"$py" -m venv "$work/venv"
"$work/venv/bin/python" -m pip install -q -e "$repo/python[dev]"
mkdir -p "$work/home"
extra=""
if [ "$mode" = jar ]; then
  mkdir -p "$work/home/tools"
  for j in dexfile-cli.jar apkeditor.jar; do cp "${ANDROID_RE_MCP_TOOLS_DIR:-$HOME/tools}/$j" "$work/home/tools/"; done
  extra="ANDROID_RE_MCP_REQUIRE_JAR=1"
fi
cd "$repo"
status=0
env -i HOME="$work/home" LANG=C.UTF-8 PATH="$work/venv/bin:/usr/bin:/bin" $extra \
  python -m pytest python/tests -q -p no:cacheprovider --junitxml="$work/pytest.xml" > "$work/pytest.log" 2>&1 || status=$?
tail -5 "$work/pytest.log"
if [ "$mode" = jar ] && [ "$status" -eq 0 ]; then
  env -i PATH="$work/venv/bin:/usr/bin:/bin" python scripts/check_jar_skips.py --require-run scripts/jar_gated_required.txt "$work/pytest.xml" | tail -1 || status=$?
fi
echo "work dir: $work"
exit "$status"
