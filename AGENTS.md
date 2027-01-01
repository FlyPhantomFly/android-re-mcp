# android-re-mcp — agent operating brief

Read this before changing the repo. It covers the layout, the one supported test environment, the skill locations, and the rules that keep the tool catalog and the shipped artifacts consistent. The global `~/.config/opencode/AGENTS.md` still applies; where the two differ, this file wins for work inside this repository.

## What this repo is

An MCP server (PyPI package `android-re-mcp`, source under `python/src/android_re_mcp/`) that drives a real Android device through adb, Frida, mitmproxy, apktool, jadx, dexfile-cli and friends. One package, one tool catalog, one guard.

- `python/src/android_re_mcp/server.py` — `TOOL_SCHEMAS`, `_dispatch`, resources and prompts. Every tool appears in both the schema list and the dispatch table.
- `python/src/android_re_mcp/handlers/` — the work, one module per family.
- `python/src/android_re_mcp/guard.py` — argument checks that run before every handler (paths, class names, devices, package names), and the opt-in tool groups (`TOOL_GROUPS`, `GROUP_REQUIRES`, the per-session override `tool_groups` sets).
- `python/src/android_re_mcp/setup/` — `check_tools.py` (inventory) and `install_tool.py` (SHA-pinned downloads; the pins live in `_PINNED` and the `_*_VERSION` constants).
- `python/tests/` — hermetic fixtures plus jar/device-gated tests.
- `README.md` is the overview (counts, install claims) and `TOOLS.md` the reference (a row per tool, every setting); `CHANGELOG.md` is the release history. Keep them true.

## Environment

Use the project virtualenv; do not rely on the system interpreter.

```bash
source ~/.venvs/android-re-mcp/bin/activate
cd python && PYTHONPATH=src python -m pytest tests -q
```

Other standing checks (run from the repo root with that interpreter):

```bash
ruff check python
python scripts/check_schema_structure.py --repo . --strict-drift
python scripts/check_docs_sync.py --repo .
python scripts/check_docs_sync.py --repo . --strict-review
python scripts/check_docs_sync.py --repo . --all-properties --ratchet scripts/docs_sync_ratchet.json
python .opencode/skills/android-re-mcp-audit/scripts/check_tool_registry.py --repo .
python .opencode/skills/android-re-mcp-audit/scripts/check_test_hygiene.py --repo .
python .opencode/skills/android-re-mcp-release-check/scripts/release_check.py --repo .
```

`pytest` from `python/` needs `PYTHONPATH=src`; the skill helpers set it for you. A bare `python` without the extras turns a healthy tree into skips.

Verifiers in `scripts/` (tracked, one copy each):

- `scripts/ci_like_run.sh REPO [PYTHON] [jar]` runs the suite the way CI does: a fresh `.[dev]`-only venv, a fresh HOME and a bare PATH; `jar` adds the jar-gated job's checks. Its exit status is pytest's.
- `scripts/bad_input_sweep.py` calls every tool over MCP stdio with hostile arguments (adb cut off, all groups on); it must end with 0 escaped and 0 flagged. It refuses to start while frida sees a USB device. CI runs it.
- `scripts/revert_check.py --profile py --repo . --base BASE --prefix "fix("` reverts each matching commit's source change in a scratch worktree and requires its tests to go red.
- `scripts/check_frida_bundles.py` rebuilds the 15 Frida bridge bundles into a scratch directory and compares bytes (needs node, npm and frida-compile; CI runs it with frida pinned).

## Device work

- adb serial `f982678d` (Android 16, API 36, arm64-v8a, KernelSU root, SELinux Enforcing). Always pass `-s f982678d` or the tool's `serial`.
- Frida: one server, the stealth `msgsvc` on port 31337, started as root with `frida_server` (`action: start` adds `adb forward tcp:31337 tcp:31337` when missing; `action: stop` kills only what it started and removes only the forward it added), or by hand with the start command `frida_server_push` returns. The MCP tools are stealth-first — they probe `127.0.0.1:31337` and only fall back to USB/27042 when it is not answering. With an emulator and a phone both connected, pass `serial`: the tools then skip a stealth forward owned by the other device, and without it they refuse to guess (`ambiguous_device`). Do not run a second stock server. Pushing a server does not start it. `frida_status` is the cheap liveness probe.
- Read-only first: `adb_devices`, `check_tools`, `frida_status`. Tools that install, push, patch, reboot or stage a CA change the device — say what you are about to do and verify the effect afterward.
- Record device state with every dynamic capture: root, SELinux, Frida version, spawn vs attach, app build.
- The system-CA module is `/data/adb/modules/mitm-ca-system`; staging is additive. `reboot: true` only when the user asked for it.

## Skills and their homes

- `.opencode/skills/` — the repo-local OpenCode skills (audit, code review, catalog edit, claim verification, docs sync, jar-gated tests, passthrough tests, release check, schema check, live verify). Load one when the task matches; do not duplicate its logic inline.
- `.agents/skills/android-re-mcp/` — the portable routing skill that ships to other agents. It is user-facing documentation: keep its claims aligned with the current server, but do not move it into `.opencode/skills/`.
- `reports/` and `plans/` are ignored and local-only. Dated review/audit output goes in `reports/`, never in the tracked tree. Logs go under `logs/` (ignored), never at the repo root; set `ANDROID_RE_MCP_LOG_DIR` to that folder when the server runs from this checkout (quark-engine's log follows it).

## Changing the tool catalog

For any new or changed tool:

1. `TOOL_SCHEMAS` entry with MCP `annotations`, and `_dispatch` target (same name). Default set or opt-in group: the default stays a complete workflow, heavy extras go in `guard.TOOL_GROUPS` (group-only properties of a default tool in `guard.GROUP_PROPERTIES` and `server.GROUP_SCHEMA_EXTRAS`).
2. A real handler method; required schema keys must match what the handler reads.
3. Guard coverage for new path/output arguments (`PATH_KEYS`, `WRITE_KEYS`, `TOOL_WRITE_KEYS`, `OUTPUT_SUFFIXES`) and any new identifier shape.
4. `check_tools` `used_by` lists for every binary/jar/python dependency.
5. A jar-free passthrough test for each new argument, and a behavior test (jar/device-gated when it needs the real tool). Guard tests for a group tool turn its group on first; otherwise the group gate refuses every call and the test proves nothing.
6. `TOOLS.md` tool row, CHANGELOG entry, a row in the live-verify `tool-matrix.md` (a test checks it), and the `.agents` routing skill if the user-facing workflow changed. New Frida scripts: source in `frida_scripts/src/`, bundle from `build_bundles.sh` (which applies `frida_scripts/patch_java_bridge.py` to pinned `frida-java-bridge` — keep that patch step and rebuild all bridge bundles together), `index.py` entry, harness test.
7. Re-run the schema, registry and docs-sync checks above.

The `android-re-mcp-catalog-edit` skill carries the detailed procedure.

## Pins and releases

- Pinned artifacts: apktool 2.12.1, dexfile-cli 0.10.1, APKEditor 1.4.9, uber-apk-signer 1.3.0, jadx 1.5.7, Il2CppDumper v108.0 (c01ns fork, net8), scrcpy 5.2 (Windows). Version constants and SHA-256s live in `setup/install_tool.py`; the installer message, `README.md`, `python/README.md`, `python/NOTICE.md` and `CHANGELOG.md` must name the same version.
- `python/src/android_re_mcp/assets/ui_service.jar` (the resident UI service) is built from `assets/UiDumpService.java` by `scripts/build_ui_service.py` with JDK 17, build-tools 37.0.0 and the android-36 platform; the build is reproducible. Rebuild it whenever the Java changes, and run `python scripts/build_ui_service.py --check` before a release (`test_ui_service_jar.py` does the same where that toolchain exists).
- Handlers run the pinned apktool jar with `java -jar`; a system `apktool` on PATH does not change what runs. `[apktool] jar_path` in the user config is the only override.
- Release checklist: bump `python/pyproject.toml`, move the CHANGELOG top entry (`[Unreleased]` to the release version with a `### Verification` suite count from a real run), update both supported rows in `SECURITY.md` and the version placeholder in `.github/ISSUE_TEMPLATE/bug_report.yml`, keep pinned-version mentions in `README.md`, `python/README.md` and `python/NOTICE.md` in step with `setup/install_tool.py`, run the release-check skill, then tag. Do not push, tag or publish unless the user explicitly asks.

## Review and honesty rules

- Reviews and audits are read-only unless the user asks for fixes. A finding needs `file:line`, evidence (command or quoted code), impact, severity and confidence.
- "Skipped" is not "passed"; report skips and their cause separately.
- Live claims need a live run. Static reading can establish intent, not runtime behavior. When the environment cannot exercise a path, write that in limitations instead of implying coverage.
- Keep generated junk out of the tree: no log files, no caches, no build output, no APKs beyond the committed fixtures.
