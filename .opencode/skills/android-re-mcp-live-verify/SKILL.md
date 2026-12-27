---
name: android-re-mcp-live-verify
description: Verify the android-re-mcp MCP surface against a live server and a real device. Use when asked to check every tool live, confirm the running server matches HEAD, smoke-test a device, or prove a handler still works after a change. Runs the current source over stdio, compares the exposed tool count with TOOL_SCHEMAS minus disabled tools, and records per-tool evidence without treating expected refusals (missing ProxyPin app, no jar, unsupported ABI) as bugs.
---

# Live verification of the MCP surface

A green pytest run proves the tested paths, not the surface an assistant
actually sees. This skill launches the server from the checkout, exercises the
real catalog, and separates code failures from environment gaps.

## Rules

- Verify **HEAD source**, not a long-running client session: a server started
  before the last commit can expose fewer tools, and one started before a code
  change keeps its old in-memory handlers until the MCP process is reconnected
  or restarted. Compare the live count with `TOOL_SCHEMAS` minus
  `guard.disabled_tools()`.
- Record the device state with every dynamic result (serial, Android/API,
  root, SELinux, Frida version, spawn vs attach).
- Read-only calls first. Tools that install, push, patch, reboot or stage a CA
  change the device: announce them, then verify the effect.
- `status: error` is not automatically a bug. Classify it:
  - **code defect** — the handler crashes, misreports, or writes the wrong
    thing;
  - **environment gap** — missing binary/jar, unsupported ABI, app not
    installed, no split APK, no Frida server;
  - **input contract** — the schema enum/required key refused the call before
    the handler ran (for example `rasp_type` is a vendor, not `root`).
- "Skipped"/"not applicable" is not "passed". Keep the exact status, error and
  elapsed time for each call.

## 1. Preflight

```bash
source ~/.venvs/android-re-mcp/bin/activate
repo=$(git rev-parse --show-toplevel)
python "$repo/.opencode/skills/android-re-mcp-live-verify/scripts/live_smoke.py" --repo "$repo"
```

The default run lists tools, calls `check_tools`, and (when a device is
attached and `--serial` is known) `adb_devices` and `frida_status`. Exit 1
means the live catalog disagrees with the source or a probe failed.

## 2. Call individual tools

```bash
python .../live_smoke.py --repo "$repo" --call manifest_parse \
  --args '{"apk_path": "/abs/target.apk"}'
python .../live_smoke.py --repo "$repo" --call adb_shell \
  --args '{"command": "getprop ro.product.model", "serial": "f982678d"}'
```

Every result is written under the run directory (`--out`, default
`/tmp/opencode/armcp-live-<timestamp>`) as `<tool>-<n>.json`, plus
`summary.json`.

## 3. Full matrix

`references/tool-matrix.md` lists every tool with a safe representative call
and the expected failure modes. Work by family, not alphabetically, because
later calls reuse earlier artifacts (decompile before search, extract before
patch, exports before disassembly).

Use the committed fixtures for host-only tools and a real device APK for the
device path:

- `python/tests/fixtures/notesdemo.apk` — manifest/resources/dex, tiny.
- `python/tests/fixtures/notesdemo_split.apks` — split merge.
- `python/tests/fixtures/jni_fixture.dex` + `libjni_fixture.so` — JNI.
- Pull one real app: `adb -s <serial> shell pm path <pkg>` then `adb pull`.

## 4. Report

For each tool record: name, arguments class, status, elapsed seconds, and
either "verified" or the classified reason it could not run. Summarize:

- live vs source tool count;
- pass/error/not-applicable counts;
- code defects with `file:line` and a reproduction;
- environment gaps with the exact missing dependency;
- anything the run did not exercise (no device, no network, no APK).

Never edit the product to make a live check pass before deciding whether the
check itself is wrong.

## References

- `scripts/live_smoke.py` — launch HEAD over stdio, inventory parity, optional
  single-tool calls.
- `references/tool-matrix.md` — per-family calls and expected failures.
