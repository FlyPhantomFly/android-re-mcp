---
name: android-re-mcp-jar-gated-tests
description: Manage tests that need dexfile-cli.jar, java, or a device. Use when adding or changing a test marked ROUNDTRIP or otherwise skipped without the jar, when a changelog or report quotes a passed/skipped count, or when asked whether jar-dependent behavior is really tested. Ensures each gated behavior has a jar-free sibling, reports skips per marker, and flags weak assertions in gated tests.
---

# Android RE MCP Jar-Gated Tests

Jar-dependent tests use the `jar_gated(...)` decorator factory from
`python/tests/jar_gate.py` (for example `ROUNDTRIP` in `test_dex_tools.py`
and the aliases in the surgery tests). They skip when the pinned jar or
`java` is absent, so a green suite on a machine without the jar says nothing
about those paths. This skill keeps that from becoming a silent hole.

## Rules

1. **Every gated behavior needs a jar-free sibling.** The sibling uses
   `fake_run` and asserts the argv the handler builds; the gated test proves
   the jar's behavior, not the plumbing. See
   `android-re-mcp-passthrough-tests`.
2. **A skip is reported, not hidden.** A quoted test count must name the
   environment and the skip count.
3. **Gated assertions must be able to fail.** An assertion that holds whether
   the feature works or not is not coverage.

## Workflow

### 1. Inventory

```bash
repo=$(git rev-parse --show-toplevel)
python "$repo/.opencode/skills/android-re-mcp-jar-gated-tests/scripts/jar_gated_report.py" --repo "$repo"
```

This lists every test carrying `ROUNDTRIP`/`skipif`/`skip`, module-level skip
hazards, and weak-assertion candidates (`assert ... == "error"` near a
“proceeds”/`allow_ambiguous` comment).

### 2. Run both ways

```bash
repo=$(git rev-parse --show-toplevel)
python "$repo/.opencode/skills/android-re-mcp-jar-gated-tests/scripts/jar_gated_report.py" --repo "$repo" --run
```

`--run` executes pytest with the jar and with an empty temporary HOME
(`ANDROID_RE_MCP_TOOLS_DIR` pointed at an empty directory), and prints passed
and skipped counts for each. The no-jar run is the important one: every
`ROUNDTRIP` test should appear as skipped, never as passed. The with-jar run
should show zero skips for those tests.

Read the suite count from `pytest --collect-only` and the `-rs` summary rather
than trusting a written number; it changes with every release and differs
between environments.

### 3. Pair each gated test

For each `jar_gated` test, find the jar-free test that covers the same handler
path. `python/tests/test_dex_passthrough.py` covers the argv surface of the
seven flag-bearing CLI dex tools, so `dex_patch`/`dex_assemble`/`dex_split`/
`dex_merge`/`dex_validate` now have jar-free siblings; `dex_extract` and
`dex_read_class_outline` keep their path arguments in the round-trip tests. If a new gated test has no sibling, list it as a
gap and hand off to the passthrough skill.

### 4. Review the assertions

The 2026-11-24 audit flagged `test_roundtrip_era_pinned_write_api_override`:
an `allowed["status"] == "error"` under the comment “allow_ambiguous proceeds
past the guard” passed whether or not the flag worked. It now asserts the
specific “no API interpretation reads it” error and that the kind is not
`ambiguous_odex`; the actual `allow_ambiguous` path is exercised on the 20bc
fixture below. Use the report script to find any remaining candidates.

### 5. Report

Give a table of markers, test counts, and results with and without the jar,
followed by gaps and weak assertions. Do not present a no-jar run as proof of
jar behavior.

## Adding a jar-gated test

A new gated test needs three things, or CI and `test_jar_skip_guard.py` fail:

- a module-level alias built with `jar_gated(...)` from `python/tests/jar_gate.py` (as `ROUNDTRIP` in `test_dex_tools.py`), used as the test's marker;
- its node id on a line of `scripts/jar_gated_required.txt`;
- the `jar-gated: N` count bumped in `python/tests/test_skill_scripts.py`.

CI's `jar-gated` job installs only `dexfile-cli.jar` and `apkeditor.jar`. A test that needs any other jar (for example `uber-apk-signer.jar`) must use a plain `pytest.mark.skipif`, not `jar_gated(...)`: `test_jar_skip_guard.py` requires every `jar_gated` test to be listed in `scripts/jar_gated_required.txt` and the jar job must execute it. Check the count with `jar_gated_report.py --repo .`.

## In CI

`ci.yml` runs the matrix job without the jar (every gated test skips) and a `jar-gated` job that installs the SHA-verified pinned jars and runs `scripts/check_jar_skips.py --require-run scripts/jar_gated_required.txt`, so a listed test that skips fails the build.

## References

- `scripts/jar_gated_report.py` — inventory and two-environment runner.
- `../../../python/tests/test_dex_passthrough.py` — jar-free argv siblings.
- `android-re-mcp-claim-verification` skill — count/coverage claims.
