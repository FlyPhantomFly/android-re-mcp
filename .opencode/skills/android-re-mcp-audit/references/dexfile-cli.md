# Dexfile-cli audit protocol

The question "does dexfile-cli work?" has several layers. Passing one layer does not prove the next one. Work through them in order and record which layer each piece of evidence covers.

## Layer 1 — artifact and pin

Inspect `python/src/android_re_mcp/setup/install_tool.py`:

- `_PINNED["dexfile-cli.jar"]` has an https URL and a 64-hex SHA-256.
- The URL version matches the pin documented in `CHANGELOG.md`, `README.md`, `python/README.md`, `python/NOTICE.md` and `TOOLS.md`. Read it from the URL (or `_DEXFILE_CLI_VERSION`) rather than memorizing it; the pin moves with every dexfile-cli release.
- `_download` refuses non-https, hashes the stream, and only then `os.replace`s.
- `_install_dexfile_cli` writes to `tools_dir() / "dexfile-cli.jar"` and its message names the same version as the pin. A stale message is a Low finding.
- `_BINARY_INSTALLERS` registers the recipe under `"dexfile-cli"`.

Run the preflight helper. It reports the actual jar path, actual SHA-256, expected SHA-256 parsed from the installer, whether they match, and whether the installer's success message version matches the pin. It also reports whether the dexfile-cli row names Java 17+ and whether the dex handler does.

## Layer 2 — discovery and reporting

Inspect `python/src/android_re_mcp/setup/check_tools.py`:

- `check_all_tools()` calls `_check_java_jar("dexfile-cli", ...)`.
- `_check_java_jar` checks `java` first, then the jar, and returns distinct errors for each.
- The `used_by` list names every tool that cannot work without the jar. Compare it against `DexHandler` methods that call `_require` or `_run`; direct `_require` callers are the easy ones to miss. The registry checker reports each omission as `incomplete-used-by` — trust it over a remembered list.

Run the live checker (from the repo, with `PYTHONPATH=python/src`):

```bash
python -c "from android_re_mcp.setup.check_tools import check_all_tools; import json; print(json.dumps(check_all_tools()['tools'].get('dexfile-cli'), indent=2))"
```

Expected: `available: true`, `kind: java_jar`, a real path, and an accurate `used_by`.

## Layer 3 — handler plumbing

Inspect `python/src/android_re_mcp/handlers/dex.py`:

- `_require(tool)` returns `missing_tool` for a missing jar and for missing `java`, with hints naming `--setup` / `install_tool`.
- `_run` invokes `[java, "-jar", jar, *args]` as an argv list, with a timeout, and parses JSON stdout.
- Nonzero exits are reported with the parsed `kind` and message; do not let a JVM stack trace masquerade as success.
- `DexHandler` methods exist for every dex tool in the server dispatch: `dex_info`, `dex_extract`, `dex_convert`, `dex_patch`, `dex_assemble`, `dex_split`, `dex_swap`, `dex_read_class_outline`, `dex_read_pseudocode`, `dex_validate`, `dex_merge`, `dex_disassemble`, `dex_xrefs`, `dex_strings`.
- `analyze_code`, `find_crypto_usage` and `jni_bindings` go through `DexHandler.scan_apk` from 0.8.0 on; it answers `None` (jar absent, old or failed, or an APK it would read differently) and they fall back to androguard.
- `jar_version` reads the version from the jar's `build.properties`; features newer than the installed jar answer `missing_tool` without running it.
- `dex_swap` is pure Python and must work with no jar.
- `dex_patch` validates ops before running, writes the ops JSON to the private data dir, and deletes it in `finally`.
- In-place `dex_patch` and `dex_swap` create their backup exactly once; `output_path` / `output_apk` skip the backup.

## Layer 4 — server wiring

Inspect `python/src/android_re_mcp/server.py`:

- Every dex tool has a `TOOL_SCHEMAS` entry and an `_dispatch` entry.
- Required arguments in the schema match handler expectations (`dex_path`, `in_path`, `ops`, `class_name`, `apk_path`).
- Descriptions say the jar is required where it is.
- `guard.OUTPUT_SUFFIXES` covers `dex_convert`, `dex_patch`, `dex_assemble`, and `dex_swap` output keys.
- `guard.PATH_KEYS` includes `dex_path` and `in_path`.

Run the registry checker; it reports missing dispatch/schema pairs and dex-handler methods that do not exist.

## Layer 5 — behavior evidence

Run the targeted tests:

```bash
repo=$(git rev-parse --show-toplevel)
python "$repo/.opencode/skills/android-re-mcp-audit/scripts/run_audit_tests.py" --repo "$repo" --groups dex
```

Or directly:

```bash
cd python && PYTHONPATH=src python -m pytest tests/test_dex_tools.py -v
```

Record:
- pass/fail/skip counts;
- whether `test_roundtrip_assemble_info_patch_convert` and `test_roundtrip_swap_into_apk` actually ran. If they skipped, say that the real jar was not exercised.
- the newer validate/merge/cdex tests (clean validate, inherited-reference unknown count, truncation, super-is-interface, duplicate-class merge, cdex merge, cdex opt-in refusal and success, schema truthfulness);
- the recent real-jar surgery tests (`test_audit_2026_12_26_surgery.py`: synthetic/public `<clinit>` assembly preserving the body, and merge default output not clobbering an input);
- whether every CI-required node ran: `scripts/check_jar_skips.py --require-run scripts/jar_gated_required.txt <junit.xml>`.
- the specific behaviors covered: missing-tool honesty, `.bak` discipline, ops validation, caps, default target selection, compression preservation, pure-Python `dex_swap`, guard path checks.

## Layer 6 — known behavioral claims

Cross-check the CHANGELOG's dexfile-cli bullets against code and tests:

- default convert target: vdex/cdex → 037, flat dex → 035, explicit override wins;
- odex instructions counted and noted;
- dex 041 containers split by `dex_extract`;
- dexfile-cli 0.6.1+ reads milestone `dex007`/`009`/`012`/`013` through `info`, `extract`, `validate` and `outline`; `convert --to` on a milestone target is a same-version round-trip only (cross-version rewrites go to 035+), and `patch` on milestone input writes DEX035 (older jars failed with `invalid_dex` on any method that calls another);
- dexfile-cli 0.6.2+ `extract` skips a 041 container entry that does not read (reason `invalid_dex`) and never overwrites a file it wrote: duplicate names, `sub/../` aliases and container-part names get `.dupN` names (`duplicate_entry`, or `renamed_from` on a part);
- dexfile-cli 0.8.0+ takes a whole APK or container in `outline`, `validate`, `patch`, `disassemble`, `xrefs`, `strings` and `methods`; `patch` never changes the APK, it writes the changed dexes to a directory;
- dexfile-cli 0.9.0+ adds `repair` (byte-preserving header repair → `dex_repair`), `coverage` (method-body presence/recovery rate → `dex_coverage`), `recover` (graft CodeItems from a restored snapshot → `dex_recover`), `xrefs --reflections` (`Class.forName`/`loadClass` targets → `dex_xrefs reflections`), a `shape` in `info` and a header report in `validate`; 0.10.0 pin (since android-re-mcp 1.23.0) makes `validate` check the section map by ART's rules (a map ART would refuse is `ok: false`);
- class renames before 0.6.3 could hang or leave stale types, so `dex_patch` refuses swaps and chains and warns on the rest with such a jar;
- `outline` subcommand supports `dex_read_class_outline`;
- patch/convert report `odex_instructions` when relevant;
- `validate` reports unresolved references, per-method analysis failures, `issues_total` truncation, and `references_unknown` without treating inherited framework refs as errors;
- `merge` detects class collisions, keeps the target era consistent, and accepts `allow_cdex` only as an explicit opt-in;
- cdex write in `dex_convert` requires `allow_unloadable=true` and the result note states that the output is not PathClassLoader-loadable.

Anything the changelog claims but no code/test supports is a finding (severity depends on how user-visible the claim is).

## What "works as intended" is allowed to mean

It is fair to conclude "the integration works in this environment" only when Layers 1–5 have evidence and the real-jar tests ran. It is not fair to conclude that every subcommand handles every malformed dex. Write the limitations explicitly: which jar version, which java, which tests ran, and what was not exercised.
