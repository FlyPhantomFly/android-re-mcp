# Code review and extension proposals — android-re-mcp (PyPI server; the retired npm server)

Reviewed 2026-11-10, and kept as a snapshot: the counts and behavior described below are as of that review (the suite has grown well past the 28 tests mentioned here). Method: full read of both codebases, plus **live smoke tests against both running MCP servers** (the ones this repo publishes), with a real device attached and a real APK (`TermuxBoot_v0.8.1_GitHub.apk`, package `com.termux.boot`, 3 DEX files, r8-compiled).

Every finding below is tagged: **[verified live]** (reproduced in a fresh tool call during this review), **[code]** (read from source), or **[test]** (established by the existing test suite).

Companion files: this document extends the current README's [tool tables](../README.md) — it does not replace them.

---

## Part 0 — What each server currently is (one-paragraph reference)

### The Python server — PyPI package `android-re-mcp`, command `android-re-mcp`

One GitHub-flavoured codebase in `python/src/android_re_mcp/`:

- `server.py` — declares all 89 tool schemas in one `TOOL_SCHEMAS` list, wires them to 13 handler classes in a dispatch table, and serves resources (5 knowledge packs) and prompts (7 guided playbooks). Transports: stdio (default) and SSE (loopback, bearer-token enforced off-loopback).
- `handlers/*.py` — the actual work: `static.py` (apktool/jadx/apkid/apkleaks/androguard), `dynamic.py` (Frida sessions, script library, hluda, memory), `device.py` (adb, logcat, scrcpy, hermes), `network.py` (mitmproxy), `patcher.py` + `signing.py` (smali edit, gadget embed, uber-apk-signer), `native.py` / `flutter.py` (radare2, Il2CppDumper, Blutter), `rasp.py` (vendor fingerprints + bypass scripts), `memory.py` (per-target notes).
- `guard.py` — validates every call before dispatch: path deny-lists, `ANDROID_RE_MCP_ALLOWED_DIRS`, `ANDROID_RE_MCP_DISABLE_TOOLS`, per-argument regexes.
- `paths.py` / `config.py` — `~/.local/share/android-re-mcp` for all writes (0700), `~/.config/android-re-mcp/config.toml` for `[signing]` settings, `~/tools` for downloaded binaries.
- `setup/` — `check_tools.py` (35-item inventory used by the `check_tools` MCP tool) and `install_tool.py` (SHA-256-pinned downloads + pip/npm recipes; MCP-invocable only with `ANDROID_RE_MCP_ALLOW_INSTALL=1`).
- Tests: `python/tests/` — 28 tests, mostly on the guard, downloads (sha-pin, zip-slip, plain-http refusal) and a handful of handler behaviours. **No test executes an androguard code path**, which is why the API drift below shipped.

### The npm server — retired in 1.4.0

> This section and every npm finding below are kept as the historical record of the review.
> The package was consolidated into the PyPI package (E-PY-10…14, commits `c21c6e4`…`2ca8400`),
> its iOS half was dropped in 1.4.0, and its sources (`src/`, `test/`, `package.json`) were
> deleted when the retirement completed. npm carries a deprecation notice pointing at
> `pip install android-re-mcp`.

One TypeScript codebase in `src/`:

- `src/index.ts` — registers 12 tools with the MCP TypeScript SDK v2 (`registerTool`), serves over stdio; version read from `package.json`.
- `src/tools/android/*` — 5 Android analyzers (manifest, permissions, API endpoints → text/Postman, Google/Firebase config, secrets).
- `src/tools/ios/*` — 7 iOS analyzers (manifest/ATS, permission strings, entitlements, binary strings, framework inventory, Google plist, two-layer secrets).
- `src/tools/shared/safe-exec.ts` — the only way anything runs: `execFileSync` with argument arrays (`shell: false`), 10-min timeout, 100 MiB buffer cap, plus `checkInputFile` (absolute path, symlink-resolved, regular file, `.apk`/`.ipa` extension, ZIP magic bytes, `MOBILE_RE_MCP_ALLOWED_DIRS` sandbox).
- `src/tools/shared/patterns.ts` — the shared regex registry (5 Google patterns, 15 secret patterns) and the uniform text renderer.

The npm server performs zero writes except in `os.tmpdir()` and never accepts a "running" target — its toolset is exactly what the Python server is not.

---

## Part 1 — Python server: findings

### F-PY-1. androguard API drift breaks three tools on the pinned extra — **[verified live]** — **Status: fixed**

`[analysis]`-adjacent extra `[static]` declares `androguard>=3.4.0a1` (pyproject.toml:28), so today's installs get **4.1.4** (verified live: `check_tools` reports `androguard 4.1.4`). In androguard 4.x the APK class no longer has `get_activity_is_exported()`, and `Analysis` cross-reference accessors return different shapes. Results measured live on `com.termux.boot`:

| Tool | Live result |
| --- | --- |
| `manifest_parse` | `error: 'APK' object has no attribute 'get_activity_is_exported'` |
| `analyze_code` | `error: 'tuple' object has no attribute 'class_name'` — `handlers/static.py:350-357` assumes `get_xref_from()` yields method objects, 4.x yields tuples |
| `find_crypto_usage` | returned `ok` with 0 usages on a crypto-free app — cannot pass unit coverage; same suspect accessors (`for _, callee, _ in method.get_xref_to()`, static.py:437) mean it will mis-shape or drop results on any app with crypto calls |
| `find_urls` | worked (returned 20 URLs) — keep its approach |
| `apk_analyze_full` | silently reports the broken `manifest_parse` output inside its `manifest` field while still returning `status: ok` — masking failure is worse than failing |

Where it lives: `handlers/static.py:229-257` (`manifest_parse`), `:315-383` (`analyze_code`), `:423-463` (`find_crypto_usage`), `:185-219` (`apk_analyze_full`).

### F-PY-2. `check_tools` reports availability the handlers can't use — **[verified live]** — **Status: fixed**

- `check_tools` checks apkleaks as a *Python module* (importable → `available: true`, check_tools.py:172), but `apk_scan_secrets` needs the **CLI on PATH** (`shutil.which("apkleaks")`, static.py:153). Live: `check_tools` said apkleaks ✓; `apk_scan_secrets` returned `missing_tool 'apkleaks' not found on PATH.` The inventory lies to the assistant exactly when it matters (it recommends "run check_tools first" in docs).
- `check_tools` reports `medusa` **available** — live output was `Medusa v2.3 [http://www.foofus.net]` — that is the SSH/password **login cracker**, not the Frida script framework this tool chain expects. Name collision, false positive (check_tools.py:238).

*Fix:* all CLI consumers and `check_tools` resolve through the new `android_re_mcp.clitools.find_cli` (PATH first, then the console-script dir next to the running interpreter — venv installs where PATH misses the venv bin); apkleaks/apkid are probed as executables; `medusa` runs a version probe and rejects any banner containing `foofus.net` with a GitHub hint for the real framework; `install_tool` no longer has a pip recipe for `medusa`/`fridump` (manual-required).

### F-PY-3. The built-in Frida script library is a façade — **[verified live]** — **Status: fixed**

`frida_scripts/index.py` catalogues 8 scripts (`ssl_pinning_universal`, `root_detection_bypass`, `frida_detection_bypass`, `crypto_monitor`, `memory_scan`, `method_tracer`, `storage_monitor`, `network_monitor`) but the package ships **zero `.js` files** (`frida_scripts/` contains only `index.py`, `__init__.py`). `frida_list_scripts` correctly applies the 1.2.0 fix that only lists files that exist, so live result: `total: 0, available_categories: []`.

Consequences beyond the library itself: `frida_find_bytes` **depends on the missing `memory_scan.js`** (dynamic.py:547-549 returns an error if absent), and the docs' "frida_get_script → frida_run_script" workflow is unusable out of the box. The CHANGELOG 1.2.0 entry ("It now lists only scripts that exist") papered over the symptom instead of shipping the files.

*Fix:* all 8 `.js` files are shipped with the package (E-PY-1, commit `4270bd9`), every script implements the config protocol, and the library is guarded by unit tests that compare the catalogue against what is on disk.

### F-PY-4. Sync handlers block the asyncio event loop — **[code]** — **Status: fixed**

`server.py`'s `call_tool` invokes every handler directly; all handlers are synchronous (`subprocess.run` with 120–600 s timeouts, `time.sleep(1)` in `mitm_start`). Inside asyncio, this freezes the whole server for the duration of e.g. a jadx decompile. — no other tool call is processed, even in SSE mode with a second client.

*Fix:* E-PY-4 (commit `ed2fd6b`): `call_tool` is a thin wrapper over `_run_tool`; stateless handlers run via `asyncio.to_thread` and the three stateful classes own a dedicated single-worker pool (`_SERIALIZE`), proven by `tests/test_concurrency.py`.

### F-PY-5. Config values for Frida scripts are injected by textual `var X = "";` replacement — **[code]** — **Status: fixed**

`frida_run_script` (dynamic.py:265-270) and `frida_find_bytes` (dynamic.py:553-563) patch values into JS via `str.replace`. Any apostrophe or quote in a user-provided search string breaks (or re-flows) the injected script, and the pattern depends on the script author remembering an exact `var SEARCH_STRING = "";` line. A message-passing config protocol (below) removes both hazards.

*Fix:* E-PY-6 (commit `a4e15e1`): parameters travel as `{'type':'config', …}` posted after load; the textual replacement is gone from `frida_run_script` and demoted to a documented fallback inside `frida_find_bytes`.

### F-PY-6. Dead weight in dependencies and checks — **[code]** — **Status: fixed**

- `quark-engine` is an optional extra **and** a check_tools entry, but no handler references it (grep: zero uses). Install cost ~200 MB for nothing. *(resolved by E-PY-3 `quark_scan`)*
- `capstone` and `keystone-engine` are checked in check_tools.py:211-212 but used by nothing. → **removed from the check list** (still installable via `install_tool` on demand)
- `fridump` is checked in check_tools.py:183 and installed by `--setup`, but `frida_memdump` deliberately does not use fridump (dynamic.py:450 comment: "does NOT require fridump"). → **removed from the check list and the install recipes**
- `_check_binary("medusa")` — see F-PY-2. → **disambiguated by running the binary and rejecting the foofus.net banner**

### F-PY-7. Assorted smaller items — **[code]** — **Status: fixed**

- `manifest_parse`'s `exported_services` filter is logically unrelated to services: `[s for s in apk.get_services() if apk.get_declared_permissions_dict()]` returns services whenever the APK declares **any** permission (static.py:246-248). → **fixed** by the XML-driven manifest rewrite (E-PY-2, commit `bec0bfc`).
- `mitm_export_har`'s helper script uses `datetime.utcnow()` (deprecated in 3.12+). → **fixed** (E-PY-9, commit `cc3e59e`).
- `frida_memdump` defaults its dump folder into `~/tools/dumps` — the tools-download dir doubles as output dir; `data_dir()/dumps` would be the right home. → **fixed** (E-PY-9).
- `adb_shell` runs `shlex.split(command)` then hands argv to `adb`, which rejoins them — device-side operators (`|`, `&&`) still work, but space-containing single arguments cannot be expressed; worth one line in docs. → **documented in the tool description** (E-PY-9).
- `install_all_missing_tools()` installs `medusa` from `core_tools` — coupled with F-PY-2, it would pip-install the cracker rather than the framework. → **fixed in-commit** during F-PY-2: `medusa` left the pip recipe path entirely (`_MANUAL_TOOLS` with instructions).

### F-PY-8. Things verified to work well — **[verified live]**

- `adb_devices`, `memory_read` (template + traversal-safe path), `apk_identify` (apkid 3.2.0 JSON), `find_urls` (20 URLs on TermuxBoot), `check_tools` inventory otherwise accurate.
- npm-side cross-check matched: `apk_manifest_analyzer` + `apk_permissions_checker` + `android_secrets_scanner` all returned consistent, clean output on the same APK.
- Pin hygiene in `install_tool.py` is solid: HTTPS-only fetch, SHA-256 verification, zip-slip rejection (all unit-tested, [test] tag from tests/test_handlers.py).

---

## Part 2 — npm server: findings (code-read; all paths under `src/`)

### F-NPM-1. Stale and non-hermetic smoke script — **Status: fixed**

`test-tools.mjs` is advertised by `package.json` (`npm run test:tools`) but: headers say "1/8 … 8/8" while 12 tools exist; it never calls `android_google_services`, `android_secrets_scanner`, `ios_google_services`, `ios_secrets_scanner`; and it requires `example.apk`/`example.ipa` in the repo root, which `.gitignore` excludes — it cannot run on a fresh clone. The real tests (`node --test "test/*.test.mjs"` in CI) cover only the manifest parser — 1 of 12 tools.

*Fix:* commit `90545cb`. The smoke runner now discovers the tool list from the server itself (14 today), calls every tool with a fixture recipe, skips the rest with a stated reason, and — without the fixture files — prints the full inventory plus the `npm test` pointer instead of failing. `npm test` (build + `node --test`) is now a first-class script, and the hermetic suite covers 14 tools with 25 test cases.

### F-NPM-2. Manifest analyzer ignores the `aapt2` fallback it already supports — **[code]** — **Status: fixed**

`apk_permissions_checker` tries `aapt` → `aapt2` → `apktool`; `apk_manifest_analyzer` tries `aapt` → apktool only, even though `parseManifest()` handles the aapt2 tree format and the repo ships the `test/fixtures/aapt2-xmltree.txt` proving it. On aapt2-only machines the manifest tool always pays the apktool cost.

*Fix:* `apk_manifest_analyzer` now walks the same `aapt` → `aapt2` → `apktool` chain (`aapt2 dump xmltree --file AndroidManifest.xml <apk>`), keeping the `Source:` label so the report still names which tool produced it. Verified live with a broken-`aapt` shim first on PATH: report comes out `Source: aapt2` with the full component analysis; with both healthy, `Source: aapt` (unchanged). The existing fixture tests already cover aapt2 tree parsing on both formats.

### F-NPM-3. Triple-duplicated iOS binary-extraction logic — **[code]** — **Status: fixed**

`extractBinary` is copy-pasted three times with **drifting resource-exclusion lists** (entitlements-checker.ts vs binary-strings.ts vs secrets-scanner.ts — one ignores `lproj`/`storyboard`, another `json`/`dylib`), so the same IPA can yield different binaries to different tools. `merge()` is likewise duplicated in both secret scanners, and unchanged-file dedup uses `includes()` (O(n²)). One shared helper fixes all three.

*Fix:* `src/tools/ios/extract-binary.ts` is the single implementation — `resolveBinaryEntry` (Info.plist `CFBundleExecutable`, else the one extension-less root file of the `.app`, against the **union** of the three drifted exclusion lists), `writeBinary` (used by binary-strings + entitlements-checker; the pointless `chmodSync(0o755)` disappears with it) and `readBinary` (secrets-scanner). `merge()` became `mergeScanResults` in `shared/patterns.ts`, used by both secret scanners, with Set-based dedup instead of `includes()`. Tests: `test/ios-extract.test.mjs` (6 cases: named binary, fallback, union-list exclusions, null case, write/read round-trip, merge dedup).

### F-NPM-4. No decompression-size limits (zip-bomb surface) — **[code]** — **Status: fixed**

`entry.getData()` (adm-zip) fully decompresses before any size check — for DEX, plists, assets, framework binaries. maxBuffer only caps `strings` output. A crafted, small, highly-compressed IPA can OOM the process. There is also no cap on the input APK/IPA file size itself.

*Fix:* `src/tools/shared/zip.ts` is the single zip gateway: `openZip` (checks the input against `MOBILE_RE_MCP_MAX_FILE_MB`, default 2048, then opens with a normalized error — also fixing the one unprotected `new AdmZip` in frameworks-detector), `readEntry` (checks `header.compressedSize`/`header.size` against `MOBILE_RE_MCP_MAX_ENTRY_MB`, default 256, *before* decompressing), `requireEntryData` for single-entry callers, and a `[skipped: …]` placeholder for scan loops. `0` disables a cap. Every APK/IPA consumer is wired through it. Verified live: a 2 KB APK whose `assets/big.json` decompresses to 2 MB is reported as `[skipped: entry 'assets/big.json' declares 2.0 MB uncompressed, above the 1 MB cap …]` with the rest of the scan intact; a 2 MB input with `MOBILE_RE_MCP_MAX_FILE_MB=1` fails with `input file is 2.0 MB, above the 1 MB cap`. Tests: `test/zip-limits.test.mjs` (6 cases).

### F-NPM-5. Other smaller items — **Status: partially fixed** (each bullet below)

- `ios_frameworks_detector` has an unprotected `new AdmZip(...)` (frameworks-detector.ts:132) — the only zip access not wrapped in try/catch, so a valid-magic/corrupt IPA throws past the repo's error normalization. Also `DexGuard` (an Android obfuscator) sits in the iOS `KNOWN_FRAMEWORKS` table, and matching uses loose `startsWith || includes`, so names like "Segment", "Branch" or "Realm" inside unrelated frameworks can mislabel. **[code]** → *both fixed:* the unprotected open is wrapped by the zip gateway (F-NPM-4, commit `daa3e4b`); DexGuard is removed and the matcher is prefix-or-exact only (commit `90545cb`).
- `min_length` default is 6 for `ios_binary_strings` but 8 for both secret scanners — same operation family, different defaults. **[code]** → *fixed* (commit `90545cb`: 8 everywhere).
- `ios_google_services` skips binary plists during pattern rescan (`bplist` → continue) while `ios_secrets_scanner` decodes those same plists through `plutil` — inconsistent findings between two tools over the same files. **[code]** → *deferred (reason:* behavioral change needing binary-plist fixtures to prove; the tools' reports are independently labeled, so no finding is *hidden* — follow-up candidate*).*
- `android_api_extractor` claims OkHttp endpoint extraction but collects only `Lokhttp3/` *field declarations*; no URLs come from it — only Retrofit annotations produce endpoints (api-extractor.ts:80-93). **[code]** → *deferred to E-NPM-5 (reason:* not in the approved extension order for this round; the const-string harvest proposal stands — README wording already narrows the claim*).*
- Dead code: `p.startsWith("{") ? p : p` (api-extractor.ts:168-169); pointless `chmodSync(0o755)` on the extracted iOS binary (entitlements-checker.ts:127); string-sentinel control flow `Record|null|"simulator"` (entitlements-checker). → *dead ternary and chmod fixed* (commits `90545cb` / `0925a77`); *sentinel wontfix (reason:* internal three-state used by exactly one caller — reshaping it is churn without a behavior change*).*
- Android `DANGEROUS_PERMISSIONS` includes `ACCESS_WIFI_STATE` / `CHANGE_WIFI_STATE`, which are install-time "normal" permissions, plus signature-type `INSTALL_PACKAGES` — defensible as a triage list, but mislabeled against Google's taxonomy. **[code]** → *fixed in-commit* (`cc3e59e`: the set keeps triage semantics under a renamed "Sensitive Permissions" header with the taxonomy note in the source).
- `/[0-9a-zA-Z]{40}/g` in `ios_binary_strings` labels every 40-char alnum run a key — noisy on real apps. **[code]** → *deferred (reason:* tightening risks *missing* real 40-char keys; noise is labeled LOW risk and capped — safer to leave*).*
- Windows `apktool.bat` support is prose-only; `execFileSync("apktool", …)` fails with ENOENT and offers no hint at runtime. **[code]** → *fixed* (commit `90545cb`: `run()` converts bare ENOENT into "not found on PATH" with the Windows .exe-vs-.bat note).

### F-NPM-6. Verified working end-to-end — **[verified live]**

Manifest analyzer, permissions checker and secrets scanner all produced clean, correct output on a real 3-DEX APK through the live MCP server. Output conventions (`=== Header ===`, `⚠`, `✓`, severity tags) are uniform across all 12 tools.

---

## Part 3 — Extension proposals, with the current function stated first

Each item lists: **what the code does today** → **what we propose to add/change** → expected effort (S <1 day, M 1–3 days, L multi-day).

### Python (PyPI) — extensions

**E-PY-1. Ship the built-in Frida script library (the fix for F-PY-3) — *Current: shipped*** — **Status: fixed**
- *Was:* catalogue of 8 named scripts, zero `.js` files shipped; `frida_list_scripts` returns 0; `frida_find_bytes` is dead in a fresh install.
- *Done:* all 8 `.js` files live in `frida_scripts/` matching their catalogue descriptions — `ssl_pinning_universal`, `root_detection_bypass` (Java+native), `frida_detection_bypass` (`Socket.connect` port-scan defeat, native `strstr`/`ptrace`), `crypto_monitor` (Cipher opmode stashed at `init`), `memory_scan` (exact `var SEARCH_STRING/SEARCH_HEX/MAX_RESULTS` lines `frida_find_bytes` patch), `method_tracer`, `storage_monitor`, `network_monitor`. Every script registers a re-armed `recv('config', …)` handler (UPPER-case primary keys, lowercase accepted) — the forward-compatible half of the E-PY-6 protocol. Catalogue `usage` strings document the config keys. Tests: library completeness, user-override precedence, per-script config handler presence, and the `memory_scan` var/message contract; `node --check` = 8/8. Live: `frida_list_scripts` returns 8; `frida_get_script('memory_scan')` returns the real source with the contract lines.

**E-PY-2. androguard 4.x compatibility pass (the fix for F-PY-1) — *Current: landed*** — **Status: fixed (commit `bec0bfc`)**
- *Current:* `manifest_parse`, `analyze_code`, `find_crypto_usage` fail or mis-behave under the androguard that `[static]` installs today.
- *Done:* `manifest_parse` is XML-driven with explicit/auto/auto-pre-17 `exported_mode` markers (which also fixed the unrelated services filter, F-PY-7); the xref helpers tolerate 3.x 2-tuples, 4.x 3-tuples and method objects (`_xref_names`); `apk_analyze_full` reports per-stage statuses and degrades honestly; `androguard>=4.0,<5` is pinned in `[static]` and `[dev]`; `tests/test_androguard_tools.py` runs the whole expectation set against `tests/fixtures/notesdemo.apk` plus shape-fakes so this drift cannot ship silently again.
- *Effort:* M.
- *Verify with:* the live smoke tests already used here (same APK expectation set).

**E-PY-3. New tool: `quark_scan` (uses the dependency that is already being asked for) — *Current: landed*** — **Status: done**
- *Was:* quark-engine is an optional extra and a `check_tools` entry, with **no** tool wired to it; nothing in the toolchain ranks malicious-looking behaviours.
- *Done:* `quark_scan(apk_path, keywords?, min_score?, max_results?, rules_dir?)` in `handlers/static.py` runs quark's rule engine over an APK and returns scored behaviour matches — each with `crime`, quark's five-stage `level` (only level ≥ 4 produce behaviours), base `score`, requested `permission`, and the `caller`/`first_api`/`second_api` triple. The rule set is **not bundled** (quark-rules is a separate repo): the tool reads freshquark's `~/.quark-engine/quark-rules/rules` (or an explicit `rules_dir`) and returns a `missing_tool` with a "run freshquark" hint when there is none, so no network call happens behind the server's back. `apk_analyze_full` gained a fourth best-effort `quark` stage: `missing_tool` stages are recorded in `tool_statuses` but excluded from both the error map and the health count (an optional extra can't make the pipeline "degraded" for environments that didn't install it), while a real stage `error` still does. quark-as-a-module is checked by the existing `_check_python_module` entry, whose `used_by` is now `["quark_scan", "apk_analyze_full"]`. Tests: `tests/test_quark_scan.py` (engine-absent honesty, discovery, handcrafted-rule pipeline, rules-absent hint, stage wiring; `importorskip("quark")` guards the engine-dependent ones). Live: 281 rules evaluated over TermuxBoot in ~5 s → 7 level-5/5 matches including "Monitor device boot completion" in `com.termux.boot.BootReceiver.onReceive`; `apk_analyze_full` reports all four stages `ok`.

**E-PY-4. Make handlers non-blocking (the fix for F-PY-4) — *Current: landed*** — **Status: fixed**
- *Was:* every handler ran synchronously inside the asyncio `call_tool`; a 5-minute jadx run froze the server.
- *Done:* `call_tool` is now a thin wrapper over module-level `async def _run_tool(name, args, dispatch, serial_pools)` (server.py): guard refusals → `isError` results, async handlers awaited, sync handlers run on worker threads. Stateless classes go through `asyncio.to_thread` (concurrent calls overlap); the three stateful classes that own process/session state — `DynamicHandler` (Frida session/queue), `NetworkHandler` (mitm proc), `DeviceHandler` (logcat reader) — flag themselves with `_SERIALIZE` and execute on a dedicated max_workers=1 pool, preserving the previous serial ordering for their shared state. Tests: `tests/test_concurrency.py` proves a slow sync handler no longer stalls the loop and that two calls to a stateful class queue instead of overlapping. Live: server boots, `list_tools` + static + setup dispatch all healthy through the shared tree.

**E-PY-5. Honesty pass on `check_tools` (the fix for F-PY-2) — *Current: landed*** — **Status: fixed (commit `eb76d83`)**
- *Current:* inventory checks Python modules where the tools need CLIs, and collides with an unrelated binary named `medusa`.
- *Done:* every entry records how the tool is actually invoked and checks exactly that (pip CLIs probed as executables via the shared `find_cli`; `quark` as a module wired to `quark_scan`; capstone/keystone and fridump removed from the checks; medusa rejects the foofus.net cracker banner with a hint to the framework repo); every entry carries a `used_by` list of MCP tool names so the assistant can reason about "what breaks if this is missing". Fidelity guarded by `tests/test_check_tools_honesty.py`.
- *Effort:* S.

**E-PY-10. Port the npm `apk_diff` tool into the PyPI package (start of the npm consolidation) — *Current: landed***
- *Was:* `apk_diff` existed only in the npm server (`src/tools/android/apk-diff.ts`, E-NPM-4); the Python package had no build-vs-build comparison.
- *Done:* new `handlers/apkdiff.py` + `apk_diff(old_path, new_path, skip_secrets?)` tool with the same sections the npm tool had (identity/SDK levels, security flags, permission + exported-component deltas, native-library sha256 changes, optional secret deltas, archive inventory) as structured JSON instead of a text blob. Zero new dependencies: the manifest section reads through the androguard that `[static]` already ships (missing extra or unreadable manifest → that one section degrades with the real reason), native libs/secrets/inventory are stdlib-only, and the secret scan extracts printable strings from `classes*.dex`/`resources.arsc`/text assets with an in-process pattern set (names + risks kept verbatim from the npm `patterns.ts`) instead of `strings(1)`. The npm zip-bomb caps carry over: `ANDROID_RE_MCP_MAX_FILE_MB` before opening, `ANDROID_RE_MCP_MAX_ENTRY_MB` per entry, `0` disables. `old_path`/`new_path` joined the guard's PATH_KEYS. Tests: `tests/test_apk_diff.py` — deltas, identical-build, missing/non-zip rejection, manifest rendering over injected facts, pattern-name/risk parity, per-entry cap skip notes.
- *Live:* identical APK diffed against itself reports all-same with real manifest facts (com.example.notes 2.3.1/23); two different real apps (TermuxBoot vs notesdemo) show every delta section (package change, 2 flag changes, +5/−2 permissions, exported 0→4); the manifest-less bomb fixtures degrade with "could not parse … AndroidManifest.xml (not a valid AXML manifest?)" while still diffing the archive.
- *Effort:* S.

**E-PY-11. Port the npm `android_api_extractor` tool into the PyPI package — *Current: landed***
- *Was:* Retrofit/OkHttp endpoint extraction existed only in the npm server (`src/tools/android/api-extractor.ts`, the subject of deferred E-NPM-5 / finding F-NPM-5-OkHttp).
- *Done:* new `handlers/apiextractor.py` + `android_api_extractor(apk_path?, smali_dir?, output_format?)` — walks a smali tree for `.annotation runtime Lretrofit2/http/<METHOD>;` blocks (endpoint = the `value = "…"` entry, else the whitespace-collapsed body, as in npm) and OkHttp3 field declarations. `output_format=txt` returns structured lists with npm's "No Retrofit annotations or OkHttp3 fields found…" message preserved; `output_format=postman` returns a Postman v2.1 collection ("Retrofit Analysis — android-re-mcp") with every endpoint on a `{{base_url}}` variable. `apk_path` decompiles first with the apktool the server already wraps (300 s cap, temp dir cleaned even on failure); `smali_dir` skips that step. Zero new dependencies. One deliberate improvement over npm: npm's field regex required a space before `Lokhttp3/` (`\.field .*? Lokhttp3/`), which canonical apktool output (`.field name:Lokhttp3/Type;`) never matches — the port drops the space, so real field declarations are actually found. Tests: `tests/test_api_extractor.py` — 6 cases (annotation+field extraction, Postman shape, empty-tree message, missing-arg, missing-dir, apktool-missing → `missing_tool`).
- *Live:* real 21 MB TiviMate.apk decompiled end-to-end through the MCP server via `apk_path` (6654 smali files walked; honest zero counts — grep confirms that app ships no `Lretrofit2/http` annotations and no OkHttp-typed fields), plus a canonical-form smali tree via `smali_dir` extracting 3 annotations (`[GET] v1/users/{id}`, `[POST] v1/users`, `[GET] v1/photos`) and 2 fields into both txt and Postman formats.
- *Effort:* S.

**E-PY-12. Port the npm `android_google_services` tool into the PyPI package — *Current: landed***
- *Was:* Google/Firebase config extraction existed only in the npm server (`src/tools/android/google-services.ts`); the Python package had no equivalent.
- *Done:* new `handlers/googleservices.py` + `android_google_services(apk_path, smali_dir?)` with npm's three sources: (1) a bundled `google-services.json` parsed into project info + per-client package/app-id/API-key/OAuth list (exact `assets/google-services.json` wins, else any entry whose name ends with `google-services.json`; unparseable JSON degrades that section with npm's "could not parse" message); (2) with `smali_dir`, `res/values/strings.xml` scanned for the ten `GOOGLE_STRING_KEYS` (case-insensitive `name=` match, values trimmed, as in npm); (3) without `smali_dir`, `resources.arsc` scanned with the five `GOOGLE_PATTERNS` from npm's `patterns.ts` (names + risks verbatim) — zero-dependency printable-string extraction replacing the external `strings -a -n 8` call. On the way, the shared zero-dep scan machinery (printable strings, `ANDROID_RE_MCP_MAX_FILE_MB`/`_MAX_ENTRY_MB` caps, capped zip open/reads, the source walk with cross-source dedupe) moved verbatim out of `apkdiff.py` into `handlers/apkscan.py`, now used by both tools — `apk_diff` behavior unchanged (its 6 tests pass untouched). Tests: `tests/test_google_services.py` — 9 cases (JSON parse/alternate-location/missing/unparseable, strings.xml found/missing/empty, arsc hit/missing/clean, missing-arg, pattern parity).
- *Live:* TiviMate through the MCP server — the `resources.arsc` scan surfaces the app's real Firebase config (`Google API Key [HIGH]`, `Firebase Realtime DB URL [HIGH]: https://tivimate-233306.firebaseio.com`, `Firebase Storage Bucket [MEDIUM]: tivimate-233306.appspot.com`); with `smali_dir` the strings.xml path honestly reports "No Google-related string resources found" for the same app (its config lives in the arsc string pool, which the other path catches).
- *Effort:* S.

**E-PY-13. Extend `manifest_parse` with the npm permissions-checker's categorization — *Current: landed***
- *Was:* `manifest_parse` reported `permissions` plus a 12-entry `dangerous_permissions` list (Python's own hand-picked set, full-name matching); the npm server had a separate `permissions-checker` tool with a 40-name triage taxonomy, a dangerous/normal split and risk-summary lines, but no per-permission reasons.
- *Done:* `manifest_parse(apk_path, categorize_permissions?)` — the flag adds `permission_categorization`: every requested permission lands as dangerous (with a reason drawn from a category table: SMS/MMS toll fraud, contacts/social graph, covert recording, call handling, tracking, storage, biometrics, silent connectivity/admin triage grants, calendar) or normal, plus npm's four risk-summary lines kept verbatim and triggered the same way (substring checks over the full permission strings). `_DANGEROUS_PERMS` grows to the npm `DANGEROUS_PERMISSIONS` set verbatim (40 short names — runtime-dangerous plus install-time/signature grants worth triage), and `_is_dangerous` switches to npm's short-name semantics (`android.permission.` prefix stripped; bare short names count, custom namespaces don't). Without the flag the output is byte-for-byte the old shape. No new tool, no new dependency. Tests: `tests/test_androguard_tools.py` +3 — categorization off by default, the flagged split with reasons and summary lines over the fixture APK, and npm-set/semantics parity.
- *Live:* notesdemo (5 perms) categorizes 4 dangerous with reasons and 2 summary lines; TermuxBoot (2 perms) reports 0 dangerous / 2 normal / empty summary — both through the MCP server.
- *Effort:* S.

**E-PY-14. Fold the npm `android_native_libraries` tool into the PyPI native tooling — *Current: landed***
- *Was:* per-ABI ELF inventory + known-library identification existed only in the npm server (`src/tools/android/native-libraries.ts`); the Python package had per-`.so`-file tools (`native_strings`, `native_exports`, `native_disasm`) and `rasp_identify`'s vendor string-grep, but no APK-level native inventory.
- *Done:* the npm tool's machinery landed inside the existing tools rather than as a parallel one — `handlers/native.py` gains `match_known_lib`/`inspect_elf`/`apk_native_inventory` (the npm `KNOWN_ANDROID_LIBS` table ported verbatim: 31 pattern rows across packer/RASP/framework/SDK/runtime with per-row case-insensitivity preserved; a struct-free ELF header parser covering class/machine/type, section-header presence and section-name extraction, capped at 20 names with an `*_extra` count; the inventory walks `lib/<abi>/*.so` through the shared `apkscan` caps) — and `rasp_identify` gains it as a third detection strategy: packer/RASP basename hits join `detected` under their product label (unique basenames, `high` confidence), the full inventory rides along as `native_libraries` in the output, and the existing `protection_tier` logic naturally reflects native hits. Zero new dependencies. One port fix: npm's `inspectElf` could throw past its length check on truncated headers — the port degrades with `ok: false` ("truncated ELF header") instead. Tests: `tests/test_native_inventory.py` — 8 cases (section-name parsing over a hand-crafted ELF64, stripped/32-bit variants, degradation without throwing, npm table parity, inventory end-to-end with packer/framework/unknown + protection signals, empty/missing APK, `rasp_identify` fold-in, tolerant missing-path).
- *Live:* TiviMate through the MCP server — 24 `.so` files across 4 ABIs inventoried with correct machine types, `libdexprotector.so` identified as DexProtector (packer) in every ABI, protection tier flips to `enterprise` with the packer as `primary_rasp`; notesdemo (no native code) reports the npm wording honestly.
- *Effort:* M.

**E-PY-6. Config protocol for Frida scripts (the fix for F-PY-5) — *Current: landed*** — **Status: done**
- *Was:* `frida_run_script` and `frida_find_bytes` patch values into JS source with `str.replace` on magic lines.
- *Done:* `_load_script(src, config=None)` posts `{'type':'config', …}` right after `script.load()`; `frida_spawn`/`frida_attach`/`frida_inject`/`frida_run_script`/`frida_spawn_hluda` all accept a `config` object and the source is no longer rewritten (quote-bearing values can't break it, and the scripts' `var X = ""` lines stay intact as the documented fallback contract). `frida_find_bytes` is config-protocol-first — load `memory_scan` unpatched, post the search, wait for `scan_complete` — and falls back to the var-line replace only when `script.post` is unavailable (the response carries `via: "config-protocol"` so the active path is visible). Tests: `tests/test_frida_config_protocol.py` (fake session/script: run-script posts instead of patching, find-bytes config-first, post-less runtime falls back to patched source, session guard, drain). Live: on device `f982678d`, `frida_attach('sleep')` + `frida_find_bytes(search_string='sleep')` → 3 rw- matches with `via: "config-protocol"`; `node --check` 8/8 unchanged.
- *Found on the way (D-5):* the shipped `memory_scan.js` itself referenced the pre-frida-17 bare `process` global — every runtime scan died with `ReferenceError` before this fix; also fixed in-commit.

**E-PY-7. New tool: `frida_status` — *Current: landed*** — **Status: done**
- *Was:* nothing introspects the handler's session state; the only way to know "am I attached?" is to run something that errors.
- *Done:* `frida_status()` — a no-op read returning frida's version, every connected device (id/name/type), the USB device, whether frida-server answers (a single `get_frontmost_application()` RPC, with `frontmost_application` when one is up), and the handler's own session state (`attached_package`, `alive`, `script_loaded`, `queued_messages`). Every section is best-effort: a dead server or an old session object degrades that field, not the whole call. Tests: `tests/test_frida_status.py` (6 hermetic cases with a fake frida module: missing engine, detached state, live session, dead server, session without `is_detached`, no-USB short-circuit). Live: device `f982678d` → devices list with the USB entry, `frida_server_responsive: true`.

**E-PY-8. New tool: `adb_ui_dump` — *Current: landed*** — **Status: done**
- *Was:* the server can screenshot the UI (`scrcpy_screenshot`), but the assistant has no structured view of it — driving test flows ("tap login") is guesswork from pixels.
- *Done:* `adb_ui_dump(serial?)` in `handlers/device.py` — `adb exec-out uiautomator dump /dev/tty` with an automatic fallback to the two-step dump-then-cat, parsed with ElementTree into a flat element list (class, text, content-desc, resource-id, bounds, clickable/scrollable/checked/enabled — plain containers filtered out) plus a human-readable report capped at 80 lines. Malformed XML and devices that produce no dump are honest errors. Tests: `tests/test_adb_ui_dump.py` (5 cases with a fake adb on PATH: element parsing, two-step fallback, total failure, malformed XML, missing adb). Live: device `f982678d` → the tool faithfully reported the window actually on top (an overlay dialog app), including its clickable bounds and texts.

**E-PY-9. Housekeeping — *Current: landed*** — **Status: done (commit `cc3e59e`)**
- *Done:* `frida_memdump`'s default output is `data_dir()/dumps/<package>`; the HAR helper uses timezone-aware `datetime.now(timezone.utc)`; `adb_shell`'s description documents the host-side split/rejoin and the `sh -c` pattern for device-side operators.

**E-PY-15. Token conservation — cap heavy outputs with narrowing hints — *Current: landed*** — **Status: done (commit `a44711f`)**
- *Was:* several tools could flood the assistant's context window in one call: `frida_read_output` and `adb_logcat_stop` drained their buffers unbounded, `search_strings` returned every match, `adb_logcat_read` honored arbitrarily large `lines` requests, and `native_strings` listed a whole .so's strings.
- *Done:* the android-unidbg-mcp strategy, ported: cap the output, keep the honest total, mark the truncation, end with an actionable narrowing hint. `handlers/caps.py` exposes `output_cap()` (server-wide `ANDROID_RE_MCP_MAX_OUTPUT_LINES`, read per call, default 200, `0` disables = exact pre-E-PY-15 behavior) and `cap_items()` (results under the cap keep their byte-for-byte previous shape). Wired into the five flood-prone tools: `frida_read_output` caps its drain and holds the excess in `_pending_output` so nothing is lost across calls (buffer reset on spawn/attach/hluda/inject and detach); `adb_logcat_read` clamps oversized requests and reports the still-buffered count; `adb_logcat_stop` caps the final buffer and counts dropped lines honestly (unrecoverable after stop); `search_strings` caps matches with the total kept; `native_strings` caps per lib and names the narrowing knobs. Findings-class output (secrets) is never silently shortened — counts stay intact and nothing is cut mid-JSON.
- *Tests:* `tests/test_output_caps.py` — 15 hermetic cases: env parsing (junk/negative/0), shape preservation under the cap, truncation hints, frida drain continuation across calls, held-back lines dying with the session on detach, logcat clamp/drop accounting, ripgrep capping over fake JSON output, native per-lib cap.
- *Effort:* M.

**E-PY-16. Native ELF security & code search — the capstone cherry-pick — *Current: landed*** — **Status: done (commit `52d697e`)**
- *Was:* the companion-server review (2026-11-16) evaluated adopting capstone-mcp-server (Tokeii0, 25 tools ≈ +3.2k catalog tokens) wholesale and rejected it — roughly half its capability duplicates `native_disasm`/`native_strings`/`native_exports` (radare2) and its CTF extras are off-brand. The unique pieces were cherry-picked instead: five tools ≈ +0.9k tokens.
- *Done:* `handlers/sosec.py` (`SoSecHandler`): `so_xrefs` (scan-based xrefs to an address: branch targets and adrp+add pairs; literal pools, adrp+ldr/str, GOT/PLT and movz/movk-built constants documented as not followed — movz/movk was claimed here at first and never implemented, corrected in pass-2 F-32), `rop_gadgets` (runs ending in ret/bx/pop-to-pc/jmp-reg/call-reg, ARM32 in ARM mode only, `depth` 1-20, `filter` substring the cap hint names), `elf_checksec` (PIE, NX, RELRO via PT_GNU_RELRO + BIND_NOW, canary/fortify symbol presence, RUNPATH/RPATH — pure Python), `native_crypto_constants` (AES s-box/inverse, SHA-256/512 IVs, SHA-1/MD5 magic, MD5 T-table, CRC-32, TEA delta, Base64 alphabets, Blowfish P-array, with file offset + section-derived VA), `syscall_lookup` (arm64 312 + x86_64 385 entries bundled from kernel headers; asm-generic parsed with `__NR3264_` alias resolution and verified against openat/fstat/execve/clone3 anchors, zero 32-bit pollution). capstone is the new optional `[native]` extra; the two capstone tools degrade to `missing_tool`, the other three are stdlib-only. All list outputs ride the E-PY-15 caps.
- *Tests:* `tests/test_sosec.py` — 18 hermetic cases over synthetic ELF64/AArch64 fixtures with hand-encoded BL/ADRP/ADD/MOV/RET (xref resolution, branch-split gadget runs, filter/cap behavior, checksec 5/5 vs RWX-stack, crypto offset+VA mapping, syscall anchors, missing-tool degradation, unsupported-machine error).
- *Effort:* M.

**E-PY-17. DEX surgery via DexFile — the dexfile-cli integration — *Current: landed***
- *Was:* per the DexFile integration review (2026-11-17, `~/github/DexFile/ANDROID-RE-MCP-INTEGRATION.md`): nothing in the stack read cdex/vdex or patched a single method in `classes*.dex` without a full apktool smali round-trip; DexFile v1.7.0 (MIT, actively maintained, ART-faithful ClassLinker, every historical dex format incl. 041 containers + odex + hidden-API flags) had no CLI, no tests, no JSON — library-grade only, shell needed.
- *Phase-0 spike results (recorded per the plan):* (1) **cdex**: DexFile's write→read cdex001 round-trip proven live; real-ART samples are the limiting factor — all local/device vdex are `vdex027` (Android 13+) which carry **no embedded dex** (the dex lives in the APK), so the vdex/cdex bridge scopes to older ART (Android 8–10) and standalone cdex from dalvik-cache; the magic-scan path is implemented and honest (`no readable dex magic found`). (2) **baksmali 041**: the deployed baksmali 3.0.10 decompiles a DexFile-written 041 container fine — `dex_convert`/`dex_extract` complement, not compete. (3) **CLI skeleton**: shadowJar builds with `options.release = 17` on any JDK 21+ (DexFile's Java-17 *toolchain* pin breaks on unprovisioned machines — §2.2); the jar is **17.5 MB** (ANTLR + Smali runtime — larger than the plan's ~2 MB estimate, still fine next to apktool), cold start ~0.2–0.5 s.
- *Done:* **Phase 1** — new sibling repo [`FlyPhantomFly/dexfile-cli`](https://github.com/FlyPhantomFly/dexfile-cli) (MIT, releases DexFile+Smali+AndroidMisc redistribution license notes): six subcommands (`info`/`extract`/`convert`/`patch`/`assemble`/`split`), one JSON object per invocation, hand-rolled JSON emitter+parser, exit codes 0/1/2/3/4, pinned to DexFile/Smali `v1.7.0`; patch ops: `replace-const-string`, `rename` (class/method/field), `retarget-invoke`, `flip-flags`, `replace-method-body` (smali text → `SmaliIO.parseMethod`, original hidden-API flags preserved). **Phase 2** — `setup/install_tool.py` pins the **v0.1.2** jar (SHA-256 `c06197c2…`; v0.1.0 shipped first, then a review pass fixed three CLI issues — container-input honesty, integer-flag validation, a 10× magic-scan speedup — and v0.1.2 landed the verified README rewrite plus the assemble default fix: hello.smali now assembles to hello.dex) into `~/tools/dexfile-cli.jar` (`--setup` + `install_tool`); `check_tools` gains the `dexfile-cli` java-jar probe with `used_by` = the six jar tools. **Phase 3** — `handlers/dex.py` (`DexHandler`, stateless): `dex_info`, `dex_extract`, `dex_convert`, `dex_patch` (`.bak` on first in-place modify, ops written as a scratch JSON file — never a path arg; per-op matched counts; `next_step` naming the swap/sign), `dex_assemble`, `dex_split`, plus **one deliberate addition**: `dex_swap` (7 tools, not the plan's 6 — the plan's own fast loop required a zip swap step its tool table omitted; pure-Python stdlib rewrite, entry matched by identical bytes → classes*.dex size, `.apk.bak` discipline). Guard: `dex_path`/`in_path` added to `PATH_KEYS`, per-tool `OUTPUT_SUFFIXES`, `ops` validated in the handler (op whitelist + required fields + flag-name check). All list outputs ride E-PY-15 caps.
- *Tests:* `tests/test_dex_tools.py` — 12 cases: the round-trip net (assemble → info → patch with matched=1 → convert to 041 container → container info; and assemble → patch → dex_swap into a synthetic APK with every other entry byte-identical), missing-tool honesty for all jar tools, ops validation (unknown op, missing fields, bad flags, all-supported), `.bak`-once discipline, caps truncation, guard dash-refusal/allowed-dirs, `dex_swap` without a jar.
- *Live:* the full fast loop ran end-to-end at CLI level (assemble → const-string patch → 041 container → baksmali decompiles it with the patched string) and in-suite through the MCP handlers against `notesdemo.apk`'s toolchain patterns.
- *Effort:* M (plan estimate 3–4 d; the spike de-risked the cdex question to a documented ecosystem fact).

**Deliberately *not* proposed (with reasons)**
- **iOS support in the Python server** — the npm server already covers iOS static analysis; dynamic iOS work means signing/gadget/bundler pipelines that are a project of their own. Keep the boundary as-is until there's demand.
- **Enabling `install_tool` by default** — the current guard-off default is correct for a server that can mutate the environment; `--setup` remains the self-service path.

### npm — extensions

**E-NPM-1. Ship the missing decompressed-size caps (the fix for F-NPM-4) — *Current: landed*** — **Status: fixed (commit `daa3e4b`)**
- *Current:* any zip entry is decompressed in full into memory before inspection; no input-size cap.
- *Done:* `src/tools/shared/zip.ts` — `openZip` (input cap `MOBILE_RE_MCP_MAX_FILE_MB`, default 2048) and `readEntry` (entry cap `MOBILE_RE_MCP_MAX_ENTRY_MB`, default 256, checked against the local header *before* decompression), `0` disables a cap, over-cap entries surface as `[skipped: …]` placeholders. All eight consumers wired through.
- *Effort:* S (rides on E-NPM-2's refactor).

**E-NPM-2. Unify iOS binary extraction + add aapt2 fallback (the fixes for F-NPM-3 and F-NPM-2) — *Current: landed*** — **Status: fixed (commits `0925a77`, `e7c337f`)**
- *Current:* three drifting copies of `extractBinary`; manifest analyzer skips `aapt2` even though its parser supports the format.
- *Done:* (a) one `src/tools/ios/extract-binary.ts` used by all three iOS tools, with a single union exclusion list and no chmod; (b) `apk_manifest_analyzer` walks `aapt` → `aapt2 dump xmltree` → `apktool` via the shared `extractAndroidManifest`, and `apk_diff` reuses it.
- *Effort:* S.

**E-NPM-3. New tool: `android_native_libraries` (the npm-side complement to PyPI's `rasp_identify`) — *Current: landed*** — **Status: done (commit `eb422b5`)**
- *Current:* nothing in either server fingerprints native Android SDKs statically; npm enumerates only iOS frameworks; RASP detection on Android requires the Python device flow.
- *Done:* enumerates every `lib/<abi>/*.so`, matches a ~30-entry `KNOWN_ANDROID_LIBS` table (packers/RASP/frameworks/SDKs/runtimes) and inspects ELF headers — class, machine, e_type, and the section-header table, where absence is itself a protection signal. Verified live on TiviMate (libdexprotector per ABI, correct ELF classes).
- *Effort:* M.

**E-NPM-4. New tool: `apk_diff` — *Current: landed*** — **Status: done (commit `11096c5`)**
- *Current:* every tool answers for one file at a time; "what changed between app 2.3.1 and 2.4.0?" has no first-class answer.
- *Done:* `apk_diff(old_path, new_path, skip_secrets?)` — identity/SDK levels, security flags, permission and exported-component deltas, native-library deltas by sha256, optional per-pattern secret deltas, archive inventory. Verified live against a rebuilt notesdemo variant.
- *Effort:* M.

**E-NPM-5. Complete `android_api_extractor`'s endpoint story (the fix for F-NPM-5-OkHttp)** — **Status: landed in the Python package (commit `8cd2023`, post-consolidation)** — *Current: landed*
- *Was:* Retrofit annotations produced endpoints; the tool also claimed OkHttp extraction but only collected field declarations, so the README example question ("What API endpoints does this APK call?") was answered partially.
- *Done:* the const-string harvest pass now runs over the same smali tree the tool already walks: every `const-string`/`const-string/jumbo` literal starting with `http://`/`https://` is captured, deduplicated (across files), grouped by host (`urlsplit`, with a raw-split fallback for malformed IPv6 literals) and returned as a `const_string_urls` block — `total`/`shown`/`truncated` counts, an `oversized_skipped` counter for skipped >2k-char constants, and `by_host` groups capped deterministically at 500 URLs (sorted hosts first). An escaped quote ends the capture (trailing backslash stripped). The OkHttp side is relabelled honestly in the tool description: detected client-field declarations, not extracted URLs. Postman mode is unchanged (same treatment as the OkHttp fields).
- *Tests:* `tests/test_api_extractor.py` +5 — harvest/dedup/host-grouping across files (incl. `/jumbo` and escaped-quote literals), deterministic cap cut, oversized skip counting, postman shape unchanged, schema-honesty guard.
- *Effort:* S.

**E-NPM-6. Test and packaging investments — *Current: mostly landed*** — **Status: partially done**
- *Done (commit `90545cb` and the fixture-based suites):* `"test": "npm run build && node --test test/*.test.mjs"` is a first-class script; the smoke runner is honest about fixtures (F-NPM-1); hermetic unit tests cover the manifest parser (both aapt formats), zip caps, iOS extraction, native libraries, and apk_diff — 25 cases across 14 tools.
- *Deferred (reason: pattern-table and safe-exec unit tests are partially redundant with the live fixture smokes; schedule them when the pattern tables next change):* dedicated `patterns.ts` (`scanText`/`renderResults`) and `MOBILE_RE_MCP_ALLOWED_DIRS` unit tests.
- *Effort:* M.

**E-NPM-7. Small consistency fixes — *Current: landed*** — **Status: done (commit `90545cb`, plus `cc3e59e` for the permissions header)**
- *Done:* one `min_length` default (8); DexGuard out of the iOS table and prefix-or-exact matching; dead ternary removed; the chmod was already gone via F-NPM-3; Windows ENOENT hint at runtime; `DANGEROUS_PERMISSIONS` relabelled a triage list under a "Sensitive Permissions" header.
- *Deferred (with reasons):* `ios_google_services` bplist rescan consistency (needs binary-plist fixtures) and the `ios_binary_strings` 40-char key regex noise (tightening risks missing real keys) — tracked under F-NPM-5.

---

## Discovered during rebuild

New findings made while fixing Part 1/2 items. They are logged here instead of fixed inline, unless they blocked the current item.

| # | Finding | Where | Severity |
| --- | --- | --- | --- |
| D-1 | The only deployment path the servers run from is a virtualenv whose `bin/` is not on PATH: pip console scripts (`apkleaks`, and after pinning also `apkid`) resolve only via the interpreter-sibling fallback now shared by both `check_tools` and the handlers. Every future handler spawning a pip CLI must use `android_re_mcp.clitools.find_cli`, never bare `shutil.which`. | `clitools.py` | info (pattern to follow) |
| D-2 | Check entries `binwalk`, `apk-mitm`, `frida-compile`, `frida-ps` are probed but no handler invokes them; they now carry `used_by: []` and are candidates for removal in a later cleanup. | `setup/check_tools.py` | low — **fixed**: removed in the post-1.5.0 hygiene pass, together with the redundant `frida-tools`-module, `mitmproxy`-binary and `mitmproxy`-module probes (the `frida` binary/module and `mitmdump` probes they duplicated). Every remaining probe is invoked by a handler or reports a real artifact (frida-server/gadget files, smali/baksmali jars). |
| D-3 | `scripts/android-api-extractor/analyze_apk.py` (legacy helper) contains dead code paths that are unsafe if ever invoked (un-validated argv use); it is not reachable from either scaffold. Kept out of scope; candidate for deletion. | `scripts/` | low — **fixed**: deleted in the post-1.5.0 hygiene pass (`scripts/mcp_probe.py` stays as the verification harness). |
| D-4 | `find_cli` initially used `Path(sys.executable).resolve()`, which follows a venv interpreter's symlink to the *base* interpreter — invisible to the venv's console scripts. Fixed in-commit with `absolute()` before shipping; noted here because the trap is easy to re-introduce. | `clitools.py` | fixed in-commit |
| D-5 | Shipped `memory_scan.js` called the bare `process` global (`process.enumerateRanges`), which frida 17 (QuickJS) no longer defines — every scan died with `ReferenceError: 'process' is not defined` at runtime, invisible to `node --check`. Fixed in-commit to the capital-P Frida API; guarded by `test_shipped_scripts_use_only_frida_17_globals` scanning all 8 scripts for the pre-QuickJS names. | `frida_scripts/` | fixed in-commit |
| D-6 | `frida_attach(package)` resolves through frida's process-name lookup, which matches the app *label* ("Termux:API"), not the package identifier ("com.termux.api") — attach by package id fails on real devices even when the process runs. **Fixed** in the rooted-device test round: on lookup failure the handler maps identifier → pid via `enumerate_applications()` (process-name second), then attaches by pid. Verified live on the OnePlus (KSU root): `frida_attach('com.android.settings')` and `frida_attach('com.termux.api')` both succeed by identifier, guarded by three hermetic tests. | `handlers/dynamic.py` | fixed in-commit |
| D-7 | `frida_memdump` read **every** rw- range fully into the target's own memory (`readByteArray(range.size)`); on a real app the multi-GB GPU/ashmem mappings balloon the process until the Android low-memory killer kills it — the session then dies with "the connection is closed" (observed live on a rooted device; dmesg showed the OOM reaper). **Fixed** in-commit: a per-range cap (`max_range_mb`, default 32) skips oversized ranges and the report carries `total_ranges`/`skipped_large`/`max_range_mb`. Verified live: Termux:API → 754 ranges / 237 MB written, 6 skipped. | `handlers/dynamic.py` | fixed in-commit |
| D-8 | All frida_* tools used only `frida.get_usb_device()`, which cannot discover a stealth frida-server (renamed binary, non-default port reached via `adb forward`) — the standard anti-detection deployment. **Fixed** in-commit: `ANDROID_RE_MCP_FRIDA_ENDPOINT=127.0.0.1:31337` routes every dynamic tool through `add_remote_device`; `frida_status` reports the endpoint and probes it. Verified live end-to-end (status/spawn/attach/find_bytes/memdump) against a renamed frida-server 17.26.2 on port 31337. | `handlers/dynamic.py` | fixed in-commit |
| D-9 | The 7 Java-hooking scripts used the classic `Java` global, which frida 17 removed from **both** script runtimes (QuickJS and V8) — verified empirically on-device: every spawn+inject produced `ReferenceError: 'Java' is not defined`, invisible to `node --check`. **Fixed** in-commit: the scripts ship as `frida-compile` bundles with `frida-java-bridge` compiled in (`frida_scripts/build_bundles.sh` from `frida_scripts/src/`; `memory_scan` stays raw — it is pure-native). Guards: the bridge-marker test in `test_handlers.py` plus the config-protocol checks, which the bundles preserve (`recv("config")` ×2). Verified live: all 7 spawn+inject cleanly on com.android.settings with zero error messages. | `frida_scripts/` | fixed in-commit |



---

## E-PY-18. MT-MCP adoption — 13 tools from MT Manager's MCP (2026-11-18)

Source: live capture of "MT MCP" v0.2.0 (67 tools, MT Manager 2.26.11, `bin.mt.plus`), full
schema dump in `~/jadx-emu/protected_apks/test_apks/mt_mcp/tools_raw.json`. Redundancy matrix
against android-re-mcp's catalog: 12 tools adopted as 13 (the resource trio), the rest skipped
as covered by existing tools or plain PC shell. Plan: `mt-mcp-android-re-implementation-plan.md`
(same directory) — implementation followed its T1/T2 order, T3 deferred as written.

- **APK/zip surgery & checks (8)** — `handlers/apkops.py` (`ApkOpsHandler`): `apk_read_signature`
  (apksigner scheme matrix + openssl META-INF cert details; unsigned → ok/verifies:false),
  `zip_test` (CRC-every-entry audit, duplicate names, method histogram, encrypted/bad entries,
  trailing bytes, STORE-dex smell), `zip_extract` (explicit entry→dest, zip-slip refused,
  per-entry results), `zip_update` (generalizes `dex_swap`: add/replace/patch with
  `expected_hex` guards/rename/delete, `expected_sha256` concurrency guard, META-INF renames
  refused, untouched entries byte-identical via original ZipInfo reuse, `.apk.bak` first),
  `apk_build_check` (pre-build linting: manifest AXML magic, aapt2 resource-compile with
  SDK discovery, dexfile-cli dex sanity, duplicate/pending-edit `.bak` scan; blockers carry
  codes + fix hints), `resource_table_list` (aapt2 dump resources parsed: packages/types/
  entries), `resource_read` (ids or type/name → per-config values, `@ref` chains),
  `resource_xref` (hex grep across an apktool decompile).
- **Native patching (3)** — `handlers/sosec.py`: `native_map_address` (VA↔file-offset via
  PT_LOAD, both directions, exec status), `native_patch_string` (zero-padded, `expected_text`
  guarded, all occurrences, `.bak` first), `native_patch_instructions` (keystone assembly,
  `expected_hex` guarded, arch-correct NOP padding — arm64/arm/x86/x64; keystone-engine joins
  the `[native]` extra).
- **DEX reads (2)** — `handlers/dex.py`: `dex_read_class_outline` (dexfile-cli `outline`
  subcommand, v0.1.6; searches every classes*.dex of an APK), `dex_read_pseudocode` (jadx
  `--single-class` incremental cache, line paging, brace-matched `method` slices; smali-level
  fallback hinted on jadx failure).
- **MT conventions adopted** (not tools): `expected_*` guards on byte-level ops, optional
  `expected_sha256` concurrency guard, per-op results, next-step hints.
- **Integration facts learned:** androguard 4.x logs through **loguru** (stdlib levels never
  silence it — `loguru.disable("androguard")` is the mute); aapt2 lives under
  `$ANDROID_HOME/build-tools/*` (SDK layout discovery added); notesdemo.apk is unsigned in the
  apksigner sense (missing META-INF/MANIFEST.MF) — signature tools report verifies:false honestly;
  jadx omits default constructors from single-class output (method slices tested on the cache
  hit path).
- *Tests:* `tests/test_mt_adopt.py` — 30 cases: hermetic zip/signature/native-map/patcher/
  build-check coverage (corrupt + duplicate-name fixtures, traversal attacks, expected-mismatch
  aborts with zero writes, too-long rejections) plus androguard/jadx/dexfile-cli-gated live runs
  (AppCloner table + app_name resolution + xref, notesdemo pseudocode, dexfile-cli outline).
- *Status:* **done** — catalog 74 → 87 tools. `dexfile-cli` bumped to v0.1.6 (outline subcommand;
  parallel-session v0.1.3–v0.1.5 carried real-ART cdex reads, odex handling, LegacyRewriter, and
  the cdex→DEX037 conversion default).

---

## E-PY-19. The deferred dexfile-cli trio — validate, merge, cdex opt-in (2026-11-21)

The three deferred items from the DexFile integration review, implemented after the
dexfile-cli gained the subcommands:

- **`dex_validate`** — dex-level diagnostics via DexFile's ClassPath/analysis package over a
  self-contained classpath: duplicate classes, super-is-interface, member-reference
  resolution errors (NO_SUCH_METHOD/FIELD, ILLEGAL_ACCESS, INCOMPATIBLE_CLASS_CHANGE),
  per-method `AnalyzedMethod.analyze` failures. `max_issues` caps the shown list; the result
  carries `issues_total`, `issues_shown` and `truncated`. Backed by dexfile-cli v0.1.9's
  `validate` subcommand.
- **`dex_merge`** — reverse of `dex_split`: multiple dexes' class lists concatenated into one
  dex, class-collision detection across inputs, era-consistent target, `allow_cdex` opt-in
  for standalone cdex output. A 64K section overflow fails naming the section and suggests
  sharding the inputs. Backed by the `merge` subcommand.
- **cdex write opt-in** — `dex_convert` accepts `target_version=cdex001` only with
  `allow_unloadable=true`; the loading caveat (not PathClassLoader-loadable on-device) is
  carried in the schema enum/description and the result note. The CLI has supported cdex
  write since v0.1.3.
- **Verification found two real bugs in the first cut (v0.1.8), fixed in v0.1.9:**
  - `merge --allow-cdex` accepted the flag but ignored it, writing the API-derived DEX039
    instead of CDEX001. The flag now selects CDEX001 and validates `--api` 28..35.
  - `validate` ignored `ClassPath.Result.exact()`: an inherited reference resolved through a
    framework superclass (e.g. `Inherit->toString`, whose `Object` super is outside the
    classpath) came back `exact=false` + `NO_SUCH_METHOD` and was reported as broken — 78
    false `unresolved_method` errors on the real 1,354-class spacepeng.apk. Inexact results
    are now counted as `references_unknown` and never flagged.
  - Truncation accounting is exact (`issues_total`, `truncated` only when findings were
    omitted); a 41-container input is refused with the `extract`/`convert` hint.
- dexfile-cli bumped to **v0.1.9** (pin updated); the parallel-session v0.1.3–v0.1.7 releases
  (real-ART cdex reads, odex handling, LegacyRewriter, cdex→DEX037 default, outline docs)
  are part of the lineage.
- *Tests:* 11 new cases in `tests/test_dex_tools.py` (validate-clean, inherited-ref unknown,
  super-is-interface + truncation, honest missing-file, merge two/duplicate/needs-two, cdex
  merge, cdex opt-in refusal/success, schema truthfulness); suite 233 passed + 2 skipped.
  Live verification: spacepeng.apk (12,076 methods) and an 18,068-class dex validate clean
  (129 and 16 unknown refs respectively); merge of 71k classes fails with the type-section
  limit named; merge `--allow-cdex` reads back as CDEX001.
- *Status:* **done** — catalog 87 → 89 tools.

---

## Part 4 — Suggested order

| # | Change | Server | Fix? | Ext? | Effort |
| --- | --- | --- | --- | --- | --- |
| 1 | E-PY-2 androguard 4.x pass | PyPI | ✔ | | M |
| 2 | E-PY-1 ship Frida scripts | PyPI | ✔ | | M |
| 3 | E-PY-4 non-blocking handlers | PyPI | ✔ | | S |
| 4 | E-NPM-1/2 size caps + shared extract + aapt2 | npm | ✔ | part | S |
| 5 | E-PY-3 `quark_scan` | PyPI | | ✔ | S–M |
| 6 | E-PY-5 `check_tools` honesty pass | PyPI | ✔ | | S |
| 7 | E-NPM-3 `android_native_libraries` | npm | | ✔ | M |
| 8 | E-NPM-4 `apk_diff` | npm | | ✔ | M |
| 9 | E-PY-6/7/8 config protocol, `frida_status`, `adb_ui_dump` | PyPI | ✔/✔ | ✔ | S each |
| 10 | E-NPM-6/7 tests + consistency | npm | ✔ | | M |

Rationale: items 1–4 are fixes identified with live evidence or clear blast radius, and they come before feature work so extensions land on a working base. `quark_scan` (5) is the smallest high-value *new* capability on the PyPI side. The npm tool additions (7, 8) are chosen to complement — not duplicate — the Python server: static, zero-device dependency, unique answers ("what's inside", "what changed").

## Part 5 — How to verify an extension (reproduce this review's harness)

1. **Live:** both servers reachable over MCP; `adb_devices` shows a device; `check_tools` establishes the environment baseline (here: 34/35).
2. **APK under test:** a small real APK (used here: TermuxBoot 0.8.1) gives fast, deterministic static results.
3. **Regression rule of thumb:** every "fix" listed above should include a one-message live call pair (before/after) identical to those captured in this document before the corresponding CHANGELOG entry is written.
