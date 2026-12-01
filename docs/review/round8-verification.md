# Round-8 verification — android-re-mcp

Date: 2026-11-29. Branch `round7-fixes` at `5b41280` + this round's commits. Nothing pushed, nothing merged; the version and the tags untouched (`v1.9.0`/`v1.10.0` as released; `origin/master` still `da143f4` per the local ref — not fetched).

## Closed before round 8

- `opencode`: N/A, not in scope for this branch — decided by the user.
- `licensing`: resolved in the doc purge push — decided by the user. The commit matching `--grep=purge` in local refs is `1102a3a` ("docs: purge legacy"); the root `LICENSE`, `python/LICENSE`, `python/NOTICE.md` and the `authors` field were not touched on this branch.

## U1 — apktool rebuild of an injected APK: VERIFIED

All steps ran against the real apktool 3.0.3 on a purpose-built clean APK (`com.example.minapp`, built with aapt2 link from a real manifest + a strings resource + a `classes.dex` assembled by the repo's `dex_assemble`; the user's two crackme samples were tried first and are unusable for a rebuild because their protector scrambles `res/layout/g.xml` into undecodable binary — an apktool/aapt2 compile failure on ANY rebuild, unrelated to this tool).

- `inject_gadget` (commit `79a4f24`'s code): `status: ok`, `patched_class = .../smali/com/example/minapp/MyApp.smali` — the manifest's `<application android:name=".MyApp">`, not a file named `Application.smali`.
- The patched smali on disk: `<clinit>` created with `.locals 1`, `const-string v0, "gadget"`, `invoke-static {v0}, Ljava/lang/System;->loadLibrary(...)V`, `return-void` — inside the method, not before the first `.method`.
- The built APK `minapp_gadget.apk` (8.7 KB): `unzip -l` shows `lib/arm64-v8a/libgadget.so` + `libgadget.config.so` + `classes.dex`; `aapt2 dump badging` parses the manifest (`package='com.example.minapp' versionCode='1'`).
- Signed with the real uber-apk-signer 1.3.0 (the debug keystore): `apksigner verify --print-certs` succeeds — `CN=Android Debug`, SHA-256 digest `1e08a903…`. `jarsigner -verify` was not used, per the instruction.

## U2 — real uber-apk-signer output name: VERIFIED

The signer 1.3.0 produced, verbatim: **`minapp_gadget_unsigned-aligned-debugSigned.apk`** (capital S) — exactly the name the code's comment and the case-insensitive match expect. It ALSO left **`minapp_gadget_unsigned-aligned-debugSigned.apk.idsig`** (an apksigner v4 sidecar) whose name contains "signed": the exactly-one rule counted it as a second match and reported not signed — fixed in this round (`706c0fe`): the fresh-output match requires the `.apk` suffix. Regression test: `test_signer_idsig_sidecar_does_not_count` (the sidecar present, exactly one `.apk` match → signed, the fresh bytes moved to `final_apk`); mutation: the `.apk`-suffix requirement removed → the test fails (the idsig counts as a second match). The custom-keystore output naming was not exercised (no keystore is configured on this host) — the matcher is name-agnostic (any fresh `*signed*.apk`), so a differently-suffixed keystore output still matches; recorded as unverified for the custom-keystore spelling only.

## U3 — frida server push, hluda status, ssl_kill_switch: VERIFIED (stock-server legs + hook installation live; the hluda-endpoint leg did not run)

Retried 2026-11-29 with the `android-re` MCP live (the user activated the server) and the device `f982678d` attached (Android 16 / API 36, arm64-v8a, KernelSU root, SELinux Enforcing — recorded per the evidence rules). The round-8 first attempt's BLOCKED verdict is superseded by the findings below.

- `frida_server_push` with `serial=f982678d`, `abi=arm64-v8a`, a freshly downloaded `frida-server-17.26.2-android-arm64.xz` in `~/tools`: `status: ok` via the lzma decompress path, the output echoes `"serial": "f982678d"` and `abi: android-arm64`; the pushed binary on the device reads `ELF shared object, 64-bit LSB arm64 … built by NDK r29` — the architecture matches the device.
- Started as root: `ps -A` shows `frida-server` before, during and after the injection; the target app (`com.android.settings`, pid 12444) stayed alive through both legs; detach = off, normal behavior resumed, the process still listed.
- `ssl_kill_switch` with `ANDROID_RE_MCP_FRIDA_ENDPOINT=127.0.0.1:31337` (the adb forward): `status: ok, injected: true`; `frida_attach` + a script through the same endpoint delivered the script's `send` output.
- `frida_spawn_hluda`: the stock-server leg (`output.server` = `stock-usb-fallback`, the note says the bypass is NOT active) is pinned by the R7-11 tests; the hluda-endpoint leg needs an hluda server binary this host does not have — not run live.

The first attempt was BLOCKED because the script's bypass was never visible in script output. The retry found and fixed three stacked causes (commit `1ce98b5`):

1. the script's `Java.perform` ran FIRST — frida 17 removed the bundled Java bridge (probed live: `typeof Java = undefined`), so its ReferenceError killed the whole script before anything else ran;
2. frida 17 also removed `Module.findExportByName` ("not a function" — probed);
3. its `getGlobalExportByName` replacement does NOT see Conscrypt's `/apex` libssl ("unable to find global export", thrown — while the pulled `/apex/com.android.conscrypt/lib64/libssl.so` DOES export `SSL_CTX_set_verify`, row 858, GLOBAL; the per-module instance API resolves it to `0x6fef6cba04`).

After the fix (native hook first, the TLS libs searched per module, the global APIs as fallback, the Java block guarded with an honest degradation note): the tool's `messages` carry `[console.info] [SSL-KS] SSL_CTX_set_verify patched` + the no-Java-bridge note — **the criterion's "visible in script output" leg** — with `frida-server` in `ps` throughout, the app alive with the hook active and after detach. The "patched" message proves the hook was **installed** in the process; it is not a capture of an intercepted request from a pinned app (no such capture is claimed here). The Java-layer pinning leg stays unavailable on frida 17 (needs `frida-java-bridge` bundled; the tool's own degradation message says so); a Chrome check confirmed the tool's honesty the other way: Chrome statically links BoringSSL, exports nothing, and the script reports exactly that instead of pretending.

## U4 — the twelve Task 15 fixes: BLOCKED (one row blocked; the worst status wins)

| ID | Fix | Status | Evidence |
| --- | --- | --- | --- |
| T15-1 | mkstemp fd closed; `time_ns` default output | VERIFIED | two `dex_assemble` runs (jar present): `assemble-1795968052865593168.dex` vs `assemble-1795968053283733702.dex` — distinct, both exist |
| T15-2 | `_VALID_VERSIONS` deleted | RESOLVED-BY-CODE | `grep _VALID_VERSIONS python/src` → no matches; the c644a84 hunk removes it |
| T15-3 | `_run` honest on non-JSON; arrays wrapped | VERIFIED | a fake `java` printing `garbage output not json` → `status: error, "dexfile-cli printed non-JSON output: …"`; printing `[1,2,3]` → `status: ok` with `result keys: ['error', 'raw']` (no raise) |
| T15-4 | `_install_jadx` stages then swaps | VERIFIED | with `_download_zip` raising and a pre-existing install: `status: error` and the old install's marker file PRESERVED (1.10.0 rmtree'd it first) |
| T15-5 | HAR `startedDateTime` from the flow | RESOLVED-BY-CODE | the c644a84 hunk: `datetime.datetime.fromtimestamp(f.request.timestamp_start, …)`; running it needs a `.mitm` capture + an importable mitmproxy (see T15-7) |
| T15-6 | `mitm_start` checks `poll()`; stderr to `captures/mitm.err` | VERIFIED | a fake mitmdump that exits 1: `status: error, "mitmdump exited during startup (rc 1): port already bound"` — the stderr tail travelled |
| T15-7 | `mitm_read_flows` filters inside the reader | VERIFIED | a real `.mitm` capture was crafted with mitmproxy's own FlowWriter (3 flows: two to api.example.com, one to web.example.com) and run through the tool: unfiltered `total 3 / filtered 3`; `filter_url=api.` → `total 3 / filtered 2` with exactly the two api URLs; `filter_method=post` → `1`, method POST. The first BLOCKED verdict was wrong — mitmproxy IS importable from the tool's venv (the earlier failure was its missing `__version__` attribute, not an import error) |
| T15-8 | `frida_memdump` reports `timed_out`; caps `ranges` | VERIFIED | on the live device: `ranges_written: 881`, `timed_out: false`, `ranges_capped: {total: 881, shown: 200, truncated: true, hint: "681 more omitted…"}` |
| T15-9 | `hermes_decode` trusts stdout only on rc 0 | RESOLVED-BY-CODE | the c644a84 hunk gates the stdout fallback on `returncode == 0`; the fake-run answered `missing_tool` first (no hermes-dec gate passes on this host), so no live run |
| T15-10 | `apk_build_check` cleans the scratch first | VERIFIED | a stale `classes-stale.dex` planted in `data_dir()/build-check` → after `apk_build_check` the scratch is `[]` |
| T15-11 | `il2cpp_dump` stages both artifacts | BLOCKED | the failure leg ran LIVE through the MCP on the real Unity APK cg_base_real.apk: `libil2cpp.so for abi=arm64-v8a not found in APK` (the host has no libil2cpp.so — the split config APK in the inventory is an empty file) and NO `.staging` dir was left behind; the FULL dump leg needs a complete Unity APK and stays blocked |
| T15-12 | `_TOOLS_DIR`/`_GADGETS_DIR` late-bound | VERIFIED | the R7-10/R7-12 test suites (fake tools dirs, isolated HOME) pass on this branch — a stale import-time dir would fail them |

## U5 — live CI: BLOCKED

- The trigger (read from `.github/workflows/ci.yml`): `on: push: branches [master]` + `pull_request: branches [master]` — **pushing `round7-fixes` alone starts nothing; a PR against master must be opened first.** Command for the user: `git push -u origin round7-fixes`, open the PR, then watch the run and paste the URL.
- Checked per the review's list: JDK is 17 (`setup-java` `java-version: "17"`); the third-party actions are SHA-pinned with version comments (`actions/checkout@3d3c42e… # v7.0.1`, `setup-python@6d4fd22… # v7.1.0`, `setup-java@d1374f8… # v6.3.0`); the jar-gated check runs `check_jar_skips.py --require-run scripts/jar_gated_required.txt pytest.xml` ✓ (the file exists and the count is enforced by the tie-in test).
- The matrix is `python-version: [3.11, 3.13]` on Linux only — **no macOS/Windows entries**; they cannot be run here. Recorded as the maintainer's matrix choice; no workflow gap found that this round should fix (so no `ci:` commit).

## Task 4 (the stale signed-file match): FIXED

Reproduced: a stale `app_gadget_unsigned-aligned-debugSigned.apk` + a signer exiting 0 writing nothing → the stale file was renamed to `final_apk` and reported signed (its content `STALE-OLD-SIGNED-APK` travelled into the gadget APK's slot). The unsigned input itself cannot match (the exact-name exclusion; verified by every one-match test passing with the unsigned file present). Fixed: the output directory is snapshotted (name, mtime_ns, size) before the signer runs and only a new or changed file counts; an overwrite of a stale same-name file still counts. Tests: 2 (the stale+silent case; the overwrite case). Mutations: the freshness check removed → killed; a name-only snapshot → killed (the overwrite test fails). Commit `7c45ef7` with the `[Unreleased]` entry.
