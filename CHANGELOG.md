# Changelog

## [Unreleased]

### Added
- `jni_bindings` links ACC_NATIVE declarations from an APK's root classes*.dex (androguard; carrying dex entry/class/method indices) to JNI candidates in the bundled ELF libraries (`apk_path`, `abis`, `library_paths`, `class_name`, `method_names`, `descriptors`). Exports match the JNI name-derivation rules (short form; long `__`-suffixed form with `_1`/`_2`/`_3`/`_0xxxx` escaping); static JNINativeMethod-shaped pointer triples are resolved through their relocations (pyelftools, declared dependency) and attribute uniquely only when the (name, descriptor) pair is unique in the complete inventory. matched means candidate presence was observed — never uniqueness, registration or invocation; a partial scan (unexamined ABI, unparsed library, dex above the entry cap) turns absence into `unknown` and the scan scope is part of every result; unresolved pointers degrade to honest unknowns. Never executes code.
- `mapping_lookup` applies a build's R8/ProGuard mapping.txt to observed (obfuscated) symbols: `mapping_path` (required), `class_name`, `method_name`, `descriptor`, `field_name`, `field_type`, `max_candidates`. A class needs one record for its raw name; a method must also match its DEX prototype and a field its DEX type — a name match whose descriptor does not verify is never reported as mapped. Statuses are facts (mapped / ambiguous with candidates and a reason / unmapped), the mapping identity (sha256, header facts incl. `pg_map_id`) and a bounded malformed-line sample are always returned, and files without class records (usage.txt, seeds.txt) are refused. `dex_read_pseudocode` and `dex_read_class_outline` gain `mapping_path` (pseudocode also `descriptor` for the method slice), attaching the clearly-marked `mapping` block; the code text keeps the raw names.
- `mitm_install_ca` stages a PEM CA into the KernelSU system-CA module on the device (`pem_path`, `module_dir`, `serial`, `reboot`): openssl-computed `subject_hash_old` name, sha256-verified copy through `/data/local/tmp` + `su` (adb cannot write `/data/adb`), honest refusals for a missing module, an unparseable PEM and private-key locations; `reboot: true` reboots, waits for boot and verifies the cert is in the merged apex store, otherwise the result reports `reboot_required`.
- `apk_merge_splits` merges a split APK delivery (.apks/.xapk/.apkm or a directory of module APKs) into one standalone **unsigned** APK (`input_path`, `output_apk` required; `extract_native_libs`, `validate_modules`, `validate_resources_dir`, `expected_sha256`), wrapping the pinned APKEditor 1.4.9 jar (`install_tool apkeditor`; sha-pinned; bundles ARSCLib 1.3.9). Always `-clean-meta` — a merged APK carrying the base module's stale v2/v3 signing block fails apksigner verification (verified live) — output-only (no in-place), input copied to a private scratch dir (the jar extracts `tmp_<hash>` next to its input), marker-protected bundles refused before the jar runs (APKEditor's own protected path exits 0 without an output file), post-merge package/version via aapt2 badging when aapt2 is available (honest `unavailable`/`failed` otherwise), split inventory + merged stats + capped log tail.
- `zip_test` gains stdlib structure inspection: `archive_anomalies` (APKEditor marker paths `classes.dex/`/`AndroidManifest.xml/`, backslashes, `..` components, empty path components, separator-normalized collisions), `fake_encryption` (general-purpose bit 0 set but the data proves plain — raw deflate stream decompresses without a password, or stored data starts with a known APK payload magic; real ZipCrypto entries are never claimed), local-vs-central header mismatches and central offsets missing a local header, and `structural_ok` (strict view; `ok` keeps its exact previous semantics). `apk_build_check` reports the same as warning codes.
- The pinned `apkeditor.jar` is installable via `install_tool apkeditor` and checked by `check_tools` (`used_by: apk_merge_splits`, sha-pinned); the CI jar job installs it alongside dexfile-cli.
- ProxyPin bridge (`proxypin_connect`, `proxypin_status`, `proxypin_tools`, `proxypin_call`): the installed ProxyPin app's built-in MCP server (streamable HTTP on the device at 127.0.0.1:9127, bearer token) is reachable without a second MCP client. `proxypin_connect`/`proxypin_tools`/`proxypin_call` take `start_app` (launch the app via monkey when the endpoint is down, default true), `port` and `serial`; `proxypin_status` takes `port`/`serial` and never starts the app. `proxypin_call` takes `tool` (required), `arguments` (validated against the live schema: required keys and basic types) and `max_chars` (per-block text cap). Token resolution: config `[proxypin] token` → device read with root. The app build is pinned (1.4.1 / versionCode 42) and mismatches are reported as a warning. The app's own CA stages into the `mitm-ca-system` module (additive, same as the mitmproxy CA).

### Fixed
- `apktool` is now invoked from the pinned jar (`java -jar <tools>/apktool.jar`) instead of whatever `apktool` sits on PATH — the version pin governs invocation, not just the download (a host with apktool 3.0.3 on PATH would silently break `apk_rebuild_sign`/`inject_gadget`, whose build path 3.0.3 aborts; reproduced and documented next to the pin). `check_tools` verifies the jar's sha256 against the pin and reports a stale jar; `[apktool] jar_path` in the user config.toml selects a different jar. Applies to `apk_decompile`, `android_api_extractor`, `inject_gadget` and `apk_rebuild_sign`.
- `adb_logcat_start` returned success when `adb` died at once (no device, bad serial) and then answered "logcat already running" until `adb_logcat_stop` was called. It now checks the process after a short pause and reports adb's own message, and the reader clears the running flag when `adb` exits so a later start works.
- `adb_logcat_start` merges `adb` stderr into the captured stream, so an unread stderr pipe can no longer fill up and stall `adb`; `adb_logcat_stop` waits for the child instead of leaving it unreaped.
- `mitm_start` closes the parent's copy of the `mitmdump` stderr file handle explicitly, right after the spawn, instead of leaving it to refcounting (on CPython the handle was already released when the statement ended; the explicit close also covers a failed spawn and non-refcounting interpreters).
- `native_exports` reads names from the string table the dynamic symbol table links to (`sh_link`) instead of the first string table in the file. On a library whose first string table is not `.dynstr` it returned the wrong names.

### Removed
- The unused `paths.python_executable()` helper, and a few leftovers: an unused unpack in `dex_read_class_outline`, redundant ELF32/ELF64 conditionals in `native_exports`, a stray planning note in `install_tool.py`.

### Docs
- `SECURITY.md` lists 1.11.x as the supported line (it still said 1.9.x).
- The docs record their 2026-11-10 review date.

## [1.11.0] - 2026-11-30

### Changed
- Suite 726 passed + 5 skipped with the pinned jar (731 collected) on the round-10 verification host; the skips are environment guards: a real apkid and quark-engine are installed (their 'missing CLI' paths cannot be simulated), and the three real-APK resource tests skip unless ANDROID_RE_MCP_TEST_APK points at an APK.
- `frida_server_push` gains a `serial` argument: the device serial prefixes every adb call (`-s serial` on the push and the chmod — 1.10.0 ignored it), and the output reports it. Its `abi` enum now lists all six spellings the guard accepts (`arm64`, `arm`, `x86_64`, `x86`, `arm64-v8a`, `armeabi-v7a` — 1.10.0's schema refused the v8a spellings the guard allowed), unknown values are refused instead of defaulting to arm64, the hluda flag selects the hluda file family, versions match on dot-separated tokens, and a saved `.xz` is decompressed with lzma before the push.

### Behavior changes

- `replace-method-body` never changes a method's access flags (shipped from dexfile-cli 0.3.0, this release's pin; machines still on the old 0.2.2 jar keep the old behavior until `--setup`/`install_tool` replaces it). Only the code is replaced — a bare body fragment or a full `.method … .end method` block both keep the method's own flags; use `flip-flags` to change flags. The same build accepts full-method smali blocks (they failed to parse before with `line 4:21: unexpected end of input`).
- `dex_read_class_outline` refuses archive entries whose names contain a `..` segment or an absolute path (security fix): a hostile APK could place a `classes/../../../….dex` entry and write an attacker-controlled file outside the scratch directory. `dex_swap` refuses such `entry_name` values too (and requires a `.dex` suffix); the wrapper-side rules need no new jar.

### Round-8 review fixes
- `dex_info`/`dex_extract`/`dex_split`/`dex_validate`/`dex_merge`/`dex_read_class_outline` gained `api` (pin the target-API interpretation for the read ladder, and on writes where the CLI writes one) and `dex_info`/`dex_extract`/`dex_read_class_outline` gained `era` (pin the runtime era) — the CLI has honored `--api`/`--era` on every subcommand since 0.2.2 but the wrapper only forwarded them to `dex_convert`/`dex_patch`/`dex_assemble`; an odex-heavy file misread by the ladder could not be pinned from the MCP surface without falling back to raw adb/java calls. Schemas, README rows and the passthrough tests updated together.
- `ssl_kill_switch` on frida 17 (from the live U3 device run): the script's `Java.perform` ran FIRST, so on frida 17 — which removed the bundled Java bridge (`typeof Java = undefined`, probed live) — the ReferenceError killed the script and even the bridge-free native hook never installed. The script now runs the native hook FIRST, guards the Java block (`typeof Java !== "undefined"`) and degrades with a clear note ("only native-layer pinning is bypassed; Java-layer pinning needs a script bundled with frida-java-bridge"). The export resolution is also per-module now: frida 17 removed `Module.findExportByName`, and its `getGlobalExportByName` replacement does NOT see Conscrypt's `/apex` libssl (probed live: the per-module instance API finds `SSL_CTX_set_verify` at `0x6fef6cba04` in the mapped `/apex/com.android.conscrypt/lib64/libssl.so` while the global search throws). The script's console lines land in the result's `messages` (the list adapter).
- `inject_gadget` (from the live U2 run): uber-apk-signer 1.3.0 also writes `<the signed name>.idsig` (an apksigner v4 sidecar) whose name contains "signed" — the fresh-output match now requires the `.apk` suffix, so the sidecar does not count as a second signed output (recorded on this host: the debug-keystore output name is `<unsigned-stem>-aligned-debugSigned.apk`, exactly what the code expects).
- `inject_gadget`: the signed output must be FRESH — the output directory is snapshotted (name, mtime_ns, size) before the signer runs and only a new or changed file counts (reproduced: a stale file from an earlier failed run was accepted verbatim as the signed result when the signer exited 0 writing nothing; the unsigned input itself, whose name contains "signed", stays excluded by an exact-name check). A signer that overwrites a stale same-name file still counts (size or mtime changed).
- `inject_gadget`: the sign step is honest and keystore-aware. At 1.10.0 the tool built its own sign command that ignored the configured `[signing]` keystore, searched for the signer's output with the lowercase glob `*gadget_unsigned*signed*.apk` — which never matches uber-apk-signer's `<unsigned-stem>-aligned-debugSigned.apk` (capital S) — and then reported `signed: true` with an `adb install` command for a file that did not exist (reproduced: the real signed output sat unrenamed beside the APK). Now the sign command comes from the same builder `apk_sign` uses (the configured keystore is passed through), the signed output is matched case-insensitively and must be exactly one existing file, which is renamed to the final APK path; otherwise `signed: false` with `sign_error` naming the reason (zero or several matches, or the signer's output on failure).
- `inject_gadget`: the load call goes into the class's `<clinit>` and the target class comes from `AndroidManifest.xml` — the class named by `<application android:name>`, else the MAIN/LAUNCHER activity. At 1.10.0 the target was a file literally named `Application.smali`/`App.smali`, else the first smali file with a public constructor (often a library class that may never load); the load code was inserted after `.method public onCreate(Landroid/os/Bundle;)V` — Application's signature is `onCreate()V`, so it never matched — or, when that failed, before the first `.method` line, which is outside any method and breaks the apktool build. Now `<clinit>` is created (`.locals 1`, `return-void`) when the class has none, and the `.locals`/`.registers` count is raised to fit the one register the load call needs; a const-string at the top of `<clinit>` is a dead store, so nothing live is clobbered. When no target class can be resolved the tool returns an error, not `ok` with a bogus `patched_class`.
- `frida_memdump`: the output carries `timed_out` — the 120 s wait for the dump to finish no longer looks like success when it expires — and the `ranges` list in the output is capped through the standard `cap_items` helper (`ANDROID_RE_MCP_MAX_OUTPUT_LINES`, default 200; the full count and a narrowing hint travel with it).
- `mitm_start`: after the startup wait it checks the process with `poll()`, so a port conflict or a dead mitmdump no longer reports `started: true`; the error carries the stderr tail, which is now captured to `captures/mitm.err` (1.10.0 discarded it to `DEVNULL`).
- `dex.py`'s subprocess layer is UTF-8-safe: the child gets a detected UTF-8 locale via `LC_ALL`/`LANG` when the system has one (fixes non-ASCII arguments AND paths), the CLI's output is decoded as UTF-8 with `errors="replace"`, and with no UTF-8 locale on the system non-ASCII ARGUMENTS are routed through the CLI's `--args-file` (the wrapper retries direct argv on an old jar that answers "unknown flag"; non-ASCII file PATHS stay unrepairable and the CLI's usage error with the locale hint passes through). The locale handoff and decode work with any jar; the `--args-file` routing needs dexfile-cli 0.3.0 — against 0.2.2 the "unknown flag" retry keeps the pre-0.3 behavior.
- `check_tools`' `dexfile-cli` entry verifies the java version: `java -version` is parsed (17.0.x and the legacy 1.8.0_x scheme, JAVA_TOOL_OPTIONS noise skipped) and Java 17+ is required because the jar's classes are major 61; an unparseable banner fails open (available with version unknown), and the java-not-found branch stays distinct. Wrapper-only; works against the pinned jar.
- A JVM too old for the jar's classes now reads as `missing_tool` (with the JDK 17+ hint) instead of `kind: "unexpected"`: `_run` recognizes `UnsupportedClassVersionError` / `class file version 55-79` in stderr, no extra probe call per invocation. Wrapper-only; works against the pinned jar.
- `dex_patch`'s ops validator mirrors the CLI's per-op rules: `rename` with target `method`/`field` needs `name`, `flip-flags` needs `set` or `clear` and refuses both `method` and `field`, `replace-method-body` needs `smali`. The wrapper-side check works with any jar; the CLI-side validation it mirrors needs dexfile-cli 0.3.0 (0.2.2 did not validate per-op fields).
- `python/NOTICE.md` notes that the downloaded `dexfile-cli.jar` carries its third-party notices at `META-INF/NOTICE.md` (DexFile/Smali/AndroidMisc MIT, ANTLR BSD 3-Clause) — true for the pinned 0.3.0 jar; the 0.2.2 jar had no such entry.
- `inject_gadget` moves the signer's `.idsig` sidecar next to the final APK (`<final>.idsig`) and reports it as `idsig` (null when the signer writes none) — incremental installs keep working. Wrapper-only; works against the pinned jar.


### Fixed (round-7 review)
- Script logs (`console.log`) and child processes can no longer touch the MCP stdio stream: every frida script gets a log handler that routes console output into the tool's output queue or stderr (frida's default printed `info` to stdout — the JSON-RPC stream itself), and every subprocess call in the package passes `stdin=subprocess.DEVNULL` so a child that reads stdin cannot swallow the next request (reproduced: a `cat` child consumed the piped second request).
- Class names are validated before they become paths: `guard.check_class_name` (dotted names only, `$` inner classes and digit-leading segments allowed) is enforced by the guard and every `class_name` consumer, and located files must resolve inside the cache/smali directory. 1.10.0 read `/tmp/out/Secret.java` via `class_name=".tmp.out.Secret"` and patched files outside `ANDROID_RE_MCP_ALLOWED_DIRS` (both reproduced end to end).
- The protected-path denylist covers tool-adjacent credentials (`.android/adbkey`, the mitmproxy CA private key files, `.config/android-re-mcp`, `.gradle`, `.m2/settings.xml`, `.password-store`, shell histories, `.mozilla`, `.config/gcloud`, browser profiles) while keeping the tool's own workflows unblocked (`mitmproxy-ca-cert.cer`, `debug.keystore`, `data_dir()` stay allowed). `ANDROID_RE_MCP_ALLOWED_DIRS` is documented as empty by default — the denylist is the only confinement unless it is set.
- `zip_update` refuses empty/absolute/`..`/backslash/NUL entry names (1.10.0 wrote them into the archive), says `from_file not found: <path>` instead of a misleading hint, and reports encrypted entries as an error instead of crashing or corrupting the output. A failed write removes its partial `.tmp` (1.10.0 left an 8.3 MB one beside the archive).
- `native_exports` parses the real `readelf -W --dyn-syms` columns (1.10.0 tested the Bind column against FUNC/OBJECT and returned zero symbols for libz.so.1), skips imports, strips version display suffixes, and falls back to nm/pure-ELF when readelf fails or yields nothing.
- `dex_swap` no longer defaults to `classes.dex` when it cannot match: explicit `entry_name`, the dex file's basename, identical bytes, then size — and a multi-dex APK with no match is refused with the entry list (1.10.0 silently overwrote the primary dex; reproduced). The default fallback is gone.
- `apk_read_signature`'s `verifies` is apksigner's exit status with the error text in `verify_error` (1.10.0 reported `verifies: true` for an unrelated failure and even a crash of apksigner; reproduced).
- `adb_shell` passes the command to adb as ONE argument — adb joins its shell arguments with spaces on the device, so the old shlex split lost the command's own quoting (`sh -c 'echo a; echo b'` ran as `sh -c echo a; echo b`); an empty command is refused instead of opening an interactive shell; an unbalanced quote no longer raises.
- `frida_spawn_hluda` reports which server it used and says the detection bypass is NOT active when it fell back to the stock device (1.10.0 always claimed "detection bypassed"), resumes the spawned pid when a later step fails, and detaches the previous session before replacing it. `ssl_kill_switch` honors `ANDROID_RE_MCP_FRIDA_ENDPOINT`, reuses the identifier-to-pid attach fallback, and keeps session references.
- Cache keys for dex outputs, the jadx cache, the outline scratch and apkops defaults are the file's stem plus a short hash of resolved path/size/mtime (1.10.0 keyed by stem alone — two different `base.apk` files shared results). Hash-only reads use 1 MB chunking; whole-file reads enforce the `ANDROID_RE_MCP_MAX_FILE_MB` cap; `zip_test`'s CRC loop stops at the entry cap and reports truncated entries (it decompressed a 300 MB zip-bomb entry with a 3 MB cap set); `zip_test`'s STORE-dex note fires only for dex entries that are themselves STORED.
- Hardening: the frida_find_bytes var-line fallback escapes the search value with `json.dumps` (the raw f-string splice let a quote-bearing value inject script); radare2 runs with `-N` (no user rc files); `smali_patch`'s regex runs in a killable child process with a 5s timeout and a 500-char pattern cap (`(a+)+$` hung a 60-char smali line; a worker thread cannot work — the stuck re C loop holds the GIL); failed tool calls return the exception type with home paths elided to `~` (the full text stays in the log); the `abi` guard check is generic.
- Small fixes: `dex_assemble` closes its mkstemp descriptor and uses a collision-free default output name; `dexfile-cli` non-JSON or array output is reported as an error, not an `ok`; `install_tool`'s jadx download stages before swapping (a failed download no longer deletes the working install); HAR exports stamp each entry with its own flow time; `hermes_decode` trusts stdout only on a clean exit; `apk_build_check` cleans previous runs' scratch dexes; `il2cpp_dump` stages metadata and the .so and moves both only when both landed (no stale pairing); the tools-dir constants are late-bound.

## [1.10.0] - 2026-11-28

### Behavior changes

Security fixes from three independent review rounds land here; the detailed
entries follow below. Four of them change observable behavior:

- `zip_extract` refuses entries above the per-entry cap (default 256 MB) instead of loading them, and streams accepted entries, so a huge entry never lands in memory. `zip_update` streams untouched entries to the output unchanged (a large APK stays editable) and refuses `replace`/`patch` ops whose target entry is over the cap — the refusal lands in the tool's `errors` list. `dex_swap` streams everything it does not replace and never reads its swap target. Raise `ANDROID_RE_MCP_MAX_ENTRY_MB`, or set it to `0`, where a refusal gets in the way.
- The SSE server on a wildcard bind (`0.0.0.0`, `::`, and the other spellings that bind every interface) no longer validates the Host header — mcp has no any-host wildcard, and the bearer token required for non-loopback binds is the protection. Loopback and specific-address binds keep the exact-host check. Bearer auth compares raw bytes: a non-ASCII `ANDROID_RE_MCP_TOKEN` now works (1.9.0 rejected every request with a TypeError), and malformed `Authorization` headers answer 401 instead of failing with a 500.
- `native_disasm`'s `target` — and the guard's symbol rule, now one shared pattern — allows `@` only as a trailing `@plt`, so radare2's `@`/`@@` operators cannot slip through a target name.
- The server logs a warning at startup when the user config.toml holds signing passwords and is group/world-readable.

### Security (round-4 review fixes)
- **zip reads are capped and ordered (R4-1)**: `zip_extract` now runs the zip-slip, entry-not-found, size-cap and overwrite checks *before* reading an entry, and streams accepted entries through `z.open()` + `shutil.copyfileobj` — an entry is never held in memory (v1.9.0 read it whole, first, and only then checked for a slip: a 0.6 MB zip declaring a 300 MB entry peaked at ~623 MB RSS even for the entry it then refused, and `ANDROID_RE_MCP_MAX_ENTRY_MB` was not applied at all). The shared cap helper (`apkscan.entry_cap_mb`/`entry_over_cap`/`_read_entry`, `ANDROID_RE_MCP_MAX_ENTRY_MB`, default 256 MB, `0` disables) backs every whole-entry read in the handlers: `zip_extract`, `apk_read_signature`, `apk_build_check`, the dex outline/swap-matching reads, both flutter tools, native lib/il2cpp/global-metadata extraction, static asset URL scans, the hermes bundle candidates, `resources.arsc` and the `apk_verify` CRC probe (the CRC probe streams in 1 MB chunks instead of holding the entry). The two archive-rewriting tools never load unchanged entries at all: `zip_update` streams them from the source archive to the output with the original `ZipInfo` (compression and dates preserved, `resources.arsc` stays STORED), holding bytes only for the entries an op touches, and `dex_swap` streams every entry except the one it replaces. A follow-up review (round 5) found `zip_update` and `dex_swap` still loading whole archives — `zip_update` peaked at 623 MB on a 0.3 MB archive holding one 300 MB entry, `dex_swap` at 618 MB — fixed in the same unreleased pass; an AST-based test (any receiver name, every handler file) enforces that no handler reads a whole entry outside the helper.
- **`zip_update` and `dex_swap` stream instead of loading the archive (R5-1, round 5)**: an untouched entry, however large, is copied `src.open(info)` → `dst.open(info, "w")` + `shutil.copyfileobj` and never held in memory, so a big APK stays editable. Ops that read or rewrite an entry (`replace`, `patch`) are refused when that entry is over the cap, with the same error `zip_extract` uses (naming `ANDROID_RE_MCP_MAX_ENTRY_MB`); the refusal lands in `zip_update`'s `errors` list as usual. `dex_swap`'s swap target is never read (an explicit `entry_name` is replaced blind; matching via `_find_dex_entry` was already capped), so the cap does not limit which entries it can swap. Output semantics are unchanged: a before/after run on a mixed fixture (add/replace/patch/rename/delete, STORED + DEFLATED entries) produced identical results, errors, entry order, compression types, CRCs and final sha256.
- **`zip_extract` refuses symlink escapes (R4-4)**: with a directory symlink already inside the output folder (`out/link → ../victim`), entry `link/pwn.txt` was written to `victim/pwn.txt`. The target's parent is now resolved and required to stay inside the output folder, and a symlink at the final component is refused (a dangling link would be followed by `open()`).
- **bearer auth is byte-safe (R4-2)**: the SSE `BearerAuth` middleware decoded the `Authorization` header and compared strings — a header containing a non-UTF-8 byte raised `UnicodeDecodeError` (500 instead of 401), and a non-ASCII `ANDROID_RE_MCP_TOKEN` made *every* request raise `TypeError`, correct token included (server unusable with such a token). The check is now a module-level `_check_auth_header`/`_bearer_ok` pair that compares raw bytes with `hmac.compare_digest` and answers 401 on any mismatch; non-HTTP scopes (lifespan) pass through as before.
- **wildcard SSE binds skip the Host allow-list (R4-3)**: with `--host 0.0.0.0`, v1.9.0 pinned `allowed_hosts` to the bind address, so a client arriving via the machine's LAN address got `421 Misdirected Request / Invalid Host header` — the token-protected remote mode only worked for clients using the exact bind address. A wildcard bind now runs with DNS-rebinding protection off (mcp has no any-host wildcard; the bearer token required for non-loopback binds is the protection); loopback and specific-address binds keep the exact-host list and the 421 behavior for unknown Hosts.
- **`native_disasm` targets keep radare2 operators out (R4-7)**: the target regex allowed any `@`, and radare2 treats `@@` as its iterator operator (`foo@@bar` was accepted into the r2 command). `@` is now allowed only as a Ghidra-style `@plt` suffix — real Android symbol names are unaffected (bionic has no symbol versioning).
- **config.toml exposure documented and warned (R4-5, R4-6)**: SECURITY.md's supported-versions table said 1.4.x/1.3.x; it now says 1.9.x only (maintainer decision: older lines are unsupported). README's settings bullet now states that `[signing]` passwords are plaintext and reach uber-apk-signer as command-line arguments visible in the process list, and the server logs a startup warning when the user config.toml is group- or world-readable while holding a signing password (`chmod 600` fixes the file; the argv exposure remains — use a wrapper if that matters).

### Documentation corrections for 1.9.0
- The behavior-changes callout overstated the cap size: `10**9` MB at 1024 KiB/MB is about 1.05 PB (1049 TB), not "~1 TB".
- The claim that `Path.home()` cannot fail on Linux was wrong: with `HOME` unset under a UID absent from the passwd file (arbitrary-UID containers), `Path.home()` raises RuntimeError. The guard then refuses every path argument with "cannot resolve HOME" — the right failure, but README now says `HOME` must resolve.
- The publish-pypi notes claimed the reviewer-approval wait counts against `timeout-minutes`. GitHub's "Reviewing deployments" page says a job with required reviewers waits for approval before it starts, so the approval wait is not job run time. The publish job's limit is now 20 minutes.
- "README rows now name every schema argument" overstated it: rows name every non-exempt argument; the exempt (tool, property) pairs are listed in scripts/docs_sync_exempt.json.
- The coercion-matrix entry implied `float('nan')` previously escaped the handler — only infinity did; `nan`'s ValueError was already caught.

## [1.9.0] - 2026-11-25

### Behavior changes

With `ANDROID_RE_MCP_ALLOWED_DIRS` set, three arguments that v1.8.0 accepted
without directory checks are now refused by the guard: `zip_path`
(zip_test/zip_extract/zip_update) and `rules_dir` (quark_scan) were not in
`PATH_KEYS` at all, and `zip_update`'s `ops[].from_file` was only
existence-checked — at v1.8.0 it would read any host file the process could
see (e.g. `~/.ssh/id_rsa`) into the new zip entry. `dex_paths` is **not** a
behavior change: the handler already refused outside elements at v1.8.0; the
check merely moved to the server side. Separately, `frida_memdump`'s
`max_range_mb` is now schema-bounded to 1–1024 and clamped in the handler
(v1.8.0 accepted any integer ≥ 1 — `10**9` embedded a ~1 TB cap into the dump
script), and non-integer/non-finite (inf/nan) values fall back to 32.

### Changed (Python)
- Review-pass behavior fixes (11b346a): `check_tools`' `dexfile-cli` entry now lists all nine jar-dependent tools in `used_by` and carries its own install hints (Java 17+, not the uber-apk-signer default of 11+); `dex_convert`'s `target_version` schema default was removed so the smart default (vdex/cdex → 037) is not bypassed; `dex_merge` gained an output-suffix guard; `dex_patch` checks the jar before writing a `.bak` (a missing-tool call no longer leaves one); the capstone machine check precedes the import, so an unsupported `e_machine` is reported as such even when the optional extra is absent.
- `dex_convert` no longer reads an undocumented `dex_path` fallback: the schema has advertised `in_path` (required) since the first DEX integration, no test, doc or caller used the alias, and it came from the original `a0ba8ca` cut. A call sending only `dex_path` now gets the honest CLI refusal for an empty input path instead of being silently accepted. Regression: `test_dex_convert_undocumented_dex_path_alias_is_gone` (mutation-checked: re-adding the fallback fails exactly that test).
- `check_docs_sync.py`'s tag-resolution failure is a **hard error on CI** and stays a warning locally (review F2 residual): a tag-less or shallow CI checkout used to silently skip the changelog-freshness check; with `CI` set the same failure now raises `::error::` naming the fix (full clone with release tags). `test_docs_sync.py` covers both modes, and the local-mode test deletes `CI` so it is deterministic on runners.
- Schema/handler drift closed on the Frida side: `frida_spawn_hluda`'s `config` (an object posted to the script as a `{'type':'config', …}` message after load — E-PY-6) and `frida_memdump`'s `max_range_mb` (rw- ranges larger than the cap are skipped, default 32, clamped to 1–1024, non-integer and non-finite (inf/nan) values fall back to 32) are now schema properties with matching README rows. The memdump cap already had behavior coverage (`test_memdump_caps_range_size_and_reports_skips`); `test_spawn_hluda_forwards_config` adds the spawn-side forwarding proof (fake frida module, no device).
- `publish-pypi.yml` joins the timeout work: build 15 min, publish 120 min (generous — the pypi environment's reviewer-approval wait counts against the limit); the workflow-pins timeout test now covers every workflow file.
- Review info items (F9/F10) closed: the two skill scripts that write the tracked `.gitignore` (`ensure_reports_ignored.py`, `register_audit_log.py`) are documented in their SKILL.md files, and `check_jar_skips.py` gains a usage-error test (unknown flag and empty argv exit 2) — killing the review's surviving C7 mutation.
- `frida_memdump`'s `max_range_mb` coercion is now a tracked matrix (0/−5→1, `"8"`→8, `"abc"`/`float('inf')`/`float('nan')`→32, `True`→1, `10**9`→1024), closing the F4 residual: `int(float('inf'))` raises OverflowError and `int(float('nan'))` raises ValueError, both named in the except clause — previously the raw error escaped the handler.
- Guard hardening (F8): the `/etc` write rule compares against a resolved `_ETC_BASE` (macOS maps /etc → /private/etc — the unresolved comparison missed it), and an unresolvable `HOME` now fails closed with a GuardError instead of crashing the guard with a bare RuntimeError. `Path.home()` cannot fail on Linux, so the crash path is proven by monkeypatching it to raise.
- Skill-script hygiene (F7): `test_skill_scripts.py` asserts every copy of `find_repo` across the ten skill scripts is semantically identical (ast-based) and that a representative copy works; it caught real drift on its first run — `claim_context.py` and `jar_gated_report.py` raised on a non-repo while the other eight returned `None` — and the two were unified to the majority form with the error preserved at the call site.
- CI hardening (F6 residuals): both ci.yml jobs declare `timeout-minutes` (20/30) and the pinned-jar download streams via `urlopen(url, timeout=120)` instead of `urlretrieve`, keeping the `.part` staging, SHA-256 verification and `finally` cleanup. Two new workflow-pins tests enforce both.
- `scripts/check_schema_structure.py` validates every declared schema `type` against the JSON-schema set (list-form types included) and rejects `properties` on non-object nodes — closing the review's K8 (`'strnig'` passed) and K3 (properties under a string property passed) gaps. The real 89 schemas stay 0 structural / 0 drift.
- CI jar-gated enforcement is identity-based, not wording-based (review F1): `scripts/check_jar_skips.py --require-run scripts/jar_gated_required.txt` asserts the 12 jar-gated test nodes executed in the JUnit report — a reworded skip reason cannot defeat it (reworded-reason experiment verified in a scratch worktree) — and the jar job sets `ANDROID_RE_MCP_REQUIRE_JAR=1`, which hard-fails collection when jar-gated tests would skip (`jar_gate.gated_skips` checks the marker condition AND reason; verified with the jar present and without). The checker gained an argparse CLI; its existing tests were updated to the new signature. 10 new identity tests run without a jar.
- Guard: `dex_paths` is now checked server-side (`PATH_LIST_KEYS` — every element is a host path; the handler keeps its per-element check as defense in depth), and the previously unguarded host reads `zip_path` (`zip_test`/`zip_extract`/`zip_update`) and `rules_dir` (`quark_scan`) join `PATH_KEYS`. Tests cover `output_dir`/`output_path`/`dex_paths` from the era batch plus the two new keys; both sides mutation-checked. The nested host read `zip_update` `ops[].from_file` is now checked too (`NESTED_PATH_KEYS`, declared in the `ops` item schema), and path-resolution errors are converted to `GuardError`.
- The era-pinned regression test's undecodable-40sc check now asserts the CLI error `kind` (`invalid_dex`, from dexfile-cli's fixed exit-code taxonomy) instead of the `era-specific instructions` message substring, so jar rewording cannot break it; the `!= ambiguous_odex` discrimination is kept.
- Schema/handler drift closed on the native side: `native_map_address`, `native_patch_string` and `native_patch_instructions` read `abi` through the shared `_load_so(args, tool)` resolver without advertising it; all three schemas now carry `abi` (default arm64-v8a, selects the `lib/<abi>/` entry when `apk_path` is given) with README rows. The drift became visible because `scripts/check_schema_structure.py` now attributes keys read through args-consuming helpers to their callers (fixed-point union over the handler call graph), which also clears the seven `_load_so` false positives; the drift channel is now real findings only, and `test_real_catalog_has_no_handler_schema_drift` keeps it at zero.
- `dexfile-cli` pin bumped v0.2.1 → v0.2.2 (sha256 `82b57f7f…`): **era-ambiguity detection + safe-by-default writes**. Odex opcode bytes are era-ambiguous (the same byte decodes as different instructions per dalvik/art era — 22 such bytes for DEX035 with odex enabled, e.g. 0xed = iput-char-quick vs throw-verification-error); files carry no era info, so the read ladder's guess silently decided meaning and `convert --to 037|038|039` propagated it while succeeding. The jar now detects ambiguity per dex version, reports `odex_instructions`/`ambiguous_odex_instructions`/`ambiguous_bytes`/`read_api`/`read_art` on convert/patch/merge/split/validate (and `info --scan`), and **refuses** (kind `ambiguous_odex`, exit 5) when such instructions would be re-encoded under a different api/era; `--era dalvik|art` pins the interpretation, `--allow-ambiguous-odex` proceeds with a warning. Non-ambiguous odex opcodes remain verbatim-safe. The MCP surface now carries the full era/ambiguity controls: `dex_convert`/`dex_patch`/`dex_split`/`dex_merge` accept `era` + `allow_ambiguous` (and `api`), `dex_assemble` accepts `api`/`era` (era-pinned instructions like throw-verification-error are now assemblable through the MCP), `dex_info` gains `scan`, `dex_validate` gains `era`; the jar-gated era-pinned regression test plus the jar-free passthrough suite covers the `api`/`era`/`allow_ambiguous`/`scan` arguments on every tool that accepts them, and the committed schema-structure checker guards the catalog shape. Suite 441 passed + 2 skipped with the pinned jar on this host (442 collected on this host); ruff clean.
- `dexfile-cli` pin bumped v0.2.0 → v0.2.1 (sha256 `ebc5e7df…`): upstream tagged **v1.7.1** at exactly the commit the jar had vendored, so the vendor directory is retired and the build pins `DexFile`/`Smali` v1.7.1 from Maven Central (AndroidMisc + ANTLR resolve transitively). Content-identical to v0.2.0's vendored jars (all 331 + 143 classes match). Also fixes a repo defect found by a fresh-clone build test: the `.gitignore` `gradle/` rule shadowed the wrapper negation — `gradle-wrapper.jar`/`.properties` were never tracked and **every fresh clone was unbuildable**; a fresh clone + fresh GRADLE_USER_HOME now builds byte-identically.
- `dexfile-cli` pin bumped v0.1.9 → v0.2.0 (sha256 `c0d580c5…`): the jar now **vendors upstream DexFile/Smali `main` @ `b3fd141`** (unreleased at the time — Maven Central and tags stopped at v1.7.0; upstream tagged v1.7.1 the next day, see the v0.2.1 entry): the `InstructionN0ci` reader/writer for the 20bc/40sc verification-error instruction formats, the `SmaliIO.print*` smali printer and the collections/analysis additions. The jar's `assemble` accepts `throw-verification-error` smali now, `--api` reaches the write side of every command, and `replace-method-body` wraps bare body fragments for the new Smali grammar. Verified against all three dex corpora (vlad_dex anchors 15/15, boot vdex odex 154,424, Sooner M3/M5 conversions exact) plus validate/merge. AndroidMisc and the ANTLR runtime are new explicit Maven pins in the vendored build.

### Added (Developer tooling)
- The nine skills are now **versioned** under `.opencode/skills/` (29 files: SKILL.md, references, evals, scripts per skill); the untracked `skills/` copies and the two `parents[3]` wrapper scripts are retired, `.gitignore` drops the blanket `skills/` rule in favor of `*-workspace/` (evaluation workspaces stay unversioned), and all in-repo references — including `test_schema_structure.py` and `check_docs_sync.py` — point at the tracked location. Verified in a fresh clone: the CI checker commands and the skill scripts run from the tracked tree. (120f9d5, d9f3fca)
- `scripts/check_schema_structure.py` + `python/tests/test_schema_structure.py`: structural catalog checks (stray top-level keys, `required` not in `properties`, arrays without `items`, duplicate names) and handler/schema drift, with synthetic checker tests; no jar or MCP SDK needed.
- `python/tests/test_cli_passthrough.py`: 41 jar-free CLI-argv assertions over eleven non-dex tools (adb shell/install/pull/push/ui_dump/logcat, scrcpy start/screenshot, `native_disasm`, `mitm_start`, `apk_decompile`), plus an AST subprocess-reaching guard that classifies all 43 argv tools — a new tool that shells out cannot ship unclassified — and a dedicated proof that `adb_shell` splits commands with shlex and never shell-evaluates them.
- `scripts/check_jar_skips.py`: JUnit-XML skip detector used by the jar-gated CI job, so the job fails only on a `dexfile-cli`-gated skip rather than on any line containing the jar name; `test_check_jar_skips.py` covers a jar skip, an unrelated skip, a passing test whose output contains the string, and a missing report.
- `scripts/check_docs_sync.py` now restricts `git describe` to release tags (`--match 'v[0-9]*' --first-parent`), so a local non-release tag such as `review-baseline` cannot shrink the changelog window. `test_docs_sync.py` builds a temporary two-tag repo and asserts the release tag is chosen; a no-release-tag repo is reported cleanly.
- `test_nested_path_guard.py` walks every schema's nested objects and arrays-of-objects and fails when a path-shaped subproperty is absent from `guard.NESTED_PATH_KEYS`; the `zip_update` `from_file` guard now also has allowed-dirs traversal and symlink-escape tests.
- CI and PyPI workflows pin every third-party action to a full commit SHA with a version comment (`checkout` v7.0.1, `setup-python` v7.1.0, `setup-java` v6.3.0, `upload-artifact` v7.0.2, `download-artifact` v8.0.2, `pypa/gh-action-pypi-publish` release/v1); `test_workflow_pins.py` rejects tag pins or missing comments. The live run remains unverified until a push with this commit.
- README rows now name every schema argument, so `--all-properties` is at 0 failures; the docs-sync checker accepts an explicit `--ratchet` allowlist (currently empty) and CI runs it as a merge gate. The `is optional` review heuristic was fixed (it previously treated the character before the space as the final word), with unit coverage and a mutation check.
- `scripts/check_docs_sync.py` (moved out of the local skill so CI can run it): README/CHANGELOG sync. A release-window schema property missing from its tool's README row is now a **failure**, not a review item (mutation-checked by deleting `allow_ambiguous` from the `dex_split` row: the checker exits 1 naming it); the exempt list gained the path arguments it had missed (`zip_path`, `remote`/`local`, `capture_path`, `smali_dir`, `bundle_path`, `keystore_path`, `rules_dir`, `gadget_path`, `remote_path`).
- `python/tests/test_dex_passthrough.py`: 32 jar-free argv assertions over the seven flag-bearing CLI dex tools, asserting both that a set argument reaches the CLI and that an omitted argument emits no flag, plus coverage and tool-classification guards. `fake_run` moved to `conftest.py` so both dex test modules share it.
- The nine repo skills are now versioned under `.opencode/skills/` (opencode project discovery): `android-re-mcp-audit`, `catalog-edit`, `claim-verification`, `code-review`, `docs-sync`, `jar-gated-tests`, `passthrough-tests`, `release-check` and `schema-check`. The two checker wrappers were removed (each SKILL.md calls the tracked `scripts/` checker directly), `<skill-dir>` and sibling-relative commands were replaced with `git rev-parse --show-toplevel` paths, and the old local `skills/` workspace remains only as ignored evaluation data. The docs-sync default is clean after repairing the joined `optional` phrases in six README rows.

## [1.8.0] - 2026-11-21

### Changed (Python)
- `dexfile-cli` pin bumped v0.1.6 → v0.1.9 (sha256 `02de8abb…`): v0.1.7 was a docs release (advertised the `outline` subcommand); v0.1.8 added `validate` + `merge`; v0.1.9 fixes two real bugs found while verifying them — `merge --allow-cdex` ignored the flag and wrote DEX039 instead of CDEX001, and `validate` flagged inherited references whose hierarchy left the dex (78 false `unresolved_method` errors on a real 1,354-class app). v0.1.9 also makes truncation accounting exact (`issues_total`), counts non-determinable references as `references_unknown`, and turns 64K write failures into actionable usage errors naming the section. Verified live: spacepeng.apk validates clean (12,076 methods, 129 unknown refs), an 18,068-class dex validates clean in ~5s, and cdex merge reads back as CDEX001.

### Added (Python, deferred-dex batch — validate + merge + cdex opt-in, catalog 87 → 89)
- The three deferred dexfile-cli items from the integration review, now implemented:
  - **`dex_validate`** — dex-level diagnostics, the analog of smali_diagnostics, from DexFile's ClassPath/analysis package over a self-contained classpath (framework classes are outside it and honestly not flagged): duplicate classes, super-is-interface, member-reference resolution errors (NO_SUCH_METHOD/FIELD, ILLEGAL_ACCESS, INCOMPATIBLE_CLASS_CHANGE), per-method analysis failures; `max_issues` caps the list with an honest truncation flag. Backed by the new dexfile-cli `validate` subcommand.
  - **`dex_merge`** — the reverse of `dex_split`: class lists from multiple dexes concatenated into one, class-collision detection across inputs, era-consistent target; `allow_cdex` opts in to standalone cdex output (not PathClassLoader-loadable on-device). Backed by the new dexfile-cli `merge` subcommand.
  - **cdex write opt-in** — `dex_convert` accepts `target_version=cdex001` only with `allow_unloadable=true`; the schema description and result note carry the loading caveat. The CLI has supported cdex write since v0.1.3.
- dexfile-cli bumped to **v0.1.9** (sha256 `02de8abb…`): `validate` + `merge` subcommands, with the exact-classpath and cdex-target fixes.
- 11 new tests (`tests/test_dex_tools.py`): validate-clean, inherited-ref unknown, super-is-interface + truncation, honest missing-file, merge two/duplicate/needs-two, cdex merge, cdex opt-in refusal/success, schema truthfulness; suite now 233 passed + 2 skipped.

### Docs
- README: tool counts (89), DEX surgery grows to (11), dexfile-cli 0.1.9 pin; `dex_validate`/`dex_merge` rows carry the `references_unknown`, truncation and 64K caveats.
- PyPI package README refreshed (it predated the DEX tools): 89-tool overview, DEX surgery/`dex_validate`/`dex_merge`, dexfile-cli in the `--setup` list, and the new fast-loop prompts.

## [1.7.0] - 2026-11-20

### Changed (Python)
- `dex_convert`'s default target is now cdex-aware: legacy-ART inputs (bare `cdex` or a `vdex` wrapper) default to **037** — dex037 was introduced in API 24 and covers the cdex (API 28) era with room to spare; the reason it beats 035 for cdex content is verification semantics, not opcodes (cdex records no source dex version, just a one-bit flags field: 0 = source DEX035, 1 = later — and 035 forbids default methods in interfaces and skips topological class ordering, while 037+ requires super-before-sub). Flat dex keeps the 035 default (maximum reader compatibility for jadx), and an explicit `target_version` always wins. The result's `note` names the defaulted target when it fires; the CLI-side counterpart landed in dexfile-cli (patch rewrites cdex to 037 from v0.1.3 on). Hermetic test for all four default paths in `tests/test_dex_tools.py`.
- `dexfile-cli` pin bumped v0.1.3 → v0.1.4 (sha256 `14d5c007…`): the jar's read plumbing was fixed after testing against real-world artifacts (a 19 MB Android-12 boot vdex — three embedded cdex parts, 13,754 framework classes — and real HTC Sooner M3/M5 dexes). `dex_info` now actually reads modern-era vdex parts, dey odex wrappers and the legacy dex009/dex013 files instead of reporting them unreadable; the two blockers were CLI calling bugs (a stale `art` flag behind `withTargetApi`, and the magic-scan passing the magic offset as `header_offset` instead of `data_offset`), not library gaps.
- `dexfile-cli` pin bumped v0.1.4 → v0.1.5 (sha256 `c5482979…`): era facts corrected with the DexFile author's guidance — dex037 is API 24 (not 26); the m-prefixed 009/013 instructions are the standard *legacy* set (not odex) and the jar now runs the library's `LegacyRewriter` before any write from a 009/013 source; odex instructions are enabled on every read and write (the runtime accepts them in any dex version it supports). Consequences, all verified against the real-world corpus: flat dex009/dex013 convert to 037 (baksmali decompiles every class); dey odex wrappers convert with `--to 035` (their dalvik-era odex encodes only at api ≤ 13) and refuse 037 with era-aware advice; the 19 MB Android-12 boot vdex converts to 037 (154,424 odex instructions written verbatim) — convert/patch report an `odex_instructions` count plus a note whenever odex content is written.

### Added (Python)
- The MT-MCP adoption plan (`~/jadx-emu/protected_apks/test_apks/mt_mcp/mt-mcp-android-re-implementation-plan.md`): 13 of MT Manager's MCP tools adopted where android-re-mcp provably had gaps, everything else skipped as redundant. Conventions adopted from MT: `expected_*` guards on byte-level ops, per-op results, optional `expected_sha256` concurrency guard.
- **APK/zip surgery & checks (8)** in the new `handlers/apkops.py` (`ApkOpsHandler`): `apk_read_signature` (apksigner scheme matrix + openssl cert details; unsigned → ok/verifies:false), `zip_test` (CRC-every-entry audit, duplicate names, method histogram, encrypted/bad entries, trailing bytes, STORE-dex smell), `zip_extract` (explicit entry→dest, zip-slip refused, per-entry results), `zip_update` (generalizes `dex_swap`: add/replace/patch-with-expected_hex/rename/delete; META-INF guards; `expected_sha256`; untouched entries byte-identical via original ZipInfo reuse), `apk_build_check` (pre-build linting: manifest, aapt2 resource-compile, dexfile-cli dex sanity, duplicate/pending-edit `.bak` scan; blockers with codes + fix hints), `resource_table_list` (aapt2 dump resources → packages/types/entries), `resource_read` (ids or type/name → per-config values, `@ref` chains), `resource_xref` (hex grep across an apktool decompile).
- **Native ELF patching (3)** in `handlers/sosec.py`: `native_map_address` (VA↔file-offset via PT_LOAD, both directions, exec status), `native_patch_string` (zero-padded, `expected_text` guarded, all occurrences, `.bak` first), `native_patch_instructions` (keystone assembly, `expected_hex` guarded, arch-correct NOP padding — arm64/arm/x86/x64; keystone-engine joins the `[native]` extra).
- **DEX reads (2)** in `handlers/dex.py`: `dex_read_class_outline` (per-class outline via the new dexfile-cli `outline` subcommand — released as dexfile-cli v0.1.6, pin bumped; every classes*.dex searched when given an APK), `dex_read_pseudocode` (jadx `--single-class` incremental cache, line paging, brace-matched `method` slices; smali fallback hinted on jadx failure).
- `dexfile-cli` pin bumped v0.1.5 → v0.1.6 (sha256 `11d8f215…`): new `outline` subcommand — per-class dex-model outline (super, interfaces, formatted access flags, fields, methods with descriptors and register counts) without decompiling; serves `dex_read_class_outline`.
- androguard 4.x logs through **loguru** — stdlib levels never silence it; the resource tools mute it via `loguru.disable("androguard")` inside their calls.
- 30 new tests (`tests/test_mt_adopt.py`): hermetic zip/signature/native-map/patcher/build-check coverage + androguard/jadx/dexfile-cli-gated live runs; suite now 223 passed + 1 skipped.

### Docs
- README: tool counts (87), "APK/zip surgery & checks (8)", "Native ELF patching (2)", DEX surgery grows to (9), new first-session prompts, dexfile-cli 0.1.6 pin.
- `frida_scripts/build_bundles.sh` no longer falls back to a hardcoded personal path when `frida-compile` is absent — it exits with an install hint instead (only script with a non-portable default in the shipped wheel; every other path literal is a device convention or a multi-path search with honest degradation).
## [1.6.0] - 2026-11-17

### Changed (Python)
- `apk_decompile_java` degrades to apktool when jadx is unavailable instead of returning `missing_tool`: the call still succeeds, with `engine: "apktool (jadx unavailable)"`, `fallback: true` and a note that `out_dir` holds smali + resources, not Java source (5 new tests, `tests/test_decompile_fallback.py`). jadx present-but-broken is still an honest error — no silent engine swap on real failures.
- Review-doc hygiene pass (D-2, D-3): `check_tools` dropped the never-invoked probes (`binwalk`, `apk-mitm`, `frida-compile`, `frida-ps`) and the redundant `frida-tools`-module / `mitmproxy`-binary / `mitmproxy`-module probes; the dead legacy `scripts/android-api-extractor/analyze_apk.py` is deleted. CI pins bumped (checkout@v7, setup-python@v7, upload-artifact@v7, download-artifact@v8) — clears the Node-20 deprecation annotations from the publish runs.

### Added (Python)
- DEX surgery via DexFile (E-PY-17): seven `dex_*` tools over the new pinned [`dexfile-cli`](https://github.com/FlyPhantomFly/dexfile-cli) jar (v0.1.2, MIT — redistribution of DexFile/Smali/AndroidMisc) — `dex_info`, `dex_extract`, `dex_convert` (old-ART vdex/cdex → 035; 035 → 041 containers), `dex_patch` (const-string/rename/retarget-invoke/flip-flags/replace-method-body, `.bak` discipline, per-op matched counts), `dex_assemble`, `dex_split` (64K balancing) and `dex_swap` (pure-Python zip swap closing the no-rebuild fast loop: `dex_extract → dex_patch → dex_swap → apk_sign`). The jar is a pinned `--setup` download; `check_tools` gains its probe. Phase-0 spike findings recorded in the review doc (vdex027+ carries no embedded dex; cdex round-trip proven; baksmali reads 041 containers fine). A review pass after landing fixed three CLI issues (container-input honesty, integer-flag validation, 10× magic-scan) and three handler issues (stored-entry compression preserved in the zip swap — resources.arsc; dex-entry-only matching; mkstemp fd leak), released as dexfile-cli v0.1.1→v0.1.2. 13 dex tests; catalog 67 → 74 tools.


## [1.5.0] - 2026-11-16

### Added (Python)
- `android_api_extractor` gains the E-NPM-5 const-string harvest (commit `8cd2023`): every `const-string`/`const-string/jumbo` literal starting with `http://`/`https://` is deduplicated (across files) and host-grouped via `urlsplit`, returned as a `const_string_urls` block with `total`/`shown`/`truncated` counts, an `oversized_skipped` counter (constants over 2k chars are skipped and counted, not returned) and `by_host` groups capped deterministically at 500 URLs (sorted hosts first). An escaped quote ends the capture with the trailing backslash stripped. Postman mode is unchanged. This answers "what endpoints does this APK call?" for apps that build URLs without Retrofit annotations.
- Token conservation for heavy outputs (E-PY-15, commit `a44711f`), the android-unidbg-mcp strategy: cap the output, keep the honest total, mark the truncation, end with an actionable narrowing hint. New `handlers/caps.py` exposes the server-wide `ANDROID_RE_MCP_MAX_OUTPUT_LINES` cap (read per call, default 200; `0` restores the uncapped behavior exactly). Wired into the five flood-prone tools: `frida_read_output` (capped drain; excess stays buffered for the next call, reset on new session/detach), `adb_logcat_read` (oversized requests clamped, buffered count reported), `adb_logcat_stop` (final buffer capped, dropped lines counted honestly), `search_strings` (matches capped, total kept), `native_strings` (per-lib cap with the narrowing knobs named). Results under the cap are byte-for-byte identical to before; nothing is cut mid-JSON and secret findings are never silently shortened.
- Native ELF security & code search (E-PY-16, commit `52d697e`), the capstone cherry-pick: five tools in the new `handlers/sosec.py` — `so_xrefs` (scan-based xrefs to an address in a .so: branches, adrp+add pairs, movz/movk immediates), `rop_gadgets` (gadget search with `depth`/`filter`), `elf_checksec` (PIE/NX/RELRO/canary/fortify/RUNPATH, pure Python), `native_crypto_constants` (AES s-box, SHA-256/512 IVs, MD5 T-table, CRC-32, TEA delta, Base64, Blowfish — file offset + VA), `syscall_lookup` (arm64/x86_64 tables bundled from kernel headers). capstone becomes the optional `[native]` extra (added to `[all]` and `[dev]`); the pure-Python three work without it. All list outputs ride the E-PY-15 caps. Catalog grows 62 → 67 tools (+0.9k schema tokens vs the +3.2k the full capstone server would have added).

### Changed (Python)
- **Behavior note for upgraders:** heavy list outputs are capped per call by default (200 lines, `ANDROID_RE_MCP_MAX_OUTPUT_LINES`); set it to `0` for the exact 1.4.0 behavior.
- `android_api_extractor`'s description stops overclaiming: the OkHttp side reports detected client-field declarations, not extracted URLs.
- 38 new hermetic tests (`tests/test_output_caps.py`, `tests/test_sosec.py`, `tests/test_api_extractor.py`); suite now 173 passed + 1 skipped.

### Docs
- README: tool counts (67), the E-PY-15 cap notes on the affected tool rows, and a new "Companion servers" section pairing [smali-lsp](https://github.com/surendrajat/smali-lsp) into the patch loop (its `smali_diagnostics` pre-validate hand edits before `apk_rebuild_sign`).

## [1.4.0] - 2026-11-15

### Renamed: `android-re-mcp`

With the npm half retired there is no second implementation to disambiguate,
so the project is rebranded: PyPI project **`android-re-mcp`**, command
**`android-re-mcp`**, import package
**`android_re_mcp`**, server name `android-re-mcp`, env prefix
**`ANDROID_RE_MCP_*`** (was `MOBILE_RE_MCP_*`), data/config folders
`~/.local/share/android-re-mcp` and `~/.config/android-re-mcp`. Anyone
upgrading: reinstall under the new name and update the env-var prefix in
client configs.

### Added (Python)
- `apk_diff` — build-vs-build diff ported from the npm tool (E-NPM-4 → E-PY-10): identity/SDK levels, security-flag changes, permission and exported-component deltas, native-library sha256 changes, optional secret deltas and an archive inventory. Zero new dependencies — the manifest section reads through the androguard already shipped by `[static]` (missing extra or an unreadable manifest degrades that section honestly), native libs/secrets/inventory are stdlib-only, the secret scan extracts printable strings from `classes*.dex` / `resources.arsc` / text assets instead of shelling out to `strings(1)`, and the npm size caps carry over (`ANDROID_RE_MCP_MAX_FILE_MB`, `ANDROID_RE_MCP_MAX_ENTRY_MB`). Verified live: identical build reports all-same; two different apps show every delta section; manifest-less fixtures degrade with the real reason.
- `android_api_extractor` — Retrofit/OkHttp endpoint extraction ported from the npm tool (E-NPM-5's subject → E-PY-11): walks a smali tree for `Lretrofit2/http/*` runtime annotation blocks (endpoint = the `value = "..."` entry, whitespace-collapsed body as fallback) and OkHttp3 field declarations, with `output_format` of `txt` (structured lists) or `postman` (a ready-to-import Postman v2.1 collection with every endpoint on a `{{base_url}}` variable). Give it `apk_path` and it decompiles first with the apktool the server already wraps, or point `smali_dir` at an existing decompile to skip that step. One port fix: npm's field pattern required a space before `Lokhttp3/`, which real apktool output (`name:Lokhttp3/Type;`) never matches — the port drops the space so canonical field declarations are found. Verified live: real 21 MB APK decompiled end-to-end through the server (honest zero counts — that app carries no annotations or OkHttp-typed fields), plus a canonical-form smali tree extracting 3 annotations and 2 fields into both formats.
- `android_google_services` — Google/Firebase config extraction ported from the npm tool (E-PY-12): parses a bundled `google-services.json` (exact `assets/` location first, else any entry whose name ends with it) into project info + per-client package/app-id/API-key/OAuth list; with `smali_dir` it scans `res/values/strings.xml` for the ten well-known Google keys as structured `key = value` pairs; without it, `resources.arsc` goes through the five Google patterns from npm's `patterns.ts` (names + risks verbatim) via zero-dependency printable-string extraction instead of `strings(1)`. Each section degrades honestly on its own. The scan machinery (printable strings, size caps, zip-source walk) moved into a shared `handlers/apkscan.py` used by both `apk_diff` and this tool — `apk_diff` behavior unchanged. Verified live on TiviMate: the arsc scan surfaces the app's real Firebase config (API key, `tivimate-233306.firebaseio.com`, appspot bucket); the strings.xml path honestly reports that this app stores none of the ten keys.
- `manifest_parse` extended with `categorize_permissions: true` (E-PY-13, the npm permissions-checker port): adds `permission_categorization` — the dangerous/normal split with a per-permission reason and npm's risk-summary lines (toll fraud, tracking, covert recording, arbitrary APK installs). The `dangerous_permissions` set grows from 12 hand-picked grants to the npm tool's 40-name triage taxonomy verbatim (runtime-dangerous plus install-time/signature grants worth triage), now matched on the short name like npm (bare `READ_SMS` counts, custom namespaces don't). Without the flag the output is unchanged. Verified live: notesdemo categorizes 4 dangerous + 1 normal with reasons and two summary lines; TermuxBoot reports 0 dangerous / 2 normal / empty summary.
- `rasp_identify` extended with the npm `android_native_libraries` tool folded in (E-PY-14, no new tool): every `lib/<abi>/*.so` entry is inventoried per ABI and ELF-inspected — class/machine/type, section-header presence and section names — with the npm known-library table ported verbatim (31 rows: packers, RASP, frameworks, SDKs, runtimes). Packer/RASP basename hits join the tool's `detected` list under their product label, and stripped/packed section tables or unrecognised suspicious ELF layouts surface as `protection_signals`. Zero new dependencies (hand-rolled ELF header parse; the npm original could throw past its length check, the port degrades instead). Verified live: TiviMate's 24 `.so` files across 4 ABIs identify `libdexprotector.so` as DexProtector (packer) everywhere, flipping the tool to protection tier `enterprise`; a no-native-code APK reports the npm wording honestly.


### Removed (npm)
- the iOS half of the npm server: all seven `ios_*` tools
  (`ios_manifest_analyzer`, `ios_permissions_checker`, `ios_entitlements_checker`,
  `ios_binary_strings`, `ios_frameworks_detector`, `ios_google_services`,
  `ios_secrets_scanner`), `src/tools/ios/` with its shared `extract-binary.ts`,
  the `plist`/`@types/plist` dependencies, and every iOS/ipa reference in the
  README, CONTRIBUTING, issue/PR templates and CI workflow. The npm package
  now reads Android APKs only — matching its static Android tools moving into
  the Python package this release (see the phase-2 note in
  the review).
- the npm server itself. With all five static Android tools ported (E-PY-10…14),
  the TypeScript half is deleted: `src/`, `test/`, `package.json` +
  `package-lock.json`, `tsconfig.json`, `test-tools.mjs`, the npm publish
  workflow, the reusable-analyze workflow it backed, the Node CI matrix and
  version-match job, the npm Dependabot ecosystem, and `node_modules`/
  `dist` artifacts. CI is now pytest + ruff on Python 3.11/3.13; the publish
  pipeline is PyPI-only (`publish-pypi.yml`). README documents the retirement
  and points installers at `pip install "android-re-mcp[all]"`; CONTRIBUTING
  is rewritten PyPI-only; the bug-report template lists Python tool names;
  SECURITY's supported-versions table is 1.4.x-only.

## [1.3.0] - 2026-11-10

This release is the rebuild pass:
every
`[verified live]` finding fixed with before/after evidence, the npm server
hardened against hostile archives, and five new tools.

### Fixed (Python)
- `manifest_parse`, `analyze_code`, `find_crypto_usage` and `find_urls` work again on the androguard 4.x that `[static]` installs — the exported-components logic is now derived from the parsed manifest (with explicit / intent-filter / pre-17 auto-export markers), the call-graph helpers tolerate every 3.x/4.x record shape, and `apk_analyze_full` reports per-stage status honestly instead of masking failures (F-PY-1).
- `check_tools` reports what the handlers actually need: pip CLIs resolve through the interpreter-sibling fallback (`clitools.find_cli`), the SSH cracker named `medusa` no longer counts as the framework, and every entry says which MCP tools use it (F-PY-2).
- The 8 built-in Frida scripts ship with the package again, each implementing the `recv('config')` protocol, and `frida_find_bytes` works on frida 17 (F-PY-3, plus the QuickJS `process` global fix, D-5).
- Tool handlers no longer block the asyncio loop: stateless handlers run on worker threads, the three stateful classes keep their ordering on a dedicated pool (F-PY-4).
- Script parameters travel as `{'type':'config', …}` after load instead of `str.replace` on magic source lines (F-PY-5).
- Dead weight removed from the dependency list and the checks; housekeeping for `frida_memdump`'s dump directory, the HAR helper's deprecated `utcnow`, and `adb_shell`'s argument-model documentation (F-PY-6, F-PY-7, E-PY-9).
- Rooted-device round: `frida_attach` works by package identifier even when frida only knows the app label (D-6); `frida_memdump` no longer OOM-kills the target by reading multi-GB ranges — a per-range cap (`max_range_mb`, default 32) with the skips reported (D-7); and `MOBILE_RE_MCP_FRIDA_ENDPOINT` routes every `frida_*` tool to a stealth frida-server (renamed binary, non-default port via `adb forward`) that USB discovery can never find (D-8).
- The 7 Java-hooking Frida scripts are rebuilt as `frida-compile` bundles with `frida-java-bridge` compiled in — frida 17 removed the `Java` global from script runtimes, so the raw sources died with `ReferenceError: 'Java' is not defined` on a real device (D-9). `build_bundles.sh` reproduces them from `frida_scripts/src/`.

### Fixed (npm)
- Zip-bomb guard: inputs are capped at 2048 MB and single decompressed entries at 256 MB (`ANDROID_RE_MCP_MAX_FILE_MB` / `ANDROID_RE_MCP_MAX_ENTRY_MB`, `0` disables), checked before decompression on every APK/IPA read (F-NPM-4).
- One shared iOS binary extractor and one shared scan-result merge replace three drifting copies each (F-NPM-3).
- `apk_manifest_analyzer` uses the `aapt2` fallback it could already parse (F-NPM-2).
- The smoke runner is honest about fixtures and coverage, `npm test` runs the hermetic suite, and the small consistency fixes landed: shared `min_length` default, prefix-only framework matching, DexGuard out of the iOS table, Windows ENOENT hint, dead code removal (F-NPM-1, F-NPM-5, E-NPM-7).

### Added
- **`quark_scan`** (PyPI): quark-engine behaviour scoring with keyword/score filters; also a best-effort stage of `apk_analyze_full` (E-PY-3).
- **`frida_status`** (PyPI): frida version, devices, server responsiveness, session state — the "am I attached?" read (E-PY-7).
- **`adb_ui_dump`** (PyPI): the current UI as structured elements via uiautomator (E-PY-8).
- **`android_native_libraries`** (npm): every `lib/<abi>/*.so` with packer/RASP/framework fingerprinting and ELF section inspection (E-NPM-3).
- **`apk_diff`** (npm): two builds side by side — identity, flags, permission/component deltas, native-library sha256 deltas, secret deltas (E-NPM-4).

PyPI server: 58 tools. npm server: 14 tools.

## [1.2.3] - 2026-11-03

### Fixed
- `apk_manifest_analyzer` misread the output of `aapt`, which it prefers when installed. `aapt` prints booleans as `(type 0x12)0xffffffff` and the component names on separate lines, so the old patterns found nothing. An APK with `debuggable`, `allowBackup`, cleartext traffic and exported components could be reported as clean. The manifest is now parsed properly from `aapt`, `aapt2` and `apktool` output, and relative class names are shown in full.
- The same tool now lists components that are exported by default through an intent filter, and returns an error instead of a clean result when it cannot read the manifest.

### Added
- Parser tests in `test/`, run with `node --test "test/*.test.mjs"` after a build, and a CI step for them.

### Changed
- The README example now uses an APK.

## [1.2.2] - 2026-11-03

### Changed
- Restored the banner at the top of the README.
- Recreated the npm trusted publisher, so releases can publish from GitHub Actions again.

## [1.2.1] - 2026-11-02

### Changed
- Rewrote the README, CONTRIBUTING and SECURITY in plainer language. The README now opens with a worked example, has install steps for Claude Code, opencode and Claude Desktop, and lists each tool once with what it needs.
- The Python README now covers setup, a first session and the safety settings.

### Fixed
- npm publish workflow: it now ends green when the version is already on npm, which happens when you publish by hand, and a failed publish prints which trusted publisher settings to check. It no longer passes `--provenance`, because trusted publishing adds provenance itself. You can also run it by hand from the Actions tab to see what npm says about the login, without publishing anything.

## [1.2.0] - 2026-11-02

### Added
- One release tag now publishes both packages, and CI fails if their versions differ. The npm package has no code changes in this release.

### Security (Python server)
- Every tool call is checked before it runs. File arguments reject a leading `-`, NUL bytes and protected places such as `~/.ssh`, `~/.config/gh` and shell rc files, and they follow `MOBILE_RE_MCP_ALLOWED_DIRS`.
- `native_disasm` no longer lets `;` or `!` reach radare2, which allowed shell commands from a hostile symbol name.
- `search_strings` passes the pattern to ripgrep with `-e` and `--`, so `--pre=...` can no longer run a program.
- SSE listens on 127.0.0.1 only, rejects foreign Host headers, and needs `MOBILE_RE_MCP_TOKEN` for any other address. It used to bind 0.0.0.0 with no authentication.
- mitmproxy listens on 127.0.0.1 only. Use `adb reverse` to reach it from the device.
- Downloads are pinned to a release and checked against a SHA-256. The apktool wrapper script no longer comes from the `master` branch.
- `install_tool` is off unless `MOBILE_RE_MCP_ALLOW_INSTALL=1`. pip installs no longer use `--break-system-packages` and cannot change an installed Frida.
- Scratch files live in a private folder instead of fixed names in `/tmp`, and `frida_server_push` no longer picks up binaries from `/tmp`.

### Changed (Python server)
- Requires `mcp` 1.30 or newer and below 2. SDK 2 removed the handler decorators this server uses, so the port is still to do.
- The heavy tools (frida, androguard, apkid, apkleaks, mitmproxy, quark-engine) are optional extras. `textual`, `rich` and `tomli` are no longer dependencies.
- Downloaded tools are apktool 2.12.1, jadx 1.5.6, uber-apk-signer 1.3.0, Il2CppDumper 6.7.46 and scrcpy 5.0.1 (Windows). adb is no longer downloaded because Google only publishes an unversioned build. The smali/baksmali installer is gone because its URLs return 404.

### Fixed (Python server)
- `apk_sign` looked for the signer jar in the current directory while the installer put it in `~/tools/signing`.
- `frida_server_push` ignored a failed `chmod` on the device.
- The SSE endpoint used a route type that cannot serve the message endpoint.
- mitm helper scripts ran under whatever `python` was on `PATH` and now use the server's interpreter.

## [1.1.2] - 2026-11-02

### Fixed
- Added package-lock.json so npm ci works in CI.
- CI now runs on master.

## [1.1.0] - 2026-11-01

### Security
- No tool builds shell command strings any more. All external programs (`apktool`, `aapt`, `aapt2`, `strings`, `file`, `codesign`, `ldid`, `plutil`) run via `execFileSync` with argument arrays and a timeout, closing a command-injection path through `apk_path` / `smali_folder`.
- Input paths are validated: must be absolute, exist, and resolve (symlinks) to a regular `.apk` / `.ipa` file with ZIP magic bytes, or to a directory for `smali_folder`.
- iOS: `CFBundleExecutable` read from an untrusted `Info.plist` is regex-escaped before matching, and the binary-plist conversion uses a private temp directory instead of a predictable file name.
- New optional `MOBILE_RE_MCP_ALLOWED_DIRS` allow-list for readable locations.
- `secrets-scanner`: smali-folder scan now reads regular files only (no symlink-following).
- `reusable-analyze.yml`: workflow inputs/outputs are passed through `env` instead of being interpolated into shell; random heredoc delimiter for step outputs.

### Changed
- The server reports the version from `package.json` instead of a hard-coded string.
- Migrated to MCP TypeScript SDK v2 (`@modelcontextprotocol/server`, `registerTool`, `serveStdio`); tool schemas are wrapped in `z.object(...)`.
- Dependencies: `zod` 3 -> 4, `adm-zip` -> 0.6 (fixes CVE-2026-39244; ships its own types), `typescript` 5 -> 6, `@types/node` 20 -> 22. Removed `ts-node` and `@types/adm-zip`. `@modelcontextprotocol/sdk` ("latest") replaced by pinned-range `@modelcontextprotocol/server`.
- Requires Node.js 22+. CI and publish workflows use `actions/checkout@v6` and `actions/setup-node@v6`; Dependabot now also tracks GitHub Actions.
- `package-lock.json` removed so it can be regenerated against the new dependency set (`npm install`).

## [1.0.0] - 2025-04-02

### Added

**Android tools**
- `apk_manifest_analyzer` — parses AndroidManifest.xml, flags debuggable/allowBackup/cleartext traffic, exported components, intent filters
- `apk_permissions_checker` — categorizes dangerous vs normal permissions with risk summary
- `android_api_extractor` — decompiles smali bytecode to extract Retrofit HTTP endpoints and OkHttp3 fields; outputs plain text or Postman collection
- `android_google_services` — extracts Firebase/GCP config from `google-services.json` and `resources.arsc` via strings command; supports optional smali_folder for structured output
- `android_secrets_scanner` — scans DEX bytecode + `resources.arsc` + text assets for hardcoded API keys and credentials

**iOS tools**
- `ios_manifest_analyzer` — parses Info.plist, flags ATS misconfigs, URL schemes, background location, queried schemes
- `ios_permissions_checker` — maps all `NS*UsageDescription` keys to HIGH/MEDIUM/LOW risk with explanations
- `ios_entitlements_checker` — extracts entitlements from app binary via codesign/ldid, flags get-task-allow and sandbox bypass, detects simulator builds
- `ios_binary_strings` — extracts URLs, emails, private IPs, and API key patterns from Mach-O binary
- `ios_frameworks_detector` — enumerates bundled .framework and .dylib files, maps ~60 known SDKs across networking, analytics, ads, attribution, crash reporting, fraud detection categories
- `ios_google_services` — parses GoogleService-Info.plist for full Firebase configuration
- `ios_secrets_scanner` — two-layer scan: text resource files (plist/json/strings) + app binary via strings command

**Shared**
- `patterns.ts` — centralized `GOOGLE_PATTERNS` and `SECRET_PATTERNS` registry shared across all scanner tools; `scanText` and `renderResults` utilities