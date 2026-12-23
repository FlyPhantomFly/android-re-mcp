# Android application artifacts

Use the connected android-re-mcp server's advertised tools. A skill installation alone cannot add tools to an older server. Repository main and the current PyPI release ship this family; the schemas are the contract, and the server refuses what they do not allow.

## Start from the package

Start with `apk_identify` on the caller's APK path for packer, protector, and compiler fingerprints, then `apk_build_check` (manifest, resources, pending edits) and `manifest_parse` for manifest declarations, `apk_read_signature` for signing-block facts, and `zip_test` for archive integrity plus structure hostility (fake zip encryption, APKEditor marker paths, path aliases — these explain why naive parsers refuse a file). `android_api_extractor` lists API surfaces; `apk_diff` compares two builds.

A split delivery (.apks/.xapk/.apkm or a directory of module APKs) must merge before code analysis: `apk_merge_splits` produces one standalone unsigned APK (always signature-stripped; `output_apk` must not exist), then sign with `apk_sign` if installation is the goal, or analyze directly. It refuses marker-protected bundles before running the jar and reports the split inventory, merged stats, and package/version verified through aapt2 badging when aapt2 is available.

## Code, classes, methods, references

`apk_decompile` produces the apktool tree (resources and smali) and `apk_decompile_java` the jadx tree (Java) that other tools consume. `dex_read_class_outline` reads one class's member outline straight from DEX (smali-level, no decompiler) and is the ground truth when decompilers disagree; `dex_read_pseudocode` returns one class's Java via an incremental jadx cache (same-SimpleName hits in a large decompile are ambiguous — the tool says so instead of guessing). Text search runs through `search_strings` and `apk_scan_secrets`; `dex_strings` finds strings in the DEX with the methods that use them; cross-references through `dex_xrefs` (one class, member or string; it matches the class the instruction names, so ask for subclasses too), `analyze_code` (callers and callees by class and method filter), `resource_xref` (resource ids across smali and res xml), and `so_xrefs` (native). There is no single incoming-reference oracle: say which tool produced a call graph, and treat grep results as unverified call sites.

`dex_patch`, `dex_assemble`, `dex_extract`, `dex_merge`, `dex_split`, `dex_convert` and `dex_validate` run the pinned dexfile-cli jar; `dex_patch` with `apk_path` keeps a rename consistent across all dexes and writes the changed ones to `output_dir`; `dex_swap` (pure Python) puts a dex back into an APK copy, `smali_patch` edits a decompiled tree, and `inject_gadget` embeds a Frida gadget. In-place edits (`dex_patch` without `output_path`, `smali_patch`, `zip_update`) keep a `.bak` first, and the guard requires absolute paths, inside `ANDROID_RE_MCP_ALLOWED_DIRS` when it is set.

## Obfuscated release builds: mapping.txt is the remedy

A release build shrunk by R8 or ProGuard renames classes and members. Without the build's `mapping.txt`, pseudocode from such a build is a dead end: every class is `a.b.c`, every member `a`. The mapping file ships next to the release APK (R8 emits it with `--pg-map-output`; it is the app's own artifact, not something to synthesize).

`mapping_lookup` resolves observed (obfuscated) symbols against it: pass the raw DEX class name, then a method name with its DEX prototype (`descriptor`, e.g. `(Ljava/lang/String;)V`) — two overloads may share an obfuscated name, and only the descriptor may pick; a name match whose descriptor does not verify is never reported as mapped. Statuses are facts: `mapped`, `ambiguous` (with candidates and a reason — never a winner), `unmapped` (a fact about the mapping file, not a failure). The response always carries the mapping's identity (sha256, header facts including `pg_map_id`) and a bounded sample of malformed lines.

For reading code, pass `mapping_path` to `dex_read_pseudocode` (plus `descriptor` when you asked for a `method` slice) or `dex_read_class_outline`: the result carries a clearly-marked `mapping` block with the deobfuscated identity, while the code text keeps the raw names — a reader can always tell the two apart. If the mapping cannot be read, the block reports why and the pseudocode stays unchanged.

## JNI linking: native declarations and their candidates

`jni_bindings` reads an APK's root `classes*.dex` statically and lists every `ACC_NATIVE` method with its DEX indices, then links each declaration to two kinds of candidates in the bundled ELF libraries:

- exported symbols whose names follow the JNI derivation rules — the short form (`Java_com_example_Foo_readTag`, with `_1`/`_2`/`_3`/`_0xxxx` escaping of the fully-qualified name) and the long form for overloads (`..._writeTag__Ljava_lang_String_2_3B`), and
- static `JNINativeMethod`-shaped pointer rows (`{name*, sig*, fn*}`) found in the libraries' data sections, resolved through their relocations.

Read the statuses as facts, not conclusions:

- `matched` means candidate presence was observed. It is never uniqueness, never proof that `RegisterNatives` ran, never proof of invocation.
- `ambiguous` means several candidates or several classes remain — including the common case where a library exports both the short and the long form of one method, and the table-row case where the `(name, descriptor)` pair is declared in more than one class (a table row carries no class name).
- `unmatched` (no candidate anywhere) is only claimed when the scan scope is complete; a partial scan — an unexamined ABI, a library that failed to parse, a dex above the entry cap — turns the same absence into `unknown`, and the scan scope (`scan_scope.complete` plus the per-side counts and unknowns) is part of every result. A binding with no exported candidate but a unique table attribution is `matched` with its `table_attributions`; the two halves of the result never contradict each other.
- A unique `(name, descriptor)` pair in the complete inventory is what lets a table row be attributed to one class — and even then the output says "candidate presence, not proof of registration". A class filter on the binding rows never narrows the inventory table attribution consults.

Use it to plan the hook: a `matched` row gives you the export name to hook and the library to spawn against; an `unknown` row tells you a device-side trace (`frida_spawn` + module enumeration) is the next step. The APK is never executed by this tool.

## Cross-platform frameworks

Flutter, React Native and Unity keep their logic outside the DEX, so name the framework with `apk_identify` first. Flutter: `flutter_version` names the engine and Dart version, `dart_snapshot_info` the snapshot kind, and `blutter_extract` recovers Dart symbols. React Native: `hermes_decode` turns a Hermes bytecode bundle into JS (hermes-decomp first; `function` or `modules` narrows it), and a plain-JS bundle needs no decoding. Unity IL2CPP: `il2cpp_dump` writes dump.cs and script.json (Il2CppDumper, .NET 8).

## Device, runtime, traffic

Device work: `adb_devices`, then `adb_shell`, `adb_install`, `adb_app_pull` (an installed app's APKs), `adb_app_data` (its private data: prefs, SQLite, files), `adb_crash_log` (crashes from logcat, dropbox and tombstones; `mapping_path` retraces), `adb_pull`/ `adb_push`, `adb_logcat_start`, `adb_logcat_read` and `adb_logcat_stop`, `adb_ui_dump`, `scrcpy_start`/`scrcpy_screenshot`. UI driving (the selector taps, waits and scroll-to need the opt-in `ui` group; turn it on with `tool_groups`, see [tool groups](tool-groups.md)): dump with `adb_ui_dump`, tap coordinates with `ui_tap`, target elements by exact label or resource-id with `ui_tap_text`/`ui_tap_id`, swipe with `ui_swipe`, type with `ui_text` (newlines type Enter, tabs Tab, dead-key accents type directly, other non-ASCII needs ADBKeyboard; `clear: true` empties the field first, and an empty `text` with `clear` only clears), send keys with `ui_key` (KeyEvent names or numeric codes), tap the one element matching a combined selector with `ui_tap_selector` (`dry_run` lists matches), scroll to a target with `ui_scroll_to`, and wait with `ui_wait_for` (an element appears) or `ui_wait_idle` (the screen settles). The opt-in `device-extra` group adds gestures (`ui_scroll`, `ui_long_press`, `ui_double_tap`, `ui_drag`), `ui_batch`, paged/JSON and WebView-collapsed dumps, annotated and element screenshots, and accessibility node actions (`ui_node_action`, `ui_node_info`; resident service). Apps and intents: `adb_app_launch`/`adb_app_stop`/`adb_app_clear`/`adb_app_foreground` and `adb_send_intent`. Long commands: `adb_shell_start`, paged by `adb_shell_output` (no `process_id` lists the jobs), stopped by `adb_shell_kill`. Transports: `adb_transport`. Frida: `frida_server_push` installs the stealth server; `frida_spawn`/`frida_attach`/`frida_inject` drive hooks; `frida_spawn_hluda` for targets that detect the stock server (StrongR-Frida has no published 17.x binaries; use the stealth server unless you have a locally built hluda server); `frida_memdump`/`frida_find_bytes` for memory; `rasp_identify` before any attach on protected targets, and `rasp_bypass` plus the knowledge-pack playbooks when the target wins the first round.

Frida: `frida_list_scripts` lists the shipped and user scripts and `frida_get_script` shows one's source (`intent_monitor` for IPC, `webview_debug` for chrome://inspect); `frida_run_script` spawns with one, `frida_spawn`/`frida_attach` take your own, `frida_read_output` drains output and `frida_detach` ends the session. `objection_run` runs one objection command against a package.

Traffic: `mitm_start` (loopback-only mitmdump, `adb reverse` + device proxy on you), `mitm_read_flows`, `mitm_export_har`, `mitm_stop`. HTTPS interception needs the mitmproxy CA in the device's system store — `mitm_install_ca` stages it into the KernelSU system-CA module (`reboot: true` reboots and verifies). The on-device ProxyPin bridge (`proxypin_connect`, `proxypin_status`, `proxypin_tools`, `proxypin_call`) drives ProxyPin's own MCP server over adb forward: body search, breakpoints, rewrite rules, replay — without the laptop in the traffic path. Certificate-pinned apps still need `ssl_kill_switch`.

## Static facts are not runtime facts

Manifest entries and decompiled text are static observations, not execution or policy enforcement. A JNI export that matches a native-method name is observed candidate presence; runtime registration through `RegisterNatives`, reflection, and dynamically loaded code remain unknown until a device capture shows them. Incoming references are recovered static relationships; unresolved calls stay unknown. Preserve artifact digests, paths, diagnostics, and incomplete coverage in anything you report, and record device state (root grants, SELinux mode, Frida availability) with every dynamic capture.
