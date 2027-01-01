# Live tool matrix

Every tool in `TOOL_SCHEMAS` at the time of writing (168). `install_tool` is hidden without `ANDROID_RE_MCP_ALLOW_INSTALL=1`, and the `ui`, `vuln` and `device-extra` tools are hidden until the group is on: run the matrix with `ANDROID_RE_MCP_TOOL_GROUPS=all`. The "call" column is a representative safe input, not the only valid one. Work by family: later calls reuse earlier artifacts.

Fixtures used below:

```bash
repo=$(git rev-parse --show-toplevel)
work=/tmp/opencode/armcp-matrix
mkdir -p "$work"
cp "$repo/python/tests/fixtures/notesdemo.apk" "$work/"
cp "$repo/python/tests/fixtures/notesdemo_split.apks" "$work/"
cp "$repo/python/tests/fixtures/jni_fixture.dex" "$work/"
cp "$repo/python/tests/fixtures/libjni_fixture.so" "$work/"
adb -s <serial> shell pm path <pkg>          # one installed app
adb -s <serial> pull <base.apk> "$work/app.apk"
```

## Device and setup

| Tool | Representative call | Expected when the environment is sane |
| --- | --- | --- |
| `adb_devices` | `{}` | `ok`, one device |
| `adb_shell` | `{"command":"getprop ro.build.version.sdk","serial":"<serial>"}` | `ok` |
| `adb_push` / `adb_pull` | a small file under `/data/local/tmp` | `ok`; pull it back and compare |
| `adb_install` | a **valid signed** APK (a resource-only APK fails `INSTALL_PARSE_FAILED`); then `{"apk_paths":[base, split_config.<abi>]}` from `tests/fixtures/splitdemo.apks` signed with `apk_sign` `apk_paths` | `ok`; the base alone gives `INSTALL_FAILED_MISSING_SPLIT`, the original signer over a re-signed copy `INSTALL_FAILED_UPDATE_INCOMPATIBLE`; uninstall after |
| `adb_logcat_start`, `adb_logcat_read`, `adb_logcat_stop` | no filter, 5 lines | `ok` three times |
| `adb_ui_dump` | `{}` | `ok` with a `report` (one line per element), `element_count`, `package` |
| `ui_tap` | `{"x":1,"y":1,"serial":"<serial>"}` | `ok` (pick a harmless coordinate; an input tap is real) |
| `ui_swipe` | `{"x1":2,"y1":2,"x2":2,"y2":2,"duration_ms":100,"serial":"<serial>"}` | `ok` |
| `ui_text` | `{"text":"armcp"}` | `ok` only meaningful with an editable field focused |
| `ui_key` | `{"key":"KEYCODE_HOME"}` | `ok` (leaves the app; relaunch after) |
| `ui_key` (range) | `{"key":"999"}` | `error`: not an Android keycode (1-341); nothing is sent |
| `ui_tap_text` | `{"text":"<label seen in adb_ui_dump>","serial":"<serial>"}` | `ok` with x/y/bounds; error when no exact match |
| `ui_tap_id` | `{"resource_id":"<id seen in adb_ui_dump>","serial":"<serial>"}` | `ok` with x/y/bounds; error when no exact match |
| `ui_wait_for` | `{"text":"<label seen in adb_ui_dump>","timeout_s":5,"serial":"<serial>"}` | `ok` with element; error on timeout |
| `ui_tap_selector` | `{"text":"<label>","dry_run":true,"serial":"<serial>"}` | `ok` with `matches`; without `dry_run` a unique match is tapped, several are `ui_element_ambiguous` |
| `ui_wait_idle` | `{"timeout_s":10,"serial":"<serial>"}` | `ok` with `similarity` and `checks`; `timeout_idle` on an animated screen (lower `match_percentage`) |
| `ui_scroll_to` | `{"text":"<label below the fold>","direction":"down","serial":"<serial>"}` | `ok` with `scrolls`; `container_exhausted` when the list ends first |
| `ui_text` (clear) | `{"text":"","clear":true,"serial":"<serial>"}` with a filled field focused | `ok`, `cleared_via` `ctrl_a`; the field is empty |
| `adb_app_clear` | `{"package":"<a throwaway test app>","serial":"<serial>"}` | `ok`; wipes the app's data, so never a real app |
| `adb_app_foreground` | `{"serial":"<serial>"}` | `ok` with `package` and `activity` |
| `adb_app_launch` / `adb_app_stop` | `{"package":"com.android.settings","serial":"<serial>"}` | `ok`; check with `adb_app_foreground` |
| `adb_app_pull` | `{"package":"<an installed app>","output_dir":"$work/apps","serial":"<serial>"}`, then the same with `"merge":true` into a fresh `output_dir` | `ok` with every APK's size and sha256 (compare with `sha256sum` on the device); a second pull into the same folder is `output_exists` |
| `adb_app_data` | `{"package":"com.google.android.documentsui","output_dir":"$work/data","serial":"<serial>"}` | `ok` through `su` with prefs and databases summarized; without root, a non-debuggable app is `no_access` with run-as's message; an app that keeps a unix socket in its data folder (VPN apps do) comes back complete, with `device_warnings` listing `unknown file type '140000'`; the folder holds real user data, so delete it after |
| `adb_crash_log` | `{"serial":"<serial>"}`, then `{"sources":["logcat"],"mapping_path":"<repo>/python/tests/fixtures/crash/r8_crash_mapping.txt"}` | `ok`, newest first; tombstones need root (a note otherwise); a Java crash with a cause lists it in `causes`; libc's `Fatal signal` lines are native crashes with no frames (`process_truncated` when the name was cut to 15 characters); native tombstone frames carry aligned `frames_detail` (`index`, hex `pc`, `pc_candidates` = raw then ARM64 PAC/TBI-stripped masks; `frames` strings unchanged); retrace maps only crashes from that build |
| `adb_send_intent` | `{"type":"activity","action":"android.intent.action.VIEW","data":"https://example.com","serial":"<serial>"}` | `ok`; the browser opens |
| `adb_shell_start` / `adb_shell_output` / `adb_shell_kill` | `{"command":"logcat -v brief"}`, then output with `wait_seconds` 2, then kill | `ok`; output pages; no `process_id` lists the jobs |
| `adb_transport` | `{"action":"mdns"}` | `ok`; a no-op while a device is attached (do not run `to_wifi` without the user's say-so: it drops USB) |
| `scrcpy_screenshot` | `{"output_path":".../screen.png"}` | `ok`, PNG exists |
| `check_tools` | `{}` | inventory; `degraded` when a row a tool needs is missing, never for an `optional` row |
| `install_tool` | `{"tool_name":"smali"}` | refused by default (off unless `ANDROID_RE_MCP_ALLOW_INSTALL=1`) |
| `memory_write` / `memory_read` | a package name + text | `ok`; bytes_written is UTF-8 |
| `objection_run` | `{"package":"<pkg>","command":"env"}` (add `serial` when two devices are connected) with `ANDROID_RE_MCP_FRIDA_ENDPOINT=127.0.0.1:31337` on a stealth-only device | `ok` when the endpoint is reachable; a jailed-device failure carries the endpoint remedy |

## Opt-in groups (`ANDROID_RE_MCP_TOOL_GROUPS=all`)

| Tool | Representative call | Notes / expected gaps |
| --- | --- | --- |
| `tool_groups` | `{}` | `ok`; lists the groups and which are on |
| `ui_long_press` / `ui_double_tap` | `{"x":1,"y":1,"serial":"<serial>"}` | `ok` (real input) |
| `ui_drag` | `{"x1":2,"y1":2,"x2":2,"y2":2,"serial":"<serial>"}` | `ok`; `draganddrop_unsupported` before Android 8 |
| `ui_open_panel` | `{"panel":"notifications"}` then `{"panel":"collapse"}` | `ok`; `statusbar_unsupported` on builds without it |
| `ui_dismiss_keyboard` | `{"serial":"<serial>"}` | `ok`; `dismissed` false when no keyboard shows |
| `ui_batch` | `{"steps":[{"tool":"ui_key","args":{"key":"KEYCODE_WAKEUP"}},{"tool":"delay","args":{"milliseconds":100}}]}` | `ok`; one result per step; a step with an unknown arg or tool is refused (`guard_refused`) before any step runs |
| `ui_find` | `{"class_name":"TextView","max_results":3}` | `ok`; an empty list is not an error |
| `ui_screenshot_annotated` | `{"max_size":1080}` | `ok` with `marks`; `missing_tool` without Pillow |
| `ui_node_screenshot` | `{"bounds":"[0,0][100,100]","output_path":".../node.png"}` | `ok`; needs Pillow |
| `ui_node_info` / `ui_node_action` | `{"text":"<label>"}` / add `"action":"focus"` | `resident_required` without `[ui] resident_service` |
| `adb_apps` | `{"filter":"user","name_query":"settings"}` | `ok` |
| `adb_uninstall` | `{"package":"com.example.splitdemo","keep_data":true}`, again without `keep_data`, then `{"package":"com.android.settings"}` | `ok` (kept data: `pm list packages -u` still lists it), `ok`, then `system_package` with nothing removed; a test package only |
| `adb_open_uri` | `{"uri":"https://example.com"}` | `ok`; the browser opens; other schemes are `scheme_not_allowed` |
| `adb_power` | `{"action":"wake"}` | `ok` with `keyguard` and `screen_on` |
| `adb_connect` / `adb_disconnect` | `{"address":"192.0.2.1"}` | `adb_connect_failed` after about 15 s (test address); disconnect is `ok` |
| `adb_mdns_connect` | `{}` | `ok`; a no-op while a device is attached |
| `adb_switch_transport` | `{"to":"wifi"}` | drops USB: only with the user's say-so |
| `ui_scroll` | `{"direction":"down","amount":"small","serial":"<serial>"}` | `ok` (real input) |
| `scrcpy_start` | `{"no_display":true,"max_fps":1}` | device-extra; starts a process; stop it yourself |
| `frida_spawn_hluda` | `{"package":...}` | device-extra; `ok` only when a locally built hluda server answers on 27043; StrongR-Frida has no published 17.x binaries, so the result says the hluda-level bypass is NOT active and falls back to the stealth default |
| `vuln_sweep` | `{"apk_path":".../notesdemo.apk"}` | `ok`; per-stage statuses and a coverage matrix |
| `framework_strings` | `{"apk_path":...,"pattern":"http"}` | `ok` |
| `supply_chain_audit` | `{"apk_path":...}` | `ok` |
| `findings_add` / `findings_list` | `{"package":"com.example.armcp","title":"matrix probe"}` / `{"package":...}` | `ok`; writes under the data folder |
| `findings_update` | `{"package":...,"finding_id":"<id from add>","status":"dismissed"}` | `ok` |
| `findings_report` | `{"package":...,"format":"sarif","include_dismissed":true}` | `ok` |
| `runtime_monitor` | `{"package":"<pkg>","script_name":"storage_monitor","duration_s":5}` | `ok`; spawns the app; needs a Frida server |
| `content_query` | `{"uri":"content://settings/system","projection":["name","value"],"where":"name='screen_off_timeout'","serial":"<serial>"}`, then a non-exported provider such as `content://com.android.chrome.FileProvider/images` | `ok` with one row; the second is `permission_denied` (the error text comes from stderr; `content` exits 0) |

## Static APK, resources and archive

| Tool | Representative call | Notes / expected gaps |
| --- | --- | --- |
| `apk_identify` | `{"apk_path":".../app.apk"}` | `ok`; packer fingerprints |
| `apk_analyze_full` | same | `ok`; orchestrator (may take seconds) |
| `apk_scan_secrets` | same | `ok`; apkleaks |
| `apk_diff` | two APK paths, `skip_secrets:true` | `ok` |
| `apk_read_signature` | a signed APK | `ok`; `verifies` is apksigner's status |
| `zip_test` | `{"apk_path":".../notesdemo.apk"}` | `ok`; `structural_ok` is the strict view |
| `zip_extract` | entries `["classes.dex"]` + `output_dir` | `ok` |
| `zip_update` | `ops:[{"op":"add","entry_path":"x.txt","content":"x"}]` + `output_apk` | `ok`; untouched entries byte-identical |
| `apk_merge_splits` | `{"input_path":".../notesdemo_split.apks","output_apk":".../merged.apk"}` | `ok`; output unsigned, must not exist |
| `apk_build_check` | `{"apk_path":...}` or `{"smali_dir":...}` | `ok`; warnings for pending edits |
| `manifest_parse` | `{"apk_path":...,"categorize_permissions":true,"include_nsc":true,"include_surface":true}` | `ok`; `nsc.declared` false for notesdemo; an APK with a config shows `source: resources`; `surface.deep_links` lists the launcher-free VIEW+BROWSABLE filters |
| `resource_table_list` | `{"apk_path":...,"limit":10}` | `ok` (assembled apps with a real `resources.arsc`) |
| `resource_read` | `{"apk_path":...,"ids":["string/app_name"]}` | `ok` |
| `resource_xref` | `{"apk_path":...,"resource_id":"string/app_name","smali_dir":...}` | `ok` after `apk_decompile` |
| `search_strings` | `{"path":...,"pattern":"token"}` | `ok`; ripgrep |
| `analyze_code` | `{"apk_path":...}` | `ok`; dexfile-cli 0.8.0+, else androguard (slow) |
| `find_crypto_usage` | `{"apk_path":...}` | `ok`; same engine as `analyze_code` |
| `crypto_evidence` | `{"observations":[{"id":"a","input":{"utf8":"abc","complete":true,"source":{"kind":"manual","session":"s","call_id":"c"}},"output":{"hex":"900150983cd24fb0d6963f7d28e17f72","complete":true,"source":{"kind":"manual","session":"s","call_id":"c"}},"algorithms":["md5"]}]}` | `ok`, `matched: 1`; host-only |
| `find_urls` | `{"apk_path":...}` | `ok`; reads the DEX string table, seconds even on a multi-dex game |
| `rasp_identify` | `{"apk_path":...}` | `ok`; vendor inventory |
| `rasp_bypass` | `{"rasp_type":"guardsquare","protection":"root_detection"}` | `ok`; `rasp_type` is a vendor |
| `android_google_services` | `{"apk_path":...}` | `ok`, possibly empty |
| `android_api_extractor` | `{"smali_dir":...}` | `ok` after decompile |
| `quark_scan` | `{"apk_path":...,"max_results":3}` | `missing_tool` if `freshquark` rules absent |

## Decompile, DEX and smali

| Tool | Representative call | Notes / expected gaps |
| --- | --- | --- |
| `apk_decompile` | `{"apk_path":...,"mode":"full"}` | output is `<stem>_apktool` next to the APK |
| `apk_decompile_java` | `{"apk_path":...}` | jadx; falls back to apktool when jadx is absent |
| `dex_info` | `{"dex_path":".../jni_fixture.dex"}` | `ok`; optional `scan`/`api`/`era` |
| `dex_extract` | `{"apk_path":...,"output_dir":...}` | `ok` |
| `dex_convert` | `{"in_path":...,"output_path":".../out.dex"}` | `ok`; era-ambiguous writes are refused unless `allow_ambiguous` |
| `dex_split` | `{"dex_path":...,"output_dir":...}` | `ok` |
| `dex_assemble` | `{"smali_text":".class public ...","output_path":...}` | `ok` |
| `dex_patch` | `{"dex_path":...,"ops":[{"op":"rename",...}],"output_path":...}` | `ok`; in-place writes a `.bak` |
| `dex_patch` (APK) | `{"apk_path":...,"ops":[{"op":"return-constant","class":...,"method":...,"value":true}],"output_dir":...}` | `ok`; `changed` lists the dexes to `dex_swap`; try `dry_run` first |
| `dex_disassemble` | `{"apk_path":...,"class_name":"com.example.notes.Notes"}` | `ok`; paged smali |
| `dex_xrefs` | `{"apk_path":...,"class_name":"java.lang.Object","method":"<init>"}`; `{"apk_path":...,"reflections":true}` | `ok`; caller, opcode, offset; reflection `targets` and `calls` |
| `dex_strings` | `{"apk_path":...,"pattern":"http","usage":true}` | `ok` |
| `dex_validate` | `{"dex_path":...}` or `{"apk_path":...}` | `ok`; unknown refs/truncation reported; `header` and `map` objects |
| `dex_repair` | `{"dex_path":...}` (a copy with a wrong checksum) | `ok`; `changed` names checksum, `reads_back` true |
| `dex_coverage` | `{"dex_path":...}` or `{"apk_path":...}` | `ok`; present/missing counts, `without_code` rows |
| `dex_recover` | `{"dex_path":stripped,"restored_path":full}` | `ok`; `recovered_methods`, coverage 1.0 when all filled |
| `dex_merge` | `{"dex_paths":[...],"output_path":...}` | `ok`; duplicate classes refused |
| `dex_swap` | `{"apk_path":...,"dex_path":...,"output_apk":...}` | `ok`; pure Python, no jar |
| `dex_read_class_outline` | `{"dex_path":...,"class_name":"com.example.notes.JniBridge"}` | `ok` |
| `dex_read_pseudocode` | `{"apk_path":...,"class_name":"<real class>"}` | `ok`; a missing class is an honest error |
| `smali_patch` | `{"smali_dir":...,"class_name":...,"search":"...","replace":"..."}` | `ok`; rebuild after |
| `inject_gadget` | `{"apk_path":...,"output_apk":...,"abi":"arm64-v8a"}`, then `{"apk_path":"tests/fixtures/splitdemo.apks","output_dir":...}` | `ok`; needs a real gadget and a resolvable manifest class; the split run puts the gadget in `split_config.arm64_v8a.apk` (`gadget_storage.page_aligned`), adds INTERNET, and its `install` parts install together; launching blocks until Frida attaches to 127.0.0.1:27042 (forward it, then remove the forward) |
| `apk_sign` | `{"apk_path":...}`, then `{"apk_paths":[base, split]}` | `ok`; signer command + output; the set shares one certificate (`apksigner verify --print-certs`) |
| `apk_rebuild_sign` | `{"smali_dir":...}` | `ok` on an apktool tree |

## Native, Flutter, Hermes, Unity, JNI

| Tool | Representative call | Notes / expected gaps |
| --- | --- | --- |
| `native_strings` | `{"so_path":...,"interesting_only":true}` | `ok` |
| `native_exports` | `{"so_path":...}` | `ok` |
| `native_disasm` | `{"so_path":...,"target":"<export or 0x...>"}` | `ok`; radare2 |
| `elf_checksec` | `{"so_path":...}` | `ok`; canary/fortify read from dynamic symbol names |
| `asset_scan` | `{"apk_path":...}`, then `{"apk_path":...,"prefix":"assets/"}` | `ok`; `entries` with `type`, `entropy`, `compression`; `code_payloads`, `disguised`, `likely_encrypted_payload` match what `file` says about the extracted entries |
| `native_initializers` | `{"so_path":...}` or `{"apk_path":...,"abi":"arm64-v8a"}` | `ok`; `init_array`/`fini_array` entries with `target`, `via` (relative, absolute, file) and `symbol`; `-1`/`0` slots are `sentinel`; `jni.JNI_OnLoad.present` |
| `native_crypto_constants` | `{"so_path":...}` | `ok`, may be empty |
| `native_map_address` | `{"so_path":...,"address":"0x1ae0","address_kind":"va"}` | `ok` for file-backed bytes; a BSS/zero-fill VA answers `bss_zero_fill` |
| `native_patch_string` | same-length replacement + `output_path` | `ok`; expected text must exist in the file (every byte occurrence is replaced; `sites` is capped with `truncated`) |
| `native_patch_instructions` | exact `expected_hex` and an equal-size assembly block | `ok`; whole-instruction NOP padded; optional `thumb:true` selects Thumb at an even ARM32 address; unaligned/half-NOP writes refused |
| `so_xrefs` | `{"so_path":...,"address":"0x1ae0"}` | `ok`; scan-based; arm64 adds `adrp+ldr`/`adrp+str` refs and `page_loads` |
| `rop_gadgets` | `{"so_path":...,"depth":3}` | `ok` |
| `syscall_lookup` | `{"arch":"arm64","name":"openat"}` | `ok` |
| `native_detect_imports` | `{"apk_path":...}` or `{"so_path":...}` | `ok`; unreadable dynamic symbols land in `skipped_packed` |
| `native_svc_scan` | `{"so_path":".../arm64/lib.so"}` | `ok`, may be empty; arm64 only (`unsupported_arch` otherwise) |
| `jni_bindings` | `{"apk_path":...}` or `{"apk_path":...,"abis":["arm64-v8a"]}` | `ok`; needs pyelftools, and dexfile-cli 0.8.0+ or androguard |
| `mapping_lookup` | `{"mapping_path":...,"class_name":"a.b"}` | `ok`; `unmapped` is a fact |
| `flutter_version` | `{"so_path":".../libflutter.so"}` | `ok` on a Flutter app |
| `dart_snapshot_info` | `{"so_path":".../libapp.so"}` | `ok` |
| `blutter_extract` | `{"apk_path":"<flutter.apk>","output_dir":...}` | `ok`; Blutter needs the libapp+libflutter pair |
| `hermes_decode` | `{"apk_path":"<rn.apk>"}` | `ok`; hermes-decomp preferred, hermes-dec/hbctool fallback; optional `function` or `modules` targets hermes-decomp only |
| `il2cpp_dump` | `{"apk_path":"<unity.apk>","output_dir":...}` | `ok` only when the ABIs' libil2cpp.so is in the APK (split libs must be merged first) |

## Frida

| Tool | Representative call | Notes / expected gaps |
| --- | --- | --- |
| `frida_status` | `{}` | `ok`; `frida_server_responsive` true |
| `frida_server_push` | `{"abi":"arm64-v8a"}` | `ok` when a matching server exists; otherwise `missing_tool` with the release URL |
| `frida_server` | `{"action":"status","serial":"<serial>"}`, then `start`, a short `frida_run_script`, `stop`, `status` | `status` changes nothing; `start` `ok` with `frida_answers` true, the pid in `started` and `version_match`; `already_running` when a server listens; `stop` kills only that pid and removes only the forward it added (other forwards stay); final `status` shows `listening` false |
| `frida_spawn` | `{"package":"<pkg>","script":"console.log('x')","serial":"<serial>"}` | `ok` only on an attachable server; a jailed server honestly fails; a Java-array script (e.g. `Throwable.getStackTrace()` or `Java.array`) must leave the target alive |
| `frida_attach` | same, app already running | `ok` |
| `frida_inject` | `{"script":"send('x');"}` | `ok` after attach |
| `frida_read_output` | `{}` | `ok`; drains/queues |
| `frida_detach` | `{}` | `ok`; `unread_discarded` counts output that was never read |
| `frida_list_scripts`, `frida_get_script` | `{}` / `{"name":"ssl_pinning_universal"}` | `ok`; 17 scripts |
| `frida_run_script` (intents, WebView) | `{"package":"com.android.settings","script_name":"intent_monitor","serial":"<serial>"}`; `{"package":"com.termux","script_name":"webview_debug","serial":"<serial>"}`, then `su -c 'am start -n com.termux/.app.activities.HelpActivity'` (an app with no launcher activity, such as `com.android.htmlviewer`, fails with `unable to find a front-door activity`) | `intent` events (getIntent, startService, ...); `webview` `debugging` event with the `adb forward` line within a few seconds of spawn, and the socket in `/proc/net/unix`; `load` with `https://wiki.termux.com` once HelpActivity opens; after the printed forward, `/json` lists the page; the app stays up after detach (verified 2026-12-31, Termux 0.119.0-beta.3) |
| `frida_run_script` | `{"package":...,"script_name":"trace_class","config":{"CLASS_NAME":"android.app.Activity"},"serial":"<serial>"}` | `ok`; spawn path; `frida_read_output` then pages `trace_class` events and the app stays up |
| `frida_memdump` | `{"package":...,"max_range_mb":1,"output_dir":...}` | `ok`; 562 ranges on a real app |
| `frida_find_bytes` | `{"search_string":"something"}` | `ok`; empty matches are valid |
| `oracle` | `{"action":"record","class_name":"android.util.Base64","method":"encodeToString","params":"byte[],int","args":[{"$bytesHex":"68656c6c6f"},2]}` after `frida_attach` (group `runtime-extra`) | `ok`; baseline `aGVsbG8=`; replay with a patched `[0].$bytesHex` says `changed: true` |
| `java_inspect` | `{"action":"get","class_name":"java.lang.Integer","target_field":"MAX_VALUE"}` after `frida_attach` (group `runtime-extra`) | `ok`; value 2147483647; `set` on it is refused as final |
| `unpack_runtime` | `{"package":...,"wait_seconds":12}` (group `runtime-extra`) | `ok`; an unpacked app's dexes match its APK's `classes*.dex` by sha256, `carrier_count` 0 |
| `module_dump` | `{"package":...,"module":"libfoo.so"}` with the app running (group `runtime-extra`, root) | `ok`; `regions` with a `description` each, `elf_machine` matching `device_abi` for a native library; method `proc` reads `---p` regions too so `unreadable` is empty; `anonymous_elf` lists decrypted-code images |
| `so_reconstruct` | `{"manifest_path":...}` from `module_dump` | `ok`; `gaps` empty, `dynamic_symbols` equal to the on-disk library's count |
| `ssl_kill_switch` | `{"package":...}` | `ok` with the TrustManager message on a Java process (the server supplies the bridge); `error` `no_hook_installed` when nothing hooked |
| `objection_run` | `{"package":...,"command":"env"}` with the stealth endpoint set | `ok`; a jailed-device failure carries the endpoint remedy |

## Network

| Tool | Representative call | Notes / expected gaps |
| --- | --- | --- |
| `mitm_start` | `{"port":18080}`; `{"mode":"wireguard"}`; `{"mode":"transparent","package":...}` (device-extra, root); `{"port":18081,"ignore_hosts":[...],"modify_headers":["/~q/X-Test/1"]}` | `ok` with `listening` true; `port_in_use` when something holds the port; wireguard returns `wireguard.config`; transparent lists `transparent.rules`; an ignored host leaves no flow and a rewritten header shows in the flow |
| `mitm_read_flows` | `{}` after real traffic through the proxy | `ok`; empty before the first flow; `total_flows`/`filtered_flows`/`truncated` report when `max_flows` caps it |
| `mitm_export_har` | `{"output_path":".../flows.har"}` | `ok` after flows; binary bodies are base64 with `content.encoding: "base64"` |
| `mitm_replay` | `{"index":0,"edits":{"headers":{"X-Test":"2"},"query":{"id":"2"}}}` after a capture | `ok`; `replayed` shows the edited request and its response; `flow_not_found` for an index past the end |
| `mitm_stop` | `{}` | `ok`; after transparent mode `transparent_undone.removed` lists every rule and the reverse, and `iptables -S` on the device shows none left |
| `traffic_diagnose` | `{"serial":"<serial>"}` | `ok`; read-only, `next_steps` lists the fixes |
| `mitm_install_ca` | `{"module_dir":"/data/adb/modules/mitm-ca-system"}` | `ok` when the module exists; cert-only PEM |
| `proxypin_status` | `{"serial":"<serial>"}` | `ok`; `mcp_up:false` is honest when the app's MCP toggle is off |
| `proxypin_connect` | `{"start_app":false}` | `ok` only with the app's MCP endpoint up |
| `proxypin_tools` | `{"start_app":false}` | `ok` only when connected |
| `proxypin_call` | `{"tool":"get_proxy_status","start_app":false}` | `ok` only when connected |
