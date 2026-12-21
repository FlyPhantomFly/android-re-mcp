# Live tool matrix

Every tool in `TOOL_SCHEMAS` at the time of writing (104; `install_tool` is
hidden without `ANDROID_RE_MCP_ALLOW_INSTALL=1`). The "call" column is a
representative safe input, not the only valid one. Work by family: later calls
reuse earlier artifacts.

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
| `adb_install` | a **valid signed** APK (a resource-only APK fails `INSTALL_PARSE_FAILED`) | `ok`; uninstall after |
| `adb_logcat_start`, `adb_logcat_read`, `adb_logcat_stop` | no filter, 5 lines | `ok` three times |
| `adb_ui_dump` | `{}` | `ok` with a `report` (one line per element), `element_count`, `package` |
| `ui_tap` | `{"x":1,"y":1,"serial":"<serial>"}` | `ok` (pick a harmless coordinate; an input tap is real) |
| `ui_swipe` | `{"x1":2,"y1":2,"x2":2,"y2":2,"duration_ms":100,"serial":"<serial>"}` | `ok` |
| `ui_text` | `{"text":"armcp"}` | `ok` only meaningful with an editable field focused |
| `ui_key` | `{"key":"KEYCODE_HOME"}` | `ok` (leaves the app; relaunch after) |
| `ui_tap_text` | `{"text":"<label seen in adb_ui_dump>","serial":"<serial>"}` | `ok` with x/y/bounds; error when no exact match |
| `ui_tap_id` | `{"resource_id":"<id seen in adb_ui_dump>","serial":"<serial>"}` | `ok` with x/y/bounds; error when no exact match |
| `ui_wait_for` | `{"text":"<label seen in adb_ui_dump>","timeout_s":5,"serial":"<serial>"}` | `ok` with element; error on timeout |
| `ui_tap_selector` | `{"text":"<label>","dry_run":true,"serial":"<serial>"}` | `ok` with `matches`; without `dry_run` a unique match is tapped, several are `ui_element_ambiguous` |
| `ui_wait_idle` | `{"timeout_s":10,"serial":"<serial>"}` | `ok` with `similarity` and `checks`; `timeout_idle` on an animated screen (lower `match_percentage`) |
| `ui_scroll_to` | `{"text":"<label below the fold>","direction":"down","serial":"<serial>"}` | `ok` with `scrolls`; `container_exhausted` when the list ends first |
| `ui_text` (clear) | `{"text":"","clear":true,"serial":"<serial>"}` with a filled field focused | `ok`, `cleared_via` `ctrl_a`; the field is empty |
| `adb_app_foreground` | `{"serial":"<serial>"}` | `ok` with `package` and `activity` |
| `adb_app_launch` / `adb_app_stop` | `{"package":"com.android.settings","serial":"<serial>"}` | `ok`; check with `adb_app_foreground` |
| `adb_send_intent` | `{"type":"activity","action":"android.intent.action.VIEW","data":"https://example.com","serial":"<serial>"}` | `ok`; the browser opens |
| `adb_shell_start` / `adb_shell_output` / `adb_shell_kill` | `{"command":"logcat -v brief"}`, then output with `wait_seconds` 2, then kill | `ok`; output pages; no `process_id` lists the jobs |
| `adb_transport` | `{"action":"mdns"}` | `ok`; a no-op while a device is attached (do not run `to_wifi` without the user's say-so: it drops USB) |
| `scrcpy_screenshot` | `{"output_path":".../screen.png"}` | `ok`, PNG exists |
| `scrcpy_start` | `{"no_display":true,"max_fps":1}` | starts a process; stop it yourself |
| `check_tools` | `{}` | inventory; `degraded` only for optional/absent entries |
| `install_tool` | `{"tool_name":"smali"}` | refused by default (off unless `ANDROID_RE_MCP_ALLOW_INSTALL=1`) |
| `memory_write` / `memory_read` | a package name + text | `ok`; bytes_written is UTF-8 |
| `objection_run` | `{"package":"<pkg>","command":"env"}` with `ANDROID_RE_MCP_FRIDA_ENDPOINT=127.0.0.1:31337` on a stealth-only device | `ok` when the endpoint is reachable; a jailed-device failure carries the endpoint remedy |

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
| `manifest_parse` | `{"apk_path":...,"categorize_permissions":true}` | `ok` |
| `resource_table_list` | `{"apk_path":...,"limit":10}` | `ok` (assembled apps with a real `resources.arsc`) |
| `resource_read` | `{"apk_path":...,"ids":["string/app_name"]}` | `ok` |
| `resource_xref` | `{"apk_path":...,"resource_id":"string/app_name","smali_dir":...}` | `ok` after `apk_decompile` |
| `search_strings` | `{"path":...,"pattern":"token"}` | `ok`; ripgrep |
| `analyze_code` | `{"apk_path":...}` | `ok`; androguard xrefs |
| `find_crypto_usage` | `{"apk_path":...}` | `ok`; can be slow on large DEX |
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
| `dex_xrefs` | `{"apk_path":...,"class_name":"java.lang.Object","method":"<init>"}` | `ok`; caller, opcode, offset |
| `dex_strings` | `{"apk_path":...,"pattern":"http","usage":true}` | `ok` |
| `dex_validate` | `{"dex_path":...}` or `{"apk_path":...}` | `ok`; unknown refs/truncation reported |
| `dex_merge` | `{"dex_paths":[...],"output_path":...}` | `ok`; duplicate classes refused |
| `dex_swap` | `{"apk_path":...,"dex_path":...,"output_apk":...}` | `ok`; pure Python, no jar |
| `dex_read_class_outline` | `{"dex_path":...,"class_name":"com.example.notes.JniBridge"}` | `ok` |
| `dex_read_pseudocode` | `{"apk_path":...,"class_name":"<real class>"}` | `ok`; a missing class is an honest error |
| `smali_patch` | `{"smali_dir":...,"class_name":...,"search":"...","replace":"..."}` | `ok`; rebuild after |
| `inject_gadget` | `{"apk_path":...,"output_apk":...,"abi":"arm64-v8a"}` | `ok`; needs a real gadget and a resolvable manifest class |
| `apk_sign` | `{"apk_path":...}` | `ok`; signer command + output |
| `apk_rebuild_sign` | `{"smali_dir":...}` | `ok` on an apktool tree |

## Native, Flutter, Hermes, Unity, JNI

| Tool | Representative call | Notes / expected gaps |
| --- | --- | --- |
| `native_strings` | `{"so_path":...,"interesting_only":true}` | `ok` |
| `native_exports` | `{"so_path":...}` | `ok` |
| `native_disasm` | `{"so_path":...,"target":"<export or 0x...>"}` | `ok`; radare2 |
| `elf_checksec` | `{"so_path":...}` | `ok` |
| `native_crypto_constants` | `{"so_path":...}` | `ok`, may be empty |
| `native_map_address` | `{"so_path":...,"address":"0x1ae0","address_kind":"va"}` | `ok` |
| `native_patch_string` | same-length replacement + `output_path` | `ok`; expected text must exist |
| `native_patch_instructions` | exact `expected_hex` and an equal-size assembly block | `ok`; shorter only, NOP padded |
| `so_xrefs` | `{"so_path":...,"address":"0x1ae0"}` | `ok`; scan-based |
| `rop_gadgets` | `{"so_path":...,"depth":3}` | `ok` |
| `syscall_lookup` | `{"arch":"arm64","name":"openat"}` | `ok` |
| `jni_bindings` | `{"apk_path":...}` or `{"apk_path":...,"abis":["arm64-v8a"]}` | `ok`; needs androguard + pyelftools |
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
| `frida_spawn` | `{"package":"<pkg>","script":"console.log('x')"}` | `ok` only on an attachable server; a jailed server honestly fails |
| `frida_attach` | same, app already running | `ok` |
| `frida_inject` | `{"script":"send('x');"}` | `ok` after attach |
| `frida_read_output` | `{}` | `ok`; drains/queues |
| `frida_detach` | `{}` | `ok` |
| `frida_list_scripts`, `frida_get_script` | `{}` / `{"name":"ssl_pinning_universal"}` | `ok` |
| `frida_run_script` | `{"package":...,"script_name":"ssl_pinning_universal"}` | `ok`; spawn path |
| `frida_memdump` | `{"package":...,"max_range_mb":1,"output_dir":...}` | `ok`; 562 ranges on a real app |
| `frida_find_bytes` | `{"search_string":"something"}` | `ok`; empty matches are valid |
| `frida_spawn_hluda` | `{"package":...}` | `ok` only when a locally built hluda server answers on 27043; StrongR-Frida has no published 17.x binaries, so the result says the hluda-level bypass is NOT active and falls back to the stealth default |
| `ssl_kill_switch` | `{"package":...}` | `ok`; note is native-only when frida 17 has no Java bridge |
| `objection_run` | `{"package":...,"command":"env"}` with the stealth endpoint set | `ok`; a jailed-device failure carries the endpoint remedy |

## Network

| Tool | Representative call | Notes / expected gaps |
| --- | --- | --- |
| `mitm_start` | `{"port":18080}` | `ok`; capture path returned |
| `mitm_read_flows` | `{}` after real traffic through the proxy | `ok`; empty before the first flow |
| `mitm_export_har` | `{"output_path":".../flows.har"}` | `ok` after flows |
| `mitm_stop` | `{}` | `ok` |
| `mitm_install_ca` | `{"module_dir":"/data/adb/modules/mitm-ca-system"}` | `ok` when the module exists; cert-only PEM |
| `proxypin_status` | `{"serial":"<serial>"}` | `ok`; `mcp_up:false` is honest when the app's MCP toggle is off |
| `proxypin_connect` | `{"start_app":false}` | `ok` only with the app's MCP endpoint up |
| `proxypin_tools` | `{"start_app":false}` | `ok` only when connected |
| `proxypin_call` | `{"tool":"get_proxy_status","start_app":false}` | `ok` only when connected |
