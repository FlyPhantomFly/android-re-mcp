# Using android-re-mcp

This guide walks through a typical android-re-mcp session: installing the server and its tools, connecting a client, doing static analysis, using a device, and patching an app. The complete tool reference and all settings are in [TOOLS.md](TOOLS.md). For agent-focused routing rules, see [.agents/skills/android-re-mcp/SKILL.md](.agents/skills/android-re-mcp/SKILL.md).

## What you need

The server itself needs Python 3.11 or newer. Everything else depends on what you plan to do.

- Static APK work needs `apktool` and `jadx` for decompilation, `apktool` and Java for rebuilding, `uber-apk-signer` (installed by setup) and Java for signing, `apksigner` and `openssl` for signature details, and `aapt2` for resource table queries. The Python extras add `androguard`, `apkid`, `apkleaks`, and `quark-engine`.
- Native work uses `radare2`, `readelf`, `nm`, and `strings`, with optional `capstone` and `keystone-engine` extras for scanning and instruction patching. Flutter work can use Blutter. Unity IL2CPP work needs Il2CppDumper and a .NET 8 or newer runtime.
- Device work needs `adb`. Taking screenshots or mirroring with scrcpy is optional, and the annotated, cropped and scaled screenshots of the `device-extra` group need Pillow (the `ui` extra). Typing non-ASCII text with `ui_text` needs [ADBKeyboard](https://github.com/senzhk/ADBKeyBoard) ([APK](https://github.com/senzhk/ADBKeyBoard/releases/download/v2.5-dev/keyboardservice-debug.apk), Android 16 fix). Frida work needs a rooted test device, or an app repackaged with a Frida gadget, and the Frida Python package.
- Intercepting HTTPS needs `mitmproxy` and a rooted device. The ProxyPin bridge needs the [ProxyPin](https://github.com/wanghongenpin/proxypin) app installed on the phone (pinned build: [1.4.1 APK](https://github.com/wanghongenpin/proxypin/releases/download/v1.4.1/proxypin-android-1.4.1.apk)).

You do not need a phone to use the static tools. You do need a test device you are authorized to modify for anything involving Frida, installing apps, UI automation, or network interception.

## Install and check the toolchain

Install the package with the extras you want:

```bash
pip install "android-re-mcp[all]"
```

`[all]` adds Frida, androguard, apkid, apkleaks, mitmproxy, quark-engine, capstone, keystone-engine, and Pillow. You can install only the parts you need with `frida`, `static`, `network`, `analysis`, `native`, and `ui` (Pillow, for the annotated, cropped and scaled screenshots of the `device-extra` group). If Frida is already pinned in your environment, install the base package without the `frida` extra so the server does not replace it.

Next, download the pinned command-line tools. Preview the downloads and paths first if you want to see exactly what will happen:

```bash
android-re-mcp --setup --plan
```

Then run the setup:

```bash
android-re-mcp --setup
```

This installs apktool, jadx, uber-apk-signer, Il2CppDumper, dexfile-cli, and APKEditor into `~/tools`, and scrcpy on Windows. It prints the plan before applying it and verifies the pinned SHA-256 hashes. Setup does not install Java, a .NET runtime, adb, an Android SDK, or an emulator, so install those separately. On Linux and macOS, install adb, scrcpy, and radare2 with your package manager.

Once the server is connected to a client, ask it to run `check_tools`. It reports each dependency with its version and path, says which MCP tools use it, and gives an install hint when one is missing. The `install_tool` tool is not exposed by default. If you want the assistant to install missing tools over MCP, set `ANDROID_RE_MCP_ALLOW_INSTALL=1` before starting the server. Otherwise use the setup command or install the named file yourself.

## Connect a client

For Claude Code:

```bash
claude mcp add android-re -- android-re-mcp
```

For Codex CLI, add this to `~/.codex/config.toml` (or run `codex mcp add android-re -- /path/to/venv/bin/android-re-mcp`):

```toml
[mcp_servers.android-re]
command = "/path/to/venv/bin/android-re-mcp"
```

For opencode, add this to `~/.config/opencode/opencode.json`:

```json
{
  "mcp": {
    "android-re": {
      "type": "local",
      "command": ["/path/to/venv/bin/android-re-mcp"],
      "enabled": true
    }
  }
}
```

For Claude Desktop, add this to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "android-re": {
      "command": "/path/to/venv/bin/android-re-mcp"
    }
  }
}
```

Cursor (`.cursor/mcp.json` or `~/.cursor/mcp.json`), Windsurf/Devin Desktop (`~/.codeium/windsurf/mcp_config.json` or `~/.config/devin/mcp_config.json`), Cline (`cline_mcp_settings.json`) and Gemini CLI (`~/.gemini/settings.json`) use the same `mcpServers` JSON block as Claude Desktop.

For VS Code / Copilot Chat, add this to `.vscode/mcp.json` (the top-level key is `servers`, not `mcpServers`):

```json
{
  "servers": {
    "android-re": {
      "type": "stdio",
      "command": "/path/to/venv/bin/android-re-mcp"
    }
  }
}
```

Use the full path to the command when the server is in a virtual environment. Standard input/output (stdio) is the default transport and opens no network port. The server speaks every MCP protocol version from 2024-11-05 to 2026-07-28; the client picks one, so there is nothing to set. The optional server-sent events transport (`--transport sse`) listens on `127.0.0.1:8765` by default (`--port` changes it); binding another host with `--host` requires `ANDROID_RE_MCP_TOKEN`, which clients send as a bearer token. Once the token is set, every HTTP and WebSocket request must carry it.

## How a session is structured

The server is built around one Android target at a time. Start with a new APK or an existing app package, then use the tools that match the question. Most tools return JSON with a `status` field. Normal status values are `ok`, `error`, and `missing_tool`; a few tools add `warning`, `degraded`, or `manual_required` for specific situations. When a tool returns `error` or `missing_tool`, the MCP result is marked as an error and includes a machine-readable `reason` in its structured content.

The server keeps per-app notes. Before starting a new session on an app that may have been reviewed already, ask the assistant to call `memory_read` for the package. Save progress, findings, and dead ends with `memory_write` so the next session does not repeat the same work.

Every tool call passes through an argument guard before it runs. Pass absolute paths; a relative path resolves against the server's working directory, which is rarely what you want. Leading dashes, NUL bytes, protected home files, and writes into `/etc` are refused. When `ANDROID_RE_MCP_ALLOWED_DIRS` is set, host file arguments must stay inside those directories (except the `pem_path` of `mitm_install_ca` and `traffic_diagnose`). A refusal starts with `refused:` and carries the reason `guard_refused`; fix the request rather than working around the guard with a shell command.

The default tools cover a complete session, UI driving included. Some heavier extras are in opt-in groups and stay hidden until you turn them on: `ui` (taps by label, id or selector, waits, scroll-to), `device-extra` (heavier device tools, scrcpy mirroring and the hluda Frida spawn, which brings `ui` along), `vuln` (the vulnerability sweep) and `runtime-extra` (work on a running app: `oracle`, `java_inspect`, `unpack_runtime`, and `module_dump`/`so_reconstruct` to dump a loaded native library without Frida and rebuild it as an ELF). You do not need to edit anything to switch: tell the assistant what you are about to do, such as "turn on the UI extras", "I want the full device set", "run a vulnerability sweep", "turn everything on" or "turn the UI tools off again". It calls `tool_groups`, the tools appear or disappear at once, and the change lasts until the server stops. Ask it to keep the setting and it writes `groups` under `[tools]` in the config file (see Useful settings and files). If the new tools do not show up, reconnect the server in your client (`/mcp` in Claude Code).

Large list outputs are capped by default at 200 lines. The result keeps the full total, marks itself as truncated, and tells you how to narrow the query. You can change the cap with `ANDROID_RE_MCP_MAX_OUTPUT_LINES`; setting it to `0` turns capping off.

## A worked example

Say you have `/home/me/apks/shop.apk` and a rooted test phone. A session on it might go like this.

1. "Read the notes for com.example.shop, then give me a first look at /home/me/apks/shop.apk." The assistant calls `memory_read`, then `apk_analyze_full`. Read the stage list before the findings: a `degraded` result means part of the picture is missing.
2. "Which protection is it, and what should I expect?" `rasp_identify` names the product. Do this before attaching anything, because some products kill the app or flag the device on the first hook.
3. "Get frida-server running." `adb_devices` confirms the phone; after you put a matching frida-server binary in `~/tools` or `/opt/frida`, `frida_server_push` copies it over, and `frida_server` with `action: start` starts it as root, adds the `adb forward` and waits until Frida answers. `frida_server` with `action: stop` undoes exactly that at the end of the session.
4. "Bypass pinning and capture the login traffic." `mitm_start`, then `adb reverse tcp:8080 tcp:8080` and the device proxy, then `frida_run_script` with `ssl_pinning_universal`. Log in on the phone and ask for `mitm_read_flows` filtered to the login host.
5. If the app closes on spawn, ask for the `stuck` prompt. If it detects Frida itself, `frida_spawn_hluda` (in the `device-extra` group) can use a locally built StrongR-Frida server on port 27043 (see Frida and runtime hooks); otherwise it falls back and reports that the hluda bypass is not active.
6. "Find where the auth header is built." `apk_decompile_java` and `search_strings` find the class; `dex_read_pseudocode` with `method` shows just that method.
7. "Save what we found." `memory_write` stores the endpoints, the bypass that worked, the dead ends, and the device state (root, SELinux mode, Frida version, spawn or attach, app build), so the next session starts from there.

## A first pass over an APK

Start with the packaged tool that gives you an overview, then open up the parts that need attention.

- `apk_identify` checks for packers, obfuscators, compilers, and anti-tamper products using apkid.
- `apk_analyze_full` runs apkid, `apk_scan_secrets`, `manifest_parse`, and `quark_scan` in one call, then reports the framework guess, protection tier, top findings, and the status of each stage. If a stage that ran fails, the result is `degraded` and says which; missing optional tools are listed in `tool_statuses` without degrading the result.
- `manifest_parse` with `categorize_permissions: true` splits permissions into dangerous and normal, with reasons and a risk summary; `include_nsc: true` reads the network security config the manifest points at (cleartext, user CAs, pins); `include_surface: true` lists deep links (with the hosts a `@string` names resolved), custom permissions, `<queries>` and the attributes that widen exposure, such as `launchMode` with `taskAffinity`, `testOnly` and `sharedUserId`.
- `apk_read_signature` shows the signing scheme matrix when apksigner is available, along with signer digests and certificate details read from the META-INF certificate files. It reports facts about the signature; it is not a trust verdict.
- `zip_test` checks every zip entry, duplicate names, archive anomalies, fake encryption, and structural problems.
- `apk_build_check` is useful before rebuilding a decompiled app. It checks the manifest, resources, dex files, pending edits, and signing notes.

If the file is a split delivery such as `.apks`, `.xapk`, or `.apkm`, merge it first with `apk_merge_splits`. The merged APK is unsigned, so sign it with `apk_sign` before installing it. A merged APK can be analyzed without signing if you only need static results.

For secrets, run `apk_scan_secrets` and follow up with `search_strings` on the decompiled tree when you need to know where a match sits in the code. `find_urls` pulls URLs and hostnames from the dex string table and assets, and groups likely API and authentication endpoints. `android_api_extractor` extracts Retrofit annotations, URL constants, and OkHttp client fields from smali; `android_google_services` extracts Google and Firebase configuration from bundled files, `strings.xml`, or `resources.arsc`.

Quark rules are not bundled with the package. Run `freshquark` once to download the rule set, or pass a `rules_dir` to `quark_scan`.

## Reading code and resources

`apk_decompile` runs apktool and writes the resources, decoded manifest, and smali tree next to the APK in a `_apktool` folder. `apk_decompile_java` runs jadx and writes Java source to a `_jadx` folder.

If jadx is not installed, `apk_decompile_java` still returns success with `engine: "apktool (jadx unavailable)"` and a note explaining that the output is smali, not Java. Check the `engine` field when you need Java source so you do not mistake smali for decompiled Java.

For focused reading without decompiling an entire app:

- `dex_read_class_outline` shows a class's superclass, interfaces, fields, and method signatures straight from the dex file. It is useful when a decompiler disagrees with the bytecode.
- `dex_read_pseudocode` returns Java pseudocode for one class through a cached jadx run. Use `method` for a single method slice and `offset_lines` or `max_lines` for paging. If class names collide, pass `descriptor` to disambiguate.
- `search_strings` runs ripgrep over a decompiled folder, dump, or capture directory and returns JSON matches with the full total.
- `dex_disassemble` shows the smali of one class or method straight from the APK, with no apktool tree.
- `dex_xrefs` finds the code that uses a class, method, field, or exact string, across all dex files of the APK. `dex_strings` searches the strings and can name the methods that use them.
- `analyze_code` finds callers and callees for classes or methods. With dexfile-cli 0.8.0 or newer it takes seconds; without it androguard analyses the whole APK, which can be slow and memory heavy on large apps.
- `find_crypto_usage` lists javax.crypto and java.security call sites with the API used. It uses the same engine as `analyze_code`.
- `crypto_evidence` checks a claim like "this is HMAC-SHA256 with that key" against bytes you captured (for example with the `crypto_monitor` script): give it the input, output and key of each call and it says which algorithms match. Truncated or unpaired bytes come back `unavailable`, never as a mismatch, and a matching primitive never proves the final signature.

For R8 or ProGuard builds, get the build's `mapping.txt`. `mapping_lookup` resolves an obfuscated class, method, or field name back to its original name. You can also pass `mapping_path` to `dex_read_pseudocode` or `dex_read_class_outline` to attach a clearly marked mapping block while keeping the raw names in the code text.

`jni_bindings` links native Java method declarations in the dex files to JNI export candidates and JNINativeMethod table rows in bundled native libraries. Treat `matched` as candidate presence: it does not prove registration or execution. A partial scan reports unknown instead of unmatched.

Resources can be queried directly with `resource_table_list`, `resource_read`, and `resource_xref`. Use `resource_table_list` to find ids and names, `resource_read` to resolve concrete values and follow reference chains, and `resource_xref` to find where a resource id appears in smali and XML.

`apk_diff` compares two builds of the same app: identity and SDK levels, security flags, permissions, exported components, native library hashes, archive inventory, and optional secret deltas. Use `skip_secrets: true` when you do not need the slower secret comparison.

## Native libraries and non-Java frameworks

For native libraries:

- `native_strings` and `native_exports` work on a `.so` file or on all libraries in an APK for a chosen ABI.
- `native_disasm` disassembles a function or virtual address (VA) with radare2, bounded by `n_instructions`.
- `elf_checksec` reports PIE, NX, RELRO, stack canary, fortify, and RUNPATH.
- `so_xrefs` and `rop_gadgets` scan executable sections with capstone. They are explicitly limited: ARM32 is decoded in ARM mode only, and indirect references are not all followed.
- On arm64, `so_xrefs` follows an `adrp` through the next few instructions to the `add`, load or store that uses the page, so a table reached as `base + offset` is found; raise `scan_ahead` for scheduled or obfuscated code, and check `page_loads` before concluding that nothing references an address.
- `native_crypto_constants` finds known AES, hash, CRC, TEA, Base64, and Blowfish tables and reports file offsets and virtual addresses.
- `native_crypto_constants` with `variants: true` also tells a standard MD5, SHA-1, SHA-256 or AES from a perturbed one (a rewritten IV or round constants) and finds custom base64 alphabets.
- `syscall_lookup` maps syscall numbers to names for arm64 and x86_64.
- `native_detect_imports` lists which of an app's libraries import `ptrace`, `access`, the system-property readers or `dlopen`, the usual places to look for root, debugger and Frida checks.
- `native_svc_scan` finds the direct `svc #0` syscalls in an arm64 library, which bypass libc and GOT hooks, and names the syscall each one makes when it can.
- `native_map_address` converts between virtual addresses and file offsets using the ELF program headers.

To change a native string or instruction, use `native_patch_string` or `native_patch_instructions`. Both require a guard value such as `expected_text` or `expected_hex` so a stale offset does not patch the wrong bytes. `native_patch_string` replaces every exact byte occurrence of `expected_text` in the file (pick a distinctive string); `native_patch_instructions` enforces instruction alignment and whole-instruction NOP padding, and its optional `thumb` flag selects Thumb mode at an even ARM32 address. Patching an APK source requires an `output_path`; patching a loose `.so` writes a `.bak` file first.

For Flutter, start with `flutter_version` and `dart_snapshot_info`. `blutter_extract` runs Blutter to recover Dart symbols and object pools. For React Native, `hermes_decode` extracts and decodes a Hermes bytecode bundle, with optional `function` or `modules` selectors when using hermes-decomp. For Unity IL2CPP, `il2cpp_dump` produces `dump.cs` and `script.json` with Il2CppDumper.

## Device setup and UI control

Ask the assistant to call `adb_devices` first. Device tools accept an optional `serial` when more than one device is connected.

Common device tools:

- `adb_shell` runs one command on the device. The device's shell parses the string, so pipes, semicolons, and quotes work as they would in a device shell. Treat it as a full shell tool.
- `adb_shell_start` runs a long command (tcpdump, logcat variants, `top`) in the background and returns a `process_id`. Page its output with `adb_shell_output`, starting at `offset` 0 and continuing from `next_offset`; call `adb_shell_output` without a `process_id` to list the jobs, and stop one with `adb_shell_kill`. Jobs end at their timeout (30 minutes by default) or when the server stops.
- `adb_install` installs an APK with `install -r -t`.
- `adb_pull` and `adb_push` move files between host and device.
- `adb_logcat_start`, `adb_logcat_read`, and `adb_logcat_stop` capture logcat in the background. Use `filter` to narrow the capture (logcat flag tokens such as `-c` and `-f` are refused).
- `scrcpy_screenshot` captures a PNG using adb alone; mirroring with `scrcpy_start` is in the `device-extra` group.
- `adb_app_pull` copies an installed app off the phone, base APK and splits, into a folder named after its version; `merge: true` also builds one unsigned APK from them for `apk_decompile`.
- `adb_app_data` copies an app's private data folder off the phone (root, or run-as for a debuggable app) and summarizes its shared preferences and SQLite databases; the copy is readable only by you.
- `content_query` (in the `vuln` group) reads a content provider, so you can test whether an exported provider gives data away; it runs as the adb shell user, which can read more than another app could.
- `adb_crash_log` lists recent crashes from the crash buffer, dropbox and, with root, tombstones; each Java `Caused by:` comes separately in `causes`, and the last one is usually the root cause; pass the build's `mapping.txt` as `mapping_path` to turn obfuscated Java frames back into class, method and line; native tombstone frames also carry `frames_detail` with hex `pc` and `pc_candidates` (raw first, then ARM64 PAC/TBI-stripped candidates) for symbol lookup.
- `adb_app_launch`, `adb_app_stop`, `adb_app_clear`, and `adb_app_foreground` start an app by package, force-stop it, wipe its data, and report what is on screen. `adb_app_launch` can set a per-app `locale` first.
- `adb_send_intent` sends an activity, broadcast, or service intent with typed extras and named flags. To open a URL or deep link, send `type` activity, `action` `android.intent.action.VIEW`, and the URI as `data`.
- `adb_transport` connects or disconnects a wireless device by address, connects the peers wireless debugging advertises (`mdns`), and switches a USB device to Wi-Fi and back (`to_wifi`, `to_usb`).

For UI work, call `adb_ui_dump` to get the current screen as a compact report, one line per element, then act with `ui_tap` at coordinates from the dump, `ui_swipe`, `ui_text` and `ui_key`. These five are always available. A one-shot UI dump takes about two seconds on a current phone, so check the screen with a fresh dump after each action rather than assuming it worked.

The `ui` group adds conveniences on top: `ui_tap_text` or `ui_tap_id` tap an element by label or resource id, `ui_tap_selector` taps the one element that matches a combination of text, description, resource id, and class (it refuses an ambiguous match, and `dry_run` lists the matches with their fields without tapping), `ui_scroll_to` scrolls a list until a target appears, `ui_wait_for` polls until an element appears and `ui_wait_idle` until the screen stops changing; both take `timeout_s` as a hard deadline.

The `device-extra` group goes further: gestures (`ui_scroll`, `ui_long_press`, `ui_double_tap`, `ui_drag`), `adb_open_uri`, `adb_apps`, the notification shade, hiding the keyboard, waking or sleeping the screen, `ui_batch` for several UI steps in one call, paged or JSON dumps and a WebView-collapsed dump (`collapse_web`), numbered annotated screenshots, element crops and scaled JPEG screenshots (these need Pillow), `ui_node_action` and `ui_node_info` for accessibility actions on one node, `ui_find`, and separate transport tools. `collapse_web` and the node tools need the resident service below.

If you want faster UI dumps, enable the resident UI Automator service with `[ui] resident_service = true` in the config file or `ANDROID_RE_MCP_UI_RESIDENT_SERVICE=1`. Warm dumps take tens of milliseconds instead of about two seconds. Any failure falls back to the one-shot dump. The service is off by default.

`ui_text` types into the focused field. A newline types Enter and a tab types Tab, and accented letters a dead key can compose (é, ñ, ü) type without help. Other non-ASCII text needs [ADBKeyboard](https://github.com/senzhk/ADBKeyBoard) ([APK](https://github.com/senzhk/ADBKeyBoard/releases/download/v2.5-dev/keyboardservice-debug.apk), Android 16 fix), which the tool enables and switches back from if it is installed; without it, the tool tries a clipboard-paste fallback only where the device supports the needed command, and otherwise returns `non_ascii_no_fallback` with a remedy. `clear: true` empties the field first, and `text: ""` with `clear: true` only clears it.

## Frida and runtime hooks

The Frida tools are stealth-first. They try the server at `127.0.0.1:31337` first and fall back to normal USB discovery on port 27042 when it is not answering. `frida_status` is a cheap check of server state and the current session.

To get a server onto a test device, call `frida_server_push`. Setup does not download frida-server: put the release binary for the device ABI and your installed frida-tools version in `~/tools` or `/opt/frida` first (a saved `.xz` is decompressed automatically). The tool pushes it under a stealth name and returns a root start command for port 31337 plus the `adb forward` line. Pushing does not start the server: `frida_server` does (`action: start`), checks the server's version against host frida, and remembers the pid and forward it added so `action: stop` removes only those; `action: status` shows what is running without changing it.

For a normal session:

- `frida_spawn` starts an app with Frida and optionally loads a script and posts a config object after the script loads.
- `frida_attach` attaches to an already running process.
- `frida_inject` loads another script into the current session.
- `frida_read_output` drains script messages in bounded chunks.
- `frida_detach` ends the session.

`objection_run` runs a single objection command against a package if you prefer objection's helpers.

`frida_list_scripts` shows the built-in scripts and their categories. `frida_get_script` prints a script's source. `frida_run_script` spawns an app and injects a named script in one call. The shipped scripts cover SSL pinning, root detection bypass, Frida detection bypass, crypto monitoring, memory scanning, method tracing, class tracing, storage monitoring, network monitoring, dex dumping, intents sent and received (`intent_monitor`), WebView remote debugging for chrome://inspect (`webview_debug`), native library loads as they happen (`module_watch`), an observe-only probe of debugger, root, signature and fingerprint calls (`detect_probe`), pointer-chain reads from module+offset (`ptr_walk`, one walk per `frida_inject` config), and what native code reads and writes in Java fields through JNI and which natives it registers, with the caller's module and offset (`jni_watch`). All accept a config object posted as `{"type": "config", ...}` after load. You can put your own scripts in `~/.local/share/android-re-mcp/frida_scripts` using a catalogue filename; your file overrides the shipped one.

For memory work:

- `frida_memdump` writes read-write memory regions to disk with bounds on range size and total dump size.
- `frida_find_bytes` searches process memory by text or hex pattern and returns addresses.
- `memory_scan` is the built-in script for searching memory from inside a session.

If a target detects the standard Frida server, `frida_spawn_hluda` (turn on the `device-extra` group) tries a renamed StrongR-Frida server on `127.0.0.1:27043` (forward the port with `adb forward tcp:27043 tcp:27043`). StrongR-Frida publishes binaries only through 16.1.11; its 17.x tags are source-only, so a Frida 17 client needs a locally built server. When no hluda server is running, the tool says the hluda bypass is not active and falls back to the default stealth-first device.

Record the device state with every dynamic capture: root state, SELinux mode, Frida version, whether you spawned or attached, and the app build you used. `adb_shell` can read `id`, `getenforce`, and Android version properties when you need them.

## RASP and anti-tampering

If the target may use a commercial protection product, run `rasp_identify` before attaching anything. It fingerprints Guardsquare, Arxan, Promon, Zimperium, and custom protections from APK entries, apkid, and the native library inventory, and reads packer and RASP loader stub classes (Tencent Legu, NetEase Yidun, Alibaba Mobisec, KiwiSec, AppSealing) from the primary DEX, which catches a packer whose native library has been renamed or stripped and needs no apkid.

When a target blocks a hook or refuses to start under instrumentation, use `rasp_bypass` to get a script recipe for the detected vendor and protection category, and follow the escalation ladders in the `knowledge://bypass-playbooks` resource. The `bypass-ssl`, `bypass-root`, and `bypass-frida` prompts walk through the standard escalation steps. The `stuck` prompt covers what to try when a bypass attempt fails. The `knowledge://detection-patterns` resource lists common checks and counters.

## Network capture

The network tools start mitmproxy on the host and read its capture file.

1. Call `mitm_start` with a port (default 8080). It binds to 127.0.0.1 and writes a `.mitm` capture file.
2. Run `adb reverse tcp:8080 tcp:8080` on the host and set the device's HTTP proxy to `127.0.0.1:8080`.
3. If nothing shows up, call `traffic_diagnose`. It checks the device proxy, the reverse, the host listener, the CA in the system store and any VPN, and says what to fix. It changes nothing.
4. Use the app, then call `mitm_read_flows` to read structured flows. Use `filter_url`, `filter_method`, and `max_flows` to narrow large captures; `filtered_flows`/`total_flows` say when the cap cut the list.
5. Call `mitm_export_har` if you want a HAR for Chrome DevTools or Burp (binary bodies are base64-encoded with `content.encoding: "base64"` and exact byte size). Call `mitm_stop` when finished and note the capture path it reports.

Plain HTTP works as soon as the proxy is set. HTTPS needs the mitmproxy CA trusted by the app as a system CA. `mitm_start` creates the CA in `~/.mitmproxy` under the server's HOME. On a rooted KernelSU device with the system CA module installed, `mitm_install_ca` stages the PEM file into the module and verifies its hash. It refuses a missing module, an unparseable PEM file, and private key paths. Without `reboot: true` it reports `reboot_required`; with `reboot: true` it reboots, waits for boot, and verifies the merged store. See the HTTPS interception steps in [TOOLS.md](TOOLS.md#network-8) for the module setup. Certificate pinning in the app still needs `ssl_kill_switch` or a pinning bypass script.

### Proxy-unaware apps

Flutter and Cronet apps ignore the device proxy, so regular mode sees nothing from them. Two ways round it:

- `mitm_start` with `mode: "wireguard"` returns a client config; import it into the WireGuard app on the phone. The phone must reach the host over UDP (same Wi-Fi or USB tethering). Every app then goes through mitmproxy.
- `mitm_start` with `mode: "transparent"` and `package` (device-extra group, root) redirects only that app with iptables over `adb reverse`, and `mitm_stop` removes the rules. It also drops the app's QUIC and IPv6 so it falls back to TCP over IPv4.

Either way, a Flutter app still checks certificates inside its own BoringSSL copy: run the pinning bypass for it too. `ignore_hosts` lets hosts you cannot bypass pass through untouched, and `mitm_replay` resends a captured request with edits.

On-device capture is available through [ProxyPin](https://github.com/wanghongenpin/proxypin) if the app is installed. `proxypin_connect` reaches its built-in MCP server through an adb forward, starting the app if needed. `proxypin_status` checks the endpoint and app state, `proxypin_tools` lists its live tools, and `proxypin_call` invokes one with a validated arguments object. The pinned build is ProxyPin 1.4.1 ([release](https://github.com/wanghongenpin/proxypin/releases/tag/v1.4.1), [APK](https://github.com/wanghongenpin/proxypin/releases/download/v1.4.1/proxypin-android-1.4.1.apk)). A running copy with a different version is reported as a pin mismatch.

## Patching, rebuilding, and installing

Static edits and device installation are separate steps. Check the output of each before moving on.

For smali edits:

1. Run `apk_decompile` to get the apktool tree.
2. Edit with `smali_patch`. It replaces literal text or a regex in one class and keeps a `.bak` file. Use `method_name` to narrow a replacement to one method.
3. Run `apk_build_check` before building to catch manifest, resource, dex, and pending-edit problems.
4. Run `apk_rebuild_sign` to rebuild and sign with your configured keystore or the debug keystore.
5. Install with `adb_install` when the device is ready for it.

For edits inside an existing dex, use the dex-only path instead of rebuilding resources:

1. `dex_extract` pulls the dex files from the APK.
2. `dex_patch` applies edits such as `replace-const-string`, `rename`, `retarget-invoke`, `flip-flags`, or `replace-method-body`. With dexfile-cli 0.8.0 or newer it also has `return-constant`, `add-method`, `add-class`, and `delete-class`, takes the whole APK (`apk_path`), and can report without writing (`dry_run`). It keeps a `.bak` on the first in-place write and reports per-op matched counts. `dex_assemble` builds a dex from smali when you need a replacement class; `dex_split` and `dex_merge` handle sharding and merging; `dex_convert` handles dex version and container conversion; `dex_validate` runs dex-level diagnostics.
3. `dex_swap` puts the patched dex back into an APK copy. Other entries stay byte identical.
4. Sign the result with `apk_sign`, then install it with `adb_install`.

`apk_sign` reads keystore settings from `[signing]` in `~/.config/android-re-mcp/config.toml`. If you do not configure a keystore, it uses the debug keystore. `inject_gadget` combines decompilation, copying a Frida gadget for a chosen ABI, writing the gadget config, patching the library load into the app's entry point, rebuilding, and signing. It reports `signed: true` only when the signer produced exactly one existing output.

To patch a split app (one Play installed as `base.apk` plus `split_config.*.apk`):

1. `adb_app_pull` copies every part of the installed app into one directory.
2. Patch the base: decompile and rebuild it as above, or give the whole directory to `inject_gadget`, which puts the gadget into the matching `split_config.<abi>.apk`, the library load into the base, and signs every part into `output_dir`.
3. `apk_sign` with `apk_paths` signs the parts you patched by hand together with the untouched ones: every part of a split app must carry the same signer.
4. The installed copy is signed with the store's key, so remove it first: `adb_uninstall` (in the `device-extra` group; `keep_data` keeps its data, which only a copy with the original signer can use).
5. `adb_install` with `apk_paths` installs the base and its splits in one `install-multiple`. `INSTALL_FAILED_MISSING_SPLIT` means a part is missing; `INSTALL_FAILED_UPDATE_INCOMPATIBLE` means the old copy is still there.

`zip_update` changes individual APK entries with add, replace, patch, rename, and delete operations. `patch` replaces equal-length bytes at `byte_offset`, guarded by `expected_hex`; a top-level `expected_sha256` aborts unless the input archive still matches. `zip_extract` extracts named entries to explicit paths and refuses path traversal.

For native patches, see `native_patch_string` and `native_patch_instructions` in the native section above.

Before installing, run `zip_test` on the archive, `apk_read_signature` on the signature, and `dex_validate` on any patched dex.

## Knowledge packs and prompts

The server exposes ten knowledge resources that your client can read by URI:

- `knowledge://detection-patterns` covers root, Frida, emulator, and integrity detection checks and their counters.
- `knowledge://bypass-playbooks` contains escalation ladders for SSL pinning, root detection, Frida detection, and RASP products.
- `knowledge://framework-fingerprints` explains how to identify React Native, Flutter, Unity, and Xamarin from APK files.
- `knowledge://crypto-patterns` lists hardcoded keys, weak IVs, and insecure cipher patterns with search expressions.
- `knowledge://common-mistakes` collects traps that show up on Android assessments.
- `knowledge://vuln-sweep` is an OWASP MAS checklist: MASVS controls, MASWE weaknesses and MASTG tests mapped to the tools that check them.
- `knowledge://evidence-hygiene` lists the reasoning mistakes that turn a correct observation into a wrong conclusion, and how to label verified, inferred and disproven findings.
- `knowledge://unpacking` walks a packed app from `rasp_identify` through `unpack_runtime`, `dex_repair`, `dex_coverage` and `dex_recover`, and native loaders through `module_dump` and `so_reconstruct`, with worked cases.
- `knowledge://native-re` covers native libraries: inventory, JNI links, detection imports and direct syscalls, crypto constants, xrefs, disassembly and runtime confirmation.
- `knowledge://repackaging` covers patching, re-signing and installing a modified build, split deliveries, and the signature and installer checks a re-signed app runs.

Eleven guided prompts wrap the same material: `master-workflow`, `first-look`, `vuln-sweep`, `rasp-assess`, `bypass-ssl`, `bypass-root`, `bypass-frida` (with an anti-debug section), `stuck`, `unpacking`, `native-re` and `repackaging`. Each takes two optional arguments, `apk_path` and `package`, which fill the pack's placeholders or head it with a target line. If your client has a prompt picker, these show up there. You can also ask the assistant to read the relevant resource or prompt by name when you start work on an unfamiliar target.

## Useful settings and files

Data written by the server lives in `~/.local/share/android-re-mcp`. Set `ANDROID_RE_MCP_HOME` to move it. The directory is created with owner-only permissions. Per-target notes and captures live inside it. Logs written on the server's behalf go in `logs/` inside that folder unless `ANDROID_RE_MCP_LOG_DIR` points elsewhere.

User settings live in `~/.config/android-re-mcp/config.toml`, or the path in `ANDROID_RE_MCP_CONFIG`. Sections include `[signing]` for keystore paths and passwords, `[frida]` for an endpoint override, `[proxypin]` for its port and token, `[ui]` for the resident UI service and the optional caution line on screen text, and `[tools]` for the opt-in tool `groups` to keep on. Signing passwords and the ProxyPin token in that file are plain text; keep it readable only by your user. The server warns at startup if the file is group or world readable and holds one of those secrets.

Downloaded tools live in `~/tools` by default. Set `ANDROID_RE_MCP_TOOLS_DIR` to use another folder. The server adds common tool subfolders to its PATH lookup.

The most useful environment settings during a session are:

- `ANDROID_RE_MCP_ALLOWED_DIRS`: folders separated by `:` (`;` on Windows) that host file arguments must stay inside. It is empty by default. Set it to the folders you actually use. The `pem_path` of `mitm_install_ca` and `traffic_diagnose` is exempt so the mitmproxy CA under `~/.mitmproxy` works, but it still cannot point at protected home files.
- `ANDROID_RE_MCP_DISABLE_TOOLS`: comma-separated tool names to hide and disable, for example `adb_shell,adb_push,adb_pull`. Every listed tool costs context on every turn (about 20,300 tokens for the default list, counted with tiktoken; Claude usually counts more), so hiding tools you never use, such as the DEX surgery or ProxyPin tools, also saves tokens. `scripts/count_tool_tokens.py` shows the cost per tool.
- `ANDROID_RE_MCP_TOOL_GROUPS`: comma-separated opt-in tool groups to switch on, or `all` (the config file's `[tools] groups` does the same, and this variable wins over it). Tools in a group that is off are not listed and cost no context. The groups are `ui` (the `ui_tap_*` selector taps, `ui_wait_for`, `ui_wait_idle` and `ui_scroll_to`; `adb_ui_dump`, `ui_tap`, `ui_swipe`, `ui_text` and `ui_key` stay in the default set), `vuln` (the OWASP MAS sweep, the findings tools, `runtime_monitor` and `content_query`), `runtime-extra` (`oracle`, `java_inspect`, `unpack_runtime`, `module_dump` and `so_reconstruct`) and `device-extra` (scroll, long press, double tap, drag, open a URI, list apps, open the notification shade, hide the keyboard, wake or sleep, `ui_batch`, paged, JSON and WebView-collapsed dumps, annotated or element screenshots and screenshot scaling, which need Pillow, `ui_node_action`/`ui_node_info` through the resident UI service, `ui_find`, the separate transport tools, `scrcpy_start` and `frida_spawn_hluda`; it brings `ui` along). `tool_groups` switches them for the current session without a restart.
- `ANDROID_RE_MCP_MAX_OUTPUT_LINES`: per-call line cap for heavy list output (default 200; 0 disables).
- `ANDROID_RE_MCP_MAX_FILE_MB` and `ANDROID_RE_MCP_MAX_ENTRY_MB`: input file and zip entry size limits used by the zip and scan tools.
- `ANDROID_RE_MCP_FRIDA_ENDPOINT`: force Frida tools to a specific endpoint such as `127.0.0.1:31337` instead of automatic discovery.
- `ANDROID_RE_MCP_UI_RESIDENT_SERVICE`: set to `1` to use the resident UI Automator service.
- `ANDROID_RE_MCP_UI_UNTRUSTED_WARNING`: set to `1` to prefix screen-text reports with a note that the text comes from an untrusted app.
- `ANDROID_RE_MCP_MAX_SHELL_READ_KIB`: how much one `adb_shell_output` read returns, in KiB (default 64).
- `ANDROID_RE_MCP_ALLOW_INSTALL`: set to `1` to expose the `install_tool` MCP tool.

## When something is missing or fails

If a tool returns `missing_tool`, run `check_tools` to see the full inventory. Its `used_by` list usually shows which capability needs the missing piece. Fix the named tool with `android-re-mcp --setup`, preview the download plan with `android-re-mcp --setup --plan`, or install the file yourself. Do not repeat the same failing call without changing what is missing.

If a tool you expect is not listed, or a call is refused because its group is off, ask the assistant to turn that group on (it calls `tool_groups`), or call `tool_groups` with no arguments to see which groups exist and which are on.

If a call is refused by the guard, read the message. It names the bad argument, such as a path outside `ANDROID_RE_MCP_ALLOWED_DIRS`, a protected home file, a symbol with disallowed characters, or a path that starts with a dash. Fix the argument. Do not route around the guard with `adb_shell` unless you genuinely need a shell command and say so.

If no device is found, call `adb_devices` first. A wireless device has to be paired once with `adb pair`; after that `adb_transport` with `connect` (or `mdns`) attaches it. Check the cable, the USB debugging prompt on the phone, or the serial if more than one device is attached. Traffic capture also needs the `adb reverse` forward and the device proxy setting; recreate the forward after a reboot and verify the proxy still points at `127.0.0.1:8080`.

If a client times out during a long operation, the server may still be working. Full jadx decompiles, dex surgery, APKEditor merges, and CA reboots can take minutes. Check the output folder or capture file before repeating the call, and raise the client timeout for long jobs. For a Frida failure, call `frida_status`, check that the server was actually started, and check whether the target detected the server. `frida_memdump` and `frida_find_bytes` need an active session.

If `mitm_start` answers `port_in_use`, stop the old proxy with `mitm_stop` or pick another port. If mitmdump exits at startup, the error includes the end of its log. For ProxyPin, an error names the device-side port owner (or why the endpoint is unreachable), so choose another port or start the app. Do not kill processes you do not recognize.

## Safety habits

- Keep `ANDROID_RE_MCP_ALLOWED_DIRS` set to the folders you use for APKs and analysis output.
- Configure your client to ask for approval before tools that change the device, including `adb_shell`, `adb_shell_start`, `adb_install`, `adb_send_intent`, `adb_app_clear`, `adb_transport`, `frida_spawn`, `mitm_*`, signing tools, UI taps, and `reboot: true` on `mitm_install_ca`. Tools carry MCP read-only and destructive hints, so a client that auto-approves read-only tools still asks for these.
- `ui_tap`, `ui_swipe`, `ui_text`, `ui_key`, `ui_tap_*`, and the `device-extra` gestures, `ui_batch` and `ui_node_action` act on a real screen. `ui_text` can switch the device keyboard to [ADBKeyboard](https://github.com/senzhk/ADBKeyBoard) and back, and its clipboard fallback overwrites the clipboard.
- `mitm_start` binds to loopback only. Keep the bearer token set if you use SSE on a shared host.
- Installed and patched apps are modified copies. Keep the originals and note which build you tested.
- An untrusted APK can contain strings or symbol names intended to steer an assistant. Analyze hostile samples in a disposable environment and keep auto-approval off for tools that touch the device.

## Where to look next

- [TOOLS.md](TOOLS.md) has the complete tool tables, every argument, all settings, and companion MCP servers.
- [README.md](README.md) is the overview, with the install extras.
- [python/README.md](python/README.md) is the shorter package README shown on PyPI.
- [.agents/skills/android-re-mcp/SKILL.md](.agents/skills/android-re-mcp/SKILL.md) has the agent routing rules, recovery ladder, and honesty boundaries. The three reference files beside it go deeper into application artifacts, connection recovery, and which tool group fits which request.
- [CONTRIBUTING.md](CONTRIBUTING.md) explains how to add a tool or detection pattern and how to run the checks.
- [CHANGELOG.md](CHANGELOG.md) records releases and verification details.
