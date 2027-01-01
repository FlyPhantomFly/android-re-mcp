# android-re-mcp (Python)
The PyPI package of [android-re-mcp](https://github.com/FlyPhantomFly/android-re-mcp), an MCP server that lets an AI assistant drive adb, Frida, mitmproxy, apktool and jadx against a test phone: decompile an app, hook it, read its traffic, patch it, sign it and install it again. The npm package of the same name is retired: its static Android tools moved here in 1.4.0 and its iOS tools were dropped.

## Install
```bash
pip install "android-re-mcp[all]"
android-re-mcp --setup
```
It needs Python 3.11 or newer. The base install is just the MCP server. The `[all]` extra adds Frida, androguard, apkid, apkleaks, mitmproxy, quark-engine, capstone, keystone and Pillow, and you can pick parts instead: `frida`, `static`, `network`, `analysis`, `native`, `ui` (Pillow, for the `device-extra` screenshot tools). If Frida is already pinned in your environment, install without extras and the server will not touch it. `--setup` downloads pinned, checksum-verified copies of apktool 2.12.1, jadx 1.5.6, uber-apk-signer 1.3.0, Il2CppDumper v108.0, dexfile-cli 0.10.1 and APKEditor 1.4.9 into `~/tools`; on Windows it also downloads scrcpy 5.1. adb comes from your package manager (`sudo apt install adb`), and on Linux and macOS so do scrcpy and radare2.

## Connect it
Claude Code:
```bash
claude mcp add android-re -- android-re-mcp
```
opencode, in `~/.config/opencode/opencode.json`:
```json
{
  "mcp": {
    "android-re": { "type": "local", "command": ["/path/to/venv/bin/android-re-mcp"], "enabled": true }
  }
}
```
Use the full path to the command if it lives in a virtualenv. Any other client needs only the command, with no arguments. Start with a check of what is installed. Ask "Run check_tools", and the assistant lists which tools it found and which are missing.

## A first session
Ask in plain language and the assistant picks the tools. Some prompts and what they use:
- "List my devices, then push frida-server to the phone and start it." (`adb_devices`, `frida_server_push`)
- "Decompile /home/me/apks/app.apk and search the strings for token or secret." (`apk_decompile`, `search_strings`)
- "Which protection does com.example.app use, and how do I get past it?" (`rasp_identify`, `rasp_bypass`)
- "Start mitmproxy, open the app on the phone, then show me the requests it made." (`mitm_start`, `mitm_read_flows`)
- "Patch the license check in the smali, rebuild, sign and install it." (`smali_patch`, `apk_rebuild_sign`, `adb_install`)
- "Swap one string in classes.dex without rebuilding the APK, then validate the patched dex." (`dex_extract`, `dex_patch`, `dex_validate`, `dex_swap`, `apk_sign`, `adb_install`)
- "These split dex files need to ship as one — merge them and check the result." (`dex_merge`, `dex_info`)
- "Dump the app's memory and look for the session key." (`frida_memdump`, `frida_find_bytes`)

The server also carries short playbooks as MCP prompts, and it keeps per-app notes (`memory_read`, `memory_write`) so a later session can pick up where the last one stopped.

HTTPS interception through the mitm tools needs the mitmproxy CA installed as a system CA on the device (one-time root setup; plain HTTP works without it) — see the HTTPS interception paragraph in the [tool reference](https://github.com/FlyPhantomFly/android-re-mcp/blob/master/TOOLS.md#network-7).

## What is in it
The server exposes **166 tools** (123 on a default install: `install_tool` is off until you set `ANDROID_RE_MCP_ALLOW_INSTALL=1`, and the 6 `ui`, 9 `vuln`, 22 `device-extra` and 5 `runtime-extra` group tools until you turn those groups on, for example by asking the assistant to). The full table with every name is in the [tool reference](https://github.com/FlyPhantomFly/android-re-mcp/blob/master/TOOLS.md). Turn the opt-in groups on by asking the assistant (it calls `tool_groups`), or for good with `ANDROID_RE_MCP_TOOL_GROUPS` or `[tools] groups` in config.toml.

The main areas:

| Group | Highlights | Needs |
| --- | --- | --- |
| Static analysis | `apk_decompile`, `apk_analyze_full`, `manifest_parse`, `search_strings`, `quark_scan` | apktool, jadx, ripgrep, androguard, apkid, apkleaks, quark-engine |
| Bytecode deep-dive | `analyze_code`, `dex_read_pseudocode`, `dex_read_class_outline`, `dex_disassemble`, `dex_xrefs`, `dex_strings` | dexfile-cli, androguard, jadx |
| Frida | `frida_spawn`, `frida_attach`, `frida_inject`, `frida_run_script`, `frida_memdump`, `objection_run` | Frida, a rooted phone or a gadget |
| Device | `adb_devices`, `adb_shell`, `adb_install`, `adb_pull`, `adb_push`, `adb_app_pull`, `adb_app_data`, `adb_crash_log`, `adb_logcat_*`, `adb_ui_dump`, `ui_tap`/`ui_swipe`/`ui_text`/`ui_key`, `adb_send_intent`, `adb_app_*`, `adb_shell_start`, `scrcpy_screenshot`; the `ui` group adds selector taps and waits, `device-extra` gestures, batches, annotated screenshots, `scrcpy_start` mirroring and `frida_spawn_hluda` | adb, scrcpy; Pillow for screenshot extras |
| Network | `mitm_start`, `mitm_read_flows`, `mitm_export_har`, `traffic_diagnose`, `ssl_kill_switch` | mitmproxy; `traffic_diagnose` needs adb; `ssl_kill_switch` needs frida |
| Patching and signing | `smali_patch`, `inject_gadget`, `apk_sign`, `apk_rebuild_sign` | apktool, uber-apk-signer, Java |
| DEX surgery | `dex_info`, `dex_convert`, `dex_patch`, `dex_assemble`, `dex_split`, `dex_merge`, `dex_validate`, `dex_swap` | dexfile-cli |
| APK/zip surgery | `apk_read_signature`, `zip_test`, `zip_extract`, `zip_update`, `resource_table_list`, `resource_read`, `apk_build_check` | apksigner, openssl, aapt2 |
| Native | `native_strings`, `native_exports`, `native_disasm`, `so_xrefs`, `native_patch_string` | radare2, capstone |
| Cross-platform frameworks | `flutter_version`, `blutter_extract` (Flutter), `hermes_decode` (React Native), `il2cpp_dump` (Unity) | Blutter, hermes-decomp or hermes-dec, Il2CppDumper + .NET 8 |
| Sweep, findings and runtime (`vuln` group) | `vuln_sweep`, `framework_strings`, `findings_add`/`findings_list`/`findings_update`/`findings_report`, `runtime_monitor`, `supply_chain_audit`, `content_query` | androguard/apkid/apkleaks/quark/apksigner/openssl for full sweep; frida and adb for `runtime_monitor`; adb for `content_query` |
| Protections and workflow | `rasp_identify`, `rasp_bypass`, `memory_read`, `memory_write`, `check_tools` | none |

Seventeen hook scripts ship with the package (SSL pinning, multi-method unpinning, root detection, Frida detection, crypto, storage and network monitors, a memory scanner, a method tracer, a class tracer, a dex dumper, an intent monitor, a WebView debugging switch, a library-load watcher, an observe-only detection probe, a pointer-chain walker and a JNI field and registration watcher); `frida_list_scripts` lists them plus anything you drop into `~/.local/share/android-re-mcp/frida_scripts`, where your file wins on a name clash. The bypass scripts in `rasp_bypass` are built in.

## Staying safe
This server can run commands on your phone and your computer, so treat its tools with care.
- Use stdio. `--transport sse` listens on 127.0.0.1 only, and any other `--host` needs `ANDROID_RE_MCP_TOKEN`, which clients send as a bearer token (once set, every HTTP and WebSocket request needs it); a wildcard bind (`0.0.0.0`, `::` or any other spelling that binds every interface) accepts any Host header — the token is the protection there, while loopback and specific-address binds reject foreign Host headers.
- Set `ANDROID_RE_MCP_ALLOWED_DIRS` (folders separated by `:`) to keep file arguments inside your workspace. Paths under `~/.ssh`, `~/.config/gh`, shell rc files and similar are always refused. `HOME` must also resolve on the host — the guard refuses path arguments when it cannot.
- Size caps for the zip/apk tools: `ANDROID_RE_MCP_MAX_FILE_MB` (default 2048) refuses to open a heavier APK, `ANDROID_RE_MCP_MAX_ENTRY_MB` (default 256) refuses to read a heavier zip entry; `0` disables either cap.
- Switch tools off with `ANDROID_RE_MCP_DISABLE_TOOLS=adb_shell,adb_push,adb_pull`, and set the risky ones to ask first in your client.
- `install_tool` is off unless you set `ANDROID_RE_MCP_ALLOW_INSTALL=1`. `--setup` always works because you run it yourself.
- mitmproxy listens on 127.0.0.1. Run `adb reverse tcp:8080 tcp:8080` and point the phone's proxy at 127.0.0.1:8080.
- A sample you analyze can try to steer the assistant through its own strings and symbol names. Use a VM, and do not auto-approve tools that touch the device.

## Files
Notes, captures and scratch files live in `~/.local/share/android-re-mcp` (set `ANDROID_RE_MCP_HOME` to move them). Settings such as your signing keystore go in `~/.config/android-re-mcp/config.toml`. Downloaded tools go in `~/tools`. Logs that tools write for the server (quark-engine's) go in `~/.local/share/android-re-mcp/logs` (`ANDROID_RE_MCP_LOG_DIR` to move them).

## Credits
Derived from `mobile-security-mcp` 0.1.4 on PyPI (MIT), whose authors are not named. See [NOTICE.md](NOTICE.md). MIT licensed.
