<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/social-preview-dark.svg">
  <img src="docs/social-preview-light.svg" alt="android-re-mcp" width="100%">
</picture>

[![version](https://img.shields.io/pypi/v/android-re-mcp?style=flat-square&logo=pypi&logoColor=white&label=version&color=0e7490)](https://pypi.org/project/android-re-mcp/) [![tests](https://img.shields.io/github/actions/workflow/status/FlyPhantomFly/android-re-mcp/ci.yml?style=flat-square&label=tests&color=10b981)](https://github.com/FlyPhantomFly/android-re-mcp/actions) [![code style](https://img.shields.io/badge/code%20style-ruff-261230?style=flat-square&logo=ruff&logoColor=white)](https://docs.astral.sh/ruff/) [![python](https://img.shields.io/badge/python-3.11%2B-0e7490?style=flat-square&logo=python&logoColor=white)](https://pypi.org/project/android-re-mcp/) [![dexfile-cli](https://img.shields.io/github/v/release/FlyPhantomFly/dexfile-cli?style=flat-square&label=dexfile-cli&color=0e7490)](https://github.com/FlyPhantomFly/dexfile-cli/releases) [![proxypin](https://img.shields.io/github/v/release/wanghongenpin/proxypin?style=flat-square&label=proxypin&color=0e7490)](https://github.com/wanghongenpin/proxypin) [![license](https://img.shields.io/badge/license-MIT-10b981?style=flat-square)](LICENSE)

android-re-mcp is an MCP server for Android reverse engineering. Point it at a device and a target app, then ask in plain language: *what is this app, what's protecting it, and how do I get past that?*

The assistant picks from **166 tools** (123 on a default install, the rest [opt-in](#tool-groups)) to decompile, hook, trace traffic, dump memory, patch smali, dex and native code, then sign and reinstall. It is Android only.

[Install](#install) · [Connect it](#connect-it) · [A first session](#a-first-session) · [The tool set](#the-tool-set) · [Tool groups](#tool-groups) · [Settings](#settings) · [Staying safe](#staying-safe) · [Companion servers](#companion-servers)

More detail: [USAGE.md](USAGE.md) is a walkthrough with a worked example, and [TOOLS.md](TOOLS.md) is the reference for every tool, argument and setting.

## Install

```bash
pip install "android-re-mcp[all]"
android-re-mcp --setup
```

It needs Python 3.11 or newer. The base install is just the MCP server; the extras add the heavy libraries, and you can pick only the ones you want:

| Extra | What it adds | Which tools need it |
| --- | --- | --- |
| `[frida]` | frida, frida-tools | the Frida session, script and memory tools, `frida_server_push`, `ssl_kill_switch` |
| `[static]` | androguard, apkid, apkleaks | `manifest_parse`, `apk_identify`, `apk_scan_secrets`, `apk_analyze_full`; `analyze_code`, `find_crypto_usage` and `jni_bindings` when dexfile-cli is missing or older than 0.8.0; also `apk_diff`'s manifest section, `resource_xref`'s name lookups and `rasp_identify`'s apkid signal |
| `[network]` | mitmproxy | `mitm_start/stop/read_flows/export_har` |
| `[analysis]` | quark-engine | `quark_scan` (also a best-effort stage of `apk_analyze_full`) |
| `[native]` | capstone, keystone-engine | `so_xrefs`, `rop_gadgets`, `native_patch_instructions` |
| `[ui]` | Pillow | the `device-extra` screenshot tools (`ui_screenshot_annotated`, `ui_node_screenshot`) and `scrcpy_screenshot`'s `annotate`, `max_size` and `quality` |
| `[all]` | everything above | — |

If Frida is already pinned in your environment, leave out the `[frida]` extra and the server will not touch it.

`--setup` downloads pinned, checksum-verified copies of apktool 2.12.1, jadx 1.5.7, uber-apk-signer 1.3.0, Il2CppDumper v108.0 (needs .NET 8+), dexfile-cli 0.10.1 and APKEditor 1.4.9 into `~/tools`, plus scrcpy 5.1 on Windows. `android-re-mcp --setup --plan` shows every download and path without touching anything. Install Java and adb yourself, and on Linux and macOS scrcpy and radare2 too, from your package manager.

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

Claude Desktop, in `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "android-re": { "command": "/path/to/venv/bin/android-re-mcp" }
  }
}
```

Use the full path to the command if it lives in a virtualenv. Any other stdio client needs only the command, with no arguments; [USAGE.md](USAGE.md#connect-a-client) has snippets for Codex CLI, Cursor, VS Code, Windsurf, Cline and Gemini CLI, and covers SSE.

Then ask "Run check_tools" to see which tools it found, which are missing and how to install them.

## A first session

Ask in plain language, and the assistant picks the tools:

- "What is this app, which framework, what protection does it use, and how bad is it overall?" (`apk_analyze_full`)
- "Decompile /home/me/apks/app.apk and search the strings for token or secret." (`apk_decompile`, `search_strings`)
- "Check my devices and get frida-server onto the phone." (`adb_devices`, `frida_server_push`)
- "Which protection does com.example.app use, and how do I get past it?" (`rasp_identify`, `rasp_bypass`)
- "Bypass SSL pinning in com.example.app and watch the requests." (`ssl_kill_switch`, `mitm_start`, `mitm_read_flows`)
- "Patch the license check in the smali, rebuild, sign and install it." (`smali_patch`, `apk_rebuild_sign`, `adb_install`)
- "Swap one string in classes.dex without rebuilding the whole APK." (`dex_extract`, `dex_patch`, `dex_swap`, `apk_sign`)
- "Decode this React Native app's Hermes bundle and find the login request." (`apk_identify`, `hermes_decode`, `search_strings`)
- "Open the app, sign in with the test account and wait for the home screen." (`adb_ui_dump`, `ui_tap`, `ui_text`)

Eleven guided prompts (`master-workflow`, `first-look`, `vuln-sweep`, `rasp-assess`, `bypass-ssl`, `bypass-root`, `bypass-frida`, `stuck`, `unpacking`, `native-re`, `repackaging`, each taking an optional `apk_path` and `package`) cover the common workflows, and per-app notes let a later session pick up where the last one stopped. An [agent skill](.agents/skills/android-re-mcp/SKILL.md) for routing work to the right tools ships in the repo.

## The tool set

These are on by default. [TOOLS.md](TOOLS.md#default-tools) lists every tool with its arguments and requirements.

| Area | What you can do | Start with |
| --- | --- | --- |
| Static analysis | decompile, identify packers, scan for secrets, compare builds, score protection | `apk_analyze_full`, `apk_decompile_java` |
| DEX | read, search, cross-reference, patch, merge and validate bytecode | `dex_disassemble`, `dex_xrefs`, `dex_patch` |
| APK and resources | read signatures and resources, edit zip entries, rebuild and sign | `apk_read_signature`, `resource_read`, `apk_rebuild_sign` |
| Native code | strings, exports, disassembly, xrefs, hardening checks and patches for `.so` files | `native_disasm`, `so_xrefs`, `elf_checksec` |
| Cross-platform frameworks | read Flutter, React Native (Hermes) and Unity (IL2CPP) apps | `flutter_version`, `hermes_decode`, `il2cpp_dump` |
| Frida | spawn or attach, run seventeen bundled scripts or your own, search and dump memory | `frida_spawn`, `frida_run_script`, `frida_memdump` |
| Protections | identify RASP and get bypass scripts | `rasp_identify`, `rasp_bypass` |
| Device | shell, files, pull installed apps and their private data, crashes with retrace and ARM64 PC candidates, intents, logcat, screenshots and driving the UI | `adb_app_pull`, `adb_app_data`, `adb_crash_log`, `adb_ui_dump` |
| Network | capture and export traffic with mitmproxy or ProxyPin | `mitm_start`, `mitm_read_flows`, `proxypin_connect` |
| Workflow | check the toolchain, keep notes per target, switch tool groups | `check_tools`, `memory_write`, `tool_groups` |

Capturing HTTPS needs the mitmproxy CA in the device's system store, a one-time setup that needs root; see [Network](TOOLS.md#network-7).

## Tool groups

The default tools cover a full workflow. Four groups add heavier extras and stay off so the assistant's context stays small:

| Group | Tools | What it adds |
| --- | --- | --- |
| [`ui`](TOOLS.md#ui-automation-6) | 6 | taps by label, id or selector, waits, scroll-to |
| [`device-extra`](TOOLS.md#device-extras-22) | 22 | gestures, app and panel shortcuts, uninstall, screen mirroring, the hluda Frida spawn, batched UI steps, annotated screenshots, node actions; turns `ui` on too |
| [`vuln`](TOOLS.md#sweep-findings-and-runtime-9) | 9 | OWASP MAS sweep, findings store with SARIF, CycloneDX and Markdown export, runtime monitor, content provider queries |
| [`runtime-extra`](TOOLS.md#runtime-extras-5) | 5 | call the attached app's own Java methods and diff their output by input field, inspect and set Java state, dump the dex a packed app decrypts at runtime, dump a loaded library without Frida and rebuild it as an ELF |

Ask the assistant to "turn on the UI extras" or "run a vulnerability sweep"; the change takes effect at once and lasts until the server stops. To keep it, set `groups = ["ui", "vuln"]` (or `["all"]`) under `[tools]` in `config.toml`, or set `ANDROID_RE_MCP_TOOL_GROUPS=ui,vuln`, which wins over the file.

`install_tool` is separate: it stays off until you set `ANDROID_RE_MCP_ALLOW_INSTALL=1`.

## Settings

Settings live in `~/.config/android-re-mcp/config.toml`, notes and captures in `~/.local/share/android-re-mcp`, and downloaded tools in `~/tools`. Two environment variables are worth setting early:

- `ANDROID_RE_MCP_ALLOWED_DIRS`: folders (separated by `:`) that file arguments must stay inside. Empty by default, which leaves only the denylist of sensitive locations.
- `ANDROID_RE_MCP_DISABLE_TOOLS`: tools to switch off, for example `adb_shell,adb_push,adb_pull`.

The rest are in [Files and settings](TOOLS.md#files-and-settings).

## Staying safe

This server runs commands on your phone and your computer, so treat its tools with care.

- Set the tools that change a device or an app (shell, install, UI input, Frida, mitmproxy, patching, signing) to ask first in your client. Every tool carries MCP annotations such as `readOnlyHint` to help with that.
- A guard checks every call: protected locations such as `~/.ssh` and malformed package names, serials and ports are refused. `adb_shell` is still a full shell on the device.
- A sample can try to steer the assistant through its own strings and symbol names. Use a VM for hostile samples, and do not auto-approve tools that touch the device.
- stdio opens no network port. SSE listens on 127.0.0.1 by default, and any other `--host` needs `ANDROID_RE_MCP_TOKEN`; on a shared host set the token for loopback too.
- Signing passwords in `config.toml` are plaintext, so keep the file `chmod 600`.

[Safety details](TOOLS.md#safety-details) covers the guard, the resident UI service and SSE in full.

## Companion servers

Debuggers, emulators and full decompilers stay in their own MCP servers, so you only pay for the ones a session needs: [`edbg`](https://github.com/FlyPhantomFly/android-edbg-mcp), [`unidbg`](https://github.com/FlyPhantomFly/android-unidbg-mcp), [`renef`](https://github.com/FlyPhantomFly/android-renef-mcp), [`hermes-mcp`](https://github.com/SymbioticSec/hermes-decomp), [`jadx`](https://github.com/FlyPhantomFly/android-jadx-mcp), [`zword`](https://github.com/sai2fast/zword), [`rdx`](https://github.com/Ch0pin/rdx), [`rea`](https://github.com/morluto/rea), [`ghidra-mcp`](https://github.com/clearbluejar/pyghidra-mcp), [`ida-mcp`](https://github.com/HexRaysSA/ida-mcp), [`smali-lsp`](https://github.com/surendrajat/smali-lsp) and [`adh`](https://github.com/decrypthub/AndroidDecryptHub), a non-Frida runtime platform for apps that detect Frida. [MCP server suite](TOOLS.md#mcp-server-suite) has what each one adds.

## Working on it

The Python server lives in [`python/`](python) with its own README, config and tests. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to add a tool or a detection pattern, [SECURITY.md](SECURITY.md) is for reporting vulnerabilities, and [CHANGELOG.md](CHANGELOG.md) lists what changed.

## Community

<p align="center">
  <a href="https://t.me/+WeB9czfzI54zNWY5">
    <img src="https://img.shields.io/badge/Telegram-Reverse%20Engineering%20Discussion-2CA5E0?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram: Reverse Engineering Discussion" />
  </a><br />
  <a href="https://t.me/Fly_Phantom_Fly">
    <img src="https://img.shields.io/badge/Telegram-%40Fly__Phantom__Fly-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram: @Fly_Phantom_Fly" />
  </a>
</p>

## License

MIT. © 2026 FlyPhantomFly.
