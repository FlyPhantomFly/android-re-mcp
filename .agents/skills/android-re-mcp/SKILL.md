---
name: android-re-mcp
description: Reverse engineer Android targets with the android-re-mcp MCP server — APK/DEX triage, decompilation, device and Frida work, network interception, and native analysis. Use shipped-artifact or device evidence to explain features, compare versions, or guide a bypass. Skip android-re-mcp for ordinary analysis of a complete source repository.
metadata:
  version: "1"
---

# android-re-mcp

Use android-re-mcp when a claim depends on a shipped APK, DEX artifact, native library, device state, or captured traffic. For ordinary analysis of a complete source repository, use normal repository tools and do not run setup or tool checks first.

## Connect only when needed

Installing this skill supplies instructions; it does not install the server, its tools, or a device stack. The server installs as `pip install "android-re-mcp[all]"` and starts as `android-re-mcp` (stdio, or SSE on 127.0.0.1 with a bearer token).

If the server's tools are available and registration is not known to be stale, proceed directly to the target. Do not run `check_tools` before every investigation. Use the connected server's actual tool list and input schemas; a skill from repository main may describe capabilities absent from an older PyPI release.

If tools are absent, a call is blocked, or a device is unreachable, read [connection and recovery](references/connection-and-recovery.md). Diagnose the observed blocker, continue useful supported work, and resume the original task after repair. Client approval, PATH, tool installation, and device state have different remedies; do not repeat setup for all of them. If the host times out without a result, do not repeat the unchanged call and do not assume the server stopped; the deadline distinction in the recovery reference explains which side timed out.

`android-re-mcp --setup --plan` previews the whole setup — pinned downloads with their hashes, target paths, pip installs — without touching anything; run it before a real `--setup` on a machine you do not manage. The real `--setup` installs the pinned tool set into the operator's tools directory (never into a project); `check_tools` reports every tool with its `used_by` list and an install hint per missing entry; `install_tool` installs one tool from a pinned, SHA-verified download. Setup never installs Node, Java, an SDK, or an emulator: Java (17+ for dexfile-cli, 8+ for APKEditor), a .NET 8+ runtime for `il2cpp_dump`, adb, an Android SDK, and a rooted device with a Frida server are operator-supplied.

## Tool groups

UI automation (`ui`), the heavier device tools (`device-extra`) and the vulnerability sweep (`vuln`) are opt-in groups, not listed until switched on. When the user asks for one of those workflows, or says to turn tools on or off, call `tool_groups`; it takes effect at once. A tool you expected but cannot see is usually in an off group. [Tool groups](references/tool-groups.md) maps requests to groups and says how to make a choice permanent.

## Route the target first

Choose the first tool from what the user supplied:

- **An APK, DEX, or native library on disk (no device needed)**: `apk_identify` (packer/protector/compiler fingerprints), `vuln_sweep` (deterministic OWASP MAS checks with a coverage matrix and fused lead findings; `tier: deep` adds quark + crypto API usage, optional `sbom_path` adds SBOM vulnerabilities; `record: true` stores them), `apk_analyze_full` or `apk_build_check` (manifest, resources, pending edits), `manifest_parse`, `apk_read_signature` (signing facts, not a trust verdict), `zip_test` (integrity plus structure hostility: fake encryption, marker paths, path aliases), `framework_strings` (non-Java/native string scan), `supply_chain_audit` (native/SDK inventory and optional CycloneDX SBOM validation). Split deliveries (.apks/.xapk/.apkm) merge with `apk_merge_splits` first — the output is unsigned; sign with `apk_sign`. Structured findings: `findings_add`/`findings_list`/`findings_update`/`findings_report` (JSON, SARIF 2.1.0 with MASVS taxonomy, CycloneDX 1.6, Markdown).
- **Code, classes, methods**: `apk_decompile` (apktool: resources and smali) or `apk_decompile_java` (jadx: Java), then `dex_read_class_outline` (smali-level member outline from the DEX) and `dex_read_pseudocode` (one class's Java via an incremental jadx cache). Incoming static references: `analyze_code` (androguard xrefs), `resource_xref` (resource ids), `so_xrefs` (native), or grep over the decompile directory — no single tool answers every incoming-reference question; say which one you used.
- **Obfuscated DEX surgery**: `dex_read_class_outline` is the ground truth when decompilers disagree; patch with `dex_patch`/`smali_patch` (or assemble a replacement class from smali with `dex_assemble`), verify with `dex_validate`, and swap the result back with `dex_swap`.
- **Native libraries**: `native_strings`, `native_exports`, `elf_checksec`, `native_disasm` (radare2), `rop_gadgets`, `native_crypto_constants`, `syscall_lookup`, `native_map_address`. Cross-check anything load-bearing with a second tool before claiming it.
- **Flutter**: `flutter_version`, `dart_snapshot_info`, `blutter_extract` before hooking Dart. **React Native/Hermes**: `hermes_decode` (prefers the Rust `hermes-decomp` CLI; the companion `hermes-mcp` server adds function-level decompile/xref/patch work). **Unity IL2CPP**: `il2cpp_dump`. **Packed/protected DEX**: the framework fingerprint comes from `apk_identify`; runtime recovery is device work.
- **A connected device**: `adb_devices` first (every state is listed); state-changing tools (`frida_spawn`, `adb_install`, `mitm_*`, signing, `ui_*`, `runtime_monitor`) deserve client approval. `runtime_monitor` is the supervised one-shot confirmation wrapper: it snapshots device state, optionally captures a logcat filter, runs one built-in Frida monitor script for `duration_s`, and returns device-observed observations after always detaching/stopping (it is in the opt-in `vuln` tool group). Drive the UI with `adb_ui_dump`, then `ui_tap_text`/`ui_tap_id` — or `ui_tap_selector` when exactly one element must match (its `dry_run` reports candidates without tapping) — and verify with a fresh dump; `ui_wait_for`/`ui_wait_idle` handle transitions; `ui_scroll_to` walks a scrollable container to a target. Enable the resident UI Automator service with `[ui] resident_service = true` (or `ANDROID_RE_MCP_UI_RESIDENT_SERVICE=1`) for sub-second dumps. `ui_text` types multiline text (Enter/Tab) and dead-key accents without ADBKeyboard; other non-ASCII needs ADBKeyboard (installed-but-disabled is enabled and undone), and the clipboard-paste fallback only works on builds that implement `cmd clipboard` (stock Android 16 does not), otherwise the call fails with `non_ascii_no_fallback`. A one-shot dump takes about 2 s, so give `ui_wait_for` a `timeout_s` of a few seconds. Intents/deep links: `adb_send_intent` (the VIEW recipe is in its description); app lifecycle: `adb_app_launch`/`stop`/`clear`/`foreground`. adb's own transport state is managed by `adb_transport` (connect/disconnect/mdns/to_wifi/to_usb — changing transports briefly drops connections). Long-running commands (tcpdump, logcat variants, top) belong in `adb_shell_start` with paged `adb_shell_output` reads. The opt-in `device-extra` group (`ANDROID_RE_MCP_TOOL_GROUPS=device-extra`) adds `ui_scroll`, `ui_long_press`, `ui_double_tap`, `ui_drag`, `adb_open_uri`, `adb_apps`, `ui_open_panel`, `ui_dismiss_keyboard`, `adb_power`, `ui_batch` (several UI steps in one call) the Pillow screenshots `ui_screenshot_annotated`/`ui_node_screenshot`, and `ui_node_action`/`ui_node_info` (performAction and custom actions through the resident service, for Compose or WebView nodes a coordinate tap misses); without it, use `ui_swipe`, `adb_send_intent` and `adb_shell` for the same jobs. RASP-protected targets: `rasp_identify` before attaching anything — `frida_spawn_hluda` exists for them, but StrongR-Frida has no published 17.x server binaries; use the stealth server unless you have a locally built hluda server.
- **Traffic**: `mitm_start`/`mitm_read_flows`/`mitm_stop` (laptop-side, needs `adb reverse` + device proxy; HTTPS needs the mitmproxy CA staged with `mitm_install_ca`), or the on-device ProxyPin bridge (`proxypin_connect`/`proxypin_status`/`proxypin_tools`/`proxypin_call`). Pinned apps still need `ssl_kill_switch`.
- **A target from an earlier session**: `memory_read`/`memory_write` keep per-app notes so a later session resumes instead of redoing recon.

The server also carries short playbooks as MCP prompts (`first-look`, `vuln-sweep`, `bypass-ssl`, `rasp-assess`, `stuck`, …) and a master workflow prompt; ask for them when a session starts on an unfamiliar target.

## State what the evidence does not show

Static observations are not execution: a manifest permission is a declaration, not an enforcement; a decompiled body is what the compiler accepted, not what the runtime loaded; a JNI export match is candidate presence, not proof of registration. Runtime registration, reflection, dynamic loading, and unpacked DEX remain unknown until a device run shows them. Record device state with every dynamic capture: root grants, SELinux mode, Frida availability, spawn versus attach. Preserve artifact digests and file paths in reports — offsets and addresses mean nothing without the build they came from.

## Honesty boundaries

- A missing tool returns `missing_tool` with an install hint — fix the named tool, do not improvise around it.
- An output is capped (`total`/`shown`/`truncated` with a narrowing hint) — narrow the request instead of assuming the cap hid nothing important.
- Guard refusals (an `error` that starts with `refused:`) mean the request violated a path or value rule: correct the request; do not work around the guard.
- Merged APKs are unsigned by design and protected bundles are refused — neither is a bug to work around.
