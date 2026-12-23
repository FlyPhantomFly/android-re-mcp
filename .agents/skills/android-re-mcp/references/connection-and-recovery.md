# Connection and recovery

Diagnose the observed failure, apply the matching remedy, and keep useful work going. Client approval, shell PATH, tool installation, and device state have different remedies; do not repeat setup for all of them.

## Distinguish client and server deadlines

When the MCP client times out without a result, do not assume the server stopped: the tool may still be running (a full jadx decompile gets 300 s, a single-class jadx run 600 s, dex surgery 600 s, an APKEditor merge 900 s, and a `reboot: true` CA staging polls boot for about 150 s). Do not repeat the unchanged call on top of the still-running one — check the observable state first (the capture file for `mitm_start`, the output APK for `apk_merge_splits`, `mitm_stop` to reap a running proxy). Raise the client's per-call timeout instead of re-issuing long work.

## Choose the remedy from the observed failure

- **`missing_tool`** with a hint naming one tool: run `check_tools` once to see the whole inventory, then `install_tool <name>` for the pinned download, or `android-re-mcp --setup` for the core set (preview with `--setup --plan` — it renders every action read-only and installs nothing). A jar pinned by SHA that exists but hashes differently is reported stale — replace it with the same install command; do not edit around the pin (apktool included: the handlers run the pinned jar directly, so a system apktool on PATH changes nothing).
- **A guard refusal** (an `error` that starts with `refused:`) — a path outside `ANDROID_RE_MCP_ALLOWED_DIRS`, a protected home location, a bad symbol or package shape: correct the request. The guard is a server-side rule; working around it with raw `adb_shell` is possible and usually wrong — say so when you do it.
- **No device / unreachable device**: `adb_devices` first. USB-only devices do not appear over Wi-Fi and vice versa; a paired wireless device attaches with `adb_transport` (`connect` or `mdns`), and an unreachable address fails after 15 s. Traffic tools additionally need `adb reverse` (per session, gone after a reboot) and the device proxy setting; the tools' outputs state both requirements.
- **Frida failures**: stock-server detection is a known pattern — `frida_spawn_hluda` (device-extra group) is the documented alternative, but StrongR-Frida has no published 17.x binaries (built releases stop at 16.1.11; 17.x tags are source-only), so a Frida 17 client needs a locally built hluda server. RASP-protected targets need `rasp_identify` first and may need a late attach (attach after the app's own startup checks have run). A spawn failure right after app updates is usually the wrong ABI server: `frida_server_push` re-derives it. Pushing does not start it — run the returned `start_command` as root. The tools are stealth-first: they probe `127.0.0.1:31337` (where the root start command from `frida_server_push` runs the server) and fall back to normal USB/27042 only when it is not answering. With two devices connected, pass `serial`; without it the call answers `ambiguous_device` instead of picking one. "need Gadget to attach on jailed Android" means no root server is reachable through either path, not that the device lacks root.
- **A port conflict** (mitm/proxypin): `mitm_start` answers `port_in_use`, and the ProxyPin tools name the port's owner; stop the old proxy (`mitm_stop`) or change the port. Do not kill unknown processes.
- **A tool is not listed, or is refused because its group is off** (`refused: tool '…' is in the '…' tool group`): it is in an opt-in group, not missing. Offer to turn the group on with `tool_groups` (see [tool groups](tool-groups.md)); do not reach for `install_tool` or `adb_shell` instead.
- **A stale result**: `memory_read` before redoing recon — a previous session may have already established the packer, the CA state, or the pinning.

## Recovery ladder

Follow the returned remediation. Change an environment setting only when the output explicitly recommends it; do not invent settings. Host memory does not raise any server limit; the size caps are the `ANDROID_RE_MCP_MAX_*` settings.

- A call failed before any effect (refusals, missing input, missing tool): correct the request and retry — nothing happened.
- A call may have had an effect (writes, device mutation, traffic): do not blind-retry. Verify the effect first (`zip_test` on the output, `adb_devices`
  + `frida_status`, the capture path), then continue from the observed state.
- The MCP connection dropped mid-call: tell the user the connection failed and ask them to restart the client; do not run `check_tools` for the drop itself. Device-side effects (a spawn, an install, a reboot) survive the client.
- The server cannot start at all: run `android-re-mcp --setup` once, then `check_tools`; if the same failure repeats, report it with the stderr tail instead of cycling setup.

## Deeper diagnostics

`check_tools` names every tool's `used_by` list — a capability that keeps failing usually names its missing dependency. The knowledge packs (the `stuck` prompt and the `knowledge://common-mistakes` resource) cover the recurring traps: obfuscated split deliveries, RASP first-contact behavior, and decompiler disagreements.
