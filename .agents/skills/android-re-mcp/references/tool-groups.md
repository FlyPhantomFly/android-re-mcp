# Tool groups: turning tools on and off by workflow

Some android-re-mcp tools sit in opt-in groups so a default install costs less context. A tool in an off group is not listed at all, so check the groups before deciding a capability is missing.

## The groups

| Group | Turn on for | Tools |
| --- | --- | --- |
| `ui` | driving an app's UI: dumps, taps, typing, keys, selector taps, waits, scroll-to | `adb_ui_dump`, `ui_tap`, `ui_swipe`, `ui_text`, `ui_key`, `ui_tap_text`, `ui_tap_id`, `ui_tap_selector`, `ui_wait_for`, `ui_wait_idle`, `ui_scroll_to` |
| `device-extra` | heavier device work: gestures, apps, panels, keyboard, power, `ui_batch`, paged/JSON and WebView-collapsed dumps, annotated and element screenshots, node actions, `ui_find`, separate transport tools | 19 tools; it brings `ui` along |
| `vuln` | an OWASP MAS sweep with a findings store, runtime confirmation and a supply-chain audit | `vuln_sweep`, `framework_strings`, `findings_add`/`list`/`update`/`report`, `runtime_monitor`, `supply_chain_audit` |

Everything else (static analysis, DEX, Frida, network, patching, native, the basic `adb_*` tools, `scrcpy_screenshot`) is always listed.

## Switching for this session

Call `tool_groups` when the user asks for a workflow, names a group, or says to turn tools on or off:

- "drive the app", "tap through the login", "automate the UI" → `tool_groups(action="enable", groups=["ui"])`
- "use the heavy device tools", "I want annotated screenshots", "collapse the WebView" → `enable` with `["device-extra"]`
- "run a vulnerability sweep", "MASVS audit" → `enable` with `["vuln"]`
- "turn everything on", "give me the full set" → `set` with `["all"]`
- "turn the UI tools off", "slim it down" → `disable` with the named groups, or `set` with `[]`
- "go back to my config" → `reset`
- "what's on?" → `tool_groups()` (action `list`)

The server tells the client to refresh its tool list. If the new tools do not appear, ask the user to reconnect the server (`/mcp` in Claude Code). Turning `ui` off also turns off `device-extra`, which needs it.

If a task needs a group that is off and the user has not asked for it, say which group it is and offer to turn it on rather than switching silently.

## Making it stick

`tool_groups` lasts until the server stops. To keep a choice, set it in one of two places:

- `~/.config/android-re-mcp/config.toml`: `[tools]` then `groups = ["ui", "vuln"]` (or `["all"]`); edit it with your file tools when the user asks to keep the setting.
- The client's environment for this server: `ANDROID_RE_MCP_TOOL_GROUPS=ui,vuln` (for Claude Code, `claude mcp add android-re -e ANDROID_RE_MCP_TOOL_GROUPS=ui -- android-re-mcp`, or the `env` block of its MCP JSON). This wins over the config file.

Either takes effect on the next server start. `ANDROID_RE_MCP_DISABLE_TOOLS` still hides a tool whatever its group, and `install_tool` stays behind `ANDROID_RE_MCP_ALLOW_INSTALL=1`; neither is a group.
