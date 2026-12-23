# Security
## Supported versions
| Version | Supported |
| --- | --- |
| 1.19.x | PyPI (`android-re-mcp`) |
| 1.18.x and older | no — upgrade (the pre-1.4 npm package of the same name is retired) |
## Reporting a vulnerability
Please do not open a public issue for a security problem. Report it privately through [GitHub Security Advisories](https://github.com/FlyPhantomFly/android-re-mcp/security/advisories/new) and include what you found, how to reproduce it, what it could do, and a fix if you have one.
You should hear back within 48 hours. A first assessment follows within 7 days, a fix within 30 days for critical issues and 90 days for the rest, and details are made public after the fix ships.
## What counts
This project exists to analyze mobile apps for security problems, so a few reports go to different places.
- A wrong or missing finding is a normal bug. Open a regular issue.
- A flaw in the server itself, such as running a command it should not, reading files outside the allowed folders or listening on a network address, is private.
- A way to slip past a secret pattern or another detection is private too.

The server runs adb, Frida and file operations on purpose, so those tools working is not a vulnerability. Report it privately if you can get around its argument checks, make it listen on a network address without a token, or make it run something the caller did not ask for. The opt-in resident UI service (`[ui] resident_service`) listens on the phone's loopback and answers only requests carrying its launch token; a way for another app on the phone to read UI dumps or control it without that token is private too.

## How confinement works
`ANDROID_RE_MCP_ALLOWED_DIRS` is **empty by default**: no tool argument is confined to a folder list unless you set it, so the denylist of sensitive locations (SSH keys, the adb authorization key, the mitmproxy CA private key, shell histories, credential stores, browser profiles, the server's own config) is the only confinement. Set `ANDROID_RE_MCP_ALLOWED_DIRS` to the folders you actually analyze — it turns the denylist into a second layer instead of the only one.
