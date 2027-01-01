# mitm_modes fixtures (GAP-30)

Captured 2027-01-01.

## Device output (f982678d, OnePlus CPH2487, Android 16, `OnePlus/CPH2487/OP5961L1:16/BP2A.250605.015/T.R4T3.3519973-125d5b0-1284739:user/release-keys`, KernelSU)
All read-only: nothing on the device was changed to produce them. Each file lists the exact command under `### `, then what it printed, then the exit status (`rc=`; `| head` in probe2 makes its rc the pipe's).
- `device_pkg_uid.txt`: `adb -s f982678d shell "cmd package list packages -U <pkg>"` for com.termux (three packages match by substring) and a missing package (prints nothing).
- `device_su_id.txt`: `adb -s f982678d shell "su -c id"`.
- `device_iptables_check.txt`, `device_iptables_probe.txt`, `device_iptables_probe2.txt`: `su -c 'iptables … -C …'` checks (iptables v1.8.11 legacy). `-C` with a builtin target (ACCEPT, DROP) answers "Bad rule (does a matching rule exist in that chain?)"; with an extension target (REJECT, DNAT, REDIRECT) it answers "No chain/target/match by that name." although the kernel lists DNAT, REJECT and REDIRECT in /proc/net/ip_tables_targets. `adb reverse --list` printed nothing in the same session.

## Host captures (mitmproxy 12.3.2, Python 3.13.5, OpenSSL 4.0.3, Parrot)
- `regular_ignore_modify.mitm` sha256 `c7d65cf12ddb0675d0d79d34ca6afe081e8ac2637c5b3e82e55b99605a0a5b1c`: `mitm_start {"port":18081,"ignore_hosts":["^example\\.org(:443)?$"],"modify_headers":["/~q/X-Gap30/yes"]}`, then `curl -k -x http://127.0.0.1:18081 https://example.com/` (200, verify result 20: mitmproxy's certificate) and `curl -x http://127.0.0.1:18081 https://example.org/` (200, verify result 0: the real certificate, passed through), then `mitm_stop`. One flow: example.com with `X-Gap30: yes`.
- `wireguard_keys.json` sha256 `7db1928621985aa013c83387b6a539449fcbc4d194049fdc51029589c1a9a83b`: the key file `mitm_start {"mode":"wireguard","wireguard_port":51998}` made (mitmproxy generated it; a throwaway test key pair, used nowhere).
- `wireguard_mitmdump_printed.txt`: what `mitmdump --mode wireguard:wireguard_keys.json@51997` printed at startup for that key file (the block between the dashed lines).

## Phone captures (f982678d as above, mitmproxy 12.3.2 on the host)
- `transparent_termux.mitm` sha256 `9402622c005a438415ba9ccbe4be69eb9c3f103a78a37077d480f335a3840d44`: MCP stdio `mitm_start {"port":18090,"mode":"transparent","package":"com.termux","serial":"f982678d","modify_headers":["/~q/X-Gap30/live"]}` (device-extra group), then `adb -s f982678d shell run-as com.termux files/usr/bin/curl … http://example.com/` and `… -k https://example.com/api?from=termux` (Termux 0.119.0-beta.3 debug build, curl 8.23.0, uid 10336), then `mitm_stop`, which removed the six rules and the reverse (`reports/phase-3-2027-2027-01-01/gap-30/live-transparent-2.json`).
- `wireguard_termux.mitm` sha256 `6ba0ebd80c0aea2196fc9cd21703ede9dda16107e73dabd899940e2dbda89aa7`: MCP stdio `mitm_start {"mode":"wireguard","ignore_hosts":[…google…]}`, the returned config imported into WireGuard 1.0.20260315 on the phone, tunnel on, then `run-as com.termux files/usr/bin/curl -k https://example.com/wg?from=termux`. The capture also held other apps' flows (WeChat DNS); only the example.com flow was kept, with mitmproxy's own FlowReader/FlowWriter.
