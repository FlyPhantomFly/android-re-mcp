# traffic_diagnose fixtures

Captured 2026-12-21 from an Android 16 phone (API 36, KernelSU, SELinux Enforcing) over USB with platform-tools adb, as the shell user.

- `proc_net_tcp.txt`: `adb shell cat /proc/net/tcp`, verbatim.
- `proc_net_tcp6.txt`: `adb shell cat /proc/net/tcp6`, with one line dropped (a v4-mapped listener on the phone's LAN address).
- `adb_reverse_list.txt`: `adb reverse --list` after `adb reverse tcp:8080 tcp:8080`, verbatim.
- `dumpsys_connectivity_wifi.txt`: lines 13 and 21 of `adb shell dumpsys connectivity` (the `Active default network` line and the Wi-Fi `NetworkAgentInfo` line, no VPN up), with the SSID, MAC/BSSID, IPv4/IPv6 and DNS addresses replaced by placeholders (`REDACTED`, `00:00:00:00:00:00`, 192.0.2.0/24, 2001:db8::/32).
- `test_ca_a.pem`, `test_ca_b.pem`: throwaway certificates from OpenSSL 3, `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj "/CN=traffic-diagnose-test/O=android-re-mcp-tests" -days 3650`, run twice. Same subject, so both have `openssl x509 -noout -subject_hash_old` = `436864d2`; the keys and DER differ.

The settings values the tests use are what the same phone printed: `settings get global http_proxy` gave `:0` after `settings put global http_proxy :0` and `127.0.0.1:8080` after `settings put global http_proxy 127.0.0.1:8080`; a never-set global key (`private_dns_mode`) printed `null`. A missing `cacerts` file gave `ls: <path>: No such file or directory`, exit 1.
