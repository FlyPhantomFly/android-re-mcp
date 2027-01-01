# SSL Pinning Bypass Protocol

## Detection

Look for:
- `CertificatePinner` (OkHttp)
- `checkServerTrusted` with certificate comparison
- `network_security_config.xml` with `<pin-set>`
- Hardcoded certificate bytes in assets

## Bypass Escalation

**Level 1**: `ssl_kill_switch(package)`, or `frida_run_script(package, "ssl_pinning_universal")`

**Level 2**: If NSC pinning:
- `apk_decompile(apk_path)` → edit `res/xml/network_security_config.xml`
- Remove `<pin-set>` elements → `apk_rebuild_sign(smali_dir)` → reinstall

**Level 3**: Native SSL bypass — hook `SSL_CTX_set_verify`

**Level 3b**: Run the proxy on the phone instead: the ProxyPin bridge (`proxypin_connect`, `proxypin_tools`, `proxypin_call`) reads and rewrites traffic through ProxyPin's own MCP server over an adb forward; pinned apps still need Level 1.

**Level 4**: Install the mitmproxy CA as a system CA (requires root): `mitm_install_ca` with `reboot: true`, then `traffic_diagnose`; Android 14+ reads the APEX store, so copying into `/system/etc/security/cacerts` does not work

**Level 5 (Flutter)**: Use dart-specific Frida script targeting `dart::bin::SSLFilter`

[STUCK] If all levels fail: capture raw traffic with tcpdump and analyse protocol.
