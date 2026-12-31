# Common Mistakes

Mistakes to avoid when assessing Android applications.

---

## Static Analysis

**Mistake**: Running apktool without jadx  
**Why it matters**: apktool gives smali (hard to read). jadx gives Java. Always run both.

**Mistake**: Only looking at `classes.dex`  
**Why it matters**: Many apps have `classes2.dex`, `classes3.dex` and more. jadx reads them all, and apktool decodes each into its own `smali_classesN/` folder, so search every one.

**Mistake**: Ignoring native libraries  
**Why it matters**: Business logic (and protections) often live in `.so` files. Check with `strings`, Ghidra, or IDA.

**Mistake**: Skipping the manifest  
**Why it matters**: Exported Activities, Services, and Receivers are easy attack surface. `android:exported="true"` = potential target.

**Mistake**: Not checking `res/xml/network_security_config.xml`  
**Why it matters**: This file controls SSL pinning and cleartext traffic. Finding it tells you exactly what the app pins.

---

## Dynamic Analysis

**Mistake**: Attaching Frida after the check you want to defeat has already run  
**Why it matters**: Many apps check integrity at startup, so spawn (`frida_spawn`) to hook those checks. The reverse also holds: a RASP that looks for instrumentation during startup may only tolerate a late `frida_attach` after its own checks have run.

**Mistake**: Using standard frida-server against a RASP-protected app  
**Why it matters**: Zimperium, DexGuard and Promon look for a stock frida-server. Start with the stealth server (`frida_server_push`); hluda (StrongR-Frida) has no published 17.x binaries, so it needs a locally built server.

**Mistake**: Injecting a bypass script then waiting for the app to prompt  
**Why it matters**: Some security checks run continuously. Keep the hook active for the entire session.

**Mistake**: Not reading logcat during dynamic testing  
**Why it matters**: Security SDKs often log detection events. `adb_logcat_start` before launching the app.

---

## Network

**Mistake**: Expecting HTTPS from a pinned app before the pinning bypass is in place  
**Why it matters**: The app refuses the proxy's certificate and the requests never show up. Load the bypass (`ssl_kill_switch` or a pinning script) as well as the proxy.

**Mistake**: Forgetting to configure the device proxy system-wide  
**Why it matters**: Some apps use custom socket code that ignores system proxy. Check if app respects `http.proxyHost`.

**Mistake**: Only intercepting HTTPS — missing WebSocket / gRPC  
**Why it matters**: mitmproxy records WebSocket frames and gRPC over HTTP/2 (protobuf bodies decode best with the app's `.proto` files); a custom TCP protocol needs tcpdump.

---

## RASP / Protections

**Mistake**: Giving up after the first bypass fails  
**Why it matters**: RASP SDKs stack multiple layers. Use the escalation ladder in `knowledge://bypass-playbooks`.

**Mistake**: Not identifying the RASP before attempting bypass  
**Why it matters**: DexGuard bypass scripts won't work against Zimperium. Always `rasp_identify` first.

**Mistake**: Patching smali without re-signing  
**Why it matters**: The app will fail to install or crash at startup. Always rebuild → sign → install.

---

## Reporting

The reasoning side of reporting (byte sensitivity, execution controls, exhaustive counts, labelling verified versus inferred) is in `knowledge://evidence-hygiene`.

**Mistake**: Reporting "SSL pinning not implemented" without verifying  
**Why it matters**: The app may implement pinning in a library not visible at Java layer. Test, don't assume.

**Mistake**: Marking root detection as "missing" if app runs on rooted device  
**Why it matters**: Root hiding (Magisk DenyList, Shamiko, KernelSU or SUSFS) may be hiding the device's root from the app. Test with the hiding turned off.
