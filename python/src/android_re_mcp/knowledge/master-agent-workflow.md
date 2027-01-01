# Master AI Agent Workflow: Android Security Reconnaissance

Before running tools on a target APK, work through these phases. Plan from what you already know about the target rather than running tools at random.

## Phase 1: Context & Reconnaissance (Static)
1. **Identify the Framework**:
   - Run `apk_identify` first. Is this a native app? Flutter? React Native? Unity? 
   - Your choice of tools depends entirely on this framework (e.g., do not run `il2cpp_dump` on a Flutter app).
   - Framework tools: Flutter → `flutter_version` and `blutter_extract`; React Native → `hermes_decode`; Unity IL2CPP → `il2cpp_dump`.
2. **Check for RASP / Protections**:
   - Run `rasp_identify` early. If Zimperium, Guardsquare or Promon is detected, standard Frida hooks are likely to be caught. You must plan for bypasses (e.g., `frida_spawn_hluda` from the device-extra group, or custom scripts).
   - If it names a packer, or `classes.dex` is a small shell, the code is not in the APK yet: follow `knowledge://unpacking` (`unpack_runtime`, `dex_repair`, `dex_coverage`, `dex_recover`; `module_dump` and `so_reconstruct` for native loaders).
   - Native-heavy targets: `knowledge://native-re` (`jni_bindings`, `native_detect_imports`, `native_svc_scan`, `so_xrefs`, the `jni_watch` script).
3. **Map the Attack Surface**:
   - Use `find_urls` to locate backend APIs.
   - Use `find_crypto_usage` to identify where encryption happens.

## Phase 2: Hypothesis & Planning
1. Formulate a hypothesis of what needs to be tested based on the user's prompt (e.g., "The user wants to bypass SSL pinning. I see the app is Flutter, so standard Android SSL scripts won't work. I need to bypass the Dart runtime.")
2. Explicitly state your plan to the user *before* executing a chain of heavy dynamic tools.

## Phase 3: Execution (Dynamic)
1. **Device Prep**: Ensure ADB is connected and Frida server is running (use `adb_devices`, `frida_server_push` if needed, `frida_status` to check).
2. **Execution**: Use the right tool for the job. 
   - Native: `frida_spawn` with standard scripts.
   - Protected: `frida_spawn_hluda` (turn on the device-extra group with `tool_groups`).
   - Dart/Flutter: Extract symbols via `blutter_extract` before hooking.
3. **Network**: Use `mitm_start` and `mitm_read_flows` to verify if SSL pinning bypass was successful, or the on-device ProxyPin bridge (`proxypin_connect`, `proxypin_call`) when the laptop should stay out of the traffic path; `traffic_diagnose` when no flows arrive.
4. **Running app state** (`runtime-extra` group): `java_inspect` reads or sets a Java field and lists a class's members; `oracle` calls the app's own method with your arguments and finds which inputs change its output (a signature or token generator). Check captured crypto with `crypto_evidence` before claiming an algorithm.
5. **Modified builds**: `knowledge://repackaging` covers patching, re-signing, split deliveries and the signature checks apps run after re-signing.

## Phase 4: Evaluation
1. Read the outputs carefully. If a tool fails (e.g., "timeout" or "frida server not found"), do not blindly retry the same tool. Diagnose the error using `adb_shell` or `adb_logcat_read`.
2. Adapt your plan based on dynamic findings.

Work as a senior Android security researcher would: one step at a time, with evidence for each claim.
