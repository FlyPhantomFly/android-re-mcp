# Vulnerability Sweep — OWASP MAS (MASVS v2.1.0 · MASWE v1.0.0 · MASTG v2.0.0)

A systematic, evidence-backed sweep for authorized Android app review using the
OWASP Mobile Application Security (MAS) standard: MASVS controls, MASWE
weakness IDs, and MASTG v2 atomic tests.

**Version basis (checked 2026-12-19):** MASVS v2.1.0 control set (8 categories,
24 controls), OWASP MASWE v1.0.0 (78 stable weakness IDs, released 2026-08-17),
and OWASP MASTG v2 (current release v2.0.0, released 2026-06-30; test IDs and
MASWE mappings from the MASTG repository master 2026-12-18). Tests still marked
*placeholder* in MASTG are noted as such.

Each tool hit is a **lead**, not a finding. Map it to a MASVS control and a
MASWE weakness ID, and confirm it against the decompiled body, a resource, or a
device observation before reporting it. Many MASTG v2 tests require a manual
evaluation step; a pattern match is the observation, not the verdict. Static
tools cannot decide backend authorization, business-logic abuse, or
exploitability.

## Phase 1 — Recon and surface map

1. `apk_identify` — packers, obfuscators, compilers, anti-tamper.
2. `manifest_parse` with `categorize_permissions: true` — package/version, SDK
   levels, `debuggable`, `allow_backup`, `network_security_config`, exported
   components (including ones exported by default for the app's target SDK),
   permissions, and a dangerous/normal split.
3. `rasp_identify` — RASP/packer vendor fingerprint plus native library
   inventory: per-ABI ELF listing, known packer/RASP/framework/SDK/runtime
   labels, stripped/packed section-table signals.
4. `apk_read_signature` — scheme matrix (v1/v2/v3/v3.1/v4/sourceStamp when
   apksigner is on PATH), signer digests, certificate subject/issuer/serial/
   validity/keys.
5. `zip_test` — CRC, duplicate entries, bad entries, trailing bytes, archive
   anomalies, fake encryption, `structural_ok`.
6. Optional baseline (the sweep, findings, `framework_strings`, `runtime_monitor` and
   `supply_chain_audit` tools are the opt-in `vuln` tool group: if they are not
   listed, turn the group on with `tool_groups` (action enable, groups
   ["vuln"]) or `ANDROID_RE_MCP_TOOL_GROUPS=vuln`): `vuln_sweep` runs the MAS-mapped fast checks with stage
   statuses, a per-control coverage matrix and fused lead findings (add
   `tier: "deep"` for quark behaviour rules and androguard crypto API usage,
   `sbom_path` for a CycloneDX SBOM, or `record: true` to persist findings);
   `apk_analyze_full` remains the older single-call protection-tier baseline
   with apkid, `apk_scan_secrets`, `manifest_parse` and `quark_scan`. Both can
   report `degraded`; a degraded or `missing_tool` stage is unknown, not clean.
   Re-run `manifest_parse` with `categorize_permissions: true` for the
   permission split `apk_analyze_full` does not add.

Split deliveries (.apks/.xapk/.apkm) merge with `apk_merge_splits` first; the
merged APK is unsigned, so sign it with `apk_sign`. For a protected target read
`rasp_identify` before attaching anything and follow
`knowledge://bypass-playbooks`.

## Phase 2 — Decompile

- `apk_decompile` — apktool output (resources, smali, decoded manifest) next to
  the APK; `mode` selects full/resources_only/smali_only.
- `apk_decompile_java` — jadx Java source. Check `engine`: when jadx is missing
  it returns `engine: "apktool"` and the folder holds smali, not Java.
- Targeted reads without a full decompile: `dex_read_class_outline` for the
  class structure and `dex_read_pseudocode` for one class's Java (`method` cuts
  a brace-matched method slice).
- Obfuscated R8/ProGuard builds: if you have a `mapping.txt`, pass
  `mapping_path` to `dex_read_class_outline` / `dex_read_pseudocode` (plus
  `descriptor` for method slices), or look the raw symbol up with
  `mapping_lookup`.
- Non-Java logic needs its own tools: Flutter → `flutter_version`,
  `dart_snapshot_info`, `blutter_extract`; React Native → `hermes_decode`;
  Unity IL2CPP → `il2cpp_dump`; native → `native_*`, `elf_checksec`,
  `native_crypto_constants`.

`search_strings` (ripgrep JSON over any directory) is the main static probe. It
takes a regex pattern and is capped per call with an honest total — narrow the
pattern when truncated instead of concluding the code is clean. If a dependency
is missing, `check_tools` names it; a `missing_tool` result is not a clean scan.

## Phase 3 — Category sweep (OWASP MAS)

The eight headings are MASVS control categories. Weakness IDs are MASWE v1.0.0;
test IDs are MASTG v2 atomic tests. Some tests sit in another MASVS folder in
the MASTG tree but map to the same MASWE weakness, so they are listed with the
weakness they evaluate.

### MASVS-STORAGE — Storage
- **Controls:** `MASVS-STORAGE-1` secure storage of sensitive data;
  `MASVS-STORAGE-2` prevent leakage of sensitive data.
- **Weaknesses:** `MASWE-0001` unencrypted private storage, `MASWE-0002`
  unencrypted outside private storage, `MASWE-0003` keys outside platform
  Keystore, `MASWE-0004` sensitive data hardcoded in the app package,
  `MASWE-0005` sensitive data in logs, `MASWE-0006` sensitive data not excluded
  from backup.
- **MASTG tests:** static/config `MASTG-TEST-0202` (external-storage API and
  permission references), `MASTG-TEST-0231` (logging API references),
  `MASTG-TEST-0262` (backup configs not excluding sensitive data); dynamic
  `MASTG-TEST-0200`/`MASTG-TEST-0201` (external storage files/APIs), `MASTG-TEST-0203` (logging APIs),
  `MASTG-TEST-0207` (unencrypted sandbox files), `MASTG-TEST-0216` (backup content), `MASTG-TEST-0287`
  (SharedPreferences). Room/DataStore tests `MASTG-TEST-0304`/`MASTG-TEST-0305`/`MASTG-TEST-0306` are
  placeholders.
- **Tools:** `manifest_parse` (`permissions`, `allow_backup`); `apk_decompile`
  + `search_strings` for `getSharedPreferences`, `openOrCreateDatabase`,
  `SQLiteDatabase`, `FileOutputStream`, `getExternalFilesDir`,
  `getExternalStorageDirectory`, `MODE_WORLD_READABLE`,
  `MODE_WORLD_WRITEABLE`, `getCacheDir`, `KeyStore`, `Log.` and backup XML
  (`fullBackupContent`, `dataExtractionRules`); `apk_scan_secrets` and
  `native_strings` for hardcoded material (`MASWE-0004`); `resource_table_list`
  / `resource_read` for string resources; `find_crypto_usage` and
  `knowledge://crypto-patterns` to see whether stored data is encrypted;
  `dex_read_pseudocode` to confirm the flow. Device: `frida_run_script` with
  `storage_monitor` (SharedPreferences, SQLite, files, KeyStore) and
  `crypto_monitor` + `frida_read_output`; `adb_logcat_start` /
  `adb_logcat_read`; `adb_shell` to inspect `/data/data/<package>/` and
  external storage on a rooted or debuggable target.
- **Limits:** whether data is "sensitive" is app-specific; storage behavior
  depends on Android version and target SDK (scoped storage); backup behavior
  depends on OS and backup rules. Static API references are leads (MASTG
  `MASTG-TEST-0202`/`MASTG-TEST-0231` are manual evaluations). A plaintext write is observed only when
  the code path runs or the file is inspected. Placeholder tests are not
  automated checks.

### MASVS-CRYPTO — Cryptography
- **Controls:** `MASVS-CRYPTO-1` current strong cryptography used per best
  practices; `MASVS-CRYPTO-2` key management per best practices.
- **Weaknesses:** `MASWE-0007` improper encryption, `MASWE-0008` improper
  hashing, `MASWE-0009` improper MAC, `MASWE-0010` signature generation,
  `MASWE-0011` signature verification, `MASWE-0012` improper random number
  generation, `MASWE-0013` key generation, `MASWE-0014` key derivation,
  `MASWE-0015` key rotation not implemented, `MASWE-0016` key access not
  restricted, `MASWE-0017` device secure lock not enforced.
- **MASTG tests:** `MASTG-TEST-0204` (insecure random API), `MASTG-TEST-0205` (non-random
  sources), `MASTG-TEST-0208` (insufficient key sizes), `MASTG-TEST-0212` (hardcoded crypto keys in
  code), `MASTG-TEST-0221` (broken symmetric algorithms), `MASTG-TEST-0232` (broken symmetric modes),
  `MASTG-TEST-0307`/`MASTG-TEST-0308` (asymmetric key pairs used for multiple purposes),
  `MASTG-TEST-0312` (explicit security provider), `MASTG-TEST-0350` (runtime broken symmetric modes);
  reused-IV tests `MASTG-TEST-0309`/`MASTG-TEST-0310` are placeholders. Secure screen-lock detection
  tests `MASTG-TEST-0247`/`MASTG-TEST-0249` evaluate `MASWE-0017` and sit under MASVS-RESILIENCE.
- **Tools:** `find_crypto_usage` (every javax.crypto/java.security call site and
  API; whole-APK androguard — minutes and several GB on large apps);
  `search_strings` for `Cipher.getInstance`, `AES/ECB`, `DES`, `IvParameterSpec`,
  `SecretKeySpec`, `PBEKeySpec`, `PBKDF2`, `java.util.Random`, `SecureRandom`,
  `MessageDigest`, `KeyGenParameterSpec`; `dex_read_pseudocode` to trace key and
  IV sources; `apk_scan_secrets` for hardcoded key material;
  `knowledge://crypto-patterns` (regexes and risk ratings);
  `native_crypto_constants` for AES s-box, SHA/MD5 IVs, MD5 T-table, CRC-32,
  TEA delta, Base64 alphabets, Blowfish P-array in a `.so` (file offset + VA);
  `native_strings` / `native_disasm` for native crypto. Device:
  `frida_run_script` with `crypto_monitor` (logs javax.crypto key material, IV,
  plaintext/ciphertext, HMAC, hash) and `storage_monitor` for stored
  ciphertexts.
- **Limits:** `find_crypto_usage` scans Java bytecode APIs only; crypto in native
  code, Dart/Flutter, JS/Hermes or called via reflection can be missed. Key
  size, provider and reuse findings usually need manual evaluation (MASTG
  `MASTG-TEST-0204`/`MASTG-TEST-0221`/`MASTG-TEST-0232` are manual). Placeholder tests are not automated checks.

### MASVS-AUTH — Authentication and Authorization
- **Controls:** `MASVS-AUTH-1` secure authn/authz protocols and best practices;
  `MASVS-AUTH-2` local authentication per platform best practices;
  `MASVS-AUTH-3` sensitive operations secured with additional authentication.
- **Weaknesses:** `MASWE-0018` lack of authentication or authorization on app
  components, `MASWE-0019` auto-fill support missing, `MASWE-0020` local
  authentication bypassable, `MASWE-0021` non-biometric fallback allowed,
  `MASWE-0022` keys not invalidated on biometric enrollment, `MASWE-0023`
  step-up authentication missing, `MASWE-0024` sensitive data accessible after
  session termination, `MASWE-0025` non-repudiation missing.
- **MASTG tests:** `MASTG-TEST-0326` (fallback to non-biometric auth),
  `MASTG-TEST-0327` (event-bound biometric auth), `MASTG-TEST-0328` (enrollment changes),
  `MASTG-TEST-0329` (auth without explicit user action), `MASTG-TEST-0330` (extended-validity
  biometric keys). Component authorization cross-references: `MASTG-TEST-0364` exported
  unprotected activities, `MASTG-TEST-0365` services, `MASTG-TEST-0366` broadcast receivers, `MASTG-TEST-0355`
  unauthorized database access via Content Providers, `MASTG-TEST-0356` runtime
  verification of that access, `MASTG-TEST-0357` oversharing file-based Content Providers.
- **Tools:** `manifest_parse` (`components`, `exported_*` — flags
  default-exported components for the target SDK); `content_query` (`vuln`
  group) to read an exported provider from the shell user, the runtime check
  of `MASTG-TEST-0356`; `search_strings` for
  `BiometricPrompt`, `CryptoObject`, `setAllowedAuthenticators`,
  `BIOMETRIC_STRONG`, `DEVICE_CREDENTIAL`,
  `setInvalidatedByBiometricEnrollment`, `setUserAuthenticationRequired`,
  `setUserAuthenticationValidityDurationSeconds`, `KeyguardManager`,
  `createConfirmDeviceCredentialIntent`, `PendingIntent`, `FLAG_MUTABLE`,
  `getIntent`, `startActivity`, `sendBroadcast`, `setComponent`,
  `addJavascriptInterface`, `loadUrl`; `dex_read_pseudocode` for the enclosing
  method; `dex_xrefs` for the callers of one method, `analyze_code` for callers/callees;
  `quark_scan` behaviour rules. On an authorized device, `adb_shell` to exercise
  exported components, `adb_ui_dump`/`ui_*` to drive local-auth flows,
  `frida_run_script` with `method_tracer` to observe runtime arguments, and
  `mitm_read_flows` for the app's auth traffic.
- **Limits:** server-side authentication, authorization and session policy
  cannot be tested from the APK; client-side checks are candidate bypasses;
  biometric bypass and UI behavior need device tests; exported-component
  matches need a sensitivity and reachability review (MASTG `MASTG-TEST-0364`–`MASTG-TEST-0366` are
  manual evaluations).

### MASVS-NETWORK — Network Communication
- **Controls:** `MASVS-NETWORK-1` secure all network traffic per best practices;
  `MASVS-NETWORK-2` identity pinning for all remote endpoints under the
  developer's control.
- **Weaknesses:** `MASWE-0026` network traffic not encrypted, `MASWE-0027`
  insecure certificate validation, `MASWE-0028` insecure identity pinning.
- **MASTG tests:** `MASTG-TEST-0217` (insecure TLS protocols in code), `MASTG-TEST-0218`
  (insecure TLS in traffic), `MASTG-TEST-0233` (hardcoded HTTP URLs), `MASTG-TEST-0234` (missing
  hostname verification with SSLSockets), `MASTG-TEST-0235` (cleartext traffic
  configuration), `MASTG-TEST-0236` (cleartext observed), `MASTG-TEST-0242` (missing pinning in
  network security config), `MASTG-TEST-0243` (expired certificate pins), `MASTG-TEST-0244` (missing
  pinning in traffic), `MASTG-TEST-0282` (unsafe custom trust evaluation), `MASTG-TEST-0283`
  (incorrect hostname verification), `MASTG-TEST-0284` (WebView SSL error handling),
  `MASTG-TEST-0285` (outdated Android version trusting user CAs), `MASTG-TEST-0286` (NSC trusting
  user-provided CAs), `MASTG-TEST-0295` (GMS security provider not updated). Cross-platform
  cleartext tests `MASTG-TEST-0237`/`MASTG-TEST-0238`/`MASTG-TEST-0239` are placeholders.
- **Tools:** `manifest_parse` with `include_nsc` (`network_security_config`
  resolved through resources.arsc to the file the manifest names, which need
  not be `res/xml/network_security_config.xml`, plus its cleartext, trust
  anchors and pins; SDK levels); `search_strings` for
  `X509TrustManager`, `checkServerTrusted`, `HostnameVerifier`,
  `ALLOW_ALL_HOSTNAME_VERIFIER`, `SSLSocket`, `CertificatePinner`, `TrustKit`,
  `SSLContext`, `ProviderInstaller`, `TLSv1`, `http://`; `find_urls`;
  `android_api_extractor` (Retrofit annotations, URLs, detected OkHttp3 client
  fields); `knowledge://crypto-patterns`. Device confirmation: `ssl_kill_switch`
  (running package) or `frida_run_script` with `ssl_pinning_universal`, plus
  `mitm_start` / `mitm_read_flows` / `mitm_export_har`. HTTPS interception
  needs the mitmproxy CA staged (root; `mitm_install_ca`) and the device proxy /
  `adb reverse` setup from TOOLS.md (Network). `network_monitor` logs OkHttp,
  HttpURLConnection, WebView.loadUrl and DNS activity.
- **Limits:** Java hooks do not cover Dart/Flutter, native BoringSSL or custom
  sockets, and the absence of a Java trust manager does not prove pinning is
  absent. Pinning status is established by interception succeeding or failing on
  device. Certificate validation and custom trust findings need manual review
  (MASTG `MASTG-TEST-0282`/`MASTG-TEST-0283`). Cross-platform cleartext tests are placeholders.

### MASVS-PLATFORM — Platform Interaction
- **Controls:** `MASVS-PLATFORM-1` secure IPC mechanisms; `MASVS-PLATFORM-2`
  secure WebViews; `MASVS-PLATFORM-3` secure user interface.
- **Weaknesses:** `MASWE-0029` insecure deep links, `MASWE-0030` clipboard
  misuse, `MASWE-0031` untrusted app extensions, `MASWE-0032` insecure intents,
  `MASWE-0033` sensitive native functionality exposed in WebViews,
  `MASWE-0034` WebViews accessing local resources with untrusted content,
  `MASWE-0035` WebViews loading untrusted content, `MASWE-0036` UI data
  exposure, `MASWE-0037` notifications exposure, `MASWE-0038` screenshot/recording
  exposure, `MASWE-0039` overlay attacks, `MASWE-0040` accessibility services
  leak.
- **MASTG tests:** `MASTG-TEST-0393` (unverified App Links), `MASTG-TEST-0394` (missing
  input validation in custom URL schemes), `MASTG-TEST-0381` (insecure PendingIntent
  creation), `MASTG-TEST-0372` (implicit intents for internal communication), `MASTG-TEST-0374`
  (implicit intents carrying sensitive extras), `MASTG-TEST-0250`/`MASTG-TEST-0252` (WebView content
  provider/local file access references), `MASTG-TEST-0334` (native code exposed through
  WebViews), `MASTG-TEST-0320` (WebView sensitive-data cleanup), `MASTG-TEST-0398`/`MASTG-TEST-0400` (WebViewClient
  URL loading handlers), `MASTG-TEST-0399` (SafeBrowsing disabled), `MASTG-TEST-0315` (notifications),
  `MASTG-TEST-0316` (auth data in text inputs), `MASTG-TEST-0258` (keyboard caching attributes),
  `MASTG-TEST-0289` (screenshots during backgrounding), `MASTG-TEST-0291` (screenshot-prevention
  APIs; `MASTG-TEST-0292`–`MASTG-TEST-0294` are placeholders), `MASTG-TEST-0340` (overlay protections), `MASTG-TEST-0403`/
  `MASTG-TEST-0404` (accessibility data sensitivity).
- **Tools:** `manifest_parse` (`components`, `exported_*`, intent filters and
  manifest attributes); `apk_decompile` + `search_strings` over the decoded
  manifest and resources for deep-link schemes, `android:autoVerify`,
  `PendingIntent`, `FLAG_MUTABLE`, `startActivity`, `sendBroadcast`,
  `setComponent`, `registerReceiver`, `getIntent`, `getData`, `loadUrl`,
  `evaluateJavascript`, `addJavascriptInterface`, `setJavaScriptEnabled`,
  `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs`,
  `onReceivedSslError`, `setSafeBrowsingEnabled`, `FLAG_SECURE`,
  `setRecentsScreenshotEnabled`, `setSecure`,
  `setFilterTouchesWhenObscured`, `newNotification`/`NotificationCompat`,
  `AccessibilityService`, `ClipboardManager`, `inputType`;
  `dex_read_pseudocode` with `method` for the containing method; `analyze_code`
  for callers/callees; `quark_scan`; dynamic `frida_run_script` with
  `method_tracer` / `trace_class` / `storage_monitor` / `network_monitor`;
  `adb_shell` to exercise exported components; `adb_ui_dump`/`ui_*` to drive
  flows; `scrcpy_screenshot` for screen-exposure checks.
- **Limits:** an exported-component match is a lead, not proof of sensitive
  functionality; receivers registered at runtime are not in the manifest;
  overlay/accessibility/screenshot tests need device or manual evaluation;
  WebViews and UI logic in Flutter, React Native or native code may be outside
  Java. Placeholder tests are not automated checks.

### MASVS-CODE — Code Quality
- **Controls:** `MASVS-CODE-1` up-to-date platform version; `MASVS-CODE-2`
  mechanism for enforcing app updates; `MASVS-CODE-3` only components without
  known vulnerabilities; `MASVS-CODE-4` validate and sanitize all untrusted
  inputs.
- **Weaknesses:** `MASWE-0041` running on a recent platform version not ensured,
  `MASWE-0042` latest platform version not targeted, `MASWE-0043` enforced
  updating not implemented, `MASWE-0044` dependencies with known
  vulnerabilities, `MASWE-0045` compiler-provided security features not used,
  `MASWE-0046` deprecated APIs or functionality, `MASWE-0047` using
  non-standard APIs for security-critical functionality, `MASWE-0048` malicious
  code included in the app, `MASWE-0049` unsafe dynamic code loading,
  `MASWE-0050` unsafe handling of untrusted data.
- **MASTG tests:** `MASTG-TEST-0245` (references to platform version APIs),
  `MASTG-TEST-0392`/`MASTG-TEST-0382` (referenced/runtime enforced updating APIs), `MASTG-TEST-0272` and `MASTG-TEST-0274`
  (dependencies with known vulnerabilities in the project or app SBOM), `MASTG-TEST-0222`
  (PIC not enabled), `MASTG-TEST-0223` (stack canaries not enabled), `MASTG-TEST-0337` (object
  deserialization of untrusted data), `MASTG-TEST-0339` (SQL injection in Content
  Providers), `MASTG-TEST-0375` (missing validation of data returned from implicit
  intents).
- **Tools:** `manifest_parse` (min/target SDK, components);
  `search_strings` for platform-version checks (`Build.VERSION.SDK_INT`),
  update enforcement (`AppUpdateManager`, in-app update, `DownloadManager`,
  `REQUEST_INSTALL_PACKAGES`), dynamic loading (`DexClassLoader`,
  `PathClassLoader`, `InMemoryDexClassLoader`, `System.loadLibrary`), unsafe
  deserialization (`ObjectInputStream`, `readObject`), SQL
  (`rawQuery`, `execSQL`, `Uri.getPathSegments`), and untrusted-data sinks;
  `dex_read_pseudocode` for method slices; `analyze_code` for callers/callees
  (cross-references, not data flow); `quark_scan` behaviour rules including
  dynamic loading; `elf_checksec` for native PIE, stack canary, fortify,
  RELRO/NX/RUNPATH; `native_strings`/`native_disasm` for native code; `apk_diff`
  for changes between builds (`skip_secrets` optional); `apk_build_check` and
  `dex_info` for structural sanity. Dynamic: `frida_run_script` with
  `dex_dump` (runtime-loaded dex), `method_tracer` and `trace_class`; observe
  update endpoints with `mitm_read_flows` after proxy setup.
- **Limits:** dependency and CVE truth requires the build project or a developer
  SBOM (MASTG `MASTG-TEST-0272`/`MASTG-TEST-0274` and techniques `MASTG-TECH-0130`/`MASTG-TECH-0131`); an APK
  alone cannot resolve transitive dependency versions, and this server bundles
  no CVE database. Cross-references are not taint flow. Malicious code,
  deprecated API impact and non-standard-API severity need manual review.

### MASVS-RESILIENCE — Resilience Against Reverse Engineering and Tampering
- **Controls:** `MASVS-RESILIENCE-1` platform integrity validation;
  `MASVS-RESILIENCE-2` anti-tampering mechanisms; `MASVS-RESILIENCE-3`
  anti-static-analysis mechanisms; `MASVS-RESILIENCE-4` anti-dynamic-analysis
  techniques.
- **Weaknesses:** `MASWE-0051` root/jailbreak detection not implemented,
  `MASWE-0052` app virtualization detection missing, `MASWE-0053` emulated or
  virtual device detection missing, `MASWE-0054` device attestation missing,
  `MASWE-0055` malware detection missing, `MASWE-0056` app attestation missing,
  `MASWE-0057` app resource integrity not verified, `MASWE-0058` runtime code
  integrity not verified, `MASWE-0059` code obfuscation not implemented,
  `MASWE-0060` resource obfuscation not implemented, `MASWE-0061` debug
  artifacts not removed, `MASWE-0062` no application-level payload encryption,
  `MASWE-0063` debug mechanisms not disabled, `MASWE-0064` debugger detection
  not implemented, `MASWE-0065` dynamic analysis tools detection not
  implemented.
- **MASTG tests:** `MASTG-TEST-0224` (insecure APK signature version), `MASTG-TEST-0225`
  (insecure signature key size), `MASTG-TEST-0226` (debuggable manifest flag), `MASTG-TEST-0227`
  (WebView debugging enabled), `MASTG-TEST-0288` (debugging symbols in native binaries),
  `MASTG-TEST-0324`/`MASTG-TEST-0325` (root detection references/runtime), `MASTG-TEST-0338` (storage integrity
  checks), `MASTG-TEST-0341` (hook detection), `MASTG-TEST-0351` (emulator detection), `MASTG-TEST-0352`/`MASTG-TEST-0353`
  (debugging detection), `MASTG-TEST-0368`/`MASTG-TEST-0369` (Java/Kotlin and native obfuscation),
  `MASTG-TEST-0265`/`MASTG-TEST-0264`/`MASTG-TEST-0263` (StrictMode references/runtime/logging), `MASTG-TEST-0247`/`MASTG-TEST-0249`
  (secure screen-lock detection APIs). `MASWE-0017` (device secure lock not
  enforced) is cross-listed from Cryptography.
- **Tools:** `apk_identify` (packers, obfuscators, compilers, anti-tamper);
  `rasp_identify` (vendor + native inventory, stripped/packed section signals);
  `apk_read_signature` (scheme matrix and certificate facts; `verifies` is
  apksigner's exit status, not a trust verdict); `elf_checksec` per `.so`
  (`so_path`, or `apk_path` + `abi`: PIE, NX, RELRO, stack canary, fortify,
  RUNPATH); `native_strings`/`native_exports`/`native_disasm` for debug symbols
  and checks; `search_strings` for `isDebuggerConnected`, `waitForDebugger`,
  `setWebContentsDebuggingEnabled`, `StrictMode`, `su`, `test-keys`, `frida`,
  `Xposed`, `KeyguardManager`, `isDeviceSecure`; `mapping_lookup` for mapping
  facts; `apk_diff` between builds. Dynamic: `frida_spawn` / `frida_attach` /
  `frida_status` (status is liveness only — observe whether the app proceeds),
  `rasp_bypass` with `knowledge://bypass-playbooks`, and
  `knowledge://detection-patterns`. Record device state (root, SELinux, Frida
  version, spawn vs attach, app build) with every run.
- **Limits:** missing hardening is a weakness, not by itself an exploitable bug;
  vendor fingerprints can miss custom protection; obfuscation and attestation
  effectiveness need manual analysis; payload encryption not being verifiable
  from the APK alone; for packed apps, static absence is not evidence of
  absence — runtime DEX recovery (the `dex_dump` Frida script) and memory
  inspection are device work.

### MASVS-PRIVACY — Privacy
- **Controls:** `MASVS-PRIVACY-1` minimize access to sensitive data and
  resources; `MASVS-PRIVACY-2` prevent identification of the user;
  `MASVS-PRIVACY-3` transparency about data collection and usage;
  `MASVS-PRIVACY-4` user control over data.
- **Weaknesses:** `MASWE-0066` inadequate permission management,
  `MASWE-0067` lack of anonymization/pseudonymisation, `MASWE-0068` incorrect
  use of identifiers for tracking, `MASWE-0069` non-privacy-preserving
  functionality, `MASWE-0070` inadequate awareness for privacy-relevant
  actions, `MASWE-0071` inadequate defaults, `MASWE-0072` inadequate privacy
  policy, `MASWE-0073` inadequate data collection declarations, `MASWE-0074`
  inadequate tracking domain declarations, `MASWE-0075` non-reproducible builds,
  `MASWE-0076` lack of data management controls, `MASWE-0077` inadequate data
  visibility controls, `MASWE-0078` inadequate/ambiguous consent.
- **MASTG tests:** `MASTG-TEST-0254` (dangerous app permissions), `MASTG-TEST-0318`
  (references to SDK APIs known to handle sensitive user data), `MASTG-TEST-0319` (runtime
  use of those SDK APIs), `MASTG-TEST-0206` (undeclared PII in network traffic capture);
  permission tests `MASTG-TEST-0255`/`MASTG-TEST-0256`/`MASTG-TEST-0257` are placeholders.
- **Tools:** `manifest_parse` (`categorize_permissions: true` gives the
  dangerous/normal split with per-permission reasons and risk summary;
  `allow_backup`); `search_strings` for `TelephonyManager`, `LocationManager`,
  `getLastKnownLocation`, `getAccounts`, `ContactsContract`, `SmsManager`,
  `ClipboardManager`, `ContentResolver`, `Log.`, advertising/identifier APIs;
  `find_urls` and `android_api_extractor` for endpoints;
  `android_google_services` for Google/Firebase config; `quark_scan` behaviour
  rules (for example send SMS); `knowledge://crypto-patterns` for storage
  patterns. Device: `storage_monitor` and `network_monitor` via
  `frida_run_script` + `frida_read_output`; `mitm_read_flows` /
  `mitm_export_har` for data actually sent; `adb_logcat_start` /
  `adb_logcat_read` for logged data; `adb_shell` to inspect app data on a
  rooted or debuggable target; `adb_ui_dump` / `ui_*` to inspect consent and
  visibility flows.
- **Limits:** purpose, consent, privacy policy and app-store data/tracking
  declarations are not decidable from the APK; a permission or API reference is
  a capability, not proof of collection or sharing; no tracker-domain database
  is bundled; identifier restrictions vary by API level. Placeholder tests are
  not automated checks.

## Phase 4 — Evidence, provenance and reporting

- **Label provenance:** *observed* (tool output or device capture), *inferred*
  (static reading), or *unknown*. Map each finding to its MASVS control and
  MASWE weakness ID (and MASTG test ID when applicable), and cite the tool,
  target build (package, version code, APK sha256 when available), and concrete
  location (class/method, file line, resource id, URL, or native offset — say
  whether it is a file offset or virtual address). Offsets only mean something
  for that build; keep the raw output.
- **Keep leads separate from confirmed findings:** a grep hit, `apk_scan_secrets`
  pattern, `quark_scan` score, or model guess is a lead until a second source or
  the enclosing code confirms it. MASTG tests that require manual evaluation
  (e.g. `MASTG-TEST-0364`–`MASTG-TEST-0366`, `MASTG-TEST-0282`, `MASTG-TEST-0204`) are not satisfied by a match alone.
- **Respect caps and partials:** `search_strings` and `native_strings` report an
  honest total alongside capped matches; `apk_analyze_full` can be `degraded`
  with `tool_statuses`/`errors`. A skipped stage, `missing_tool`, a placeholder
  test, or a truncated result is unknown — do not report the category clean.
- **Dynamic runs:** record root grants, SELinux mode (Enforcing/Permissive),
  Frida version, spawn vs attach, and the app build. State-changing tools
  (install, patch, `mitm_*`, signing, `runtime_monitor`) need approval first;
  `runtime_monitor` gives a bounded one-shot device-observed run (device state,
  optional filtered logcat, one built-in Frida monitor script, normalized
  observations, always detaches/stops). Use `findings_add` /
  `findings_update` / `findings_report` for the structured per-target findings
  store and JSON/SARIF/Markdown/CycloneDX exports, and `memory_write` to keep
  confirmed findings, tried-and-failed attempts, the current hypothesis and
  unknowns for the target.
- **Not established by this sweep:** backend authentication/authorization and
  business logic, dependency SBOM/CVE truth, exploitability from static matches
  alone, runtime reflection/dynamic loading/unpacked code without device
  evidence, and crypto/privacy behavior in non-Java runtimes unless those tools
  and manual checks were run.
