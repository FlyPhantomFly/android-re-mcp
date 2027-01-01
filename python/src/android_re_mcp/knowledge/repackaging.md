# Repackaging Protocol

Use this when the assessment needs a modified build: a patched check, an embedded Frida gadget, a debuggable flag or a changed network config. Target: `{{apk_path}}` (package `{{package}}`). Re-signing changes the signer, and many apps check for that: plan for it before the first install.

## Step 1 — Get one APK

- An installed app: `adb_app_pull(package, merge=true)` pulls base and splits and merges them.
- A split delivery (.apks/.xapk/.apkm or a folder of module APKs): `apk_merge_splits(input_path, output_apk)` writes one standalone unsigned APK. Native libraries live in the `split_config.<abi>.apk` part, so patching native code or adding a gadget needs the merged APK (or all parts signed alike).
- `apk_read_signature(apk_path)` records the original signer (schemes, certificate digest) before you change anything: you will need it to recognise a signature check.

## Step 2 — Patch

Pick the smallest edit that does the job:

- **Dex, no rebuild:** `dex_patch` with ops (`return-constant`, `replace-method-body`, `replace-const-string`, `rename`, …) on `apk_path` writes the changed dex files to `output_dir`; try `dry_run: true` first, then `dex_validate` and `dex_swap` each one back into an APK copy.
- **Smali and resources:** `apk_decompile(apk_path)` gives the apktool tree; `smali_patch` edits one class (keeps a `.bak`); `apk_build_check(smali_dir)` lints the manifest, resources and dex before a build.
- **Native:** see `knowledge://native-re` Step 6.
- **Frida gadget:** `inject_gadget(apk_path)` decompiles, copies the gadget `.so` for the app's ABI, loads it from the application class's `<clinit>` (or the launcher activity), rebuilds and signs. Use it when the device has no root or the app detects the Frida server.

## Step 3 — Rebuild and sign

- An apktool tree: `apk_rebuild_sign(smali_dir)` builds and signs in one step.
- A changed APK (`dex_swap`, `zip_update`, merged splits): `apk_sign(apk_path)` with the debug keystore or your `[signing]` config. Split parts must all carry the same signer; `apk_sign` signs one APK per call, so sign each part with the same config, or install the merged APK instead.
- `apk_read_signature` on the output confirms the new signer.

## Step 4 — Install

- `adb_install(apk_path)` installs one APK. An installed copy with the original signer blocks the update (`INSTALL_FAILED_UPDATE_INCOMPATIBLE`): uninstall it first, with the user's approval, since that deletes the app's data.

## Step 5 — Signature and installer checks

If the re-signed app exits, shows an error or behaves differently, look for the checks it runs on itself:

- **Java signer checks:** `search_strings` over the jadx or apktool tree, or `dex_strings`, for `GET_SIGNATURES`, `GET_SIGNING_CERTIFICATES`, `signingInfo`, `getApkContentsSigners`, `hasSigningCertificate`, `checkSignatures` and `MessageDigest` near a certificate. `dex_xrefs` with `class_name: "android.content.pm.PackageManager"`, `method: "getPackageInfo"` finds the callers (ask for `android.app.ApplicationPackageManager` too).
- **Installer checks:** `getInstallerPackageName` and `getInstallSourceInfo` (expects `com.android.vending`), and Play Integrity or licensing calls (`com.google.android.play.core.integrity`, `com.android.vending.CHECK_LICENSE`). A server-side verdict cannot be fixed in the APK.
- **Native checks:** the library opens its own APK (look for `base.apk`, `META-INF`, `APK Sig Block 42` in `native_strings`) and hashes the signing block; `native_detect_imports` and `native_svc_scan` show direct `openat` use.
- **Observe before patching:** `frida_run_script` with `detect_probe` logs `getPackageInfo` and friends without changing results, with stacks (`STACK: 'true'`) pointing at the caller.
- **Fix:** `dex_patch` `return-constant` on the check method, or hook `getPackageInfo` to return the original signature bytes you recorded in Step 1. Packers and RASP SDKs often check integrity natively as well: `rasp_identify` first, and see `knowledge://bypass-playbooks`.

## Limits

- Re-signing always changes the signer; anything that trusts the signer (shared user IDs, signature permissions, key attestation, Play Integrity) sees a different app.
- `apk_merge_splits` refuses marker-protected bundles, and its output is unsigned by design.

[DONE] Repackaging is done when the patched app installs, starts, and reaches the code you changed, and you have noted every check you had to defeat.
