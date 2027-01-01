# splitdemo.apks

A real split delivery for the GAP-24 tests (`test_gap24_split_install.py`): `base.apk`, `split_config.arm64_v8a.apk` and `split_config.x86_64.apk`, the names the device stores them under and `adb_app_pull` pulls.

- Built 2026-12-31 by `build_splitdemo.sh` from `splitdemo/` (`AndroidManifest.xml`, `MainActivity.java`, `demo.c`): javac `--release 8`, d8 and aapt2 from build-tools 37.0.0 (aapt2 2.20-15087165), android-36 `android.jar`, NDK 29.0.14206865 clang for `libdemo.so` (arm64-v8a and x86_64, `max-page-size=16384`), bundletool 1.18.3 `build-bundle`, `build-apks` and `extract-apks` with one device spec per ABI (sdkVersion 34).
- bundletool signed the parts with the debug keystore at `~/.android/debug.keystore` (certificate SHA-256 `4bedcf513e9a317d99481576a1686644c5506eba149ea373a743768534d7489f`, CN=Android Debug). Another machine's debug key gives other bytes; two builds here gave the same sha256.
- sha256 `f122a9d290207879839c3876fef397577bcb07e5d5ddd76665f2d80bc1e8584b`; members stored (`zip -0`), dated 2026-01-01 (`SOURCE_DATE_EPOCH`).
- bundletool adds `requiredSplitTypes="base__abi"` to the base and stores `libdemo.so` uncompressed at a 16 KB-aligned offset in each config split, with `extractNativeLibs="false"`, as Play delivers.
- Checked on emulator-5554 (API 36, x86_64) and f982678d (Android 16, arm64): base plus its ABI split installs with `install-multiple`, the activity logs "splitdemo native ok" from `libdemo.so` loaded out of the config split, and the base alone fails with `INSTALL_FAILED_MISSING_SPLIT`.
