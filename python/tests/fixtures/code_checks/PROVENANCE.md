# Provenance — GAP-1 code-check fixtures (2026-12-31)

All built by `build_code_check_fixtures.sh` from the committed sources in each directory: `aapt2 link` (**aapt2 2.20-15087165**, `~/Android/Sdk/build-tools/37.0.0`, against `platforms/android-36/android.jar`) for the manifest and resources, then the released **dexfile-cli 0.10.1** jar (sha256 `6e27b676b3e960716a0f357522e9ccd2749ed5ade1b3a1644a0f627dc11b8cb8`) `assemble` per smali class and `merge` into `classes.dex`, added with a fixed 1980-01-01 timestamp. Rebuilding gives the same bytes (checked for each APK).

The expected values in `test_gap1_code_checks.py` are what the dexfile-cli master build (`2fb027d`, `hierarchy` and `xrefs --args`) prints for these APKs.

| APK | sha256 | what it holds |
| --- | --- | --- |
| `infra.apk` | `84c6163e3f43cf8ec4c32dca8fea8a63052dab8be30578e96980238cb880c654` | `setJavaScriptEnabled` with a constant `true` and with a parameter |
