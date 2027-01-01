# Provenance — GAP-21 manifest surface fixtures (2026-12-31)

## manifest_surface.apk
- Built by `build_manifest_surface.sh` from the committed `manifest_surface.xml` and `manifest_surface_res/values/strings.xml` with **aapt2 2.20-15087165** (`~/Android/Sdk/build-tools/37.0.0/aapt2 compile` then `link`) against `platforms/android-36/android.jar`, 2026-12-31. Rebuilding gives the same bytes.
- sha256 `6613133434acb3b395106af3600ab71ce9564285de6e029dba7feac3123775e7` (sources: `manifest_surface.xml` `1df8c4a74741cbe267dd26c8e82d5c1a71ed0319010c7c1bd4b10a9c6344a6ae`, `strings.xml` `d89528eefcc3bf9d0a899534254fd8858090e457d35e821223a45c1239720e08`).
- A real binary AXML manifest with a resource table. aapt2 compiles `launchMode` to an integer (androguard prints `2`), `foregroundServiceType` to flags (`0x00000009`), `protectionLevel` to flags (`0x00000012`), and the deep-link host to a reference (`@7F010000`) that resolves to `links.example.com` through resources.arsc.

## platform_manifest_attrs.txt
- The `attr/launchMode` and `attr/foregroundServiceType` blocks of `aapt2 dump resources platforms/android-36/android.jar` (stdout), written by the same script, 2026-12-31. sha256 `e8fa5784843caa4614e8d10a1534ac01383ceac76cccc7d44ac67e870c76cf4f`.
- `test_gap21_manifest_surface.py` checks `static._LAUNCH_MODES` and `static._FOREGROUND_SERVICE_TYPES` against it.
