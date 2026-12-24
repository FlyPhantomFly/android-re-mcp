# Provenance — the 2026-12-24 audit fixtures (built on this host)

Built 2026-12-24 by `tests/fixtures/build_audit_fixtures.sh`. The sources
(`exported_components.xml`, `exported_components_base.xml`,
`variant_pcs.c`) are committed next to the artifacts; nothing here was
written by hand as bytes.

## exported_components.apk / exported_components_base.apk

- Tool: **aapt2 2.20-13193326** (`~/Android/Sdk/build-tools/36.0.0/aapt2 link`),
  framework `android.jar` from the newest installed platform.
- sha256
  - `exported_components.apk` `0750727155cf35c07d3088bdf167f7561bc5ba61fffb59a8facfd6b0d8d45d6c`
  - `exported_components_base.apk` `cb6f1677848cd5da2ab8fa2bf3fd5660dff0353c6160cf096a4396fbcb5d8c26`
- Both carry a real **binary AXML** manifest, which is the point: the bugs
  these fixtures pin are in what androguard reports from compiled AXML, not
  from text XML.
- `exported_components.apk` declares, with `minSdkVersion 23` / `targetSdkVersion 30`:
  - `<uses-permission-sdk-23 android:name="android.permission.READ_SMS"/>` —
    androguard's `get_permissions()` does not report this tag, so
    `manifest_parse`, `vuln_sweep` and `apk_diff` all reported the app as not
    requesting `READ_SMS` (F-03).
  - activity `.Implicit` — an intent filter and **no** `android:exported`.
    Under targetSdk 30 Android exports it; `apk_diff` counted only the
    explicit attribute and so reported no change when it appeared (F-05).
  - provider `.ReadOnlyGuard` — `exported="true"` with `android:readPermission`
    **only**, so any app may write to it. It raised no finding because a
    single permission of any kind counted as protected (F-04).
  - provider `.NoGuard` (exported, no permission) and `.FullGuard`
    (`android:permission`) as the controls either side of it.
- `exported_components_base.apk` is the same manifest with `.Implicit`
  removed and `versionCode` 2, so `apk_diff(base → components)` has exactly
  one added implicitly-exported component to find.

## libvariant_pcs.so

- Tool: **NDK 29.0.14206865**, `aarch64-linux-android26-clang -shared -fPIC -O2`.
- sha256 `c0b53d7b4e434fa19941e9a79802ca99ddeae14044121a4575127a585d0deb0d`
- Exports three symbols, each pinning one half of F-06:
  - `vecfn` — `__attribute__((aarch64_vector_pcs))`. readelf prints a
    `[VARIANT_PCS]` column **between Vis and Ndx**, which shifted every later
    column, so the parser read the name as the Ndx number (`"11"`).
  - `ifn` — an ifunc. GNU readelf prints its type as `<OS specific>: 10`,
    three whitespace-separated tokens where llvm-readelf prints `IFUNC`;
    the symbol was dropped entirely.
  - `plain` — an ordinary exported function, the control.
- Verify the markers with:
  `readelf --dyn-syms --wide libvariant_pcs.so | grep -E 'VARIANT_PCS|OS specific'`
