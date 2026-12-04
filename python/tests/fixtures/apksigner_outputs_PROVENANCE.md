# Provenance — apksigner fixtures (live-captured)

Captured 2026-12-03 on this host (Parrot Security 7.4, x86-64).

- Tool: `apksigner` from Android SDK build-tools **34.0.0**
  (`/home/dragon/Android/Sdk/build-tools/34.0.0/apksigner`, `--version` → `0.9`).
  Format strings cross-checked against the tool's own bytecode
  (`build-tools/34.0.0/lib/apksigner.jar` → `ApkSignerTool.class`): the signer
  headers are `Signer #<n>`, `Signer (minSdkVersion=<n>)` (v3 rotation) and
  `Source Stamp Signer`; the scheme lines are
  `Verified using v1 scheme (JAR signing): <bool>` and
  `Verified for SourceStamp: <bool>`.
- Input: `notesdemo.apk` signed with uber-apk-signer 1.3.0 (debug keystore)
  → `app-aligned-debugSigned.apk` (see tests/fixtures/notesdemo.apk).
- `apksigner_verify_verbose_v1v2v3.txt`:
  `apksigner verify --verbose --print-certs app-aligned-debugSigned.apk` (rc 0).
- `apksigner_multisigner_verbose.txt`: same input re-signed with two signers
  (keytool-generated `test-ks2.jks` + the host's debug keystore, v1+v2 only,
  v3 disabled — rotation needs a lineage): `Number of signers: 2`.
- `apksigner_tampered_verbose.txt`: the signed APK with 10 corrupt bytes in
  `classes.dex`, repacked → `apksigner verify --verbose --print-certs`
  (rc 1, `DOES NOT VERIFY` + ERROR lines).
- `notesdemo_debugSigned.apk`: the uber-apk-signer output itself
  (`app-aligned-debugSigned.apk` from the run above), committed so
  `apk_read_signature` can run end to end against a real signature; its
  cert SHA-256 digest is the `1e08a903…` value asserted in the tests.
