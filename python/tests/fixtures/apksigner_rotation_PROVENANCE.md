# Provenance — apksigner_rotation_verbose.txt (live-captured)

- Captured 2026-12-05 on this host.
- Tool: apksigner from Android SDK build-tools **34.0.0** (`--version` → 0.9).
- Input: `notesdemo.apk` signed in two stages: (1) `apksigner sign --ks ks1.jks
  --min-sdk-version 28`, (2) `apksigner rotate --old-signer --ks ks1.jks
  --new-signer --ks ks2.jks --out lineage.bin` (throwaway keytool keystores,
  CN=Key One / CN=Key Two), then `apksigner sign --lineage lineage.bin --ks ks1.jks
  --next-signer --ks ks2.jks --in rot_stage1.apk --out rotated.apk`.
- Command: `apksigner verify --print-certs --verbose rotated.apk` (rc 0).
- The real v3.1 rotation header is
  `Signer (minSdkVersion=33, maxSdkVersion=2147483647) certificate DN: …` —
  both a min AND a max SDK follow `minSdkVersion=`. This is the line the
  pass-2 F-54 correction pins the parser against.
