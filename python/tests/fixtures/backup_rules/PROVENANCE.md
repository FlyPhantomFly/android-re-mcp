# Provenance — GAP-20 backup-rule fixtures (2027-01-01)

Built by `build_backup_rules.sh`, which runs `../code_checks/build_code_check_fixtures.sh` over this folder: `aapt2 link` (aapt2 2.20-15087165, build-tools 37.0.0, platform android-36) for the manifest and `res/xml`, and the released dexfile-cli 0.10.1 jar (sha256 `6e27b676b3e960716a0f357522e9ccd2749ed5ade1b3a1644a0f627dc11b8cb8`) `assemble` for a placeholder class. Rebuilding gives the same bytes (checked for each). The expected values in `test_gap20_backup_rules.py` are what `_manifest_extras` reads from these APKs.

| APK | sha256 | what it holds |
| --- | --- | --- |
| `include_all.apk` | `3cb2f15b20b4a03edbfe31e89b7b02ddc47d3c75bb25e3852cfab5e517ae7e4b` | targetSdk 34; every domain included in `fullBackupContent` and both `dataExtractionRules` sections |
| `exclude_all.apk` | `6ce36ea7c028a9aa5b93b274219e7118700fcf8be3469ef8cec885c89c756afc` | targetSdk 34; every domain excluded in both files and both sections |
| `mixed.apk` | `2f0fafef923f50f291dedcdf06448b12d07008ab7c8f14e1f49c4496d8c3b815` | targetSdk 34; cloud-backup with `disableIfNoEncryptionCapabilities` excluding `secrets.xml` and databases, no device-transfer section; `fullBackupContent` including `docs/` minus `docs/private/` and `settings.xml` with `requireFlags` |
| `legacy.apk` | `1acb3cf27b63c204e2398c850012a18861dcd678fec18ef35237daa8cc8d20db` | targetSdk 30; the mixed `dataExtractionRules` (ignored) and a `fullBackupContent` excluding databases |
| `cloud_only.apk` | `6d2d117a93dbead386955d4ded4a1c540a4d6c639b701c06be45120c3a28776f` | targetSdk 34; only `fullBackupContent`, excluding databases |
| `backup_off.apk` | `35eaf464b064f5addea5de6196aab55f3ff33ed94e7c47d8088c86194dc8e8b6` | targetSdk 34; `allowBackup="false"` and no rules |
