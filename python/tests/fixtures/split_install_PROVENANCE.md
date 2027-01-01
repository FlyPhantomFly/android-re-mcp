# split_install fixtures

Real adb output for `test_gap24_split_install.py`, captured 2026-12-31 on emulator-5554 (AVD Pixel_x86_64_api36, `google/sdk_gphone64_x86_64/emu64xa:16/BE2A.250530.026.F3/13894323:userdebug/dev-keys`, adbd not rooted) with adb 1.0.41 (platform-tools 37.0.3-16887417). The test package is `com.example.splitdemo` from `../splitdemo.apks`; every command ran from the directory holding the APKs, so paths are relative. Each file keeps the stream adb wrote to.

| File | Command (`adb -s emulator-5554 …`) | rc | sha256 |
| --- | --- | --- | --- |
| `install_multiple_ok.stdout` | `install-multiple -r -t base.apk split_config.x86_64.apk` | 0 | `7fc0023a6402c7bd7abd98bb3e580968de4833eed07d88d1cc8d70819d69c7a0` |
| `install_missing_split.stdout` | `install -r -t base.apk` | 1 | `bd861cefc9537a18f3c462e5358a09ef4af5d76af069bba5f735822306ccb666` |
| `install_missing_split.stderr` | `(same)` | 1 | `e0dd974433528cd6676616f5fbe90ca6567c7d96fc1db42e1a3597a8d00be46d` |
| `install_incompatible.stdout` | `install-multiple -r -t over a copy with another signer (parts re-signed by uber-apk-signer 1.3.0 --allowResign; their .idsig made adb use an incremental install)` | 1 | `aef1485a88366f18e0f38c56189acd2d9b2c182a9dd631a0dacaf47717be02a8` |
| `install_incompatible.stderr` | `(same)` | 1 | `82389ec1de957280abbd4543f4c99d955a5ad0081073799d96691b5250c20358` |
| `install_no_certificates.stdout` | `install -r -t python/tests/fixtures/notesdemo.apk (unsigned)` | 1 | `0297b858e42595782995f81f3a29b0bfb648978673a4daa8bc77db2a423d2a17` |
| `install_no_certificates.stderr` | `(same)` | 1 | `1282ab414eb5eefce50e8374177d96eefde87f51f32e4cea95079dce9b004947` |
| `install_stat_failed.stdout` | `install-multiple -r -t base.apk missing_split.apk` | 1 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `install_stat_failed.stderr` | `(same)` | 1 | `87829e34b4ca3927ccb90a3f18818ccebfd05cf708b9ea256a9c0e29d8172c38` |
| `cmd_uninstall_keep.stdout` | `shell cmd package uninstall -k com.example.splitdemo` | 0 | `7fc0023a6402c7bd7abd98bb3e580968de4833eed07d88d1cc8d70819d69c7a0` |
| `cmd_uninstall_unknown.stdout` | `shell cmd package uninstall com.example.splitdemo (not installed)` | 1 | `f9646c55ffe6e79f6859da172df98883a62129949ea6c4730be71346d4659410` |
| `list_system.stdout` | `shell pm list packages -s com.android.settings` | 0 | `a196328cd3fcc18e8bb5dcd904de89f0ec9129bf6218a4c806a6322033886331` |
| `list_system_prefix.stdout` | `shell pm list packages -s com.android.setting` | 0 | `a196328cd3fcc18e8bb5dcd904de89f0ec9129bf6218a4c806a6322033886331` |
| `list_uninstalled.stdout` | `shell pm list packages -u com.example.splitdemo (after uninstall -k)` | 0 | `5c80fb3b5cb1c6ed66a2fd86b9568bf8360382a5e4225acb5c1d20bde90594c8` |
| `pm_path_after.stdout` | `shell pm path com.example.splitdemo (installed)` | 0 | `bf9bcde14fd0b3fbaf66d2f0a611b19097014c59bcf61e49ba5002bc30e0005b` |
| `splitdemo_base_apktool.yml` | `apktool 2.12.1 d base.apk: its apktool.yml (host tool, not adb)` | 0 | `e14eb5da74a5b0815d60d72af3cea0eaecd23e5aa2f701312c2bb420635aa4f8` |
| `splitdemo_base_decoded_manifest.xml` | `apktool 2.12.1 d base.apk: its decoded AndroidManifest.xml (host tool, not adb)` | 0 | `9afe3fb240375ae5ad210149b7f87d140382fe55b25bafd4b254905303966fd8` |

Also captured but not used as fixtures (in the maintainer's local `reports/phase-1-2027-2026-12-31/gap-24/captures/`): `adb uninstall -k` on API 36 prints four lines of advice on stdout ("The -k option uninstalls the application while retaining the data/cache. … execute 'adb shell cmd package uninstall -k'.") and exits 1 without uninstalling, which is why `adb_uninstall` uses `cmd package uninstall`; uber-apk-signer 1.3.0 without `--allowResign` skips an already signed APK ("already signed SKIP") and exits 2. Nothing was edited.
