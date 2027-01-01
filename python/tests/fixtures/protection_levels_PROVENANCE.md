# Provenance — GAP-19 protection-level fixtures (2026-12-31)

## protection_levels.apk
- Built by `build_protection_fixtures.sh` from the committed `protection_levels.xml` with **aapt2 2.20-15087165** (`~/Android/Sdk/build-tools/37.0.0/aapt2 link`) against `platforms/android-36/android.jar`, 2026-12-31. Rebuilding gives the same bytes.
- sha256 `74a98f3b25cc15e800917d5da1b399811a80f41913145e6109d0784b55b202d1` (source `protection_levels.xml` `305f59bbad8a21a0a8573152b9710968a87d16d764284bb47044907ba95f914c`).
- A real binary AXML manifest. aapt2 compiles `protectionLevel` to an integer (`signature` 0x2, `signature|privileged` 0x12, `normal` 0x0, `dangerous` 0x1; `t.prot.IMPLICIT` has no attribute, which Android reads as normal), and androguard reports it as the hex string `0x00000002`.
- Before the fix, `vuln_sweep` on this APK raised no exported-component finding: every component came back `protected: true`.

## platform_permission_levels.txt
- An extract of `adb -s f982678d shell pm list permissions -f -g` (stdout) on f982678d (OnePlus CPH2487, Android 16, `OnePlus/CPH2487/OP5961L1:16/BP2A.250605.015/T.R4T3.3519973-125d5b0-1284739:user/release-keys`), 2026-12-31.
- Full capture sha256 `f83094e71cfc53d748c5133212a90a9e3d0c66ba2ed26bcb2c959d9e3273cfc5` (394,200 bytes, not committed: it lists every installed app's permissions). The extract keeps, unedited, the `+ permission:`, `package:` and `protectionLevel:` lines of the 56 permissions in `sweep._PLATFORM_STRONG` / `sweep._PLATFORM_WEAK` and of the 101 `android.permission.BIND_*` permissions the `android` package defines; label and description lines are dropped.
- Extract sha256 `7a4308db27f075ab8e3281e29f4dd657b9c0a7f4a0754fbad65ce79c06a5c2ec`.
- `test_gap19_protection_levels.py` checks the sweep's tables against it.
