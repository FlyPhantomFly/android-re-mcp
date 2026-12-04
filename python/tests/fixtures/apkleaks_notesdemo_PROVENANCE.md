# Provenance — apkleaks_notesdemo.json (live-captured)

- Captured 2026-12-03 on this host.
- Tool: `apkleaks` (PyPI `apkleaks`, installed in `~/frida`), invoked
  exactly as the handler invokes it:
  `apkleaks -f notesdemo.apk -o <out>.json --json` (rc 0).
- Input: `tests/fixtures/notesdemo.apk`.
- The old tracked `notesdemo_apkleaks.json` was REMOVED in the F-07
  round because the suite rewrote it whenever apkleaks/jadx versions
  differed (and apkleaks deletes its own `-o` file beside the APK when
  nothing was scanned). This copy sits under a distinct name and parser
  tests read it read-only.
