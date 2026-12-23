# Crash fixtures

Captured on 2026-12-22 from f982678d (OnePlus CPH2487, Android 16, SELinux Enforcing, KernelSU).

- `r8_crash_mapping.txt`: the unedited `--pg-map-output` of R8 9.2.4-dev (Android build-tools 37.0.0, `lib/d8.jar`) for `Main.java.txt` with `rules.pro.txt`. `Guard.check` is inlined into `Parser.step`, and `Parser` is renamed to `com.example.a`.
- `logcat_crash_r8.txt`: the unedited `adb logcat -b crash -d` after running that build on the device (`CLASSPATH=/data/local/tmp/r8fix.dex app_process /system/bin com.example.Main`; the crash buffer was empty before). AndroidRuntime prints the trace twice because an app_process has no activity manager to report to.
- `tombstone_zygote64_head.txt`: lines 1 to the end of the first backtrace of `/data/tombstones/tombstone_07` (a zygote64 SIGSEGV from 2026-12-10), unedited.
- `dropbox_data_app_crash.txt`: `adb shell dumpsys dropbox --print data_app_crash`, with three edits: the crashing app's package name is replaced by `com.example.crashy` everywhere, its version by `v1 (1.0)`, and its build's r8-map-id by the sha256 of `com.example.crashy` (`ec98e28b...`), so the fixture does not identify that app or build.

Build:

```
javac --release 11 -d cls Main.java
java -cp d8.jar com.android.tools.r8.R8 --release --min-api 24 --lib android-37.2/android.jar --pg-conf rules.pro --pg-map-output mapping.txt --output out.zip cls/com/example/*.class
```
