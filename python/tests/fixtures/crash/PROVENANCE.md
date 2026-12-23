# Crash fixtures

Captured on 2026-12-22 from f982678d (OnePlus CPH2487, Android 16, SELinux Enforcing, KernelSU).

- `r8_crash_mapping.txt`: the unedited `--pg-map-output` of R8 9.2.4-dev (Android build-tools 37.0.0, `lib/d8.jar`) for `Main.java.txt` with `rules.pro.txt`. `Guard.check` is inlined into `Parser.step`, and `Parser` is renamed to `com.example.a`.
- `logcat_crash_r8.txt`: the unedited `adb logcat -b crash -d` after running that build on the device (`CLASSPATH=/data/local/tmp/r8fix.dex app_process /system/bin com.example.Main`; the crash buffer was empty before). AndroidRuntime prints the trace twice because an app_process has no activity manager to report to.
- `tombstone_zygote64_head.txt`: lines 1 to the end of the first backtrace of `/data/tombstones/tombstone_07` (a zygote64 SIGSEGV from 2026-12-10), unedited.
- `dropbox_data_app_crash.txt`: `adb shell dumpsys dropbox --print data_app_crash`, with three edits: the crashing app's package name is replaced by `com.example.crashy` everywhere, its version by `v1 (1.0)`, and its build's r8-map-id by the sha256 of `com.example.crashy` (`ec98e28b...`), so the fixture does not identify that app or build.
- `dropbox_caused_by.txt`: the head and the second and third entries of `adb shell dumpsys dropbox --print data_app_crash` (2026-12-22 21:45-21:46), with two edits: the app's package name is replaced by `com.example.caused` everywhere, and its build's r8-map-id by the sha256 of `com.example.caused` (`7d2ae58d...`).
- `logcat_crash_r8_caused.txt` and `r8_crash_caused_mapping.txt`: the same build steps for `Main.java.txt` with `Main_caused.diff.txt` applied (`run()` wraps the error in a RuntimeException); the lines of that run's pid from `adb logcat -b crash -d`, unedited, and the unedited mapping.
- `logcat_crash_native.txt`: the `F libc` lines of `adb logcat -b crash -d` on 2026-12-23, unedited: two init aborts and a SIGSEGV sent by `kill` to a shell `sleep` and to the Settings app (crash_dump failed for both, so no tombstone or dropbox entry exists).

Build:

```
javac --release 11 -d cls Main.java
java -cp d8.jar com.android.tools.r8.R8 --release --min-api 24 --lib android-37.2/android.jar --pg-conf rules.pro --pg-map-output mapping.txt --output out.zip cls/com/example/*.class
```
