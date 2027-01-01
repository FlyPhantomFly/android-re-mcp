# Stuck Protocol

Use this when a bypass attempt has failed and you are blocked.

## Step 1 — Document what failed

Update memory using `memory_write`:
- What was tried (exact script / technique)
- What happened (crash, detection, kill, silent failure)
- Which level of the escalation ladder you are on

## Step 2 — Gather more information

- `adb_logcat_read(200)` — look for security SDK log messages
- `adb_shell("logcat -d | grep -iE 'zimper|guard|promon|detect'")` — filter security events
- `adb_crash_log(package)` — if the app died, the exception (the root cause is the last entry of `causes`) or the signal and abort message, and the native backtrace from a tombstone (a RASP kill often shows as SIGABRT or SIGSEGV with SI_TKILL; `frames_detail.pc_candidates` lists raw and ARM64 PAC/TBI-stripped PCs for symbol lookup); add `mapping_path` to retrace Java frames
- Check if app continues running or kills itself (different implications)

## Step 3 — Re-read knowledge

- `knowledge://detection-patterns` — did you miss a detection vector?
- `knowledge://bypass-playbooks` — is there a higher escalation level?
- The `bypass-frida` prompt's anti-debug section — a ptrace, TracerPid or debugger check can look like Frida detection.

## Step 4 — Alternative approach

Choose one:

1. Switch to static-only analysis — extract as much as possible from decompiled code.
2. Use a non-rooted device with a Frida gadget embedded in the APK (`inject_gadget`; `knowledge://repackaging` covers the signature checks a re-signed app runs).
3. Binary-patch the native library's protection routine (advanced; `knowledge://native-re` finds it through `native_detect_imports` and `native_svc_scan`).
4. Use a different version of the app (older versions may have fewer protections).
5. If the app kills Frida before its code is decrypted, read memory without Frida: `module_dump` with `method: "proc"` (root) and `so_reconstruct`, as in `knowledge://unpacking`.

## Step 5 — Update hypothesis

Write your new hypothesis in memory and state the next specific action.

[DONE] You are no longer stuck when you have a clear next action.
