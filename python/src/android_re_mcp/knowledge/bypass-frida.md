# Frida Detection Bypass Protocol

## L1: Use hluda (StrongR-Frida) instead of standard frida-server
Push a hluda frida-server to the device and start it, then spawn through it with `frida_spawn_hluda` (turn on the `device-extra` group). Most RASP port scans and module name checks will fail to find it. StrongR-Frida publishes binaries only up to 16.1.11, so a Frida 17 client needs a locally built server; the stealth server from `frida_server_push` is the usual first step.

## L2: Hide Frida files from fopen
```js
Interceptor.attach(Process.getModuleByName("libc.so").getExportByName("fopen"), {
    onEnter: function(args) {
        var p = args[0].readUtf8String();
        if (p && (p.indexOf("frida") !== -1 || p.indexOf("gum-js") !== -1))
            args[0] = Memory.allocUtf8String("/dev/null");
    }
});
```
This hides files whose path names Frida. It does not hide Frida's lines in `/proc/self/maps`: that needs the read side filtered, which the shipped `frida_detection_bypass` script does.

## L3: Block port 27042 connections
```js
Interceptor.attach(Process.getModuleByName("libc.so").getExportByName("connect"), {
    onEnter: function(args) {
        var port = args[1].add(2).readU16();
        port = ((port & 0xFF) << 8) | ((port >> 8) & 0xFF);
        if (port === 27042) args[1].add(2).writeU16(0);
    }
});
```

## L4: Embedded gadget (no frida-server needed)
Patch APK: inject `System.loadLibrary("gadget")` into Application.onCreate(), place signed `libgadget.so` in `lib/<abi>/`. Use frida-gadget config JSON. Rebuild, sign, reinstall.

## L5: Rename gadget
Use a benign name like `librenderer.so`. Load via patched smali.

## Anti-debug checks

Apps also look for a debugger or tracer, and Frida's own ptrace use can trip them. Find the check before you bypass it:

- **Java:** `Debug.isDebuggerConnected()`, `Debug.waitingForDebugger()` and the `FLAG_DEBUGGABLE` bit of `ApplicationInfo`. `frida_run_script` with `detect_probe` (`FAMILIES: 'debug'`) logs the calls without changing their results; `dex_strings` or `search_strings` for `isDebuggerConnected` finds the callers.
- **TracerPid:** native code reads `/proc/self/status` and checks `TracerPid:` is 0. Look for `TracerPid` and `/status` in `native_strings`.
- **ptrace:** a process that calls `ptrace(PTRACE_TRACEME)` or attaches a child to itself blocks any other tracer, and a failed call tells it one is attached. `native_detect_imports` lists the libraries that import `ptrace`; `native_svc_scan` finds direct `svc #0` calls with syscall 117 (arm64 `ptrace`), which no libc hook sees.
- **Timing:** `clock_gettime` or `System.nanoTime` around a code block; a hook or breakpoint makes it slow.

Bypass:

- `frida_detection_bypass` clears `FLAG_DEBUGGABLE` on the `ApplicationInfo` the app reads and makes every libc `ptrace` call return -1. That stops an app attaching a tracer to itself, but an app that reads a failing `PTRACE_TRACEME` as "already traced" will still fire: hook that call yourself and return 0.
- `TracerPid`: filter the read side of `/proc/self/status` the way the script filters `/proc/self/maps`.
- Direct syscalls: patch the `svc` site (`native_patch_instructions`) or hook the calling function; see `knowledge://native-re`.

[STUCK] If detection still fires: binary-patch the detection routine in the native library using Ghidra + hex editor.
