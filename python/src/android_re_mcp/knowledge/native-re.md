# Native Reverse Engineering Protocol

Use this when the logic you need lives in a `.so`: JNI methods, detection code, crypto, a packer's loader, or a game engine. Target: `{{apk_path}}` (package `{{package}}`). Every native tool takes `so_path`, or `apk_path` with `abi` to pick the library set.

## Step 1 — Inventory

- `rasp_identify(apk_path)` lists every library per ABI and names the known ones (packers, RASP, frameworks, SDKs, runtimes), with stripped or packed section-table signals.
- `elf_checksec` per library: PIE, NX, RELRO, canary, fortify.
- `native_exports` and `native_strings` (`interesting_only: true`) on the app's own libraries. A library with no useful exports and no readable strings is often packed: go to `knowledge://unpacking` Step 4.

## Step 2 — Link Java to native

- `jni_bindings(apk_path)` lists every `native` method in the dex and links it to exported `Java_…` symbols and to static `JNINativeMethod` tables. `matched` is candidate presence, not proof of registration; `unknown` means the scan was partial.
- Methods with no candidate are registered at runtime: run `frida_run_script` with `jni_watch`, which reports `RegisterNatives` with each method's module and offset, and the Java fields native code reads and writes.
- `module_watch` reports every library loaded after the hook, including one decrypted at runtime.

## Step 3 — Find the interesting code

- Detection: `native_detect_imports` says which library imports `ptrace`, `access`/`faccessat`, the system-property readers or `dlopen`. `native_svc_scan` lists direct `svc #0` syscalls (arm64 only) with the syscall number when a `movz x8` sets it; code that avoids libc to call `openat`, `ptrace` or `kill` directly is a strong detection signal. `syscall_lookup` turns a number into a name.
- Crypto: `native_crypto_constants` finds AES s-boxes, hash IVs, CRC and TEA constants and Base64 alphabets; `variants: true` adds perturbed tables, which custom crypto uses. Confirm captured inputs and outputs with `crypto_evidence` rather than trusting the constant alone.
- References: `so_xrefs(so_path, address)` finds branches and arm64 `adrp` pairs that reach an address (for example a string from `native_strings`); literal pools, GOT/PLT indirection and `movz/movk`-built constants are not followed, so an empty answer is not proof of no reference.
- `native_map_address` converts between virtual address and file offset; say which one you quote.

## Step 4 — Read the code

- `native_disasm(so_path, target)` disassembles from a symbol or an `0x` virtual address with radare2 (`mode` `graph` or `pseudocode`).
- For anything load-bearing, cross-check in a second tool: IDA, Ghidra or the `rea` companion. Two disassemblers agreeing is evidence; one is a lead.
- `rop_gadgets` is for exploit work on a library, not for understanding it.

## Step 5 — Confirm at runtime

- Hook the function with your own `frida_spawn`/`frida_attach` script at module base plus virtual offset; `ptr_walk` follows a pointer chain from `module+offset`.
- A library decrypted in memory: `module_dump` then `so_reconstruct` (`runtime-extra` group), then repeat Steps 1–4 on the rebuilt file.
- Emulation (unidbg) or an on-device debugger (edbg) are companion servers; a disagreement between emulation and the device is a finding.

## Step 6 — Patch (when the assessment allows it)

- `zip_extract` copies the library out; `native_patch_instructions` (alignment enforced, `thumb` for ARM32) or `native_patch_string` (every exact occurrence, so pick a distinctive string) change it against the expected bytes; `zip_update` puts it back; then re-sign (`knowledge://repackaging`).

## Evidence

- Name the artifact (library, build-id or sha256, app version), the architecture (AArch64, ARM or Thumb) and the address kind (file offset, virtual address, runtime address with its base).
- Label each claim observed (device), emulated or inferred (static).

[DONE] A native finding is done when the function is named with library, offset and build, and a second tool or a device run agrees.
