# Unpacking Protocol

Use this when the code you need is not in the APK's own dex files or native libraries: a packer decrypts it at runtime. Target: `{{package}}` (APK `{{apk_path}}`).

## Step 1 — Confirm it is packed (static)

- `apk_identify(apk_path)` names the packer when APKiD knows it.
- `rasp_identify(apk_path)` adds the vendor from native library names and from loader stub classes in the primary dex (Tencent Legu, NetEase Yidun, Alibaba Mobisec, KiwiSec, AppSealing); the stub scan still fires when the packer's `.so` is renamed or stripped.
- `dex_extract(apk_path)` then `dex_info(dex_path, classes=true)` shows whether `classes.dex` holds the app or a small shell: a few dozen classes and a manifest whose `Application` class lives in that shell is the usual sign.
- `dex_coverage(apk_path)` tells whole-dex encryption apart from method extraction: an intact shell has every method's code; zeroed or missing bodies in the app's own classes mean the packer strips code items and puts them back at run time.
- Look under `assets/` and `lib/` for large high-entropy files: the encrypted dex often hides there under a `.so` or `.jar` name.

## Step 2 — Dump the dex at runtime

Turn on the `runtime-extra` group (`tool_groups(action="enable", groups=["runtime-extra"])`) and start the Frida server.

- `unpack_runtime(package)` spawns the app with the `dex_dump` hooks, keeps one copy of every dex ART opens (by sha256), and reads each back. Default wait 20 s; raise `wait_seconds` when the app decrypts late, but check `detach_reason`: most packed apps kill themselves a few seconds after a Frida spawn, so a longer wait often captures the same early window.
- A **carrier** is a dex the packer hands ART that holds no code: no classes, or more than 1 MiB per class (a SecNeo carrier named `classes.dex` was 120 MB for 17 classes). `unpack_runtime` flags them; skip carriers and work on the dumps it reports real.
- Compare each real dump's sha256 with the APK's own dex files: a dump equal to an APK dex is not new.
- `frida_run_script` with `dex_dump`, `module_watch` and `jni_watch` gives the same events by hand when you need to watch the load order or the libraries the packer maps.

## Step 3 — Make the dump readable

- `dex_repair(dex_path)` fixes a dumped header (`file_size`, checksum, signature, `header_size`, endian tag) so tools read it; it never fixes missing code.
- `dex_coverage(dex_path)` counts methods `present`, `missing`, `zeroed` and `malformed`. A rate near 1.0 means whole-dex encryption: you are done, read the dump with `dex_read_pseudocode`, `dex_disassemble` or jadx.
- A low rate means extracted methods. Dump again after exercising the features you care about (the packer restores a method on its first call), then `dex_recover(dex_path, restored_path)` grafts the bodies a later dump or the original build has into the stripped one, matched by class, name and descriptor. Methods still without code stay listed in `unrecovered_methods`; ART refuses a dex while any method lacks code.
- `dex_validate` before swapping a recovered dex back (`dex_swap`) or loading it anywhere.

## Step 4 — Native loaders

When the packer's own `.so` is a small loader that decrypts its real code into memory:

- `module_dump(package, module)` reads every mapping of the loaded library with `method: "proc"` (root `/proc/<pid>/mem`, no Frida, so an app that kills itself under Frida does not notice). `anonymous_elf` lists private executable anonymous mappings that start with an ELF header: decrypted code outside the file; dump one with `address`.
- `so_reconstruct(manifest_path)` rebuilds a loadable ELF from that dump, with a minimal section table so readelf, nm and disassemblers see the dynamic symbols; `gaps` lists bytes the dump lacked.
- Then the native tools: `native_exports`, `native_strings`, `native_disasm`, `so_xrefs` (see `knowledge://native-re`).

## Worked examples

- **dpt-shell (open-source method-extraction packer):** `classes.dex` became a 32-method shell and the real dex sat encrypted in `assets/` as a `.so`. `unpack_runtime` caught the decrypted dex (5.3 MB) from `code_cache` about 4 s before the process ended; `dex_coverage` found 1,089 of 27,988 methods zeroed (rate 0.951); `dex_recover` with the original dex restored 1,085, leaving the 4 junk methods the packer had injected, which have no original.
- **NIO 3.9.0 (libDexHelper):** the arm64 `libDexHelper.so` on disk was a 44 KB loader whose text matched the file; its real code ran decrypted in an anonymous rwx mapping beside it. Frida attach made the app kill itself, the root `/proc` read did not: `module_dump` with `anonymous_elf` and `address` dumped the mapping and `so_reconstruct` rebuilt it as a 1.26 MB arm64 ELF while the app kept running.
- **Seven store apps with whole-dex encryption:** every decrypted dump had full coverage (rate 1.0) and passed `dex_validate`; the work ended at Step 2.

## Limits

- A dump is what ART opened while Frida was attached; code decrypted later, or only in a process without Frida, is not in it.
- `unpack_runtime` needs the Frida server; `module_dump` method `proc` needs root.
- Some packers detect the dump itself; see `knowledge://bypass-playbooks` and the `bypass-frida` prompt, or use the ADH companion for targets that kill Frida before the dex opens.

[DONE] Unpacking is done when every class you need reads in a decompiler and `dex_coverage` says its methods have code.
