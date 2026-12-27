# Notice
The Python server in this package is derived from `mobile-security-mcp` 0.1.4 on PyPI (MIT, by "mobile-security-mcp contributors"). Its public repository could not be found, so the source used here is the published 0.1.4 package. The original declares the MIT license but ships no license file or named copyright holder. The MIT notice is kept in `LICENSE`.
This project is not affiliated with or endorsed by the original authors.

The JavaScript bundles under `android_re_mcp/frida_scripts/` include [frida-java-bridge](https://github.com/frida/frida-java-bridge) (LGPL-2.0 WITH WxWindows-exception-3.1).

The `dexfile-cli.jar` this server downloads into `~/tools` (`--setup`, SHA-256-pinned; 0.8.4 since 2026-12-24) bundles third-party components of its own: DexFile, Smali and AndroidMisc by Vladimir Kozelkov (MIT, per dexfile-cli's LICENSE) and the ANTLR 4 runtime `org.antlr:antlr4-runtime:4.13.2` (BSD 3-Clause — its notice and license text ride inside the jar at `META-INF/NOTICE.md`). This package redistributes none of them itself: they arrive inside the checksum-pinned jar from dexfile-cli's GitHub releases.

Parts of the analysis code are ported from [AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub) (MIT, Copyright (c) 2026 taisuii), commit `a0a2077f`, along with their tests: the crypto variant scan (`android_re_mcp/handlers/crypto_variants.py`) the arm64 direct-syscall scan in `android_re_mcp/handlers/sosec.py` (`native_svc_scan`) the paired-bytes crypto verifier (`android_re_mcp/handlers/crypto_evidence.py`) the arm64 ADRP/ADD/LDR decoders behind `so_xrefs`, and the import list of `native_detect_imports`. The test fixtures `tests/fixtures/crypto-variants/std.c` and `variant.c` are copied from the same commit.
