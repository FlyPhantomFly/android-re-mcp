# crypto-variants fixtures
`std.c` and `variant.c` are copied unchanged from [AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub) `fixtures/crypto-variants/` at commit `a0a2077f` (MIT, Copyright (c) 2026 taisuii). The mutation values in `variant.c` are the ones CYRUS-STUDIO/CyReverse ships, as its header says.
`libcrypto_std.so` and `libcrypto_variant.so` are built from them by `build.sh` with NDK 27.2.12479018 `aarch64-linux-android26-clang -O0 -fPIC -shared`; two builds on 2026-12-27 gave the same bytes (sha256 `779bfb81…` and `6dabe162…`).
`test_crypto_variants.py` checks the scan's results on them.
