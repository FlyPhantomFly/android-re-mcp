# svc fixture
`svc_stubs.c` is our own: naked functions holding the direct-syscall shapes `native_svc_scan` must tell apart.
`libsvc_stubs.so` is built from it by `build.sh` with NDK 27.2.12479018 `aarch64-linux-android26-clang -O2 -fPIC -shared`; two builds on 2026-12-27 gave the same bytes (sha256 `1781af7e…`). The addresses `test_svc_scan.py` checks come from `llvm-objdump -d` and `readelf -lW` of that build.
