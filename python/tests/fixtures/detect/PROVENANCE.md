# detect fixtures
`detect.c` and `plain.c` are our own. `build.sh` builds them with NDK 27.2.12479018 clang `-O2 -fPIC -shared` for `aarch64-linux-android26` and `armv7a-linux-androideabi26`; two builds on 2026-12-27 gave the same bytes.
The import and DT_NEEDED lists in `test_detect_imports.py` are what `readelf --dyn-syms -W` (UND entries) and `readelf -d` print for these builds.
