# page_size fixtures (GAP-23)

Built 2027-01-01 on the Parrot host by `build_page_size.sh` (run it from anywhere; two runs give byte-identical files).

- Source: `tiny.c` (sha256 `35177fd117e707e9f6f91ae77e86e6cb3f4f7060a3649b5acf929769e704bfc6`), one function and one initialised global so the library has code and data PT_LOAD segments.
- Compiler: Android NDK 29.0.14206865, clang 21.0.0 (`r563880c`), `-O2 -shared -fPIC -nostdlib -Wl,--build-id=none`.
- `libtiny_arm64_4k.so`: `aarch64-linux-android24-clang … -Wl,-z,max-page-size=4096`, sha256 `a467531aa713643db6792580e17a8bb6c26148283585cc8e9ecf0031f7885e04`.
- `libtiny_arm64_16k.so`: `aarch64-linux-android24-clang … -Wl,-z,max-page-size=16384`, sha256 `a6645195f6e8700687403930ac6ad955b8de6612203201498a9fcbefe448b023`.
- `libtiny_armv7_4k.so`: `armv7a-linux-androideabi24-clang … -Wl,-z,max-page-size=4096`, sha256 `c9ac86906e1b4c672d674c62808c5a25fe044f06e0c22e2a8ed72498590679bb`.
- `page_size_stored.apk`: `make_stored_apk.py` links `AndroidManifest.xml` with aapt2 2.20-15087165 (build-tools 37.0.0) against platform android-36, then adds three stored entries with fixed timestamps: `lib/arm64-v8a/libaligned.so` (the 16 KB build, padded to a 16 KB data offset with a `0xd935` extra field as zipalign does), `lib/arm64-v8a/libzzmisaligned.so` (the 4 KB build, not padded) and `lib/armeabi-v7a/libtiny.so` (the 32-bit build). sha256 `249a0e8771bbca5deb2beb8f155e26ac4031e36fde2e4328a2f36f6c8fb5b17f`.

## What the real tools printed (the tests' expected values)

`llvm-readelf -lW` (NDK 29.0.14206865), PT_LOAD Align column:

```
libtiny_arm64_4k.so   LOAD … R E 0x1000 / RW 0x1000 / RW 0x1000
libtiny_arm64_16k.so  LOAD … R E 0x4000 / RW 0x4000 / RW 0x4000
libtiny_armv7_4k.so   LOAD … R E 0x1000 / RW 0x1000 / RW 0x1000
```

`zipalign -c -P 16 -v 4 page_size_stored.apk` (build-tools 37.0.0):

```
   16384 lib/arm64-v8a/libaligned.so (OK)
   19174 lib/arm64-v8a/libzzmisaligned.so (BAD - 2790)
   21958 lib/armeabi-v7a/libtiny.so (BAD - 5574)
Verification FAILED
```

## Signer behaviour the fix is built on

uber-apk-signer 1.3.0 (`~/tools/signing/uber-apk-signer.jar`) runs build-tools 34.0.0's `zipalign` from PATH. Signing `page_size_stored.apk` with it and checking with `zipalign -c -P 16 -v 4`:

```
default (its zipalign -p ran):   16384 OK, 20480 BAD - 4096, 24576 BAD - 8192
--skipZipAlign:                  16384 OK, 19174 BAD - 2790, 21958 BAD - 5574
```

So the signer's own pass puts stored libraries on 4 KB boundaries only, and `--skipZipAlign` keeps what it is given. build-tools 34.0.0's zipalign has no `-P`; 35.0.0 is the first on this host that has it (`-P <pagesize_kb>: Align uncompressed .so files to the specified page size. Valid values for <pagesize_kb> are 4, 16 and 64.`).
