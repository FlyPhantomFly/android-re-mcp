# asset_scan fixture (GAP-17)

Built 2027-01-01 by `build_asset_scan.py` (docstring lists each entry and its source; two runs give byte-identical output). aapt2 2.20-15087165 (build-tools 37.0.0) links the manifest against android-36; Python 3.13.5 with sqlite 3.46.1 makes the database, gzip and inner zip.

- `asset_scan.apk` sha256 `068830c55537a0008a6066ea5ada2f91888149c7b00e4acc779508f357b4aa3e`
- inputs: `../jni_fixture.dex` sha256 `f2bb7a4156fcf43bc6901e3e2f9581819ae599075786c7221f639af4755f279f`, `../page_size/libtiny_arm64_16k.so` sha256 `a6645195f6e8700687403930ac6ad955b8de6612203201498a9fcbefe448b023`

## file(1) on each entry (`python3 build_asset_scan.py --dump`, file 5.46)

```
assets__archive.gz:        gzip compressed data, max compression, original size modulo 2^32 262144
assets__blob.bin:          data
assets__data.db:           SQLite 3.x database, last written using SQLite version 3046001, file counter 2, database pages 3, cookie 0x1, schema 4, UTF-8, version-valid-for 2
assets__fonts__brand.ttf:  Dalvik dex file version 035
assets__lib__libhidden.so: ELF 64-bit LSB shared object, ARM aarch64, version 1 (SYSV), dynamically linked, not stripped
assets__payload.dex:       Dalvik dex file version 035
assets__wrapped.bin:       Zip archive, with extra data prepended
classes.dex:               Dalvik dex file version 035
extra.dat:                 Dalvik dex file version 035
res__raw__readme.txt:      ASCII text
```

## Entropy, computed independently of the tool (collections.Counter over the first 1 MiB of each entry)

```
assets/payload.dex           4.484 bits/byte, 1108 bytes
assets/fonts/brand.ttf       4.484 bits/byte, 1108 bytes
assets/lib/libhidden.so      2.915 bits/byte, 2728 bytes
assets/blob.bin              7.999 bits/byte, 262144 bytes
assets/wrapped.bin           1.380 bits/byte, 5324 bytes
assets/data.db               0.183 bits/byte, 12288 bytes
assets/archive.gz            7.999 bits/byte, 262242 bytes
res/raw/readme.txt           4.368 bits/byte, 50 bytes
extra.dat                    4.484 bits/byte, 1108 bytes
```
