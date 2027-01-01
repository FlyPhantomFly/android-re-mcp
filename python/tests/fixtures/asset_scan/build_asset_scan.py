"""asset_scan.apk (GAP-17): a manifest linked by aapt2 plus payload-shaped entries made from real files, with fixed
timestamps so it rebuilds byte for byte. Run: python3 build_asset_scan.py (needs aapt2 and the android-36 platform).

- assets/payload.dex        ../jni_fixture.dex, a real dex
- assets/fonts/brand.ttf    the same dex behind a font extension (disguised)
- assets/lib/libhidden.so   ../page_size/libtiny_arm64_16k.so, a real NDK ELF
- assets/blob.bin           256 KiB of SHA-256 counter stream (high entropy, no magic), stored
- assets/wrapped.bin        4 KiB of zeros, then a zip holding the dex: an embedded zip and dex
- assets/data.db            a SQLite database made by Python's sqlite3
- assets/archive.gz         gzip of blob.bin (mtime 0): as random as blob.bin, but with a magic
- res/raw/readme.txt        plain text
- extra.dat                 an odd top-level file: the dex again
- classes.dex               the dex (standard: not scanned)
"""
import gzip
import hashlib
import io
import os
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

here = os.path.dirname(os.path.abspath(__file__))
fixtures = os.path.dirname(here)
sdk = os.environ.get("ANDROID_HOME", os.path.expanduser("~/Android/Sdk"))
aapt2 = os.path.join(sdk, "build-tools", "37.0.0", "aapt2")
android_jar = os.path.join(sdk, "platforms", "android-36", "android.jar")
DATE = (1980, 1, 1, 0, 0, 0)

dex = open(os.path.join(fixtures, "jni_fixture.dex"), "rb").read()
elf = open(os.path.join(fixtures, "page_size", "libtiny_arm64_16k.so"), "rb").read()
blob = b"".join(hashlib.sha256(i.to_bytes(8, "little")).digest() for i in range(256 * 1024 // 32))
inner = io.BytesIO()
with zipfile.ZipFile(inner, "w") as z:
    z.writestr(zipfile.ZipInfo("classes.dex", DATE), dex)
wrapped = b"\0" * 4096 + inner.getvalue()
with tempfile.TemporaryDirectory() as tmp:
    db_path = os.path.join(tmp, "data.db")
    con = sqlite3.connect(db_path)
    con.execute("CREATE TABLE t (k TEXT PRIMARY KEY, v TEXT)")
    con.execute("INSERT INTO t VALUES ('token', 'fixture')")
    con.commit()
    con.close()
    db = open(db_path, "rb").read()
    base = os.path.join(tmp, "base.apk")
    subprocess.run([aapt2, "link", "-o", base, "--manifest", os.path.join(here, "AndroidManifest.xml"),
                    "-I", android_jar], check=True)
    gz = gzip.compress(blob, mtime=0)
    out = os.path.join(here, "asset_scan.apk")
    entries = [
        ("classes.dex", dex, zipfile.ZIP_DEFLATED),
        ("assets/payload.dex", dex, zipfile.ZIP_DEFLATED),
        ("assets/fonts/brand.ttf", dex, zipfile.ZIP_DEFLATED),
        ("assets/lib/libhidden.so", elf, zipfile.ZIP_DEFLATED),
        ("assets/blob.bin", blob, zipfile.ZIP_STORED),
        ("assets/wrapped.bin", wrapped, zipfile.ZIP_DEFLATED),
        ("assets/data.db", db, zipfile.ZIP_DEFLATED),
        ("assets/archive.gz", gz, zipfile.ZIP_STORED),
        ("res/raw/readme.txt", b"GAP-17 asset_scan fixture: plain text in res/raw.\n", zipfile.ZIP_DEFLATED),
        ("extra.dat", dex, zipfile.ZIP_DEFLATED),
    ]
    with zipfile.ZipFile(base) as src, zipfile.ZipFile(out, "w") as dst:
        for info in src.infolist():
            fixed = zipfile.ZipInfo(info.filename, DATE)
            fixed.compress_type = info.compress_type
            dst.writestr(fixed, src.read(info))
        for name, data, method in entries:
            info = zipfile.ZipInfo(name, DATE)
            info.compress_type = method
            dst.writestr(info, data)
    # the same files on disk for file(1), in the provenance
    if "--dump" in sys.argv:
        dump = os.path.join(tmp, "dump")
        os.makedirs(dump)
        for name, data, _m in entries:
            with open(os.path.join(dump, name.replace("/", "__")), "wb") as fh:
                fh.write(data)
        print(subprocess.run(["file"] + sorted(os.path.join(dump, n) for n in os.listdir(dump)),
                             capture_output=True, text=True).stdout.replace(dump + "/", ""))
print("built", out)
