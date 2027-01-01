"""page_size_stored.apk: a manifest from aapt2 plus stored (uncompressed) .so entries with fixed timestamps, so
it rebuilds byte for byte: libaligned.so (16 KB ELF at a 16 KB data offset), libzzmisaligned.so (4 KB ELF at
whatever offset it lands on) and a 32-bit armeabi-v7a library (exempt)."""
import os
import subprocess
import sys
import tempfile
import zipfile

here = sys.argv[1]
sdk = os.environ.get("ANDROID_HOME", os.path.expanduser("~/Android/Sdk"))
aapt2 = os.path.join(sdk, "build-tools", "37.0.0", "aapt2")
android_jar = os.path.join(sdk, "platforms", "android-36", "android.jar")
with tempfile.TemporaryDirectory() as tmp:
    base = os.path.join(tmp, "base.apk")
    subprocess.run([aapt2, "link", "-o", base, "--manifest", os.path.join(here, "AndroidManifest.xml"),
                    "-I", android_jar], check=True)
    out = os.path.join(here, "page_size_stored.apk")
    with zipfile.ZipFile(base) as src, zipfile.ZipFile(out, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info))

        def stored(name, data, align):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            if align:
                start = dst.fp.tell() + 30 + len(name.encode())
                pad = (-start) % align
                if 0 < pad < 4:
                    pad += align  # an extra field needs at least its 4-byte header
                info.extra = (b"\x35\xd9" + (pad - 4).to_bytes(2, "little") + b"\0" * (pad - 4)) if pad else b""
            dst.writestr(info, data)

        arm64 = open(os.path.join(here, "libtiny_arm64_16k.so"), "rb").read()
        stored("lib/arm64-v8a/libaligned.so", arm64, 16384)
        stored("lib/arm64-v8a/libzzmisaligned.so", open(os.path.join(here, "libtiny_arm64_4k.so"), "rb").read(), 0)
        stored("lib/armeabi-v7a/libtiny.so", open(os.path.join(here, "libtiny_armv7_4k.so"), "rb").read(), 0)
print("built", out)
