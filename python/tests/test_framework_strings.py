"""Unified framework/native string scan tests."""

from __future__ import annotations

import zipfile
from pathlib import Path

from android_re_mcp.handlers.framework_strings import FrameworkStringsHandler

FIXTURE_DEX = Path(__file__).parent / "fixtures" / "jni_fixture.dex"
GOOGLE_KEY = "AIza" + "B" * 35
AWS_KEY = "AKIA" + "D" * 16


def _apk(tmp_path: Path) -> Path:
    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        if FIXTURE_DEX.is_file():
            zf.writestr("classes.dex", FIXTURE_DEX.read_bytes())
        zf.writestr(
            "assets/index.android.bundle",
            "\n".join([
                "https://api.example.com/v1/login",
                "http://cleartext.example.com/data",
                f"apiKey = \"{GOOGLE_KEY}\"",
                "AES/ECB/PKCS5Padding",
                "DESede",
                "java.util.Random",
                "MessageDigest.getInstance(\"MD5\")",
            ]),
        )
        zf.writestr("assets/config.json", '{"endpoint": "https://json.example.com/v2/items"}')
        zf.writestr(
            "lib/arm64-v8a/libapp.so",
            b"\x00\x00http://dart.example.com/x\x00" + f"token {AWS_KEY}".encode()
            + b"\x00" + "https://utf16.example.com/x".encode("utf-16-le") + b"\x00\x00",
        )
        zf.writestr(
            "lib/arm64-v8a/libnative.so",
            b"junk\x00https://native.example.com/api\x00secret=AKIA" + b"D" * 16 + b"\x00",
        )
        zf.writestr(
            "lib/armeabi-v7a/libother.so",
            b"\x00http://arm32.example.com/x\x00",
        )
        zf.writestr(
            "assets/bin/Data/Managed/Metadata/global-metadata.dat",
            b"\x00https://il2cpp.example.com/secret\x00" + "unity-secret".encode("utf-16-le") + b"\x00",
        )
    return apk


def test_extracts_layers_and_matches_patterns(tmp_path):
    apk = _apk(tmp_path)
    result = FrameworkStringsHandler().framework_strings({"apk_path": str(apk)})
    assert result["status"] == "ok", result
    out = result["output"]
    assert {"Flutter", "React Native", "Unity"} <= set(out["framework_guess"])
    assert {"dex", "asset_text", "js_bundle", "flutter", "native", "il2cpp_metadata"} <= set(out["layers"])
    sources = {s["source"]: s for s in out["sources"]}
    assert "classes.dex" in sources and sources["classes.dex"]["layer"] == "dex"
    assert sources["classes.dex"]["method"] == "dex_string_table"
    assert "lib/arm64-v8a/libapp.so" in sources and sources["lib/arm64-v8a/libapp.so"]["layer"] == "flutter"
    assert sources["lib/arm64-v8a/libapp.so"]["method"] == "printable_ascii+utf16le_heuristic"
    assert "lib/arm64-v8a/libnative.so" in sources
    assert "assets/bin/Data/Managed/Metadata/global-metadata.dat" in sources
    assert "lib/armeabi-v7a/libother.so" not in sources  # default abi is arm64-v8a

    assert "https://api.example.com/v1/login" in out["urls"]
    assert "https://json.example.com/v2/items" in out["urls"]
    assert "https://native.example.com/api" in out["urls"]
    assert "https://utf16.example.com/x" in out["urls"]
    assert "https://il2cpp.example.com/secret" in out["urls"]
    assert "http://cleartext.example.com/data" in out["cleartext_http_urls"]
    assert "http://dart.example.com/x" in out["cleartext_http_urls"]
    assert "http://arm32.example.com/x" not in out["cleartext_http_urls"]
    assert any(u.startswith("http://") for u in out["cleartext_http_urls"])

    secret_patterns = {hit["pattern"] for hit in out["secret_hits"]}
    assert "Google API Key" in secret_patterns
    assert "AWS Access Key ID" in secret_patterns
    assert any(hit["source"] == "assets/index.android.bundle" for hit in out["secret_hits"])
    assert any(hit["source"] == "lib/arm64-v8a/libapp.so" for hit in out["secret_hits"])
    crypto_patterns = {hit["pattern"] for hit in out["crypto_hits"]}
    assert {"ECB mode", "weak symmetric algorithm", "insecure random", "weak hash"} <= crypto_patterns
    assert out["custom_matches"] == [] and out["custom_total"] == 0
    assert out["truncated"] is False
    assert all(isinstance(s, str) for s in out["limitations"])


def test_abi_and_custom_pattern_and_decoded_dir(tmp_path):
    apk = _apk(tmp_path)
    decoded = tmp_path / "decoded"
    (decoded / "sub").mkdir(parents=True)
    (decoded / "sub" / "bundle.js").write_text(
        "var u = 'https://decoded.example.com/x'; // custom-token-xyz\n", encoding="utf-8")
    (decoded / "ignore.bin").write_bytes(b"https://ignored.example.com/x")
    h = FrameworkStringsHandler()
    result = h.framework_strings({
        "apk_path": str(apk), "abi": "armeabi-v7a", "pattern": r"custom-token-[a-z]+",
        "decoded_dir": str(decoded),
    })
    assert result["status"] == "ok", result
    out = result["output"]
    assert out["abi"] == "armeabi-v7a"
    sources = {s["source"]: s for s in out["sources"]}
    assert "lib/armeabi-v7a/libother.so" in sources
    assert "lib/arm64-v8a/libnative.so" not in sources
    assert "decoded:sub/bundle.js" in sources
    assert sources["decoded:sub/bundle.js"]["layer"] == "decoded"
    assert "decoded:ignore.bin" not in sources
    assert "http://arm32.example.com/x" in out["cleartext_http_urls"]
    assert "https://decoded.example.com/x" in out["urls"]
    assert out["custom_total"] == 1
    assert out["custom_matches"][0]["match"] == "custom-token-xyz"
    assert out["custom_matches"][0]["source"] == "decoded:sub/bundle.js"


def test_truncation_is_honest_and_errors_are_reported(tmp_path):
    apk = tmp_path / "many.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/urls.txt", "\n".join(
            f"http://cap{i}.example.com/x" for i in range(230)))
    out = FrameworkStringsHandler().framework_strings({"apk_path": str(apk)})
    assert out["status"] == "ok"
    o = out["output"]
    assert len(o["urls"]) == 200 and o["urls_total"] == 230
    assert len(o["cleartext_http_urls"]) == 200 and o["cleartext_http_total"] == 230
    assert o["truncated"] is True

    h = FrameworkStringsHandler()
    assert h.framework_strings({"apk_path": str(tmp_path / "missing.apk")})["status"] == "error"
    assert h.framework_strings({"apk_path": str(apk), "abi": "mips"})["status"] == "error"
    assert h.framework_strings({"apk_path": str(apk), "min_len": 0})["status"] == "error"
    assert h.framework_strings({"apk_path": str(apk), "min_len": True})["status"] == "error"
    assert h.framework_strings({"apk_path": str(apk), "pattern": "("})["status"] == "error"
    assert h.framework_strings({"apk_path": str(apk), "pattern": 5})["status"] == "error"
    assert h.framework_strings({"apk_path": str(apk), "decoded_dir": "/no/such/dir"})["status"] == "error"
    bad = tmp_path / "bad.apk"
    bad.write_text("not a zip", encoding="utf-8")
    assert h.framework_strings({"apk_path": str(bad)})["status"] == "error"
