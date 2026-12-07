"""find_urls decodes DEX strings as MUTF-8 and stops a URL at control characters (pass-5 F-80).

The F-78 reader decoded the string table as plain UTF-8 with replacement. MUTF-8 writes U+0000 as C0 80 and a
character outside the BMP as two 3-byte surrogates, so XMP's namespace constant, a Java string that ends in a NUL,
came back as `http://ns.adobe.com/xap/1.0/��` in every real app that bundles an image library (seen in
LocalSend, Aegis and Mihon). The URL pattern itself had let control characters into a URL since before F-78.
"""

import zipfile

from android_re_mcp.handlers import static as static_mod
from android_re_mcp.handlers.static import StaticHandler
from test_find_urls_dex_strings import _dex


def test_mutf8_decodes_the_two_byte_nul_and_surrogate_pairs():
    assert static_mod._mutf8(b"http://ns.adobe.com/xap/1.0/\xc0\x80") == "http://ns.adobe.com/xap/1.0/\x00"
    # U+1F600 in MUTF-8: the surrogates D83D and DE00, each as a 3-byte sequence
    assert static_mod._mutf8(b"\xed\xa0\xbd\xed\xb8\x80 ok") == "\U0001F600 ok"
    assert static_mod._mutf8("café".encode()) == "café"
    assert static_mod._mutf8(b"plain") == "plain"
    assert static_mod._mutf8(b"\xff bad") == "� bad"  # not MUTF-8 at all: replaced, never raised


def test_the_xmp_namespace_constant_comes_back_clean(tmp_path):
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", _dex(b"http://ns.adobe.com/xap/1.0/\xc0\x80", b"api.example.com\xc0\x80tail",
                                        b"\xed\xa0\xbd\xed\xb8\x80https://emoji.example.com/x"))
    urls = StaticHandler().find_urls({"apk_path": str(apk), "include_assets": False})["output"]["all_urls"]
    assert urls == ["api.example.com", "http://ns.adobe.com/xap/1.0/", "https://emoji.example.com/x"]


def test_a_url_stops_at_a_control_character_in_an_asset(tmp_path):
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("assets/x.bin", b"https://cdn.example.com/a\x01junk https://cdn.example.com/b\x7f")
    urls = StaticHandler().find_urls({"apk_path": str(apk)})["output"]["all_urls"]
    assert urls == ["https://cdn.example.com/a", "https://cdn.example.com/b"]

